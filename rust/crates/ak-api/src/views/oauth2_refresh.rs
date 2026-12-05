//! `TokenView` for `grant_type=refresh_token` (P2).
//!
//! `__check_scopes`, `__post_init_refresh`, then `create_refresh_response`:
//! a new `AccessToken`, and once the old refresh token is within
//! `refresh_token_threshold` of expiry (always for the default zero), a new
//! `RefreshToken` with the old one revoked; in that order and in one
//! transaction.
//!
//! A revoked refresh token writes a `suspicious_request` event: that path
//! declines to Django. The refresh row is locked (`FOR UPDATE`), so of two
//! concurrent native rotations the second sees the token revoked and goes
//! the same way, where Django alone would rotate it twice.

use chrono::{DateTime, TimeDelta, Utc};

use crate::{
    Decline,
    drf::{ApiRequest, Context},
    py::QueryDict,
    pyjson::PyJson,
    views::{
        oauth2_code::{Exchange, commit},
        oauth2_issue::{
            Grant, GrantTable, Minter, db, half_hash, insert_grant, load_provider, split_scope,
            validity,
        },
        oauth2_token::{grant_expired, token_response},
    },
};

#[derive(sqlx::FromRow)]
struct Refresh {
    id: i32,
    user_id: i32,
    auth_time: DateTime<Utc>,
    expires: Option<DateTime<Utc>>,
    expiring: bool,
    revoked: bool,
    session_id: Option<String>,
    scopes: String,
    id_token: String,
}

/// `timedelta_from_string(value)`, which may be zero; negative thresholds
/// are not reproduced.
fn threshold(value: &str) -> Result<TimeDelta, Decline> {
    ak_auth::python::timedelta_seconds(value)
        .and_then(|seconds| std::time::Duration::try_from_secs_f64(seconds).ok())
        .and_then(|duration| TimeDelta::from_std(duration).ok())
        .ok_or(Decline("refresh token threshold"))
}

/// The old refresh token's `id_token.nonce` (`from_dict(IDToken, ...)`).
fn stored_nonce(id_token: &str) -> Result<Option<String>, Decline> {
    let value: serde_json::Value =
        serde_json::from_str(id_token).map_err(|_| Decline("refresh id token JSON"))?;
    match value.get("nonce") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(nonce)) => Ok(Some(nonce.clone())),
        Some(_) => Err(Decline("refresh id token nonce")),
    }
}

/// `__check_scopes`: the requested scopes the provider has mappings for.
async fn requested_scopes(
    conn: &mut sqlx::PgConnection,
    provider_id: i32,
    form: &QueryDict,
) -> Result<Vec<String>, Decline> {
    let requested = split_scope(form.get("scope").unwrap_or_default());
    if requested.is_empty() {
        return Ok(requested);
    }
    let allowed: Vec<String> = sqlx::query_scalar(
        "SELECT m.scope_name FROM authentik_providers_oauth2_scopemapping m \
         JOIN authentik_core_provider_property_mappings pm \
         ON pm.propertymapping_id = m.propertymapping_ptr_id WHERE pm.provider_id = $1",
    )
    .bind(provider_id)
    .fetch_all(conn)
    .await
    .map_err(db)?;
    Ok(requested
        .into_iter()
        .filter(|scope| allowed.contains(scope))
        .collect())
}

/// `__post_init_refresh` then `create_refresh_response`.
#[expect(
    clippy::too_many_lines,
    reason = "one Django method, kept in its order"
)]
pub(super) async fn exchange(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    form: &QueryDict,
    provider_id: i32,
    client_id: &str,
    redirects: &str,
    raw_token: &str,
) -> Result<Exchange, Decline> {
    if raw_token.contains('\0') {
        return Err(Decline("refresh token input"));
    }
    // Every read below uses this transaction's connection (see the code
    // grant).
    let mut tx = ctx.pool.begin().await.map_err(db)?;
    let scope_param = requested_scopes(&mut tx, provider_id, form).await?;
    let refresh: Option<Refresh> = sqlx::query_as(
        "SELECT id, user_id, auth_time, expires, expiring, revoked, session_id, \
         _scope AS scopes, _id_token AS id_token FROM authentik_providers_oauth2_refreshtoken \
         WHERE token = $1 AND provider_id = $2 ORDER BY id LIMIT 1 FOR UPDATE",
    )
    .bind(raw_token)
    .bind(provider_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let Some(refresh) = refresh else {
        return Ok(Exchange::Rejected);
    };
    if grant_expired(refresh.expires, refresh.expiring)? {
        return Ok(Exchange::Rejected);
    }
    let grant = Grant {
        user_id: refresh.user_id,
        auth_time: refresh.auth_time,
        session_id: refresh.session_id.clone(),
        scopes: split_scope(&refresh.scopes),
    };
    let scopes = if scope_param.is_empty() {
        grant.scopes.clone()
    } else {
        scope_param
    };
    if refresh.revoked {
        // Django writes the `suspicious_request` event.
        return Err(Decline("revoked refresh token"));
    }
    if scopes.iter().any(|s| !grant.scopes.contains(s))
        || !scopes.iter().any(|s| s == "offline_access")
    {
        return Ok(Exchange::InvalidScope);
    }
    let (provider, signer, issuer) = load_provider(&mut tx, req, provider_id).await?;
    let access_validity = validity(&provider.access_token_validity)?;
    let minter = Minter::new(
        &mut tx,
        &provider,
        provider_id,
        &signer,
        &issuer,
        client_id,
        &grant,
    )
    .await?;
    let now = minter.now;
    let scope = grant.scopes.join(" ");

    let access_expires = now
        .checked_add_signed(access_validity)
        .ok_or(Decline("refresh access expiry"))?;
    let access_id = minter.id_token(access_expires, None, None)?;
    let access_token = minter.access_token(&access_id, &scope)?;
    let id_jwt = minter.jwt(&access_id)?;
    insert_grant(
        &mut tx,
        GrantTable::Access,
        provider_id,
        &grant,
        access_expires,
        &access_token,
        &access_id,
    )
    .await?;
    let mut body = vec![
        ("access_token".to_owned(), PyJson::str(&access_token)),
        ("token_type".to_owned(), PyJson::str("Bearer")),
        ("scope".to_owned(), PyJson::str(&scope)),
        (
            "expires_in".to_owned(),
            PyJson::Int(access_validity.num_seconds()),
        ),
        ("id_token".to_owned(), PyJson::Str(id_jwt)),
    ];

    let threshold = threshold(&provider.refresh_token_threshold)?;
    let rotate = threshold.is_zero() || {
        let expires = refresh.expires.ok_or(Decline("refresh token expiry"))?;
        expires.signed_duration_since(now) < threshold
    };
    if rotate {
        let new_refresh = minter.refresh_token()?;
        let refresh_expires = now
            .checked_add_signed(validity(&provider.refresh_token_validity)?)
            .ok_or(Decline("refresh token expiry"))?;
        let refresh_id = minter.id_token(
            refresh_expires,
            stored_nonce(&refresh.id_token)?,
            Some(half_hash(&access_token)),
        )?;
        insert_grant(
            &mut tx,
            GrantTable::Refresh,
            provider_id,
            &grant,
            refresh_expires,
            &new_refresh,
            &refresh_id,
        )
        .await?;
        sqlx::query(
            "UPDATE authentik_providers_oauth2_refreshtoken SET revoked = true WHERE id = $1",
        )
        .bind(refresh.id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        body.push(("refresh_token".to_owned(), PyJson::Str(new_refresh)));
    }
    let answer = token_response(req, redirects, 200, body)?;
    Ok(commit(tx, answer).await)
}
