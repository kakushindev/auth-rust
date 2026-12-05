//! `TokenView` for `grant_type=authorization_code` (P2).
//!
//! `__post_init_code` validation (strict HTTPS redirects only: Django
//! writes a `configuration_error` event on a mismatch), then
//! `create_code_response`: an `AccessToken` (its JWT is the token), an
//! `IDToken`, a `RefreshToken` for `offline_access`, and the code's
//! deletion, in that order and in one transaction.
//!
//! Consumption: the code row is locked (`FOR UPDATE`) before any write and
//! deleted before commit, so concurrent native exchanges of one code
//! serialize and only the first issues tokens. Django reads the code
//! without a lock and deletes it after issuing, so concurrent Django
//! exchanges each issue tokens (see `docs/COMPATIBILITY_REPORT.md`).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use sha2::{Digest as _, Sha256};

use crate::{
    Answer, Decline,
    drf::{self, ApiRequest, Context},
    py::QueryDict,
    pyjson::PyJson,
    views::{
        oauth2_issue::{
            Grant, GrantTable, Minter, db, insert_grant, load_provider, split_scope, validity,
        },
        oauth2_token::{grant_expired, token_response},
    },
};

#[derive(sqlx::FromRow)]
struct Code {
    id: i32,
    user_id: i32,
    auth_time: DateTime<Utc>,
    expires: Option<DateTime<Utc>>,
    expiring: bool,
    session_id: Option<String>,
    scopes: String,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

#[derive(serde::Deserialize)]
struct Redirect {
    matching_mode: String,
    url: String,
}

fn strict_redirect(redirects: &str, requested: &str) -> Result<(), Decline> {
    let redirects: Vec<Redirect> = serde_json::from_str(redirects)
        .map_err(|_| Decline("authorization code redirect configuration"))?;
    if redirects
        .iter()
        .all(|entry| entry.matching_mode == "strict")
        && redirects.iter().any(|entry| entry.url == requested)
        && ak_auth::url::urlsplit(requested)
            .is_ok_and(|uri| uri.scheme == "https" && !uri.netloc.is_empty())
    {
        return Ok(());
    }
    // Django issues a configuration event on a mismatched redirect.
    Err(Decline("authorization code redirect"))
}

fn valid_pkce(code: &Code, verifier: Option<&str>) -> Result<bool, Decline> {
    let verifier = verifier.filter(|value| !value.is_empty());
    let Some(challenge) = code
        .code_challenge
        .as_deref()
        .filter(|value| !value.is_empty())
    else {
        return Ok(verifier.is_none());
    };
    let Some(verifier) = verifier else {
        return Ok(false);
    };
    match code.code_challenge_method.as_deref() {
        Some("plain") => Ok(verifier == challenge),
        Some("S256") if verifier.is_ascii() => {
            Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) == challenge)
        }
        _ => Err(Decline("authorization code challenge")),
    }
}

/// What `TokenView` answers for a validated client's grant.
pub(super) enum Exchange {
    /// `TokenError("invalid_grant")`.
    Rejected,
    /// `TokenError("invalid_scope")`.
    InvalidScope,
    Issued(Answer),
}

/// Commit, or answer 500 if the outcome is unknown: never replay the
/// exchange in Django.
pub(super) async fn commit(tx: sqlx::Transaction<'_, sqlx::Postgres>, answer: Answer) -> Exchange {
    if tx.commit().await.is_err() {
        return Exchange::Issued(drf::detail(500, "Internal server error.", ""));
    }
    Exchange::Issued(answer)
}

/// `__post_init_code` then `create_code_response`.
pub(super) async fn exchange(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    form: &QueryDict,
    provider_id: i32,
    client_id: &str,
    redirects: &str,
    raw_code: &str,
) -> Result<Exchange, Decline> {
    if raw_code.contains('\0') {
        return Err(Decline("authorization code input"));
    }
    strict_redirect(redirects, form.get("redirect_uri").unwrap_or_default())?;
    // Every read below uses this transaction's connection: a second pool
    // connection while holding the row lock can deadlock the pool.
    let mut tx = ctx.pool.begin().await.map_err(db)?;
    // A concurrent native exchange waits here until this one commits, then
    // finds no code.
    let code: Option<Code> = sqlx::query_as(
        "SELECT id, user_id, auth_time, expires, expiring, session_id, _scope AS scopes, nonce, \
         code_challenge, code_challenge_method FROM authentik_providers_oauth2_authorizationcode \
         WHERE code = $1 AND provider_id = $2 FOR UPDATE",
    )
    .bind(raw_code)
    .bind(provider_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let Some(code) = code else {
        return Ok(Exchange::Rejected);
    };
    if grant_expired(code.expires, code.expiring)? || !valid_pkce(&code, form.get("code_verifier"))?
    {
        return Ok(Exchange::Rejected);
    }
    let (provider, signer, issuer) = load_provider(&mut tx, req, provider_id).await?;
    let access_validity = validity(&provider.access_token_validity)?;
    let grant = Grant {
        user_id: code.user_id,
        auth_time: code.auth_time,
        session_id: code.session_id.clone(),
        scopes: split_scope(&code.scopes),
    };
    let scope = grant.scopes.join(" ");
    let refresh_validity = if grant.scopes.iter().any(|s| s == "offline_access") {
        Some(validity(&provider.refresh_token_validity)?)
    } else {
        None
    };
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

    let access_expires = minter
        .now
        .checked_add_signed(access_validity)
        .ok_or(Decline("authorization code token expiry"))?;
    let access_id = minter.id_token(access_expires, code.nonce.clone(), None)?;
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
    if let Some(refresh_validity) = refresh_validity {
        let refresh = minter.refresh_token()?;
        let refresh_expires = minter
            .now
            .checked_add_signed(refresh_validity)
            .ok_or(Decline("authorization code refresh expiry"))?;
        let refresh_id = minter.id_token(
            refresh_expires,
            code.nonce.clone(),
            Some(super::oauth2_issue::half_hash(&access_token)),
        )?;
        insert_grant(
            &mut tx,
            GrantTable::Refresh,
            provider_id,
            &grant,
            refresh_expires,
            &refresh,
            &refresh_id,
        )
        .await?;
        body.push(("refresh_token".to_owned(), PyJson::Str(refresh)));
    }
    let deleted =
        sqlx::query("DELETE FROM authentik_providers_oauth2_authorizationcode WHERE id = $1")
            .bind(code.id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
    if deleted.rows_affected() != 1 {
        return Err(Decline("authorization code consumption"));
    }
    let answer = token_response(req, redirects, 200, body)?;
    Ok(commit(tx, answer).await)
}
