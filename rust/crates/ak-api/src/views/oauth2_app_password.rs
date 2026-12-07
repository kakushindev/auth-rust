//! The shared `client_credentials` and `password` grant flow.

use ak_events::event::{self, Action, HttpRequest, UserRef};
use chrono::TimeDelta;
use serde_json::{Map, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Decline,
    drf::{self, ApiRequest, Context},
    policy::{self, Mode},
    py::QueryDict,
    pyjson::PyJson,
    views::{
        core_users::ANONYMOUS_USER_NAME,
        oauth2_code::{Exchange, commit},
        oauth2_generated_user,
        oauth2_issue::{
            Grant, GrantTable, Minter, Provider, Signer, db, insert_grant, load_provider, now,
            split_scope, validity,
        },
        oauth2_provider_assertion::{self, AssertionPrincipal},
        oauth2_source_assertion::SourceAssertion,
        oauth2_token::{invalid_grant, token_response},
        oauth2_userinfo::ClaimMapping,
    },
    write::{self, model_dict},
};

/// Intersect requested scopes with provider mappings as `TokenParams.__check_scopes` does.
async fn allowed_scopes(
    conn: &mut PgConnection,
    provider_id: i32,
    scope: &str,
) -> Result<Vec<String>, Decline> {
    let mut requested = split_scope(scope);
    // PostgreSQL text cannot contain NUL, so those names can never be configured.
    requested.retain(|name| !name.contains('\0'));
    if requested.is_empty() {
        return Ok(requested);
    }
    let scopes = sqlx::query_scalar(
        "SELECT DISTINCT s.scope_name FROM authentik_providers_oauth2_scopemapping s \
         JOIN authentik_core_provider_property_mappings m \
         ON m.propertymapping_id = s.propertymapping_ptr_id \
         WHERE m.provider_id = $1 AND s.scope_name = ANY($2) LIMIT 2",
    )
    .bind(provider_id)
    .bind(requested)
    .fetch_all(conn)
    .await
    .map_err(db)?;
    if scopes.len() > 1 {
        return Err(Decline("application password scope order"));
    }
    Ok(scopes)
}

async fn credentials(
    conn: &mut PgConnection,
    username: &str,
    password: Option<&str>,
) -> Result<Option<(i32, String)>, Decline> {
    // Django deletes every expired match before taking the first remaining token by pk.
    // Check the full matching set and lock the selected user and credential until commit.
    let token: Option<(i32, String, bool)> = sqlx::query_as(
        "SELECT u.id, t.identifier, COALESCE(t.expiring AND t.expires < $3, false) OR EXISTS (\
         SELECT 1 FROM authentik_core_token expired WHERE expired.user_id = u.id \
         AND expired.key = $2 AND expired.intent = 'app_password' AND expired.expiring \
         AND expired.expires < $3) \
         FROM authentik_core_user u JOIN authentik_core_token t ON t.user_id = u.id \
         WHERE u.username = $1 AND u.is_active AND t.key = $2 AND t.intent = 'app_password' \
         ORDER BY t.token_uuid LIMIT 1 FOR SHARE OF u, t",
    )
    .bind(username)
    .bind(password)
    .bind(now()?)
    .fetch_optional(conn)
    .await
    .map_err(db)?;
    match token {
        Some((_, _, true)) => Err(Decline("expired application password cleanup")),
        Some((user, identifier, false)) => Ok(Some((user, identifier))),
        None => Ok(None),
    }
}

struct Signing {
    provider: Provider,
    signer: Signer,
    issuer: String,
    access_validity: TimeDelta,
    mappings: Vec<ClaimMapping>,
}

enum Principal {
    Existing(i32, &'static str, serde_json::Value),
    Source(SourceAssertion),
    ProviderSecret,
}

async fn prepare_signing(
    conn: &mut PgConnection,
    req: &ApiRequest<'_>,
    provider_id: i32,
    scopes: &[String],
) -> Result<Signing, Decline> {
    let (provider, signer, issuer) = load_provider(conn, req, provider_id).await?;
    let access_validity = validity(&provider.access_token_validity)?;
    let mappings = provider.claim_mappings(conn, provider_id, scopes).await?;
    Ok(Signing {
        provider,
        signer,
        issuer,
        access_validity,
        mappings,
    })
}

pub(super) async fn exchange(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    form: &QueryDict,
    provider_id: i32,
    client_id: &str,
    client_secret: &str,
    redirect_uris: &str,
) -> Result<Exchange, Decline> {
    let username = form.get("username").unwrap_or_default();
    let password = form.get("password");
    let has_assertion = form
        .get("client_assertion_type")
        .is_some_and(|value| !value.is_empty());
    let bad_password_input = !has_assertion
        && ((username.is_empty() && client_secret.is_empty())
            || username.contains('\0')
            || password.is_some_and(|value| value.contains('\0')));
    if !matches!(
        form.get("grant_type"),
        Some("client_credentials" | "password")
    ) || bad_password_input
        || req.session_user.is_some()
        || drf::has_session_cookie(req.headers)
        || req.headers.contains_key("x-authentik-outpost-token")
    {
        return Err(Decline("client credentials grant inputs"));
    }

    let tenant = drf::tenant(ctx, req).await?;
    let brand = write::brand(ctx, req).await?;
    let mut tx = ctx.pool.begin().await.map_err(db)?;
    // Each authorization read sees the latest committed state at its statement boundary.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    // Recheck the routing lookup and keep the selected provider stable until commit.
    let selection: Option<(i32, String, String, String)> = sqlx::query_as(
        "SELECT o.provider_ptr_id, o._redirect_uris::text, p.name, o.client_secret \
         FROM authentik_providers_oauth2_oauth2provider o \
         JOIN authentik_core_provider p ON p.id = o.provider_ptr_id \
         WHERE o.client_id = $1 ORDER BY o.provider_ptr_id LIMIT 1 FOR SHARE OF o, p",
    )
    .bind(client_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let Some((id, redirects, provider_name, stored_secret)) = selection else {
        return Err(Decline("application password provider changed"));
    };
    if id != provider_id || redirects != redirect_uris {
        return Err(Decline("application password provider changed"));
    }
    let scopes =
        allowed_scopes(&mut tx, provider_id, form.get("scope").unwrap_or_default()).await?;
    let principal = if has_assertion {
        let Some(assertion) =
            oauth2_provider_assertion::authenticate(&mut tx, form, provider_id).await?
        else {
            return Ok(Exchange::Rejected);
        };
        match assertion {
            AssertionPrincipal::Provider(id, args) => Principal::Existing(id, "jwt", args),
            AssertionPrincipal::Source(source) => Principal::Source(source),
        }
    } else if username.is_empty() {
        let matches = ak_auth::token::compare_digest(&stored_secret, client_secret)
            .map_err(|_| Decline("client secret encoding"))?;
        if !matches {
            // Django also interprets an encoded username/password as the secret.
            return Err(Decline("encoded application password"));
        }
        Principal::ProviderSecret
    } else {
        let Some((id, token)) = credentials(&mut tx, username, password).await? else {
            return Ok(Exchange::Rejected);
        };
        Principal::Existing(id, "token", json!({"identifier": token}))
    };
    let app: Option<(Uuid, String, String, String, bool)> = sqlx::query_as(
        "SELECT a.policybindingmodel_ptr_id, a.name, a.slug, m.policy_engine_mode, \
         $2 AND EXISTS (SELECT 1 FROM authentik_policies_policybinding b WHERE \
         b.target_id = a.policybindingmodel_ptr_id AND b.enabled AND b.policy_id IS NOT NULL) \
         FROM authentik_core_application a JOIN authentik_policies_policybindingmodel m \
         ON m.pbm_uuid = a.policybindingmodel_ptr_id WHERE a.provider_id = $1 FOR SHARE OF a, m",
    )
    .bind(provider_id)
    .bind(matches!(&principal, Principal::ProviderSecret))
    .fetch_optional(&mut *tx)
    .await
    .map_err(db)?;
    let Some((app_id, app_name, slug, mode, generated_dynamic_policy)) = app else {
        return Ok(Exchange::Rejected);
    };
    if generated_dynamic_policy {
        return Err(Decline("generated user dynamic policy"));
    }
    let mode = Mode::parse(&mode)?;
    let policy_user = match &principal {
        Principal::Existing(id, _, _) => Some(*id),
        Principal::Source(_) => {
            // Django evaluates source JWT policies as its persisted anonymous user,
            // even when the username derived from the subject already exists.
            let id = sqlx::query_scalar(
                "SELECT id FROM authentik_core_user WHERE username = $1 FOR SHARE",
            )
            .bind(ANONYMOUS_USER_NAME)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or(Decline("JWT federation anonymous user"))?;
            Some(id)
        }
        Principal::ProviderSecret => None,
    };
    if let Some(id) = policy_user
        && !policy::static_passing(&mut tx, app_id, mode, id).await?
    {
        return Ok(Exchange::Rejected);
    }
    let signer_inputs = if matches!(&principal, Principal::Existing(..)) {
        None
    } else {
        // Establish native signing support before allocating a new user ID.
        Some(prepare_signing(&mut tx, req, provider_id, &scopes).await?)
    };
    let (user_id, auth_method, method_args) = match principal {
        Principal::Existing(id, method, args) => (id, method, Some(args)),
        Principal::Source(source) => {
            let username = format!("{provider_name}-{}", source.subject);
            if username.chars().count() > 150 {
                return Err(Decline("JWT federation username length"));
            }
            let id = oauth2_generated_user::save_source_user(
                &mut tx,
                tenant.uuid,
                &username,
                &app_name,
                &source.path,
                source.expiry,
            )
            .await?;
            (id, "jwt", Some(source.args))
        }
        Principal::ProviderSecret => {
            let id =
                oauth2_generated_user::save(&mut tx, tenant.uuid, &provider_name, &app_name, &slug)
                    .await?;
            // The generated user is saved before Django checks policy access.
            if !policy::static_passing(&mut tx, app_id, mode, id).await? {
                return Ok(commit(tx, invalid_grant(req, redirect_uris)?).await);
            }
            (id, "oauth_client_secret", None)
        }
    };

    drf::single_header(
        req.headers,
        http::HeaderName::from_static("x-forwarded-for"),
    )?;
    let (remote_ip, user_agent) = write::client(req)?;
    let geoip = &ctx.sessions.ok_or(Decline("no GeoIP settings"))?.geoip;
    let http = HttpRequest {
        path: req.path,
        method: req.method,
        query_string: req.query,
        user_agent: &user_agent,
        request_id: Some(&req.request_id),
        brand,
        user: None,
        session: None,
        client_ip: &remote_ip,
    };
    let login_time = now()?;
    let signing = match signer_inputs {
        Some(inputs) => inputs,
        None => prepare_signing(&mut tx, req, provider_id, &scopes).await?,
    };
    let grant = Grant {
        user_id,
        auth_time: now()?,
        session_id: None,
        scopes,
    };
    let scope = grant.scopes.join(" ");
    let expires = grant
        .auth_time
        .checked_add_signed(signing.access_validity)
        .ok_or(Decline("application password token expiry"))?;
    let minter = Minter::with_mappings(
        &mut tx,
        &signing.provider,
        &signing.signer,
        &signing.issuer,
        client_id,
        &grant,
        &signing.mappings,
    )
    .await?;
    let id_token = minter.id_token(expires, None, None)?;
    let access_token = minter.access_token(&id_token, &scope)?;
    let answer = token_response(
        req,
        redirect_uris,
        200,
        vec![
            ("access_token".to_owned(), PyJson::str(&access_token)),
            ("token_type".to_owned(), PyJson::str("Bearer")),
            ("scope".to_owned(), PyJson::Str(scope)),
            (
                "expires_in".to_owned(),
                PyJson::Int(signing.access_validity.num_seconds()),
            ),
            ("id_token".to_owned(), PyJson::Str(minter.jwt(&id_token)?)),
        ],
    )?;
    let mut kwargs = Map::from_iter([
        ("auth_method".to_owned(), json!(auth_method)),
        (
            "application".to_owned(),
            model_dict(
                "authentik_core",
                "application",
                &json!(app_id.simple().to_string()),
                &app_name,
            ),
        ),
    ]);
    if let Some(args) = method_args {
        kwargs.insert("auth_method_args".to_owned(), args);
    }
    event::new_from_http(
        &mut tx,
        tenant.uuid,
        Action::Known("login"),
        "authentik.providers.oauth2.views.token",
        kwargs,
        None,
        Some(&http),
        Some(&UserRef::Id(user_id)),
        geoip,
        login_time,
    )
    .await
    .map_err(|_| Decline("application password login event"))?;
    insert_grant(
        &mut tx,
        GrantTable::Access,
        provider_id,
        &grant,
        expires,
        &access_token,
        &id_token,
    )
    .await?;
    Ok(commit(tx, answer).await)
}
