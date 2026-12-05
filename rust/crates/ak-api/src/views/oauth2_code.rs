//! Validation of authorization codes with a strict HTTPS redirect.
//! Django handles successful exchanges, including consumption and issuance.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use sha2::{Digest as _, Sha256};

use crate::{Decline, drf::Context, py::QueryDict, views::oauth2_token::grant_expired};

#[derive(sqlx::FromRow)]
struct Code {
    expires: Option<DateTime<Utc>>,
    expiring: bool,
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

pub(super) async fn valid(
    ctx: &Context<'_>,
    form: &QueryDict,
    provider_id: i32,
    redirects: &str,
    raw_code: &str,
) -> Result<bool, Decline> {
    if raw_code.contains('\0') {
        return Err(Decline("authorization code input"));
    }
    strict_redirect(redirects, form.get("redirect_uri").unwrap_or_default())?;
    let code: Option<Code> = sqlx::query_as(
        "SELECT expires, expiring, code_challenge, code_challenge_method \
         FROM authentik_providers_oauth2_authorizationcode WHERE code = $1 AND provider_id = $2",
    )
    .bind(raw_code)
    .bind(provider_id)
    .fetch_optional(ctx.pool)
    .await
    .map_err(|_| Decline("authorization code database error"))?;
    let Some(code) = code else {
        return Ok(false);
    };
    if grant_expired(code.expires, code.expiring)? {
        return Ok(false);
    }
    valid_pkce(&code, form.get("code_verifier"))
}
