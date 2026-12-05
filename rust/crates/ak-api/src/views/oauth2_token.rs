//! `TokenView` (P2): client admission and the supported grant handlers.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use http::header;
use percent_encoding::percent_decode_str;

use crate::{
    Answer, Decline,
    drf::{self, ApiRequest, Context},
    py::QueryDict,
    pyjson::PyJson,
    views::{oauth2_code, oauth2_discovery::cors_headers},
    write::form_body,
};

enum TokenError {
    InvalidClient,
    InvalidGrant,
    UnsupportedGrantType,
}

impl TokenError {
    fn parts(self) -> (&'static str, &'static str) {
        match self {
            Self::InvalidClient => (
                "invalid_client",
                "Client authentication failed (e.g., unknown client, no client authentication \
                 included, or unsupported authentication method)",
            ),
            Self::InvalidGrant => (
                "invalid_grant",
                "The provided authorization grant or refresh token is invalid, expired, revoked, \
                 does not match the redirection URI used in the authorization request, \
                 or was issued to another client",
            ),
            Self::UnsupportedGrantType => (
                "unsupported_grant_type",
                "The authorization grant type is not supported by the authorization server",
            ),
        }
    }
}

/// `TokenResponse` with the provider's allowed origins.
pub(crate) fn token_response(
    req: &ApiRequest<'_>,
    redirect_uris: &str,
    status: u16,
    body: Vec<(String, PyJson)>,
) -> Result<Answer, Decline> {
    let mut headers = drf::view_headers();
    headers.push(("cache-control", "no-store".to_owned()));
    headers.push(("pragma", "no-cache".to_owned()));
    cors_headers(req, redirect_uris, &mut headers)?;
    Ok(Answer {
        status,
        headers,
        body: PyJson::Object(body).dumps().into_bytes(),
    })
}

fn error_response(
    req: &ApiRequest<'_>,
    redirect_uris: &str,
    error: TokenError,
) -> Result<Answer, Decline> {
    let (code, description) = error.parts();
    token_response(
        req,
        redirect_uris,
        400,
        vec![
            ("error".to_owned(), PyJson::str(code)),
            ("error_description".to_owned(), PyJson::str(description)),
            ("request_id".to_owned(), PyJson::str(&req.request_id)),
        ],
    )
}

fn client_credentials(req: &ApiRequest<'_>, form: &QueryDict) -> Result<(String, String), Decline> {
    let Some(header) = drf::single_header(req.headers, header::AUTHORIZATION)? else {
        return Ok((
            form.get("client_id").unwrap_or_default().to_owned(),
            form.get("client_secret").unwrap_or_default().to_owned(),
        ));
    };
    let encoded = header
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Basic "))
        .ok_or(Decline("token authorization header"))?;
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| Decline("Basic encoding"))?;
    let (client, secret) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|value| value.split_once(':'))
        .ok_or(Decline("Basic credentials"))?;
    // Django uses unquote(), with '+' remaining literal in Basic credentials.
    let decode = |value: &str| {
        percent_decode_str(value)
            .decode_utf8()
            .map(std::borrow::Cow::into_owned)
            .map_err(|_| Decline("Basic percent encoding"))
    };
    Ok((decode(client)?, decode(secret)?))
}

pub(super) fn grant_expired(
    expires: Option<DateTime<Utc>>,
    expiring: bool,
) -> Result<bool, Decline> {
    Ok(expiring && Utc::now() > expires.ok_or(Decline("OAuth grant expiry"))?)
}

async fn refresh_can_continue(
    ctx: &Context<'_>,
    provider_id: i32,
    token: &str,
) -> Result<bool, Decline> {
    if token.contains('\0') {
        return Err(Decline("refresh token input"));
    }
    let row: Option<(Option<DateTime<Utc>>, bool)> = sqlx::query_as(
        "SELECT expires, expiring FROM authentik_providers_oauth2_refreshtoken \
         WHERE token = $1 AND provider_id = $2 ORDER BY id LIMIT 1",
    )
    .bind(token)
    .bind(provider_id)
    .fetch_optional(ctx.pool)
    .await
    .map_err(|_| Decline("refresh token lookup"))?;
    let Some((expires, expiring)) = row else {
        return Ok(false);
    };
    // Django handles rotation and the audit event for live revoked tokens.
    Ok(!grant_expired(expires, expiring)?)
}

pub(crate) async fn token(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Answer, Decline> {
    let form = form_body(req)?;
    let (client_id, client_secret) = client_credentials(req, &form)?;
    if client_id.contains('\0') {
        return Err(Decline("client id"));
    }
    let provider = sqlx::query_as::<_, (i32, String, String, String)>(
        "SELECT provider_ptr_id, client_type, client_secret, _redirect_uris::text \
         FROM authentik_providers_oauth2_oauth2provider \
         WHERE client_id = $1 ORDER BY provider_ptr_id LIMIT 1",
    )
    .bind(&client_id)
    .fetch_optional(ctx.pool)
    .await
    .map_err(|_| Decline("token provider lookup"))?;
    let Some((provider_id, client_type, stored_secret, redirect_uris)) = provider else {
        return error_response(req, "[]", TokenError::InvalidClient);
    };

    let grant_field = match form.get("grant_type").unwrap_or_default() {
        "authorization_code" => "code",
        "refresh_token" => "refresh_token",
        "client_credentials" | "password" | "urn:ietf:params:oauth:grant-type:device_code" => {
            return Err(Decline("token grant"));
        }
        _ => return error_response(req, &redirect_uris, TokenError::UnsupportedGrantType),
    };
    if client_type == "confidential" {
        let valid = ak_auth::token::compare_digest(&stored_secret, &client_secret)
            .map_err(|_| Decline("client secret encoding"))?;
        if !valid {
            return error_response(req, &redirect_uris, TokenError::InvalidClient);
        }
    }
    let Some(grant) = form.get(grant_field).filter(|value| !value.is_empty()) else {
        return error_response(req, &redirect_uris, TokenError::InvalidGrant);
    };
    let can_continue = if grant_field == "code" {
        oauth2_code::valid(ctx, &form, provider_id, &redirect_uris, grant).await?
    } else {
        refresh_can_continue(ctx, provider_id, grant).await?
    };
    if !can_continue {
        return error_response(req, &redirect_uris, TokenError::InvalidGrant);
    }
    Err(Decline("token exchange"))
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, header};

    use super::{ApiRequest, QueryDict, client_credentials, form_body};

    fn request(headers: &HeaderMap) -> ApiRequest<'_> {
        ApiRequest {
            method: "POST",
            path: "/application/o/token/",
            query: "",
            headers,
            session_user: None,
            drf_user: std::sync::Arc::default(),
            body: b"grant_type=authorization_code",
            request_id: String::new(),
        }
    }

    #[test]
    fn duplicate_basic_credentials_decline() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic YTpi"),
        );
        headers.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Yzpk"),
        );
        let form = QueryDict::parse("").expect("empty form");
        assert_eq!(
            client_credentials(&request(&headers), &form).expect_err("duplicate Authorization"),
            crate::Decline("duplicate request header")
        );
    }

    #[test]
    fn duplicate_form_content_types_decline() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert_eq!(
            form_body(&request(&headers)).expect_err("duplicate Content-Type"),
            crate::Decline("duplicate request header")
        );
    }
}
