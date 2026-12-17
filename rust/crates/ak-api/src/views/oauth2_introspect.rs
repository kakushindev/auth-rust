//! `TokenIntrospectionView` (RFC 7662) and `TokenRevokeView` (RFC 7009),
//! P2: `POST /application/o/introspect/` and `/application/o/revoke/`.
//!
//! Both authenticate the client (`provider_from_request`,
//! `authenticate_provider`) from Basic credentials or the form, then find
//! the token among the provider's access tokens, then its refresh tokens; a
//! confidential client also sees the tokens of providers that list it in
//! `jwt_federation_providers`. Neither view adds CORS headers.

use chrono::{DateTime, Utc};

use crate::{
    Answer, Decline,
    drf::{self, ApiRequest, Context},
    ojson::OJson,
    pyjson::PyJson,
    views::{
        oauth2_issue::{db, split_scope},
        oauth2_token::{client_credentials, grant_expired},
    },
    write::form_body,
};

const ACR_AUTHENTIK_DEFAULT: &str = "goauthentik.io/providers/oauth2/default";

/// `TokenResponse(data, status)`.
fn token_response(status: u16, body: Vec<(String, PyJson)>) -> Answer {
    let mut headers = drf::view_headers();
    headers.push(("cache-control", "no-store".to_owned()));
    headers.push(("pragma", "no-cache".to_owned()));
    Answer {
        status,
        headers,
        body: PyJson::Object(body).dumps().into_bytes(),
    }
}

struct Client {
    id: i32,
    confidential: bool,
    /// `authenticate_provider(request)` succeeded.
    authenticated: bool,
}

/// `provider_from_request`, then `authenticate_provider`'s comparison.
async fn client(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Option<Client>, Decline> {
    let form = form_body(req)?;
    let (client_id, client_secret) = client_credentials(req, &form)?;
    if client_id.is_empty() && client_secret.is_empty() {
        return Ok(None);
    }
    if client_id.contains('\0') {
        return Err(Decline("client id"));
    }
    let row: Option<(i32, String, String, String)> = sqlx::query_as(
        "SELECT provider_ptr_id, client_type, client_id, client_secret \
         FROM authentik_providers_oauth2_oauth2provider \
         WHERE client_id = $1 ORDER BY provider_ptr_id LIMIT 1",
    )
    .bind(&client_id)
    .fetch_optional(ctx.pool)
    .await
    .map_err(db)?;
    let Some((id, client_type, stored_id, stored_secret)) = row else {
        return Ok(None);
    };
    let compare = |a: &str, b: &str| {
        ak_auth::token::compare_digest(a, b).map_err(|_| Decline("client credential encoding"))
    };
    let authenticated =
        compare(&client_id, &stored_id)? && compare(&client_secret, &stored_secret)?;
    Ok(Some(Client {
        id,
        confidential: client_type == "confidential",
        authenticated,
    }))
}

#[derive(sqlx::FromRow)]
struct Token {
    id: i32,
    expires: Option<DateTime<Utc>>,
    expiring: bool,
    revoked: bool,
    scopes: String,
    id_token: String,
    client_id: String,
}

macro_rules! token_sql {
    ($table:literal, $federation:expr) => {
        concat!(
            "SELECT t.id, t.expires, t.expiring, t.revoked, t._scope AS scopes, ",
            "t._id_token AS id_token, p.client_id FROM ",
            $table,
            " t JOIN authentik_providers_oauth2_oauth2provider p ",
            "ON p.provider_ptr_id = t.provider_id WHERE t.token = $1 AND (t.provider_id = $2",
            $federation,
            ") ORDER BY t.id LIMIT 1"
        )
    };
}

/// `Q(provider__jwt_federation_providers__in=[provider])`.
macro_rules! federated {
    () => {
        " OR EXISTS (SELECT 1 FROM \
         authentik_providers_oauth2_oauth2provider_jwt_federation_pr9002 f \
         WHERE f.from_oauth2provider_id = t.provider_id AND f.to_oauth2provider_id = $2)"
    };
}

/// Which grant table a token was found in.
#[derive(Clone, Copy)]
enum Table {
    Access,
    Refresh,
}

/// `AccessToken.objects.filter(query).first()`, then the same for
/// `RefreshToken`.
async fn find_token(
    conn: &mut sqlx::PgConnection,
    raw_token: &str,
    provider_id: i32,
    federated: bool,
) -> Result<Option<(Table, Token)>, Decline> {
    for table in [Table::Access, Table::Refresh] {
        let sql = match (table, federated) {
            (Table::Access, false) => token_sql!("authentik_providers_oauth2_accesstoken", ""),
            (Table::Access, true) => {
                token_sql!("authentik_providers_oauth2_accesstoken", federated!())
            }
            (Table::Refresh, false) => token_sql!("authentik_providers_oauth2_refreshtoken", ""),
            (Table::Refresh, true) => {
                token_sql!("authentik_providers_oauth2_refreshtoken", federated!())
            }
        };
        let token: Option<Token> = sqlx::query_as(sql)
            .bind(raw_token)
            .bind(provider_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db)?;
        if let Some(token) = token {
            return Ok(Some((table, token)));
        }
    }
    Ok(None)
}

/// `from_dict(IDToken, json.loads(_id_token)).to_dict()`, with dacite's
/// type checks: a mismatch (Django's 500) declines.
fn id_token_dict(stored: &str) -> Result<Vec<(String, PyJson)>, Decline> {
    let bad = || Decline("stored id token");
    let PyJson::Object(items) = PyJson::from_ojson(&OJson::parse(stored)?)? else {
        return Err(bad());
    };
    let get = |key: &str| items.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
    let string = |key: &str, default: PyJson| match get(key) {
        None => Ok(default),
        Some(value @ (PyJson::Null | PyJson::Str(_))) => Ok(value),
        Some(_) => Err(bad()),
    };
    let int = |key: &str| match get(key) {
        None => Ok(PyJson::Null),
        Some(value @ (PyJson::Null | PyJson::Int(_))) => Ok(value),
        Some(_) => Err(bad()),
    };
    let strings = |value: Option<PyJson>, allow_str: bool| match value {
        None => Ok(PyJson::Null),
        Some(value @ PyJson::Null) => Ok(value),
        Some(value @ PyJson::Str(_)) if allow_str => Ok(value),
        Some(PyJson::List(list)) if list.iter().all(|v| matches!(v, PyJson::Str(_))) => {
            Ok(PyJson::List(list))
        }
        Some(_) => Err(bad()),
    };
    let fields = [
        ("iss", string("iss", PyJson::Null)?),
        ("sub", string("sub", PyJson::Null)?),
        ("aud", strings(get("aud"), true)?),
        ("exp", int("exp")?),
        ("iat", int("iat")?),
        ("auth_time", int("auth_time")?),
        ("acr", string("acr", PyJson::str(ACR_AUTHENTIK_DEFAULT))?),
        ("amr", strings(get("amr"), false)?),
        ("c_hash", string("c_hash", PyJson::Null)?),
        ("nonce", string("nonce", PyJson::Null)?),
        ("at_hash", string("at_hash", PyJson::Null)?),
        ("sid", string("sid", PyJson::Null)?),
        ("jti", string("jti", PyJson::Null)?),
    ];
    let claims = match get("claims") {
        None => Vec::new(),
        Some(PyJson::Object(claims)) => claims,
        Some(_) => return Err(bad()),
    };
    let mut out: Vec<(String, PyJson)> = fields
        .into_iter()
        .filter(|(_, v)| *v != PyJson::Null)
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    for (key, value) in claims {
        set(&mut out, &key, value);
    }
    Ok(out)
}

/// `dict[key] = value`, keeping an existing key's place.
fn set(dict: &mut Vec<(String, PyJson)>, key: &str, value: PyJson) {
    match dict.iter_mut().find(|(k, _)| k == key) {
        Some((_, old)) => *old = value,
        None => dict.push((key.to_owned(), value)),
    }
}

fn raw_token(req: &ApiRequest<'_>) -> Result<Option<String>, Decline> {
    let token = form_body(req)?.get("token").map(str::to_owned);
    if token.as_deref().is_some_and(|t| t.contains('\0')) {
        return Err(Decline("token input"));
    }
    Ok(token)
}

/// `POST /application/o/introspect/`.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
pub async fn introspect(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Answer, Decline> {
    let inactive = || token_response(200, vec![("active".to_owned(), PyJson::Bool(false))]);
    let raw_token = raw_token(req)?;
    let Some(client) = client(ctx, req).await? else {
        return Ok(inactive());
    };
    if !client.authenticated || !client.confidential {
        return Ok(inactive());
    }
    // `token=None` matches no row.
    let Some(raw_token) = raw_token else {
        return Ok(inactive());
    };
    let mut conn = ctx.pool.acquire().await.map_err(db)?;
    let Some((_, token)) = find_token(&mut conn, &raw_token, client.id, true).await? else {
        return Ok(inactive());
    };
    drop(conn);
    if grant_expired(token.expires, token.expiring)? {
        return Ok(inactive());
    }
    let mut response = id_token_dict(&token.id_token)?;
    set(&mut response, "active", PyJson::Bool(!token.revoked));
    set(
        &mut response,
        "scope",
        PyJson::Str(split_scope(&token.scopes).join(" ")),
    );
    set(&mut response, "client_id", PyJson::Str(token.client_id));
    Ok(token_response(200, response))
}

/// `POST /application/o/revoke/`.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
pub async fn revoke(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Answer, Decline> {
    let invalid_client = || {
        token_response(
            401,
            vec![
                ("error".to_owned(), PyJson::str("invalid_client")),
                (
                    "error_description".to_owned(),
                    PyJson::str(
                        "Client authentication failed (e.g., unknown client, no client \
                         authentication included, or unsupported authentication method)",
                    ),
                ),
                ("request_id".to_owned(), PyJson::str(&req.request_id)),
            ],
        )
    };
    let raw_token = raw_token(req)?;
    let Some(client) = client(ctx, req).await? else {
        return Ok(invalid_client());
    };
    if !client.confidential {
        // A public client revokes its own tokens without a secret; not
        // covered by the differential yet.
        return Err(Decline("public client revocation"));
    }
    if !client.authenticated {
        return Ok(invalid_client());
    }
    let ok = || token_response(200, Vec::new());
    let Some(raw_token) = raw_token else {
        return Ok(ok());
    };
    let mut tx = ctx.pool.begin().await.map_err(db)?;
    let Some((table, token)) = find_token(&mut tx, &raw_token, client.id, true).await? else {
        return Ok(ok());
    };
    sqlx::query(match table {
        Table::Access => "DELETE FROM authentik_providers_oauth2_accesstoken WHERE id = $1",
        Table::Refresh => "DELETE FROM authentik_providers_oauth2_refreshtoken WHERE id = $1",
    })
    .bind(token.id)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    if tx.commit().await.is_err() {
        return Ok(drf::detail(500, "Internal server error.", ""));
    }
    Ok(ok())
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Exact("/application/o/introspect/"),
        &["POST"],
        "oauth2_introspect",
        crate::endpoint::serve!(|ctx, req, query, param| introspect(ctx, req).await),
    )
    .tenant_first(),
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Exact("/application/o/revoke/"),
        &["POST"],
        "oauth2_revoke",
        crate::endpoint::serve!(|ctx, req, query, param| revoke(ctx, req).await),
    )
    .tenant_first(),
];
