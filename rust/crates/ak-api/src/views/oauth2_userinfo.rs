//! `UserInfoView` (P2): `GET` and `POST /application/o/userinfo/`.
//!
//! `protected_resource_view(["openid"])`: the access token from
//! `Authorization: Bearer …` (`^[Bb]earer\s{1}.+$`, then `split()[1]`), the
//! `access_token` form field, or the query parameter. Unknown or expired tokens are 401
//! `invalid_token`, a token without `openid` is 403 `insufficient_scope`,
//! each an empty `HttpResponse` with `WWW-Authenticate`. A revoked token
//! writes a `suspicious_request` event, not reproduced: it declines.
//!
//! The claims: `sub` from the stored ID token, then each requested scope's
//! mapping in `scope_name` order merged with `always_merger`, then a
//! non-empty `nonce`. The managed default mappings are evaluated natively
//! (matched by their expression's SHA-256); any other mapping declines.
//! `TokenResponse` (plain `json.dumps`, `no-store`), then `cors_allow` for
//! the token's provider.

use http::header;
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;

use crate::{
    Answer, Decline,
    drf::{ApiRequest, Context, single_header},
    py::QueryDict,
    pyjson::PyJson,
    views::oauth2_token::token_response,
    write::form_body,
};

const OPENID: &str = "38e58da331cc5378d4f269389242aecb80adf30093c405524dc1ab5aab9d452f";
const EMAIL: &str = "d1200eabeffc3b7f379e9c1636367b69befb0b1ac2b5d82b7be20e78667f2b94";
const PROFILE: &str = "f3d059e99c7e015f406eb045a67f4ecaa927f8e29231e3ce3f7ddc62b876a750";
const OFFLINE_ACCESS: &str = "b7d94d281ced74b8a2568410a18f4f25d4184d0e489eb3c025450fc2486dbd83";
const AUTHENTIK_API: &str = "1f5c817af8c6d2d0d95f5f0b9580ea28da033786febe6a6e36792c0a125df69e";

const MAPPINGS_SQL: &str = "SELECT \"authentik_core_propertymapping\".\"expression\" FROM \
                            \"authentik_providers_oauth2_scopemapping\" INNER JOIN \
                            \"authentik_core_propertymapping\" ON \
                            (\"authentik_providers_oauth2_scopemapping\".\"propertymapping_ptr_id\" \
                            = \"authentik_core_propertymapping\".\"pm_uuid\") INNER JOIN \
                            \"authentik_core_provider_property_mappings\" ON \
                            (\"authentik_core_propertymapping\".\"pm_uuid\" = \
                            \"authentik_core_provider_property_mappings\".\"propertymapping_id\") \
                            WHERE (\"authentik_core_provider_property_mappings\".\"provider_id\" = \
                            $1 AND \"authentik_providers_oauth2_scopemapping\".\"scope_name\" = \
                            ANY($2)) ORDER BY \
                            \"authentik_providers_oauth2_scopemapping\".\"scope_name\" ASC";

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// `BearerTokenError(code)` as the decorator answers it.
fn bearer_error(code: &str) -> Answer {
    let (description, status) = match code {
        "invalid_token" => (
            "The access token provided is expired, revoked, malformed, or invalid for other \
             reasons",
            401,
        ),
        _ => (
            "The request requires higher privileges than provided by the access token",
            403,
        ),
    };
    let mut headers = crate::drf::view_headers();
    for (name, value) in &mut headers {
        if *name == "content-type" {
            "text/html; charset=utf-8".clone_into(value);
        }
    }
    headers.push((
        "www-authenticate",
        format!("error=\"{code}\", error_description=\"{description}\""),
    ));
    Answer {
        status,
        headers,
        body: Vec::new(),
    }
}

/// `extract_access_token(request)`: bearer header, form token, then query.
fn access_token(req: &ApiRequest<'_>, query: &QueryDict) -> Result<Option<String>, Decline> {
    if let Some(value) = single_header(req.headers, header::AUTHORIZATION)? {
        // `request.META` decodes the header as latin-1; only ASCII is
        // reproduced.
        let value = value.to_str().map_err(|_| Decline("authorization bytes"))?;
        let mut chars = value.chars();
        let bearer = matches!(chars.next(), Some('B' | 'b')) && chars.as_str().starts_with("earer");
        let after = value.get(6..).unwrap_or("");
        let mut rest = after.chars();
        if bearer
            && rest.next().is_some_and(char::is_whitespace)
            && !rest.as_str().is_empty()
            && !rest.as_str().contains(['\n', '\r'])
        {
            // `auth_header.split()[1]`; fewer parts raise (Django's 500).
            return value
                .split_whitespace()
                .nth(1)
                .map(|t| Some(t.to_owned()))
                .ok_or(Decline("bearer split"));
        }
    }
    if req.method == "POST"
        && let Some(token) = form_body(req)?.get("access_token")
    {
        return Ok(Some(token.to_owned()));
    }
    Ok(query.get("access_token").map(str::to_owned))
}

pub(super) enum ClaimMapping {
    Empty,
    Email,
    Profile,
}

impl ClaimMapping {
    fn parse(expression: &str) -> Result<Self, Decline> {
        let digest = hex::encode(Sha256::digest(expression.as_bytes()));
        match digest.as_str() {
            OPENID | OFFLINE_ACCESS | AUTHENTIK_API => Ok(Self::Empty),
            EMAIL => Ok(Self::Email),
            PROFILE => Ok(Self::Profile),
            _ => Err(Decline("scope mapping not reproduced")),
        }
    }

    fn value(&self, user: &(String, String, String), groups: &[String]) -> Vec<(String, PyJson)> {
        let (username, name, email) = user;
        match self {
            Self::Empty => Vec::new(),
            Self::Email => vec![
                ("email".to_owned(), PyJson::str(email)),
                ("email_verified".to_owned(), PyJson::Bool(false)),
            ],
            Self::Profile => vec![
                ("name".to_owned(), PyJson::str(name)),
                ("given_name".to_owned(), PyJson::str(name)),
                ("preferred_username".to_owned(), PyJson::str(username)),
                ("nickname".to_owned(), PyJson::str(username)),
                (
                    "groups".to_owned(),
                    PyJson::List(groups.iter().map(|g| PyJson::str(g)).collect()),
                ),
            ],
        }
    }
}

pub(super) async fn claim_mappings(
    conn: &mut sqlx::PgConnection,
    provider: i32,
    scopes: &[String],
) -> Result<Vec<ClaimMapping>, Decline> {
    let expressions: Vec<String> = sqlx::query_scalar(MAPPINGS_SQL)
        .bind(provider)
        .bind(scopes)
        .fetch_all(conn)
        .await
        .map_err(db)?;
    expressions
        .iter()
        .map(|expr| ClaimMapping::parse(expr))
        .collect()
}

/// `always_merger.merge(base, value)` for the flat values above.
fn merge(base: &mut Vec<(String, PyJson)>, value: Vec<(String, PyJson)>) {
    for (key, item) in value {
        match base.iter_mut().find(|(k, _)| *k == key) {
            Some((_, PyJson::List(old))) if matches!(item, PyJson::List(_)) => {
                if let PyJson::List(new) = item {
                    old.extend(new);
                }
            }
            Some((_, old)) => *old = item,
            None => base.push((key, item)),
        }
    }
}

/// `UserInfoView.get_claims(provider, token)` with the managed mappings
/// evaluated natively; any other mapping declines.
///
/// `user` is `(username, name, email)` of `user_id`.
pub(super) async fn scope_claims(
    conn: &mut sqlx::PgConnection,
    provider: i32,
    scopes: &[String],
    user_id: i32,
    user: &(String, String, String),
) -> Result<Vec<(String, PyJson)>, Decline> {
    let mappings = claim_mappings(conn, provider, scopes).await?;
    mapped_claims(conn, &mappings, user_id, user).await
}

pub(super) async fn mapped_claims(
    conn: &mut sqlx::PgConnection,
    mappings: &[ClaimMapping],
    user_id: i32,
    user: &(String, String, String),
) -> Result<Vec<(String, PyJson)>, Decline> {
    if mappings.is_empty() {
        return Ok(Vec::new());
    }
    // `request.user.groups.all()`, in the relation's row order.
    let groups: Vec<String> = sqlx::query_scalar(
        "SELECT \"authentik_core_group\".\"name\" FROM \"authentik_core_group\" INNER JOIN \
         \"authentik_core_user_groups\" ON (\"authentik_core_group\".\"group_uuid\" = \
         \"authentik_core_user_groups\".\"group_id\") WHERE \
         \"authentik_core_user_groups\".\"user_id\" = $1",
    )
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let mut final_claims = Vec::new();
    for mapping in mappings {
        merge(&mut final_claims, mapping.value(user, &groups));
    }
    Ok(final_claims)
}

/// `GET` or `POST /application/o/userinfo/`.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
pub async fn userinfo(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
) -> Result<Answer, Decline> {
    let Some(token) = access_token(req, query)?.filter(|t| !t.is_empty()) else {
        return Ok(bearer_error("invalid_token"));
    };
    if token.contains('\0') {
        return Err(Decline("NUL in token"));
    }
    // `.first()`: by primary key.
    let row = sqlx::query(
        "SELECT t.expires, t.expiring, t.revoked, t._scope, t._id_token, t.provider_id, \
         u.username, u.name, u.email, u.id, p._redirect_uris::text FROM \
         authentik_providers_oauth2_accesstoken t JOIN authentik_core_user u ON u.id = t.user_id \
         JOIN authentik_providers_oauth2_oauth2provider p ON p.provider_ptr_id = t.provider_id \
         WHERE t.token = $1 ORDER BY t.id ASC LIMIT 1",
    )
    .bind(&token)
    .fetch_optional(ctx.pool)
    .await
    .map_err(db)?;
    let Some(row) = row else {
        return Ok(bearer_error("invalid_token"));
    };
    let expires: Option<chrono::DateTime<chrono::Utc>> = row.try_get(0).map_err(db)?;
    let expiring: bool = row.try_get(1).map_err(db)?;
    if expiring {
        let expires = expires.ok_or(Decline("expiring token without expiry"))?;
        if chrono::Utc::now() > expires {
            return Ok(bearer_error("invalid_token"));
        }
    }
    if row.try_get::<bool, _>(2).map_err(db)? {
        return Err(Decline("revoked token event"));
    }
    let scope: String = row.try_get(3).map_err(db)?;
    let scopes: Vec<String> = scope.split_whitespace().map(str::to_owned).collect();
    if !scopes.iter().any(|s| s == "openid") {
        return Ok(bearer_error("insufficient_scope"));
    }
    let id_token: serde_json::Value =
        serde_json::from_str(&row.try_get::<String, _>(4).map_err(db)?)
            .map_err(|_| Decline("id token JSON"))?;
    let provider: i32 = row.try_get(5).map_err(db)?;
    let user = (
        row.try_get::<String, _>(6).map_err(db)?,
        row.try_get::<String, _>(7).map_err(db)?,
        row.try_get::<String, _>(8).map_err(db)?,
    );
    let user_id: i32 = row.try_get(9).map_err(db)?;
    let redirect_uris: String = row.try_get(10).map_err(db)?;
    let mut conn = ctx.pool.acquire().await.map_err(db)?;
    let final_claims = scope_claims(&mut conn, provider, &scopes, user_id, &user).await?;
    drop(conn);
    let text = |key: &str| -> Result<PyJson, Decline> {
        match id_token.get(key) {
            None | Some(serde_json::Value::Null) => Ok(PyJson::Null),
            Some(serde_json::Value::String(s)) => Ok(PyJson::str(s)),
            Some(_) => Err(Decline("id token value")),
        }
    };
    let mut claims = vec![("sub".to_owned(), text("sub")?)];
    for (key, value) in final_claims {
        match claims.iter_mut().find(|(k, _)| *k == key) {
            Some((_, old)) => *old = value,
            None => claims.push((key, value)),
        }
    }
    if let PyJson::Str(nonce) = text("nonce")?
        && !nonce.is_empty()
    {
        match claims.iter_mut().find(|(k, _)| k == "nonce") {
            Some((_, old)) => *old = PyJson::Str(nonce),
            None => claims.push(("nonce".to_owned(), PyJson::Str(nonce))),
        }
    }
    token_response(req, &redirect_uris, 200, claims)
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Exact("/application/o/userinfo/"),
        &["GET", "POST"],
        "oauth2_userinfo",
        crate::endpoint::serve!(|ctx, req, query, param| userinfo(ctx, req, query).await),
    )
    .tenant_first(),
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Exact("/application/o/userinfo/"),
        &["OPTIONS"],
        "oauth2_userinfo",
        crate::endpoint::serve!(|ctx, req, query, param| {
            crate::views::oauth2_token::preflight(req)
        }),
    )
    .tenant_first(),
];
