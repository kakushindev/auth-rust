//! `ProviderInfoView` (P2): `GET /application/o/<slug>/.well-known/
//! openid-configuration` and its root alias `/.well-known/
//! oauth-authorization-server/application/o/<slug>/`.
//!
//! `get_info(provider)` as `JsonResponse(..., indent=2)`, then
//! `cors_allow` for the provider's redirect URIs. `claims_supported`
//! evaluates every scope mapping with the anonymous user and keeps the
//! keys of a dict result; only the managed default mappings are
//! reproduced (by the SHA-256 of their expression, with their keys as the
//! reference evaluates them), any other expression declines.
//! `jwt_key`'s algorithm comes from the signing key (`keys::load`); a key
//! it cannot load declines (Django's `from_private_key` raises on it).
//! A missing application or provider is Django's 404 page, and declines.

use http::header;
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use uuid::Uuid;

use crate::{
    Answer, Decline,
    drf::{ApiRequest, Context},
    keys,
    pyjson::PyJson,
};

/// Managed default scope mappings: the SHA-256 of their expression, and
/// the keys of the dict they return for the anonymous user.
const MANAGED: &[(&str, &[&str])] = &[
    // goauthentik.io/providers/oauth2/scope-openid
    (
        "38e58da331cc5378d4f269389242aecb80adf30093c405524dc1ab5aab9d452f",
        &[],
    ),
    // goauthentik.io/providers/oauth2/scope-email
    (
        "d1200eabeffc3b7f379e9c1636367b69befb0b1ac2b5d82b7be20e78667f2b94",
        &["email", "email_verified"],
    ),
    // goauthentik.io/providers/oauth2/scope-profile
    (
        "f3d059e99c7e015f406eb045a67f4ecaa927f8e29231e3ce3f7ddc62b876a750",
        &[
            "name",
            "given_name",
            "preferred_username",
            "nickname",
            "groups",
        ],
    ),
    // goauthentik.io/providers/oauth2/scope-entitlements
    (
        "5bab17137756546fbadd28343ab9c8a211d9d8d0861ba2bcd39a4fe76276b350",
        &["entitlements", "roles"],
    ),
    // goauthentik.io/providers/oauth2/scope-offline_access
    (
        "b7d94d281ced74b8a2568410a18f4f25d4184d0e489eb3c025450fc2486dbd83",
        &[],
    ),
    // goauthentik.io/providers/oauth2/scope-authentik_api
    (
        "1f5c817af8c6d2d0d95f5f0b9580ea28da033786febe6a6e36792c0a125df69e",
        &[],
    ),
    // goauthentik.io/providers/proxy/scope-proxy
    (
        "9109c6ac9db88f7aef3911b8b2fb7019640931a4abbf38b01d23a72652b8c3a5",
        &["ak_proxy"],
    ),
];

const SCOPES_SQL: &str = "SELECT \"authentik_providers_oauth2_scopemapping\".\"scope_name\" AS \
                          \"scope_name\" FROM \"authentik_providers_oauth2_scopemapping\" INNER \
                          JOIN \"authentik_core_propertymapping\" ON \
                          (\"authentik_providers_oauth2_scopemapping\".\"propertymapping_ptr_id\" \
                          = \"authentik_core_propertymapping\".\"pm_uuid\") INNER JOIN \
                          \"authentik_core_provider_property_mappings\" ON \
                          (\"authentik_core_propertymapping\".\"pm_uuid\" = \
                          \"authentik_core_provider_property_mappings\".\"propertymapping_id\") \
                          WHERE \"authentik_core_provider_property_mappings\".\"provider_id\" = $1";

const CLAIMS_SQL: &str = "SELECT \"authentik_core_propertymapping\".\"expression\" FROM \
                          \"authentik_providers_oauth2_scopemapping\" INNER JOIN \
                          \"authentik_core_propertymapping\" ON \
                          (\"authentik_providers_oauth2_scopemapping\".\"propertymapping_ptr_id\" \
                          = \"authentik_core_propertymapping\".\"pm_uuid\") INNER JOIN \
                          \"authentik_core_provider_property_mappings\" ON \
                          (\"authentik_core_propertymapping\".\"pm_uuid\" = \
                          \"authentik_core_provider_property_mappings\".\"propertymapping_id\") \
                          WHERE \"authentik_core_provider_property_mappings\".\"provider_id\" = $1 \
                          ORDER BY \"authentik_providers_oauth2_scopemapping\".\"scope_name\" ASC";

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// The application slug of a discovery path, as Django's `slug` converter
/// (`[-a-zA-Z0-9_]+`) matches it.
pub(crate) fn slug_of(path: &str) -> Option<&str> {
    let slug = match path
        .strip_prefix("/application/o/")
        .and_then(|rest| rest.strip_suffix("/.well-known/openid-configuration"))
    {
        Some(slug) => slug,
        None => path
            .strip_prefix("/.well-known/oauth-authorization-server/application/o/")?
            .strip_suffix('/')?,
    };
    (!slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(slug)
}

/// `urlparse(url)`'s `(scheme, hostname, port)`; `Err` where `.port`
/// raises (Django's 500, declined).
pub(crate) fn origin_parts(url: &str) -> Result<(String, Option<String>, Option<u16>), Decline> {
    let parts = ak_auth::url::urlsplit(url).map_err(|_| Decline("urlparse raised"))?;
    let hostinfo = parts
        .netloc
        .rsplit_once('@')
        .map_or(parts.netloc.as_str(), |(_, h)| h);
    let (host, port) = match hostinfo.split_once('[') {
        Some((_, bracketed)) => {
            let (host, rest) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            (host, rest.split_once(':').map(|(_, p)| p))
        }
        None => match hostinfo.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (hostinfo, None),
        },
    };
    let port = match port {
        None | Some("") => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.parse::<u16>().map_err(|_| Decline("port out of range"))?)
        }
        Some(_) => return Err(Decline("port not an integer")),
    };
    let host = (!host.is_empty()).then(|| host.to_lowercase());
    Ok((parts.scheme, host, port))
}

/// `cors_allow(request, response, *[x.url for x in redirect_uris])` on a
/// GET: an `Origin` matching a redirect URI's scheme, host and port is
/// allowed, with credentials.
///
/// # Errors
///
/// A [`Decline`] where `urlparse(...).port` raises.
pub(crate) fn cors_headers(
    req: &ApiRequest<'_>,
    redirect_uris: &str,
    headers: &mut Vec<(&'static str, String)>,
) -> Result<(), Decline> {
    let Some(origin) = req.headers.get("origin") else {
        return Ok(());
    };
    let origin = origin.to_str().map_err(|_| Decline("origin bytes"))?;
    let received = origin_parts(origin)?;
    let uris: Vec<serde_json::Value> =
        serde_json::from_str(redirect_uris).map_err(|_| Decline("redirect uris"))?;
    let mut allowed = false;
    for uri in &uris {
        let url = uri
            .get("url")
            .and_then(serde_json::Value::as_str)
            .ok_or(Decline("redirect uri"))?;
        if origin_parts(url)? == received {
            allowed = true;
        }
    }
    if allowed {
        headers.push(("access-control-allow-origin", origin.to_owned()));
        for (name, value) in headers.iter_mut() {
            if *name == "vary" {
                *value = format!("Origin, {value}");
            }
        }
        headers.push(("access-control-allow-credentials", "true".to_owned()));
    }
    Ok(())
}

/// `GET` of the discovery document.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
pub async fn provider_info(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    slug: &str,
) -> Result<Answer, Decline> {
    let host = req
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or(Decline("no host"))?;
    let base = format!(
        "{}://{host}",
        if crate::session::request_is_secure(req) {
            "https"
        } else {
            "http"
        }
    );
    let app: Option<Option<i32>> =
        sqlx::query_scalar("SELECT provider_id FROM authentik_core_application WHERE slug = $1")
            .bind(slug)
            .fetch_optional(ctx.pool)
            .await
            .map_err(db)?;
    let provider_id = app.flatten().ok_or(Decline("404 page"))?;
    let row = sqlx::query(
        "SELECT p.issuer_mode, p._redirect_uris::text, sk.key_data, p.encryption_key_id FROM \
         authentik_providers_oauth2_oauth2provider p LEFT JOIN authentik_crypto_certificatekeypair \
         sk ON sk.kp_uuid = p.signing_key_id WHERE p.provider_ptr_id = $1",
    )
    .bind(provider_id)
    .fetch_optional(ctx.pool)
    .await
    .map_err(db)?
    .ok_or(Decline("404 page"))?;
    let issuer_mode: String = row.try_get(0).map_err(db)?;
    let redirect_uris: String = row.try_get(1).map_err(db)?;
    let signing_key: Option<String> = row.try_get(2).map_err(db)?;
    let encryption_key: Option<Uuid> = row.try_get(3).map_err(db)?;
    let algorithm = match signing_key {
        None => "HS256",
        Some(key_data) => keys::load(&key_data)
            .ok_or(Decline("signing key not loadable"))?
            .jwt_algorithm(),
    };
    let mut scopes: Vec<String> = sqlx::query_scalar(SCOPES_SQL)
        .bind(provider_id)
        .fetch_all(ctx.pool)
        .await
        .map_err(db)?;
    if !scopes.iter().any(|s| s == "openid") {
        scopes.push("openid".to_owned());
    }
    let mut claims: Vec<String> = [
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "acr",
        "amr",
        "nonce",
    ]
    .map(str::to_owned)
    .to_vec();
    let expressions: Vec<String> = sqlx::query_scalar(CLAIMS_SQL)
        .bind(provider_id)
        .fetch_all(ctx.pool)
        .await
        .map_err(db)?;
    for expression in &expressions {
        let digest = hex::encode(Sha256::digest(expression.as_bytes()));
        let (_, keys) = MANAGED
            .iter()
            .find(|(sha, _)| *sha == digest)
            .ok_or(Decline("scope mapping expression not reproduced"))?;
        claims.extend(keys.iter().map(|k| (*k).to_owned()));
    }
    let issuer = match issuer_mode.as_str() {
        "global" => format!("{base}/"),
        "per_provider" => format!("{base}/application/o/{slug}/"),
        _ => return Err(Decline("issuer mode")),
    };
    let url = |path: &str| PyJson::Str(format!("{base}{path}"));
    let mut info = vec![
        ("issuer", PyJson::Str(issuer)),
        ("authorization_endpoint", url("/application/o/authorize/")),
        ("token_endpoint", url("/application/o/token/")),
        ("userinfo_endpoint", url("/application/o/userinfo/")),
        (
            "end_session_endpoint",
            url(&format!("/application/o/{slug}/end-session/")),
        ),
        ("introspection_endpoint", url("/application/o/introspect/")),
        ("revocation_endpoint", url("/application/o/revoke/")),
        (
            "device_authorization_endpoint",
            url("/application/o/device/"),
        ),
        ("backchannel_logout_supported", PyJson::Bool(true)),
        ("backchannel_logout_session_supported", PyJson::Bool(true)),
        (
            "response_types_supported",
            PyJson::strs([
                "code",
                "id_token",
                "id_token token",
                "code token",
                "code id_token",
                "code id_token token",
            ]),
        ),
        (
            "response_modes_supported",
            PyJson::strs(["query", "fragment", "form_post"]),
        ),
        ("jwks_uri", url(&format!("/application/o/{slug}/jwks/"))),
        (
            "grant_types_supported",
            PyJson::strs([
                "authorization_code",
                "refresh_token",
                "implicit",
                "client_credentials",
                "password",
                "urn:ietf:params:oauth:grant-type:device_code",
            ]),
        ),
        (
            "id_token_signing_alg_values_supported",
            PyJson::strs([algorithm]),
        ),
        ("subject_types_supported", PyJson::strs(["public"])),
        (
            "token_endpoint_auth_methods_supported",
            PyJson::strs(["client_secret_post", "client_secret_basic"]),
        ),
        (
            "acr_values_supported",
            PyJson::strs(["goauthentik.io/providers/oauth2/default"]),
        ),
        (
            "scopes_supported",
            PyJson::List(scopes.iter().map(|s| PyJson::str(s)).collect()),
        ),
        ("request_parameter_supported", PyJson::Bool(false)),
        (
            "claims_supported",
            PyJson::List(claims.iter().map(|s| PyJson::str(s)).collect()),
        ),
        ("claims_parameter_supported", PyJson::Bool(false)),
        (
            "code_challenge_methods_supported",
            PyJson::strs(["plain", "S256"]),
        ),
    ];
    if encryption_key.is_some() {
        info.push((
            "id_token_encryption_alg_values_supported",
            PyJson::strs(["RSA-OAEP-256"]),
        ));
        info.push((
            "id_token_encryption_enc_values_supported",
            PyJson::strs(["A256CBC-HS512"]),
        ));
    }
    let body =
        PyJson::Object(info.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()).dumps_indent2();
    let mut answer = Answer {
        status: 200,
        headers: crate::drf::view_headers(),
        body: body.into_bytes(),
    };
    cors_headers(req, &redirect_uris, &mut answer.headers)?;
    Ok(answer)
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[crate::endpoint::Endpoint::new(
    crate::endpoint::Path::Param(slug_of),
    &["GET"],
    "oauth2_provider_info",
    crate::endpoint::serve!(|ctx, req, query, param| provider_info(ctx, req, param).await),
)
.tenant_first()];
