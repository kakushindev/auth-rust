//! What Django and DRF do around every read view.
//!
//! Request admission (what this crate answers at all), content
//! negotiation, authentication, the error bodies of
//! `rest_framework.views.exception_handler`, and the response headers the
//! middleware stack adds.

use ak_rbac::Subject;
use chrono::{DateTime, Utc};
use http::{HeaderMap, header};
use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{Answer, Decline, py::QueryDict};

/// What the request needs from the server: the database, Django's secret
/// key and the core IPC key.
pub struct Context<'a> {
    pub pool: &'a PgPool,
    pub secret_key: &'a str,
    pub ipc_key: Option<&'a str>,
    pub now: DateTime<Utc>,
    /// What session middleware needs; `None` declines session cookies.
    pub sessions: Option<&'a SessionSettings>,
    /// `email.template_dir`: custom email templates (`get_template_choices`).
    pub template_dir: &'a str,
    /// `web.path`, as configured (with its trailing `/`).
    pub web_path: &'a str,
    /// What `/api/v3/root/config/` reports that is fixed per process;
    /// `None` declines it.
    pub root_config: Option<&'a RootConfig>,
}

/// The per-process part of `ConfigView.get_config` (config values, and
/// capabilities that do not depend on the request).
#[derive(Debug, Clone)]
pub struct RootConfig {
    pub error_reporting_enabled: bool,
    pub sentry_dsn: Option<String>,
    pub environment: String,
    pub send_pii: bool,
    /// `float(CONFIG.get("error_reporting.sample_rate", 0.4))`.
    pub traces_sample_rate: f64,
    /// `can_save_media`, `can_save_reports`, `can_asn`, `can_geo_ip`, in
    /// order, as they apply (before `can_impersonate`).
    pub capabilities_before_tenant: Vec<&'static str>,
    /// `can_debug` and `is_enterprise`, as they apply (after it).
    pub capabilities_after_tenant: Vec<&'static str>,
    pub cache_timeout: i64,
    pub cache_timeout_flows: i64,
    pub cache_timeout_policies: i64,
}

/// Settings `SessionMiddleware` and `BoundSessionMiddleware` read.
pub struct SessionSettings {
    pub geoip: ak_auth::binding::GeoIp,
    /// `SESSION_COOKIE_AGE` (`sessions.unauthenticated_age`).
    pub cookie_age: f64,
    pub cookie_domain: Option<String>,
    pub debug: bool,
}

/// The request exactly as Django receives it from the front server.
#[derive(Clone)]
pub struct ApiRequest<'a> {
    /// `request.method`.
    pub method: &'a str,
    /// Decoded path (`request.path_info`).
    pub path: &'a str,
    /// Raw query string.
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    /// The session middleware's user, set by [`crate::serve`] for a
    /// request with a session cookie.
    pub session_user: Option<ak_auth::session::RequestUser>,
    /// The user DRF authenticated (`Some(None)`: anonymous), recorded by
    /// [`authenticate`]. DRF writes it back to `request._request.user`,
    /// which is whom `SessionMiddleware` signs a refreshed cookie for.
    pub drf_user: std::sync::Arc<std::sync::Mutex<Option<Option<i32>>>>,
    /// The request body (empty for reads).
    pub body: &'a [u8],
    /// `RequestIDMiddleware`'s `request.request_id` (`uuid4().hex`): the
    /// `X-authentik-id` header and the id events record.
    pub request_id: String,
}

fn header_str<'a>(headers: &'a HeaderMap, name: &header::HeaderName) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// Leave ambiguous headers to the backend's own HTTP parsing rules.
pub(crate) fn single_header(
    headers: &HeaderMap,
    name: header::HeaderName,
) -> Result<Option<&http::HeaderValue>, Decline> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(Decline("duplicate request header"));
    }
    Ok(first)
}

/// Whether the request carries `authentik_session`.
pub(crate) fn has_session_cookie(headers: &HeaderMap) -> bool {
    has_cookie(headers, ak_auth::session::SESSION_COOKIE_NAME)
}

/// The cookies Django parses (`django.http.parse_cookie`), just to see
/// whether a given one is present.
fn has_cookie(headers: &HeaderMap, name: &str) -> bool {
    headers.get_all(header::COOKIE).iter().any(|value| {
        String::from_utf8_lossy(value.as_bytes())
            .split(';')
            .any(|chunk| chunk.split_once('=').map_or(chunk, |(k, _)| k).trim() == name)
    })
}

/// `request.COOKIES[name]` (`django.http.parse_cookie` over the joined
/// `Cookie` headers: last value wins). A quoted value (`_unquote`) or
/// non-ASCII bytes are not reproduced.
pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Result<Option<String>, Decline> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        let text = value.to_str().map_err(|_| Decline("cookie bytes"))?;
        for chunk in text.split(';') {
            let (key, val) = chunk.split_once('=').unwrap_or(("", chunk));
            let (key, val) = (key.trim(), val.trim());
            if key == name {
                if val.starts_with('"') {
                    return Err(Decline("quoted cookie"));
                }
                found = Some(val.to_owned());
            }
        }
    }
    Ok(found)
}

/// A `request.LANGUAGE_CODE` this crate answers in.
///
/// authentik ships no Indonesian catalog, so for `id` only the messages of
/// Django and DRF are translated: most answers are the English ones with
/// another `Content-Language` (see `localize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Language {
    English,
    Indonesian,
}

/// Every other language `get_supported_language_variant` finds in the
/// 2026.2.7 image (`LANGUAGES` with a Django or authentik catalog), and
/// `zh`, whose fallbacks are special.
const OTHER_LANGUAGES: &[&str] = &[
    "af", "ar", "ar-dz", "ast", "az", "bg", "be", "bn", "br", "bs", "ca", "ckb", "cs", "cy", "da",
    "de", "dsb", "el", "en-au", "en-gb", "eo", "es", "es-ar", "es-co", "es-mx", "es-ni", "es-ve",
    "et", "eu", "fa", "fi", "fr", "fy", "ga", "gd", "gl", "he", "hi", "hr", "hsb", "hu", "hy",
    "ia", "ig", "io", "is", "it", "ja", "ka", "kab", "kk", "km", "kn", "ko", "ky", "lb", "lt",
    "lv", "mk", "ml", "mn", "mr", "ms", "my", "nb", "ne", "nl", "nn", "os", "pa", "pl", "pt",
    "pt-br", "ro", "ru", "sk", "sl", "sq", "sr", "sr-latn", "sv", "sw", "ta", "te", "tg", "th",
    "tk", "tr", "tt", "udm", "ug", "uk", "ur", "uz", "vi", "zh",
];

/// One `Accept-Language` item: the lowercase tag and its priority in
/// thousandths, or `None` for a shape left to Django's parser.
fn accepted(item: &str) -> Option<(String, u16)> {
    let (tag, priority) = match item.split_once(';') {
        None => (item.trim(), 1000),
        Some((tag, q)) => {
            let q = q.trim().strip_prefix("q=")?;
            let (whole, fraction) = q.split_once('.').unwrap_or((q, ""));
            if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let thousandths: u16 = format!("{fraction:0<3}").parse().ok()?;
            let priority = match whole {
                "0" => thousandths,
                "1" if thousandths == 0 => 1000,
                _ => return None,
            };
            (tag.trim(), priority)
        }
    };
    let part = |part: &str| {
        (1..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    let alphabetic = |first: &str| first.bytes().all(|b| b.is_ascii_alphabetic());
    let shaped =
        tag == "*" || (tag.split('-').all(part) && tag.split('-').next().is_some_and(alphabetic));
    shaped.then(|| (tag.to_ascii_lowercase(), priority))
}

/// `get_language_from_request`: the first tag, by priority, with a
/// supported variant. `None` for a language this crate does not answer in,
/// the language cookie, or a header left to Django.
pub(crate) fn language(headers: &HeaderMap) -> Option<Language> {
    if has_cookie(headers, "authentik_language") {
        return None;
    }
    let mut values = headers.get_all(header::ACCEPT_LANGUAGE).iter();
    let value = match (values.next(), values.next()) {
        (None, _) => return Some(Language::English),
        (Some(value), None) => value.to_str().ok()?,
        _ => return None,
    };
    if value.is_empty() {
        return Some(Language::English);
    }
    if value.len() > 500 {
        return None;
    }
    let mut tags = value.split(',').map(accepted).collect::<Option<Vec<_>>>()?;
    tags.sort_by_key(|(_, priority)| std::cmp::Reverse(*priority));
    for (tag, _) in &tags {
        if tag == "*" {
            break;
        }
        // `fr-ca-x`, then `fr-ca`, then `fr`.
        let mut code = Some(tag.as_str());
        while let Some(candidate) = code {
            match candidate {
                "en" => return Some(Language::English),
                "id" => return Some(Language::Indonesian),
                other if OTHER_LANGUAGES.contains(&other) => return None,
                other => code = other.rsplit_once('-').map(|(shorter, _)| shorter),
            }
        }
    }
    Some(Language::English)
}

/// DRF's `DefaultContentNegotiation` with authentik's single
/// `ORJSONRenderer`: JSON is chosen if any accepted media type matches
/// `application/json`. Media type parameters (other than `q`) change the
/// renderer's output and are left to Django, as is a 406.
fn accepts_json(headers: &HeaderMap) -> bool {
    let values: Vec<_> = headers.get_all(header::ACCEPT).iter().collect();
    if values.is_empty() {
        return true;
    }
    let mut any = false;
    for value in values {
        let Ok(value) = value.to_str() else {
            return false;
        };
        // An empty header is one empty media type: nothing matches (406).
        for item in value.split(',') {
            let mut parts = item.split(';');
            let media = parts.next().unwrap_or_default().trim();
            let params_ok = parts.all(|p| p.trim().starts_with("q="));
            let matches = matches!(media, "application/json" | "application/*" | "*/*");
            if matches && !params_ok {
                return false;
            }
            any |= matches;
        }
    }
    any
}

/// The middleware checks of a plain Django view (no DRF negotiation): an
/// invalid `authentik_csrf` cookie, which `CsrfViewMiddleware` replaces
/// with a new random one on the response, and a language this crate does
/// not answer in.
///
/// # Errors
///
/// The reason the request is left to Django.
pub(crate) fn admit_page(req: &ApiRequest<'_>) -> Result<(), Decline> {
    let csrf = cookie_value(req.headers, ak_auth::csrf::CSRF_COOKIE_NAME)?;
    if ak_auth::csrf::process_request(csrf.as_deref()).needs_update && csrf.is_some() {
        return Err(Decline("invalid csrf cookie"));
    }
    if language(req.headers).is_none() {
        return Err(Decline("language other than en or id"));
    }
    Ok(())
}

/// Checks that make Django, not this crate, answer the request.
///
/// # Errors
///
/// The reason the request is left to Django.
pub fn admit(req: &ApiRequest<'_>, query: &QueryDict) -> Result<(), Decline> {
    admit_page(req)?;
    if !accepts_json(req.headers) {
        return Err(Decline("accept header"));
    }
    if query.contains("format") {
        return Err(Decline("format override"));
    }
    Ok(())
}

/// The public tenant's pagination sizes, once Django's host and tenant
/// middleware would accept the request.
pub struct Tenant {
    pub uuid: Uuid,
    pub default_page_size: i64,
    pub max_page_size: i64,
    /// `Tenant.avatars`: comma-separated avatar modes.
    pub avatars: String,
}

/// The request's tenant, as `DefaultTenantMiddleware` resolves it.
///
/// Only the default (public schema) tenant is served, and the Enterprise
/// search backend must be disabled (no license rows), as it then defers to
/// DRF's `SearchFilter`.
///
/// # Errors
///
/// A [`Decline`] for anything else, or a database error as a decline.
pub async fn tenant(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Tenant, Decline> {
    let raw_host = header_str(req.headers, &header::HOST).ok_or(Decline("no host"))?;
    let hostname =
        ak_auth::host::tenant_hostname(raw_host).map_err(|_| Decline("disallowed host"))?;
    let uuid = ak_auth::tenant::resolve(ctx.pool, hostname)
        .await
        .map_err(|_| Decline("database error"))?
        .ok_or(Decline("no tenant"))?;
    let row: Option<(String, bool, i32, i32, String)> = sqlx::query_as(
        "SELECT schema_name, ready, pagination_default_page_size, pagination_max_page_size, \
         avatars FROM authentik_tenants_tenant WHERE tenant_uuid = $1",
    )
    .bind(uuid)
    .fetch_optional(ctx.pool)
    .await
    .map_err(|_| Decline("database error"))?;
    let (schema, ready, default_page_size, max_page_size, avatars) =
        row.ok_or(Decline("no tenant"))?;
    if schema != "public" || !ready {
        return Err(Decline("tenant"));
    }
    let licensed: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM authentik_enterprise_license)")
            .fetch_one(ctx.pool)
            .await
            .map_err(|_| Decline("database error"))?;
    if licensed {
        return Err(Decline("enterprise license"));
    }
    Ok(Tenant {
        uuid,
        default_page_size: i64::from(default_page_size),
        max_page_size: i64::from(max_page_size),
        avatars,
    })
}

/// `request.user` after DRF authentication.
pub enum User {
    Anonymous(Subject),
    Authenticated(Subject),
}

impl User {
    pub fn subject(&self) -> &Subject {
        match self {
            Self::Anonymous(subject) | Self::Authenticated(subject) => subject,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self, Self::Authenticated(_))
    }
}

/// `TokenAuthentication` then `SessionAuthentication`.
///
/// Without a bearer credential the session middleware's user applies
/// (`ApiRequest::session_user`). A token Django would delete while looking
/// it up, or an outpost/IPC identity, is declined.
///
/// # Errors
///
/// `Ok(Err(answer))` is DRF's `AuthenticationFailed` response.
pub async fn authenticate(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    allow: &'static str,
) -> Result<Result<User, Answer>, Decline> {
    let result = authenticate_inner(ctx, req, allow).await?;
    // A failed authentication leaves DRF's `AnonymousUser`.
    let user = match &result {
        Ok(User::Authenticated(subject)) => Some(subject.user_id),
        _ => None,
    };
    if let Ok(mut cell) = req.drf_user.lock() {
        *cell = Some(user);
    }
    Ok(result)
}

async fn authenticate_inner(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    allow: &'static str,
) -> Result<Result<User, Answer>, Decline> {
    let db = |_| Decline("database error");
    if let Some(raw) = req.headers.get(header::AUTHORIZATION) {
        if let Some(credentials) = ak_auth::token::validate_auth(raw.as_bytes()).ok().flatten() {
            // `filter_not_expired` deletes matching expired rows (M8).
            let expired: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM authentik_core_token WHERE key = $1 AND intent = \
                 'api' AND expiring AND expires < $2) OR EXISTS (SELECT 1 FROM \
                 authentik_providers_oauth2_accesstoken WHERE token = $1 AND UPPER(_scope::text) \
                 LIKE UPPER('%goauthentik.io/api%') AND expiring AND expires < $2)",
            )
            .bind(credentials)
            .bind(ctx.now)
            .fetch_one(ctx.pool)
            .await
            .map_err(db)?;
            if expired {
                return Err(Decline("expired token"));
            }
        }
        match ak_auth::token::bearer_auth(
            ctx.pool,
            raw.as_bytes(),
            ctx.now,
            ctx.secret_key,
            ctx.ipc_key,
        )
        .await
        {
            Ok(None) => {}
            Ok(Some(
                ak_auth::token::Authenticated::ApiToken { user, .. }
                | ak_auth::token::Authenticated::Jwt { user, .. },
            )) => {
                let subject = Subject::load(ctx.pool, user, None)
                    .await
                    .map_err(|_| Decline("database error"))?;
                return Ok(Ok(User::Authenticated(subject)));
            }
            Ok(Some(_)) => return Err(Decline("outpost or ipc identity")),
            Err(ak_auth::token::Error::Failed(message)) => {
                return Ok(Err(detail(403, message, allow)));
            }
            Err(_) => return Err(Decline("authentication raised")),
        }
    }
    // `SessionAuthentication`: the user the session middleware resolved.
    match &req.session_user {
        None | Some(ak_auth::session::RequestUser::Anonymous) => {}
        Some(ak_auth::session::RequestUser::User(id)) => {
            let subject = Subject::load(ctx.pool, *id, None)
                .await
                .map_err(|_| Decline("database error"))?;
            return Ok(Ok(User::Authenticated(subject)));
        }
        // The impersonated user is the session's pickled object, whose
        // fields are not the row's; inactive and broken sessions were
        // declined by `serve`.
        Some(_) => return Err(Decline("session user")),
    }
    let subject = Subject::anonymous(ctx.pool)
        .await
        .map_err(|_| Decline("database error"))?;
    Ok(Ok(User::Anonymous(subject)))
}

/// The headers Django's middleware and DRF put on every API response.
fn headers(allow: &'static str) -> Vec<(&'static str, String)> {
    vec![
        ("allow", allow.to_owned()),
        ("content-language", "en".to_owned()),
        ("content-type", "application/json".to_owned()),
        ("referrer-policy", "same-origin".to_owned()),
        ("vary", "Accept-Language, Cookie".to_owned()),
        ("x-content-type-options", "nosniff".to_owned()),
        ("x-frame-options", "DENY".to_owned()),
        ("x-authentik-id", Uuid::new_v4().simple().to_string()),
    ]
}

/// The headers of a plain Django view's JSON response (no DRF `Allow`).
pub fn view_headers() -> Vec<(&'static str, String)> {
    let mut headers = headers("");
    headers.retain(|(name, _)| *name != "allow");
    headers
}

/// A rendered response (`ORJSONRenderer`: compact JSON).
pub fn json<T: Serialize + ?Sized>(status: u16, body: &T, allow: &'static str) -> Answer {
    Answer {
        status,
        headers: headers(allow),
        body: serde_json::to_vec(body).unwrap_or_default(),
    }
}

/// A response whose JSON text is already rendered as orjson writes it.
pub fn raw_json(status: u16, body: String, allow: &'static str) -> Answer {
    Answer {
        status,
        headers: headers(allow),
        body: body.into_bytes(),
    }
}

#[derive(Serialize)]
struct Detail<'a> {
    detail: &'a str,
}

/// `{"detail": message}`.
pub fn detail(status: u16, message: &str, allow: &'static str) -> Answer {
    json(status, &Detail { detail: message }, allow)
}

/// A `ValidationError` raised with a dict: `{"field": ["message", …], …}`
/// in field order.
pub fn field_errors(errors: &[(&str, String)], allow: &'static str) -> Answer {
    let mut body = String::from("{");
    for (i, (field, message)) in errors.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&serde_json::to_string(field).unwrap_or_default());
        body.push_str(":[");
        body.push_str(&serde_json::to_string(message).unwrap_or_default());
        body.push(']');
    }
    body.push('}');
    Answer {
        status: 400,
        headers: headers(allow),
        body: body.into_bytes(),
    }
}

/// `NotAuthenticated` for anonymous users, else `PermissionDenied` (both
/// 403: authentik's `TokenAuthentication` sends no `WWW-Authenticate`).
pub fn permission_denied(user: &User, allow: &'static str) -> Answer {
    if user.is_authenticated() {
        detail(
            403,
            "You do not have permission to perform this action.",
            allow,
        )
    } else {
        detail(403, "Authentication credentials were not provided.", allow)
    }
}

/// DRF `DateTimeField.to_representation` under `TIME_ZONE = "UTC"`:
/// `isoformat()` (microseconds only when non-zero), `+00:00` as `Z`.
pub fn datetime(value: DateTime<Utc>) -> String {
    use chrono::Timelike as _;
    if value.nanosecond() / 1000 == 0 {
        value.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        value.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn map(pairs: &[(header::HeaderName, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(name.clone(), HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn negotiation() {
        assert!(accepts_json(&map(&[])));
        assert!(accepts_json(&map(&[(
            header::ACCEPT,
            "text/html, application/json;q=0.5"
        )])));
        assert!(!accepts_json(&map(&[(header::ACCEPT, "text/html")])));
        assert!(!accepts_json(&map(&[(header::ACCEPT, "")])));
        assert!(!accepts_json(&map(&[(
            header::ACCEPT,
            "application/json; indent=4"
        )])));
        assert!(has_cookie(
            &map(&[(header::COOKIE, "a=1; authentik_session=x")]),
            "authentik_session"
        ));
    }

    /// `get_language_from_request` in the 2026.2.7 image for each header.
    #[test]
    fn language_matches_django() {
        use super::Language::{English, Indonesian};
        for (value, expected) in [
            ("en-US,en;q=0.9", Some(English)),
            ("id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7", Some(Indonesian)),
            ("en-US,en;q=0.9,id;q=0.8", Some(English)),
            ("jv,en", Some(English)),
            ("*", Some(English)),
            ("id", Some(Indonesian)),
            ("xx", Some(English)),
            ("id;q=0,en", Some(English)),
            ("en;q=0.5,id", Some(Indonesian)),
            ("jv;q=1.0, id-ID;q=0.4", Some(Indonesian)),
            ("en-US;q=0.8,*;q=0.9", Some(English)),
            ("en-ID,en;q=0.5", Some(English)),
            ("in", Some(English)),
            // Other languages, and headers Django's own parser decides.
            ("en-GB", None),
            ("de,en;q=0.5", None),
            ("zh-TW,en", None),
            ("id_ID", None),
            ("en;q=2", None),
            ("en,", None),
        ] {
            assert_eq!(
                language(&map(&[(header::ACCEPT_LANGUAGE, value)])),
                expected,
                "{value}"
            );
        }
        assert_eq!(language(&map(&[])), Some(English));
        assert_eq!(
            language(&map(&[(header::COOKIE, "authentik_language=en")])),
            None
        );
    }

    #[test]
    fn datetime_matches_drf() {
        use chrono::TimeZone as _;
        let t = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(datetime(t), "2026-01-02T03:04:05Z");
        let t = t + chrono::Duration::microseconds(120);
        assert_eq!(datetime(t), "2026-01-02T03:04:05.000120Z");
    }
}
