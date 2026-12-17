//! Page-load reads (P1): `GET /api/v3/core/brands/current/` and
//! `GET /api/v3/root/config/`. Both are `AllowAny` but still authenticate
//! (an invalid credential is DRF's 403).
//!
//! `CurrentBrandSerializer` on `request.brand`: file fields through the
//! media `FileManager` (static `/static…` names get `web.path`'s prefix,
//! passthrough names are kept; anything the file or S3 backend serves
//! declines), `%(theme)s` names get `{"light", "dark"}` URLs,
//! `ui_footer_links` is the tenant's (`FooterLinkSerializer`), `ui_theme`
//! is `attributes.settings.theme.base` (default "automatic"; `ChoiceField`
//! returns any other value as is), a flow with no value is left out
//! (`SkipField`), `default_locale` is `attributes.settings.locale`, and
//! `flags` are the public flags in class order with the tenant's values.
//!
//! `ConfigView.get_config`: the per-process part comes from the server
//! ([`crate::RootConfig`]); `can_impersonate` is the tenant's.

use http::header;
use sqlx::Row as _;
use uuid::Uuid;

use crate::{
    Answer, Decline,
    drf::{self, ApiRequest, Context},
    json::render_jsonb,
    ojson::OJson,
};

const ALLOW_BRAND: &str = "GET, HEAD, OPTIONS";
const ALLOW_CONFIG: &str = "GET, HEAD, OPTIONS";

/// `Flag.available(visibility="public")` in `all_subclasses` order, with
/// their defaults.
const PUBLIC_FLAGS: &[(&str, &str)] = &[
    ("policies_buffered_access_view", "false"),
    ("flows_continuous_login", "false"),
    ("flows_refresh_others", "false"),
];

const THEME: &str = "%(theme)s";

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// JSON text of a string.
fn quote(s: &str) -> Result<String, Decline> {
    serde_json::to_string(s).map_err(|_| Decline("JSON text"))
}

/// `FileManager(MEDIA).file_url(name)` as JSON text.
pub(crate) fn file_url(web_path: &str, name: &str) -> Result<String, Decline> {
    if name.is_empty() {
        return quote("");
    }
    if name.starts_with("/static") {
        let prefix = web_path.strip_suffix('/').unwrap_or(web_path);
        return quote(&format!("{prefix}{name}"));
    }
    if name.starts_with("fa://") || name.starts_with("http:") || name.starts_with("https://") {
        return quote(name);
    }
    Err(Decline("file or S3 backend URL"))
}

/// `FileManager(MEDIA).themed_urls(name)` as JSON text.
pub(crate) fn themed_urls(web_path: &str, name: &str) -> Result<String, Decline> {
    if name.is_empty() || !name.contains(THEME) {
        return Ok("null".to_owned());
    }
    let light = file_url(web_path, &name.replace(THEME, "light"))?;
    let dark = file_url(web_path, &name.replace(THEME, "dark"))?;
    // The backend is chosen on the name with the placeholder.
    file_url(web_path, name)?;
    Ok(format!("{{\"light\":{light},\"dark\":{dark}}}"))
}

/// A `CharField`'s `str(value)` of a stored JSON value, as JSON text.
fn char_text(value: &OJson) -> Result<String, Decline> {
    match value {
        OJson::Scalar(raw) if raw.starts_with('"') => Ok(raw.clone()),
        OJson::Scalar(raw) if raw == "null" => Ok("null".to_owned()),
        OJson::Scalar(raw) if raw == "true" => quote("True"),
        OJson::Scalar(raw) if raw == "false" => quote("False"),
        OJson::Scalar(raw)
            if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit() || b == b'-') =>
        {
            quote(raw)
        }
        _ => Err(Decline("str() of a JSON value")),
    }
}

/// `ListField(child=FooterLinkSerializer())` of the tenant's links.
fn footer_links(text: &str) -> Result<String, Decline> {
    let OJson::Array(items) = OJson::parse(text)? else {
        return Err(Decline("footer links"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in &items {
        if !matches!(item, OJson::Object(_)) {
            return Err(Decline("footer link"));
        }
        let mut fields = Vec::new();
        // `href` allows null (a missing key reads as None); a missing
        // `name` is skipped.
        let href = item
            .get("href")
            .map_or_else(|| Ok("null".to_owned()), char_text)?;
        fields.push(format!("\"href\":{href}"));
        if let Some(name) = item.get("name") {
            fields.push(format!("\"name\":{}", char_text(name)?));
        }
        out.push(format!("{{{}}}", fields.join(",")));
    }
    Ok(format!("[{}]", out.join(",")))
}

/// `GET /api/v3/core/brands/current/`.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
pub async fn current_brand(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Answer, Decline> {
    let tenant = drf::tenant(ctx, req).await?;
    if let Err(answer) = drf::authenticate(ctx, req, ALLOW_BRAND).await? {
        return Ok(answer);
    }
    let host = req
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or(Decline("no host"))?;
    // `None` is Django's unsaved `DEFAULT_BRAND`.
    let brand: Uuid = ak_auth::brand::resolve(ctx.pool, host)
        .await
        .map_err(db)?
        .ok_or(Decline("default brand fallback"))?;
    let row = sqlx::query(
        "SELECT b.domain, b.branding_title, b.branding_logo, b.branding_favicon, \
         b.branding_custom_css, b.attributes::text, fa.slug, fi.slug, fr.slug, fu.slug, fs.slug, \
         fd.slug FROM authentik_brands_brand b \
         LEFT JOIN authentik_flows_flow fa ON fa.flow_uuid = b.flow_authentication_id \
         LEFT JOIN authentik_flows_flow fi ON fi.flow_uuid = b.flow_invalidation_id \
         LEFT JOIN authentik_flows_flow fr ON fr.flow_uuid = b.flow_recovery_id \
         LEFT JOIN authentik_flows_flow fu ON fu.flow_uuid = b.flow_unenrollment_id \
         LEFT JOIN authentik_flows_flow fs ON fs.flow_uuid = b.flow_user_settings_id \
         LEFT JOIN authentik_flows_flow fd ON fd.flow_uuid = b.flow_device_code_id \
         WHERE b.brand_uuid = $1",
    )
    .bind(brand)
    .fetch_one(ctx.pool)
    .await
    .map_err(db)?;
    let (footer, flags): (String, String) = sqlx::query_as(
        "SELECT footer_links::text, flags::text FROM authentik_tenants_tenant WHERE tenant_uuid \
         = $1",
    )
    .bind(tenant.uuid)
    .fetch_one(ctx.pool)
    .await
    .map_err(db)?;
    let text = |i: usize| -> Result<String, Decline> { row.try_get(i).map_err(db) };
    let logo = text(2)?;
    let favicon = text(3)?;
    let attributes = OJson::parse(&text(5)?)?;
    let settings = attributes.get("settings");
    let ui_theme = settings
        .and_then(|s| s.get("theme"))
        .and_then(|t| t.get("base"))
        .map_or_else(|| "\"automatic\"".to_owned(), OJson::text);
    // `attributes.get("settings", {}).get("locale", "")`; a non-dict
    // `settings` raises, which the property turns into `None`.
    let default_locale = match settings {
        None => quote("")?,
        Some(OJson::Object(_)) => settings
            .and_then(|s| s.get("locale"))
            .map_or_else(|| quote(""), char_text)?,
        Some(_) => "null".to_owned(),
    };
    let flags = OJson::parse(&flags)?;
    let flag_values = PUBLIC_FLAGS
        .iter()
        .map(|(key, default)| {
            let value = flags
                .get(key)
                .filter(|v| **v != OJson::Scalar("null".to_owned()))
                .map_or_else(|| (*default).to_owned(), OJson::text);
            format!("\"{key}\":{value}")
        })
        .collect::<Vec<_>>()
        .join(",");
    let web_path = ctx.web_path;
    let mut fields = vec![
        format!("\"matched_domain\":{}", quote(&text(0)?)?),
        format!("\"branding_title\":{}", quote(&text(1)?)?),
        format!("\"branding_logo\":{}", file_url(web_path, &logo)?),
        format!(
            "\"branding_logo_themed_urls\":{}",
            themed_urls(web_path, &logo)?
        ),
        format!("\"branding_favicon\":{}", file_url(web_path, &favicon)?),
        format!(
            "\"branding_favicon_themed_urls\":{}",
            themed_urls(web_path, &favicon)?
        ),
        format!("\"branding_custom_css\":{}", quote(&text(4)?)?),
        format!("\"ui_footer_links\":{}", footer_links(&footer)?),
        format!("\"ui_theme\":{ui_theme}"),
    ];
    for (i, key) in [
        "flow_authentication",
        "flow_invalidation",
        "flow_recovery",
        "flow_unenrollment",
        "flow_user_settings",
        "flow_device_code",
    ]
    .iter()
    .enumerate()
    {
        let slug: Option<String> = row.try_get(6 + i).map_err(db)?;
        if let Some(slug) = slug {
            fields.push(format!("\"{key}\":{}", quote(&slug)?));
        }
    }
    fields.push(format!("\"default_locale\":{default_locale}"));
    fields.push(format!("\"flags\":{{{flag_values}}}"));
    let body = render_jsonb(&format!("{{{}}}", fields.join(",")))?;
    Ok(drf::raw_json(200, body, ALLOW_BRAND))
}

/// `GET /api/v3/root/config/`.
///
/// # Errors
///
/// A [`Decline`] when the server did not compute its part.
pub async fn root_config(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Answer, Decline> {
    let config = ctx.root_config.ok_or(Decline("root config"))?;
    let tenant = drf::tenant(ctx, req).await?;
    if let Err(answer) = drf::authenticate(ctx, req, ALLOW_CONFIG).await? {
        return Ok(answer);
    }
    let impersonation: bool = sqlx::query_scalar(
        "SELECT impersonation FROM authentik_tenants_tenant WHERE tenant_uuid = $1",
    )
    .bind(tenant.uuid)
    .fetch_one(ctx.pool)
    .await
    .map_err(db)?;
    let mut capabilities = config.capabilities_before_tenant.clone();
    if impersonation {
        capabilities.push("can_impersonate");
    }
    capabilities.extend(config.capabilities_after_tenant.iter().copied());
    let body = serde_json::json!({
        "error_reporting": {
            "enabled": config.error_reporting_enabled,
            "sentry_dsn": config.sentry_dsn,
            "environment": config.environment,
            "send_pii": config.send_pii,
            "traces_sample_rate": config.traces_sample_rate,
        },
        "capabilities": capabilities,
        "cache_timeout": config.cache_timeout,
        "cache_timeout_flows": config.cache_timeout_flows,
        "cache_timeout_policies": config.cache_timeout_policies,
    });
    // `json!` sorts keys; Django's order is the serializer's.
    let er = &body["error_reporting"];
    let text = format!(
        "{{\"error_reporting\":{{\"enabled\":{},\"sentry_dsn\":{},\"environment\":{},\"send_pii\":{},\"traces_sample_rate\":{}}},\"capabilities\":{},\"cache_timeout\":{},\"cache_timeout_flows\":{},\"cache_timeout_policies\":{}}}",
        er["enabled"],
        er["sentry_dsn"],
        er["environment"],
        er["send_pii"],
        er["traces_sample_rate"],
        body["capabilities"],
        body["cache_timeout"],
        body["cache_timeout_flows"],
        body["cache_timeout_policies"],
    );
    Ok(drf::raw_json(200, render_jsonb(&text)?, ALLOW_CONFIG))
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Exact("/api/v3/core/brands/current/"),
        &["GET"],
        "core_brands_current",
        crate::endpoint::serve!(|ctx, req, query, param| current_brand(ctx, req).await),
    ),
    crate::endpoint::Endpoint::new(
        crate::endpoint::Path::Exact("/api/v3/root/config/"),
        &["GET"],
        "root_config",
        crate::endpoint::serve!(|ctx, req, query, param| root_config(ctx, req).await),
    ),
];
