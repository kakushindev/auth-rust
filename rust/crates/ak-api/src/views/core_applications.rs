//! `ApplicationViewSet.list` (P3): `GET /api/v3/core/applications/`, the
//! user library's list.
//!
//! `_filter_queryset_for_list` (the default backends without
//! `ObjectFilter`: `filterset_fields`, `OrderingFilter` with
//! `ordering = ["name"]`, `SearchFilter`), pagination over every matching
//! application, then `_get_allowed_applications` keeps the page's
//! applications whose `PolicyEngine` passes ([`crate::policy`]).
//!
//! For an empty search Django reuses its cached page of allowed applications,
//! keyed by user and page number. Rust reads the cached primary keys in order
//! and reloads the rows. Cache misses go to Django to populate the cache.
//!
//! Declined: `superuser_full_list` for a superuser, `for_user`, policies
//! without a supported cached result, backchannel providers, provider
//! types whose launch URL is not reproduced, and launch URLs with `%`
//! (`url % user_data` formatting).

use ak_pickle::Value;
use base64::Engine as _;
use serde::Serialize;
use serde_json::value::RawValue;
use sqlx::{Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::{
    Answer, Decline, cache,
    drf::{self, ApiRequest, Context},
    filters::{self, Field, Kind},
    pagination::{Page, page_size},
    policy::{self, CacheUse, Mode},
    py::QueryDict,
    sql::DjangoQuery,
    views::{
        common::{django_search, ordering, search_terms},
        page_load::{file_url, themed_urls},
    },
};

const ALLOW_LIST: &str = "GET, POST, HEAD, OPTIONS";

macro_rules! col {
    ($c:literal) => {
        concat!("\"authentik_core_application\".\"", $c, "\"")
    };
}

const FROM: &str = "\"authentik_core_application\"";
const SELECT: &str = concat!(
    col!("policybindingmodel_ptr_id"),
    ", ",
    col!("name"),
    ", ",
    col!("slug"),
    ", ",
    col!("provider_id"),
    ", ",
    col!("meta_launch_url"),
    ", ",
    col!("open_in_new_tab"),
    ", ",
    col!("meta_icon"),
    ", ",
    col!("meta_description"),
    ", ",
    col!("meta_publisher"),
    ", \"authentik_policies_policybindingmodel\".\"policy_engine_mode\", ",
    col!("group"),
);
const JOIN_PARENT: &str = "INNER JOIN \"authentik_policies_policybindingmodel\" ON \
                           (\"authentik_core_application\".\"policybindingmodel_ptr_id\" = \
                           \"authentik_policies_policybindingmodel\".\"pbm_uuid\")";

const SEARCH: &[&str] = &[
    col!("name"),
    col!("slug"),
    col!("meta_launch_url"),
    col!("meta_description"),
    col!("meta_publisher"),
    col!("group"),
];

const FILTERS: &[Field] = &[
    Field {
        name: "name",
        kind: Kind::Char {
            column: col!("name"),
        },
    },
    Field {
        name: "slug",
        kind: Kind::Char {
            column: col!("slug"),
        },
    },
    Field {
        name: "meta_launch_url",
        kind: Kind::Char {
            column: col!("meta_launch_url"),
        },
    },
    Field {
        name: "meta_description",
        kind: Kind::Char {
            column: col!("meta_description"),
        },
    },
    Field {
        name: "meta_publisher",
        kind: Kind::Char {
            column: col!("meta_publisher"),
        },
    },
    Field {
        name: "group",
        kind: Kind::Char {
            column: col!("group"),
        },
    },
];

/// Readable serializer sources that are model fields.
const ORDERING: &[(&str, &str)] = &[
    ("pk", col!("policybindingmodel_ptr_id")),
    ("name", col!("name")),
    ("slug", col!("slug")),
    ("open_in_new_tab", col!("open_in_new_tab")),
    ("meta_launch_url", col!("meta_launch_url")),
    ("meta_icon", col!("meta_icon")),
    ("meta_description", col!("meta_description")),
    ("meta_publisher", col!("meta_publisher")),
    (
        "policy_engine_mode",
        "\"authentik_policies_policybindingmodel\".\"policy_engine_mode\"",
    ),
    ("group", col!("group")),
];
/// Relations: ordering by them follows the related model's ordering.
const ORDERING_DECLINED: &[&str] = &["provider", "backchannel_providers"];

/// Django's prefetch of `provider__<subclass>__property_mappings`.
const MAPPINGS_PREFETCH: &str = "SELECT (\"authentik_core_provider_property_mappings\".\"provider_id\") \
                                 AS \"_prefetch_related_val_provider_id\", \
                                 \"authentik_core_propertymapping\".\"managed\", \
                                 \"authentik_core_propertymapping\".\"pm_uuid\", \
                                 \"authentik_core_propertymapping\".\"name\", \
                                 \"authentik_core_propertymapping\".\"expression\" FROM \
                                 \"authentik_core_propertymapping\" INNER JOIN \
                                 \"authentik_core_provider_property_mappings\" ON \
                                 (\"authentik_core_propertymapping\".\"pm_uuid\" = \
                                 \"authentik_core_provider_property_mappings\".\"propertymapping_id\") \
                                 WHERE \"authentik_core_provider_property_mappings\".\"provider_id\" = \
                                 ANY($1)";

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// `ApplicationViewSet._expand_applications` only uses `app.pk` from the pickle.
fn cached_application_ids(encoded: &str) -> Result<Vec<Uuid>, Decline> {
    let invalid = || Decline("application cache pickle");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| invalid())?;
    let pickle = ak_pickle::loads(&bytes).map_err(|_| invalid())?;
    let Value::List(items) = &*pickle else {
        return Err(invalid());
    };
    items
        .borrow()
        .iter()
        .map(|app| {
            if ak_pickle::type_name(app) != "model:authentik_core.Application" {
                return Err(invalid());
            }
            let Value::Object(app) = app else {
                return Err(invalid());
            };
            let uuid = app
                .borrow()
                .state
                .as_ref()
                .and_then(|state| state.get("policybindingmodel_ptr_id"))
                .ok_or_else(invalid)?;
            if ak_pickle::type_name(&uuid) != "uuid.UUID" {
                return Err(invalid());
            }
            let Value::Object(id) = uuid else {
                return Err(invalid());
            };
            let number = id
                .borrow()
                .state
                .as_ref()
                .and_then(|state| state.get("int"));
            let bits = match number {
                Some(Value::Int(n)) => u128::try_from(n).map_err(|_| invalid())?,
                Some(Value::BigInt(n)) if n.len() == 17 && n[16] == 0 => {
                    u128::from_le_bytes(n[..16].try_into().map_err(|_| invalid())?)
                }
                _ => return Err(invalid()),
            };
            Ok(Uuid::from_u128(bits))
        })
        .collect()
}

async fn cached_applications(
    conn: &mut sqlx::PgConnection,
    user_id: i32,
    page: i64,
) -> Result<Vec<Uuid>, Decline> {
    let key = format!("goauthentik.io/policies/app_access/{user_id}/{page}");
    let encoded = cache::get_live_encoded(conn, chrono::Utc::now(), &key)
        .await?
        .ok_or(Decline("application cache miss"))?;
    let ids = cached_application_ids(&encoded)?;
    if ids.is_empty() {
        return Err(Decline("application cache miss"));
    }
    Ok(ids)
}

async fn load_applications(
    conn: &mut sqlx::PgConnection,
    ids: &[Uuid],
) -> Result<Vec<PgRow>, Decline> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SELECT} FROM {FROM} {JOIN_PARENT} WHERE {} = ANY($1) \
         ORDER BY array_position($1, {})",
        col!("policybindingmodel_ptr_id"),
        col!("policybindingmodel_ptr_id"),
    )))
    .bind(ids)
    .fetch_all(conn)
    .await
    .map_err(db)
}

/// `ProviderSerializer` of a casted provider.
#[derive(Serialize)]
struct ProviderObj {
    pk: i32,
    name: String,
    authentication_flow: Option<Uuid>,
    authorization_flow: Option<Uuid>,
    invalidation_flow: Option<Uuid>,
    property_mappings: Vec<Uuid>,
    component: &'static str,
    assigned_application_slug: Option<String>,
    assigned_application_name: Option<String>,
    assigned_backchannel_application_slug: Option<String>,
    assigned_backchannel_application_name: Option<String>,
    verbose_name: &'static str,
    verbose_name_plural: &'static str,
    meta_model_name: &'static str,
}

/// `ApplicationSerializer`, in field order.
#[derive(Serialize)]
struct ApplicationObj {
    pk: Uuid,
    name: String,
    slug: String,
    provider: Option<i32>,
    provider_obj: Option<ProviderObj>,
    backchannel_providers: [i32; 0],
    backchannel_providers_obj: [i32; 0],
    launch_url: Option<String>,
    open_in_new_tab: bool,
    meta_launch_url: String,
    meta_icon: String,
    meta_icon_url: Option<Box<RawValue>>,
    meta_icon_themed_urls: Box<RawValue>,
    meta_description: String,
    meta_publisher: String,
    policy_engine_mode: String,
    group: String,
}

/// A provider's deepest child and what the serializer reads from it.
struct Provider {
    obj: ProviderObj,
    launch_url: Option<String>,
}

/// `urlunparse(urlparse(url)._replace(path=""))` for the URLs reproduced.
fn without_path(url: &str) -> Result<String, Decline> {
    let split = ak_auth::url::urlsplit(url).map_err(|_| Decline("launch URL parse"))?;
    // `urlparse` also splits `;params`, and empty `?`/`#` round-trip
    // differently across Python versions: not reproduced.
    if !matches!(split.scheme.as_str(), "http" | "https")
        || split.netloc.is_empty()
        || split.path.contains(';')
        || url.ends_with('?')
        || url.ends_with('#')
        || url.contains("?#")
    {
        return Err(Decline("launch URL shape"));
    }
    let mut out = format!("{}://{}", split.scheme, split.netloc);
    if !split.query.is_empty() {
        out.push('?');
        out.push_str(&split.query);
    }
    if !split.fragment.is_empty() {
        out.push('#');
        out.push_str(&split.fragment);
    }
    Ok(out)
}

#[derive(serde::Deserialize)]
struct Redirect {
    matching_mode: String,
    url: String,
}

/// `get_provider()` (`get_deepest_child`) of each provider, keyed by id.
async fn providers(
    conn: &mut sqlx::PgConnection,
    ids: &[i32],
    needs_launch_url: &std::collections::HashSet<i32>,
) -> Result<Vec<(i32, Provider)>, Decline> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT p.id, p.name, p.authentication_flow_id, p.authorization_flow_id, \
         p.invalidation_flow_id, a.slug, a.name, b.slug, b.name, \
         o.provider_ptr_id IS NOT NULL, x.oauth2provider_ptr_id IS NOT NULL, \
         s.provider_ptr_id IS NOT NULL, l.provider_ptr_id IS NOT NULL, \
         r.provider_ptr_id IS NOT NULL, c.provider_ptr_id IS NOT NULL, \
         (sc.provider_ptr_id IS NOT NULL OR g.provider_ptr_id IS NOT NULL OR \
          e.provider_ptr_id IS NOT NULL OR f.provider_ptr_id IS NOT NULL), \
         o._redirect_uris::text, x.external_host \
         FROM authentik_core_provider p \
         LEFT JOIN authentik_core_application a ON a.provider_id = p.id \
         LEFT JOIN authentik_core_application b ON b.policybindingmodel_ptr_id = \
         p.backchannel_application_id \
         LEFT JOIN authentik_providers_oauth2_oauth2provider o ON o.provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_proxy_proxyprovider x ON x.oauth2provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_saml_samlprovider s ON s.provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_ldap_ldapprovider l ON l.provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_radius_radiusprovider r ON r.provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_rac_racprovider c ON c.provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_scim_scimprovider sc ON sc.provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_google_workspace_googleworkspaceprovider g ON \
         g.provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_microsoft_entra_microsoftentraprovider e ON \
         e.provider_ptr_id = p.id \
         LEFT JOIN authentik_providers_ssf_ssfprovider f ON f.provider_ptr_id = p.id \
         WHERE p.id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let mappings = sqlx::query(MAPPINGS_PREFETCH)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: i32 = row.try_get(0).map_err(db)?;
        let flag = |i: usize| -> Result<bool, Decline> { row.try_get(i).map_err(db) };
        let app_slug: Option<String> = row.try_get(5).map_err(db)?;
        let (component, verbose_name, verbose_name_plural, meta_model_name, launch_url) =
            if flag(10)? {
                (
                    "ak-provider-proxy-form",
                    "Proxy Provider",
                    "Proxy Providers",
                    "authentik_providers_proxy.proxyprovider",
                    row.try_get::<Option<String>, _>(17).map_err(db)?,
                )
            } else if flag(9)? {
                let launch = if needs_launch_url.contains(&id) {
                    let redirects: Vec<Redirect> =
                        serde_json::from_str(&row.try_get::<String, _>(16).map_err(db)?)
                            .map_err(|_| Decline("redirect uris"))?;
                    if redirects
                        .iter()
                        .any(|r| !matches!(r.matching_mode.as_str(), "strict" | "regex"))
                    {
                        return Err(Decline("redirect matching mode"));
                    }
                    redirects
                        .first()
                        .map(|r| without_path(&r.url))
                        .transpose()?
                } else {
                    None
                };
                (
                    "ak-provider-oauth2-form",
                    "OAuth2/OpenID Provider",
                    "OAuth2/OpenID Providers",
                    "authentik_providers_oauth2.oauth2provider",
                    launch,
                )
            } else if flag(11)? {
                let launch = match app_slug.as_ref().filter(|_| needs_launch_url.contains(&id)) {
                    Some(slug)
                        if !slug.is_empty()
                            && slug
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) =>
                    {
                        Some(format!("/application/saml/{slug}/sso/binding/init/"))
                    }
                    Some(_) => return Err(Decline("saml application slug")),
                    None => None,
                };
                (
                    "ak-provider-saml-form",
                    "SAML Provider",
                    "SAML Providers",
                    "authentik_providers_saml.samlprovider",
                    launch,
                )
            } else if flag(12)? {
                (
                    "ak-provider-ldap-form",
                    "LDAP Provider",
                    "LDAP Providers",
                    "authentik_providers_ldap.ldapprovider",
                    None,
                )
            } else if flag(13)? {
                (
                    "ak-provider-radius-form",
                    "Radius Provider",
                    "Radius Providers",
                    "authentik_providers_radius.radiusprovider",
                    None,
                )
            } else if flag(14)? {
                (
                    "ak-provider-rac-form",
                    "RAC Provider",
                    "RAC Providers",
                    "authentik_providers_rac.racprovider",
                    Some("goauthentik.io://providers/rac/launch".to_owned()),
                )
            } else {
                // Base `Provider`, or a type not reproduced (`flag(15)`).
                return Err(Decline("provider type"));
            };
        let mut property_mappings = Vec::new();
        for mapping in &mappings {
            if mapping.try_get::<i32, _>(0).map_err(db)? == id {
                property_mappings.push(mapping.try_get::<Uuid, _>(2).map_err(db)?);
            }
        }
        out.push((
            id,
            Provider {
                obj: ProviderObj {
                    pk: id,
                    name: row.try_get(1).map_err(db)?,
                    authentication_flow: row.try_get(2).map_err(db)?,
                    authorization_flow: row.try_get(3).map_err(db)?,
                    invalidation_flow: row.try_get(4).map_err(db)?,
                    property_mappings,
                    component,
                    assigned_application_slug: app_slug,
                    assigned_application_name: row.try_get(6).map_err(db)?,
                    assigned_backchannel_application_slug: row.try_get(7).map_err(db)?,
                    assigned_backchannel_application_name: row.try_get(8).map_err(db)?,
                    verbose_name,
                    verbose_name_plural,
                    meta_model_name,
                },
                launch_url,
            },
        ));
    }
    Ok(out)
}

/// `get_provider().launch_url`.
pub(super) async fn launch_url(
    conn: &mut sqlx::PgConnection,
    provider: i32,
) -> Result<Option<String>, Decline> {
    let needs = std::collections::HashSet::from([provider]);
    let found = providers(conn, &[provider], &needs).await?;
    let (_, provider) = found
        .into_iter()
        .next()
        .ok_or(Decline("provider missing"))?;
    Ok(provider.launch_url)
}

fn raw(text: String) -> Result<Box<RawValue>, Decline> {
    RawValue::from_string(text).map_err(|_| Decline("JSON text"))
}

/// `GET /api/v3/core/applications/`.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
#[expect(
    clippy::too_many_lines,
    reason = "one Django method, kept in its order"
)]
pub async fn list(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
) -> Result<Answer, Decline> {
    let tenant = drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, ALLOW_LIST).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    if !user.is_authenticated() {
        return Ok(drf::permission_denied(&user, ALLOW_LIST));
    }
    if matches!(
        req.session_user,
        Some(ak_auth::session::RequestUser::Impersonating { .. })
    ) {
        return Err(Decline("impersonation"));
    }
    let subject = user.subject();
    let flag = |name: &str| {
        query
            .get(name)
            .is_some_and(|value| value.to_lowercase() == "true")
    };
    if flag("superuser_full_list") && subject.is_superuser {
        return Err(Decline("superuser full list"));
    }
    if query.get("for_user").is_some() {
        return Err(Decline("for_user"));
    }
    let only_with_launch_url = flag("only_with_launch_url");

    let mut qs = DjangoQuery::new(FROM, SELECT, &[]);
    qs.join(JOIN_PARENT);
    match filters::clean(ctx.pool, query, FILTERS).await? {
        Ok(form) => {
            form.apply(&mut qs);
        }
        Err(errors) => return Ok(drf::field_errors(&errors, ALLOW_LIST)),
    }
    let order = ordering(
        query,
        ORDERING,
        ORDERING_DECLINED,
        &[concat!("\"authentik_core_application\".\"name\"", " ASC")],
    )?;
    let terms = match search_terms(query, ALLOW_LIST) {
        Ok(terms) => terms,
        Err(answer) => return Ok(answer),
    };
    django_search(&mut qs, SEARCH, &terms);
    let size = page_size(query, &tenant)?;
    let count = qs.count(ctx.pool).await?;
    let Some(page) = Page::choose(query, size, count)? else {
        return Ok(drf::detail(404, "Invalid page.", ALLOW_LIST));
    };
    let should_cache = query.get("search").is_none_or(str::is_empty);
    let rows = if should_cache {
        Vec::new()
    } else {
        qs.fetch(ctx.pool, &order, Some(page.slice())).await?
    };
    let mut conn = ctx.pool.acquire().await.map_err(db)?;
    let pks = if should_cache {
        cached_applications(&mut conn, subject.user_id, page.number).await?
    } else {
        let mut pks = Vec::new();
        for row in rows {
            let pbm: Uuid = row.try_get(0).map_err(db)?;
            let mode: String = row.try_get(9).map_err(db)?;
            if policy::passing(
                &mut conn,
                pbm,
                Mode::parse(&mode)?,
                subject.user_id,
                ctx,
                req,
                CacheUse::Existing,
            )
            .await?
            {
                pks.push(pbm);
            }
        }
        pks
    };
    let allowed = load_applications(&mut conn, &pks).await?;
    let backchannel: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM authentik_core_provider WHERE backchannel_application_id = \
         ANY($1))",
    )
    .bind(&pks)
    .fetch_one(&mut *conn)
    .await
    .map_err(db)?;
    if backchannel {
        return Err(Decline("backchannel providers"));
    }
    let mut provider_ids = Vec::new();
    let mut needs_launch_url = std::collections::HashSet::new();
    for row in &allowed {
        if let Some(id) = row.try_get::<Option<i32>, _>(3).map_err(db)? {
            provider_ids.push(id);
            if row.try_get::<&str, _>(4).map_err(db)?.is_empty() {
                needs_launch_url.insert(id);
            }
        }
    }
    let mut providers = providers(&mut conn, &provider_ids, &needs_launch_url).await?;
    drop(conn);

    let mut results = Vec::with_capacity(allowed.len());
    for row in allowed {
        let provider_id: Option<i32> = row.try_get(3).map_err(db)?;
        let provider = match provider_id {
            Some(id) => {
                let at = providers
                    .iter()
                    .position(|(pid, _)| *pid == id)
                    .ok_or(Decline("provider row"))?;
                Some(providers.swap_remove(at).1)
            }
            None => None,
        };
        let meta_launch_url: String = row.try_get(4).map_err(db)?;
        // `get_launch_url(user, user_data)`.
        let launch_url = if meta_launch_url.is_empty() {
            provider.as_ref().and_then(|p| p.launch_url.clone())
        } else {
            Some(meta_launch_url.clone())
        };
        if launch_url.as_deref().is_some_and(|url| url.contains('%')) {
            return Err(Decline("launch URL formatting"));
        }
        if only_with_launch_url && launch_url.as_deref().is_none_or(str::is_empty) {
            continue;
        }
        let meta_icon: String = row.try_get(6).map_err(db)?;
        results.push(ApplicationObj {
            pk: row.try_get(0).map_err(db)?,
            name: row.try_get(1).map_err(db)?,
            slug: row.try_get(2).map_err(db)?,
            provider: provider_id,
            provider_obj: provider.map(|p| p.obj),
            backchannel_providers: [],
            backchannel_providers_obj: [],
            launch_url,
            open_in_new_tab: row.try_get(5).map_err(db)?,
            meta_launch_url,
            meta_icon_url: if meta_icon.is_empty() {
                None
            } else {
                Some(raw(file_url(ctx.web_path, &meta_icon)?)?)
            },
            meta_icon_themed_urls: raw(themed_urls(ctx.web_path, &meta_icon)?)?,
            meta_icon,
            meta_description: row.try_get(7).map_err(db)?,
            meta_publisher: row.try_get(8).map_err(db)?,
            policy_engine_mode: row.try_get(9).map_err(db)?,
            group: row.try_get(10).map_err(db)?,
        });
    }
    Ok(drf::json(200, &page.response(results), ALLOW_LIST))
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[crate::endpoint::Endpoint::new(
    crate::endpoint::Path::Exact("/api/v3/core/applications/"),
    &["GET"],
    "core_applications",
    crate::endpoint::serve!(|ctx, req, query, param| list(ctx, req, query).await),
)];
