//! authentik's read API (milestone M7), answered in Rust exactly as Django
//! answers it, on top of `ak-auth` (request identity) and `ak-rbac`
//! (permissions).
//!
//! [`serve`] either produces Django's response or declines: whenever a
//! request takes a path this crate does not reproduce (sessions, which
//! write; other languages; Enterprise licenses; inputs whose Python
//! parsing is not ported), it returns [`Outcome::Decline`] before doing
//! anything, and the server forwards the request to Django unchanged.
//! Each view names the upstream code it ports; `tests/api/run.sh` checks
//! every route against the pinned reference.

pub mod avatar;
pub mod cache;
mod crud;
pub mod drf;
mod emailvalidator;
mod filename;
pub mod filters;
pub mod json;
mod keys;
mod ojson;
pub mod pagination;
mod policy;
pub mod py;
mod pyjson;
pub mod pyset;
mod registry;
mod session;
pub mod sql;
mod urlvalidator;
pub mod views;
pub mod write;

pub use ak_auth::{binding::GeoIp, python::timedelta_seconds};
pub use drf::{ApiRequest, Context, RootConfig, SessionSettings};

/// A response as Django would send it (the server adds framing).
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

/// Why a request is left to Django.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decline(pub &'static str);

/// What [`serve`] decided.
#[derive(Debug)]
pub enum Outcome {
    /// Rust's answer, for the named route.
    Serve { route: &'static str, answer: Answer },
    /// Forward to Django.
    Decline(Decline),
}

/// A route of DRF's `DefaultRouter` (no format suffixes): `pk` matches
/// `[^/.]+`.
enum Route<'a> {
    RolesList,
    RolesRetrieve(&'a str),
    PermissionsList,
    PermissionsRetrieve(&'a str),
    InitialPermissionsList,
    InitialPermissionsRetrieve(&'a str),
    BrandsList,
    BrandsRetrieve(&'a str),
    TransportsList,
    TransportsRetrieve(&'a str),
    WebhookMappingsList,
    WebhookMappingsRetrieve(&'a str),
    CertificateKeyPairsList,
    CertificateKeyPairsRetrieve(&'a str),
    UsersList,
    UsersRetrieve(&'a str),
    GroupsList,
    GroupsRetrieve(&'a str),
    TokensList,
    TokensRetrieve(&'a str),
    EventsList,
    EventsRetrieve(&'a str),
    NotificationsList,
    NotificationsRetrieve(&'a str),
    NotificationsMarkAllSeen,
    UsersMe,
    OidcDiscovery(&'a str),
    OidcJwks(&'a str),
    OidcToken,
    ApplicationCheckAccess(&'a str),
    ApplicationsList,
    OidcIntrospect,
    OidcRevoke,
    OidcUserinfo,
    FlowsList,
    FlowsRetrieve(&'a str),
    BrandsCurrent,
    RootConfig,
    RulesList,
    RulesRetrieve(&'a str),
    AssignedByRolesList,
    EntitlementsList,
    EntitlementsRetrieve(&'a str),
}

/// A `DefaultRouter` path under one viewset prefix.
enum Viewset<'a> {
    List,
    Detail(&'a str),
}

/// `prefix` itself (list) or `prefix{pk}/` (detail). The router lists a
/// viewset's `detail=False` actions (`actions`) before its detail route,
/// so `prefix{action}/` is never a pk.
fn viewset<'a>(path: &'a str, prefix: &str, actions: &[&str]) -> Option<Viewset<'a>> {
    let rest = path.strip_prefix(prefix)?;
    if rest.is_empty() {
        return Some(Viewset::List);
    }
    let pk = rest.strip_suffix('/')?;
    (!pk.is_empty() && !pk.contains(['/', '.']) && !actions.contains(&pk))
        .then_some(Viewset::Detail(pk))
}

fn route(path: &str) -> Option<Route<'_>> {
    if let Some(v) = viewset(path, "/api/v3/rbac/roles/", &[]) {
        return Some(match v {
            Viewset::List => Route::RolesList,
            Viewset::Detail(pk) => Route::RolesRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/rbac/initial_permissions/", &[]) {
        return Some(match v {
            Viewset::List => Route::InitialPermissionsList,
            Viewset::Detail(pk) => Route::InitialPermissionsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(
        path,
        "/api/v3/rbac/permissions/",
        // Viewsets registered under this prefix before it.
        &["assigned_by_roles", "roles"],
    ) {
        return Some(match v {
            Viewset::List => Route::PermissionsList,
            Viewset::Detail(pk) => Route::PermissionsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/core/brands/", &["current"]) {
        return Some(match v {
            Viewset::List => Route::BrandsList,
            Viewset::Detail(pk) => Route::BrandsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/events/transports/", &[]) {
        return Some(match v {
            Viewset::List => Route::TransportsList,
            Viewset::Detail(pk) => Route::TransportsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/propertymappings/notification/", &[]) {
        return Some(match v {
            Viewset::List => Route::WebhookMappingsList,
            Viewset::Detail(pk) => Route::WebhookMappingsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/crypto/certificatekeypairs/", &["generate"]) {
        return Some(match v {
            Viewset::List => Route::CertificateKeyPairsList,
            Viewset::Detail(pk) => Route::CertificateKeyPairsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/core/users/", views::core_users::ACTIONS) {
        return Some(match v {
            Viewset::List => Route::UsersList,
            Viewset::Detail(pk) => Route::UsersRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/core/groups/", &[]) {
        return Some(match v {
            Viewset::List => Route::GroupsList,
            Viewset::Detail(pk) => Route::GroupsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/core/tokens/", &[]) {
        return Some(match v {
            Viewset::List => Route::TokensList,
            Viewset::Detail(pk) => Route::TokensRetrieve(pk),
        });
    }
    if let Some(v) = viewset(
        path,
        "/api/v3/events/events/",
        views::events_events::ACTIONS,
    ) {
        return Some(match v {
            Viewset::List => Route::EventsList,
            Viewset::Detail(pk) => Route::EventsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(
        path,
        "/api/v3/flows/instances/",
        &["cache_info", "cache_clear", "import"],
    ) {
        return Some(match v {
            Viewset::List => Route::FlowsList,
            Viewset::Detail(slug) => Route::FlowsRetrieve(slug),
        });
    }
    if path == "/api/v3/core/applications/" {
        return Some(Route::ApplicationsList);
    }
    if let Some(slug) = views::core_applications_check_access::slug_of(path) {
        return Some(Route::ApplicationCheckAccess(slug));
    }
    if path == "/application/o/userinfo/" {
        return Some(Route::OidcUserinfo);
    }
    if path == "/application/o/token/" {
        return Some(Route::OidcToken);
    }
    if path == "/application/o/introspect/" {
        return Some(Route::OidcIntrospect);
    }
    if path == "/application/o/revoke/" {
        return Some(Route::OidcRevoke);
    }
    if let Some(slug) = views::oauth2_jwks::slug_of(path) {
        return Some(Route::OidcJwks(slug));
    }
    if let Some(slug) = views::oauth2_discovery::slug_of(path) {
        return Some(Route::OidcDiscovery(slug));
    }
    if path == "/api/v3/core/brands/current/" {
        return Some(Route::BrandsCurrent);
    }
    if path == "/api/v3/root/config/" {
        return Some(Route::RootConfig);
    }
    if path == "/api/v3/core/users/me/" {
        return Some(Route::UsersMe);
    }
    if path == "/api/v3/events/notifications/mark_all_seen/" {
        return Some(Route::NotificationsMarkAllSeen);
    }
    if let Some(v) = viewset(path, "/api/v3/events/notifications/", &["mark_all_seen"]) {
        return Some(match v {
            Viewset::List => Route::NotificationsList,
            Viewset::Detail(pk) => Route::NotificationsRetrieve(pk),
        });
    }
    // A list-only viewset (its one detail route is a POST action).
    if matches!(
        viewset(path, "/api/v3/rbac/permissions/assigned_by_roles/", &[]),
        Some(Viewset::List)
    ) {
        return Some(Route::AssignedByRolesList);
    }
    if let Some(v) = viewset(path, "/api/v3/core/application_entitlements/", &[]) {
        return Some(match v {
            Viewset::List => Route::EntitlementsList,
            Viewset::Detail(pk) => Route::EntitlementsRetrieve(pk),
        });
    }
    if let Some(v) = viewset(path, "/api/v3/events/rules/", &[]) {
        return Some(match v {
            Viewset::List => Route::RulesList,
            Viewset::Detail(pk) => Route::RulesRetrieve(pk),
        });
    }
    None
}

/// Whether `serve` might answer `method path`; cheap, for the server to skip
/// everything else.
pub fn handles(method: &str, path: &str) -> bool {
    if is_initial_flow_executor_path(path) {
        return matches!(method, "GET" | "POST");
    }
    if path == views::flow_logout::PATH || path == views::oauth2_authorize::PATH {
        return method == "GET";
    }
    match (method, route(path)) {
        // A POST-only action: Django answers the 405.
        (_, Some(Route::NotificationsMarkAllSeen | Route::OidcIntrospect | Route::OidcRevoke)) => {
            method == "POST"
        }
        // `TokenView` and `UserInfoView` answer their own preflight.
        (_, Some(Route::OidcToken)) => matches!(method, "POST" | "OPTIONS"),
        // Writes ported so far (M8).
        ("GET", Some(_))
        | ("OPTIONS", Some(Route::OidcUserinfo))
        | (
            "POST",
            Some(
                Route::RolesList
                | Route::InitialPermissionsList
                | Route::EntitlementsList
                | Route::RulesList
                | Route::TransportsList
                | Route::BrandsList
                | Route::GroupsList
                | Route::UsersList
                | Route::TokensList
                | Route::CertificateKeyPairsList
                | Route::OidcUserinfo,
            ),
        )
        | (
            "PUT" | "PATCH" | "DELETE",
            Some(
                Route::RolesRetrieve(_)
                | Route::NotificationsRetrieve(_)
                | Route::InitialPermissionsRetrieve(_)
                | Route::EntitlementsRetrieve(_)
                | Route::RulesRetrieve(_)
                | Route::TransportsRetrieve(_)
                | Route::BrandsRetrieve(_)
                | Route::GroupsRetrieve(_),
            ),
        )
        | (
            "PATCH" | "DELETE",
            Some(Route::TokensRetrieve(_) | Route::CertificateKeyPairsRetrieve(_)),
        )
        | ("PATCH", Some(Route::UsersRetrieve(_))) => true,
        _ => false,
    }
}

/// Whether an Indonesian request may be answered: a read without
/// translated names, or a view whose messages Django does not translate.
fn localizable(req: &ApiRequest<'_>) -> bool {
    // Permissions are listed with their models' names ("user", "pengguna").
    let names_models = req.path.starts_with("/api/v3/rbac/permissions/");
    (req.method == "GET" && !names_models)
        || req.path.starts_with("/application/o/")
        || is_initial_flow_executor_path(req.path)
}

/// `LocaleMiddleware` for an outcome written in English. Successful answers
/// carry no message Django or DRF translates to Indonesian; their error
/// messages do, so Django answers those.
fn localize(req: &ApiRequest<'_>, mut outcome: Outcome) -> Outcome {
    if drf::language(req.headers) != Some(drf::Language::Indonesian) {
        return outcome;
    }
    if let Outcome::Serve { route, answer } = &mut outcome {
        // The session middleware's logout is already written; it has no body.
        let untranslated = req.path.starts_with("/application/o/") || *route == "session_logout";
        // 503: a lost commit, which must not run again.
        if answer.status >= 400 && answer.status != 503 && !untranslated {
            return Outcome::Decline(Decline("translated error"));
        }
        for (name, value) in &mut answer.headers {
            if *name == "content-language" {
                "id".clone_into(value);
            }
        }
    }
    outcome
}

/// Answer `GET path?query` as Django would, or decline.
pub async fn serve(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Outcome {
    if !localizable(req) && drf::language(req.headers) == Some(drf::Language::Indonesian) {
        return Outcome::Decline(Decline("translated view"));
    }
    localize(req, serve_localized(ctx, req).await)
}

async fn serve_localized(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Outcome {
    let mut outcome = if req.path == views::flow_logout::PATH {
        serve_invalidation(ctx, req).await
    } else if req.path == views::oauth2_authorize::PATH {
        match Box::pin(views::oauth2_authorize::get(ctx, req)).await {
            Ok(answer) => Outcome::Serve {
                route: "oauth2_authorize",
                answer,
            },
            Err(reason) => Outcome::Decline(reason),
        }
    } else {
        serve_inner(ctx, req).await
    };
    // `RequestIDMiddleware`: `X-authentik-id` is the request's id, which any
    // event the request wrote records too.
    if let Outcome::Serve { answer, .. } = &mut outcome {
        for (name, value) in &mut answer.headers {
            if *name == "x-authentik-id" {
                value.clone_from(&req.request_id);
            }
        }
    }
    outcome
}

#[must_use]
pub fn is_initial_flow_executor_path(path: &str) -> bool {
    path == "/api/v3/flows/executor/default-authentication-flow/"
}

/// The public executor uses the backend's anonymous throttle before publishing a plan.
pub enum ExecutorAdmission {
    Allowed,
    Throttled,
    Unavailable,
}

/// Serve supported default-flow identification requests after Django checks the throttle.
pub async fn serve_initial_flow_executor<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    throttle: F,
) -> Outcome {
    if !is_initial_flow_executor_path(req.path) {
        return Outcome::Decline(Decline("executor path"));
    }
    let Ok(query) = py::QueryDict::parse(req.query) else {
        return Outcome::Decline(Decline("too many fields"));
    };
    if let Err(reason) = drf::admit(req, &query) {
        return Outcome::Decline(reason);
    }
    let answer = match req.method {
        "GET" if drf::has_session_cookie(req.headers) => {
            Box::pin(views::flow_password::get(ctx, req, &query, throttle)).await
        }
        "GET" => {
            Box::pin(views::flow_executor::initial_get(
                ctx, req, &query, throttle,
            ))
            .await
        }
        "POST" if views::flow_password::is_submission(req.body) => {
            Box::pin(views::flow_password::post(ctx, req, &query, throttle)).await
        }
        "POST" => Box::pin(views::flow_submit::post(ctx, req, &query, throttle)).await,
        _ => return Outcome::Decline(Decline("executor method")),
    };
    match answer {
        Ok(mut answer) => {
            for (name, value) in &mut answer.headers {
                if *name == "x-authentik-id" {
                    value.clone_from(&req.request_id);
                }
            }
            localize(
                req,
                Outcome::Serve {
                    route: "flow_executor",
                    answer,
                },
            )
        }
        Err(reason) => Outcome::Decline(reason),
    }
}

/// The default invalidation flow for a logged-in session.
async fn serve_invalidation(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Outcome {
    let Ok(query) = py::QueryDict::parse(req.query) else {
        return Outcome::Decline(Decline("too many fields"));
    };
    if let Err(reason) = drf::admit(req, &query) {
        return Outcome::Decline(reason);
    }
    match Box::pin(views::flow_logout::get(ctx, req, &query)).await {
        Ok(answer) => Outcome::Serve {
            route: "flow_invalidation",
            answer,
        },
        Err(reason) => Outcome::Decline(reason),
    }
}

async fn serve_inner(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Outcome {
    if !handles(req.method, req.path) {
        return Outcome::Decline(Decline("route"));
    }
    let Some(route) = route(req.path) else {
        return Outcome::Decline(Decline("route"));
    };
    // A write with a session needs DRF's CSRF enforcement, not ported yet.
    if req.method != "GET" && drf::has_session_cookie(req.headers) {
        return Outcome::Decline(Decline("session write"));
    }
    let query = match py::QueryDict::parse(req.query) {
        Ok(query) => query,
        Err(py::Unsupported) => return Outcome::Decline(Decline("too many fields")),
    };
    if let Err(decline) = drf::admit(req, &query) {
        return Outcome::Decline(decline);
    }
    if matches!(
        route,
        Route::OidcDiscovery(_)
            | Route::OidcJwks(_)
            | Route::OidcToken
            | Route::OidcIntrospect
            | Route::OidcRevoke
            | Route::OidcUserinfo
    ) && let Err(decline) = drf::tenant(ctx, req).await
    {
        return Outcome::Decline(decline);
    }
    let mut session_state = match session::middleware(ctx, req).await {
        Ok(state) => state,
        Err(decline) => return Outcome::Decline(decline),
    };
    if let Some(answer) = session_state.early.take() {
        return Outcome::Serve {
            route: "session_logout",
            answer,
        };
    }
    let req = &ApiRequest {
        session_user: session_state.user.take(),
        ..req.clone()
    };
    let is_me = matches!(route, Route::UsersMe);
    let (name, result) = match route {
        Route::UsersMe if req.method == "GET" => (
            "core_users_me",
            Box::pin(views::core_users_me::me(ctx, req)).await,
        ),
        // `user_me` answers GET only; Django answers the rest.
        Route::UsersMe => ("core_users_me", Err(Decline("method"))),
        Route::BrandsCurrent if req.method == "GET" => (
            "core_brands_current",
            views::page_load::current_brand(ctx, req).await,
        ),
        Route::RootConfig if req.method == "GET" => {
            ("root_config", views::page_load::root_config(ctx, req).await)
        }
        Route::BrandsCurrent | Route::RootConfig => ("page_load", Err(Decline("method"))),
        Route::OidcDiscovery(slug) if req.method == "GET" => (
            "oauth2_provider_info",
            Box::pin(views::oauth2_discovery::provider_info(ctx, req, slug)).await,
        ),
        Route::OidcDiscovery(_) => ("oauth2_provider_info", Err(Decline("method"))),
        Route::OidcJwks(slug) if req.method == "GET" => (
            "oauth2_jwks",
            Box::pin(views::oauth2_jwks::jwks(ctx, req, slug)).await,
        ),
        Route::OidcJwks(_) => ("oauth2_jwks", Err(Decline("method"))),
        Route::ApplicationsList if req.method == "GET" => (
            "core_applications",
            Box::pin(views::core_applications::list(ctx, req, &query)).await,
        ),
        Route::ApplicationsList => ("core_applications", Err(Decline("method"))),
        Route::ApplicationCheckAccess(slug) => (
            "core_applications_check_access",
            Box::pin(views::core_applications_check_access::check_access(
                ctx, req, &query, slug,
            ))
            .await,
        ),
        Route::OidcToken if req.method == "OPTIONS" => {
            ("oauth2_token", views::oauth2_token::preflight(req))
        }
        Route::OidcToken => (
            "oauth2_token",
            Box::pin(views::oauth2_token::token(ctx, req)).await,
        ),
        Route::OidcIntrospect => (
            "oauth2_introspect",
            Box::pin(views::oauth2_introspect::introspect(ctx, req)).await,
        ),
        Route::OidcRevoke => (
            "oauth2_revoke",
            Box::pin(views::oauth2_introspect::revoke(ctx, req)).await,
        ),
        Route::OidcUserinfo if matches!(req.method, "GET" | "POST") => (
            "oauth2_userinfo",
            Box::pin(views::oauth2_userinfo::userinfo(ctx, req, &query)).await,
        ),
        Route::OidcUserinfo if req.method == "OPTIONS" => {
            ("oauth2_userinfo", views::oauth2_token::preflight(req))
        }
        Route::OidcUserinfo => ("oauth2_userinfo", Err(Decline("method"))),
        Route::FlowsList if req.method == "GET" => (
            "flows_instances",
            Box::pin(views::flows_instances::list(ctx, req, &query)).await,
        ),
        Route::FlowsRetrieve(slug) if req.method == "GET" => (
            "flows_instances",
            Box::pin(views::flows_instances::retrieve(ctx, req, &query, slug)).await,
        ),
        // Flow writes stay with Django.
        Route::FlowsList | Route::FlowsRetrieve(_) => ("flows_instances", Err(Decline("method"))),
        Route::NotificationsMarkAllSeen => (
            "events_notifications_mark_all_seen",
            views::events_notifications_write::mark_all_seen(ctx, req).await,
        ),
        Route::NotificationsRetrieve(pk) if req.method == "DELETE" => (
            "events_notifications_destroy",
            Box::pin(crud::destroy::<
                views::events_notifications_write::Notifications,
            >(ctx, req, &query, pk))
            .await,
        ),
        Route::NotificationsRetrieve(pk) if req.method != "GET" => (
            "events_notifications_update",
            Box::pin(crud::update::<
                views::events_notifications_write::Notifications,
            >(ctx, req, &query, pk))
            .await,
        ),
        // `GroupViewSet` also takes `AgentAuth`, which is not ported.
        Route::GroupsList | Route::GroupsRetrieve(_)
            if req.method != "GET" && views::core_users::agent_auth(req) =>
        {
            ("core_groups_write", Err(Decline("agent authentication")))
        }
        Route::GroupsList if req.method == "POST" => (
            "core_groups_create",
            Box::pin(crud::create::<views::core_groups_write::Groups>(
                ctx, req, &query,
            ))
            .await,
        ),
        Route::GroupsRetrieve(pk) if req.method == "DELETE" => (
            "core_groups_destroy",
            Box::pin(crud::destroy::<views::core_groups_write::Groups>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::GroupsRetrieve(pk) if matches!(req.method, "PATCH" | "PUT") => (
            "core_groups_update",
            Box::pin(crud::update::<views::core_groups_write::Groups>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::TokensList if req.method == "POST" => (
            "core_tokens_create",
            Box::pin(crud::create::<views::core_tokens_write::Tokens>(
                ctx, req, &query,
            ))
            .await,
        ),
        Route::TokensRetrieve(pk) if req.method == "PATCH" => (
            "core_tokens_update",
            Box::pin(crud::update::<views::core_tokens_write::Tokens>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::TokensRetrieve(pk) if req.method == "DELETE" => (
            "core_tokens_destroy",
            Box::pin(crud::destroy::<views::core_tokens_write::Tokens>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        // `UserViewSet` also takes `AgentAuth`, which is not ported.
        Route::UsersList if req.method == "POST" && views::core_users::agent_auth(req) => {
            ("core_users_create", Err(Decline("agent authentication")))
        }
        Route::UsersList if req.method == "POST" => (
            "core_users_create",
            Box::pin(crud::create::<views::core_users_write::Users>(
                ctx, req, &query,
            ))
            .await,
        ),
        Route::UsersRetrieve(_) if req.method == "PATCH" && views::core_users::agent_auth(req) => {
            ("core_users_update", Err(Decline("agent authentication")))
        }
        Route::UsersRetrieve(pk) if req.method == "PATCH" => (
            "core_users_update",
            Box::pin(crud::update::<views::core_users_write::Users>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::BrandsList if req.method == "POST" => (
            "core_brands_create",
            Box::pin(crud::create::<views::core_brands_write::Brands>(
                ctx, req, &query,
            ))
            .await,
        ),
        Route::BrandsRetrieve(pk) if req.method == "DELETE" => (
            "core_brands_destroy",
            Box::pin(crud::destroy::<views::core_brands_write::Brands>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::BrandsRetrieve(pk) if req.method != "GET" => (
            "core_brands_update",
            Box::pin(crud::update::<views::core_brands_write::Brands>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::TransportsList if req.method == "POST" => (
            "events_transports_create",
            Box::pin(crud::create::<
                views::events_notification_transports_write::Transports,
            >(ctx, req, &query))
            .await,
        ),
        Route::TransportsRetrieve(pk) if req.method == "DELETE" => (
            "events_transports_destroy",
            Box::pin(crud::destroy::<
                views::events_notification_transports_write::Transports,
            >(ctx, req, &query, pk))
            .await,
        ),
        Route::TransportsRetrieve(pk) if req.method != "GET" => (
            "events_transports_update",
            Box::pin(crud::update::<
                views::events_notification_transports_write::Transports,
            >(ctx, req, &query, pk))
            .await,
        ),
        Route::RulesList if req.method == "POST" => (
            "events_rules_create",
            Box::pin(
                crud::create::<views::events_notification_rules_write::Rules>(ctx, req, &query),
            )
            .await,
        ),
        Route::RulesRetrieve(pk) if req.method == "DELETE" => (
            "events_rules_destroy",
            Box::pin(
                crud::destroy::<views::events_notification_rules_write::Rules>(
                    ctx, req, &query, pk,
                ),
            )
            .await,
        ),
        Route::RulesRetrieve(pk) if req.method != "GET" => (
            "events_rules_update",
            Box::pin(
                crud::update::<views::events_notification_rules_write::Rules>(ctx, req, &query, pk),
            )
            .await,
        ),
        Route::EntitlementsList if req.method == "POST" => (
            "core_application_entitlements_create",
            Box::pin(crud::create::<
                views::core_application_entitlements_write::Entitlements,
            >(ctx, req, &query))
            .await,
        ),
        Route::EntitlementsRetrieve(pk) if req.method == "DELETE" => (
            "core_application_entitlements_destroy",
            Box::pin(crud::destroy::<
                views::core_application_entitlements_write::Entitlements,
            >(ctx, req, &query, pk))
            .await,
        ),
        Route::EntitlementsRetrieve(pk) if req.method != "GET" => (
            "core_application_entitlements_update",
            Box::pin(crud::update::<
                views::core_application_entitlements_write::Entitlements,
            >(ctx, req, &query, pk))
            .await,
        ),
        Route::InitialPermissionsList if req.method == "POST" => (
            "rbac_initial_permissions_create",
            Box::pin(crud::create::<
                views::rbac_initial_permissions_write::InitialPermissions,
            >(ctx, req, &query))
            .await,
        ),
        Route::InitialPermissionsRetrieve(pk) if req.method == "DELETE" => (
            "rbac_initial_permissions_destroy",
            Box::pin(crud::destroy::<
                views::rbac_initial_permissions_write::InitialPermissions,
            >(ctx, req, &query, pk))
            .await,
        ),
        Route::InitialPermissionsRetrieve(pk) if req.method != "GET" => (
            "rbac_initial_permissions_update",
            Box::pin(crud::update::<
                views::rbac_initial_permissions_write::InitialPermissions,
            >(ctx, req, &query, pk))
            .await,
        ),
        Route::RolesList if req.method == "POST" => (
            "rbac_roles_create",
            Box::pin(crud::create::<views::rbac_roles_write::Roles>(
                ctx, req, &query,
            ))
            .await,
        ),
        Route::RolesRetrieve(pk) if req.method == "DELETE" => (
            "rbac_roles_destroy",
            Box::pin(crud::destroy::<views::rbac_roles_write::Roles>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::RolesRetrieve(pk) if req.method != "GET" => (
            "rbac_roles_update",
            Box::pin(crud::update::<views::rbac_roles_write::Roles>(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::RolesList => (
            "rbac_roles",
            views::rbac_roles::list(ctx, req, &query).await,
        ),
        Route::RolesRetrieve(pk) => (
            "rbac_roles",
            views::rbac_roles::retrieve(ctx, req, &query, pk).await,
        ),
        Route::PermissionsList => (
            "rbac_permissions",
            views::rbac_permissions::list(ctx, req, &query).await,
        ),
        Route::PermissionsRetrieve(pk) => (
            "rbac_permissions",
            views::rbac_permissions::retrieve(ctx, req, &query, pk).await,
        ),
        Route::InitialPermissionsList => (
            "rbac_initial_permissions",
            views::rbac_initial_permissions::list(ctx, req, &query).await,
        ),
        Route::InitialPermissionsRetrieve(pk) => (
            "rbac_initial_permissions",
            views::rbac_initial_permissions::retrieve(ctx, req, &query, pk).await,
        ),
        Route::BrandsList => (
            "core_brands",
            views::core_brands::list(ctx, req, &query).await,
        ),
        Route::BrandsRetrieve(pk) => (
            "core_brands",
            views::core_brands::retrieve(ctx, req, &query, pk).await,
        ),
        Route::TransportsList => (
            "events_transports",
            views::events_notification_transports::list(ctx, req, &query).await,
        ),
        Route::TransportsRetrieve(pk) => (
            "events_transports",
            views::events_notification_transports::retrieve(ctx, req, &query, pk).await,
        ),
        Route::WebhookMappingsList => (
            "propertymappings_notification",
            views::events_notification_mappings::list(ctx, req, &query).await,
        ),
        Route::WebhookMappingsRetrieve(pk) => (
            "propertymappings_notification",
            views::events_notification_mappings::retrieve(ctx, req, &query, pk).await,
        ),
        Route::CertificateKeyPairsList if req.method == "POST" => (
            "crypto_certificatekeypairs_create",
            Box::pin(crud::create::<
                views::crypto_certificatekeypairs::CertificateWrites,
            >(ctx, req, &query))
            .await,
        ),
        Route::CertificateKeyPairsList => (
            "crypto_certificatekeypairs",
            views::crypto_certificatekeypairs::list(ctx, req, &query).await,
        ),
        Route::CertificateKeyPairsRetrieve(pk) if req.method == "PATCH" => (
            "crypto_certificatekeypairs_update",
            Box::pin(views::crypto_certificatekeypairs::partial_update(
                ctx, req, &query, pk,
            ))
            .await,
        ),
        Route::CertificateKeyPairsRetrieve(pk) if req.method == "DELETE" => (
            "crypto_certificatekeypairs_destroy",
            Box::pin(crud::destroy::<
                views::crypto_certificatekeypairs::CertificateWrites,
            >(ctx, req, &query, pk))
            .await,
        ),
        Route::CertificateKeyPairsRetrieve(pk) => (
            "crypto_certificatekeypairs",
            views::crypto_certificatekeypairs::retrieve(ctx, req, &query, pk).await,
        ),
        Route::UsersList => (
            "core_users",
            views::core_users::list(ctx, req, &query).await,
        ),
        Route::UsersRetrieve(pk) => (
            "core_users",
            views::core_users::retrieve(ctx, req, &query, pk).await,
        ),
        Route::GroupsList => (
            "core_groups",
            views::core_groups::list(ctx, req, &query).await,
        ),
        Route::GroupsRetrieve(pk) => (
            "core_groups",
            views::core_groups::retrieve(ctx, req, &query, pk).await,
        ),
        Route::TokensList => (
            "core_tokens",
            views::core_tokens::list(ctx, req, &query).await,
        ),
        Route::TokensRetrieve(pk) => (
            "core_tokens",
            views::core_tokens::retrieve(ctx, req, &query, pk).await,
        ),
        Route::EventsList => (
            "events_events",
            views::events_events::list(ctx, req, &query).await,
        ),
        Route::EventsRetrieve(pk) => (
            "events_events",
            views::events_events::retrieve(ctx, req, &query, pk).await,
        ),
        Route::NotificationsList => (
            "events_notifications",
            views::events_notifications::list(ctx, req, &query).await,
        ),
        Route::NotificationsRetrieve(pk) => (
            "events_notifications",
            views::events_notifications::retrieve(ctx, req, &query, pk).await,
        ),
        Route::RulesList => (
            "events_rules",
            views::events_notification_rules::list(ctx, req, &query).await,
        ),
        Route::RulesRetrieve(pk) => (
            "events_rules",
            views::events_notification_rules::retrieve(ctx, req, &query, pk).await,
        ),
        Route::AssignedByRolesList => (
            "rbac_permissions_assigned_by_roles",
            views::rbac_assigned_by_roles::list(ctx, req, &query).await,
        ),
        Route::EntitlementsList => (
            "core_application_entitlements",
            views::core_application_entitlements::list(ctx, req, &query).await,
        ),
        Route::EntitlementsRetrieve(pk) => (
            "core_application_entitlements",
            views::core_application_entitlements::retrieve(ctx, req, &query, pk).await,
        ),
    };
    // `user_me` sets `request.session.modified = True`.
    if is_me
        && matches!(&result, Ok(answer) if answer.status == 200)
        && let Err(decline) = session_state.mark_modified()
    {
        return Outcome::Decline(decline);
    }
    match result {
        Ok(mut answer) => match session::finish(ctx, req, session_state, answer.status).await {
            Ok(cookies) => {
                answer
                    .headers
                    .extend(cookies.into_iter().map(|c| ("set-cookie", c)));
                Outcome::Serve {
                    route: name,
                    answer,
                }
            }
            Err(decline) => Outcome::Decline(decline),
        },
        Err(decline) => Outcome::Decline(decline),
    }
}

#[cfg(test)]
mod tests {
    /// The server runs `serve` in an axum handler, so its future must be `Send`
    /// for every lifetime. Generic sqlx executors (`Acquire<'c>`) inside it break
    /// that with an opaque `Handler` error in the server; this names the cause.
    #[expect(dead_code, reason = "a compile-time check")]
    fn serve_is_send(
        ctx: &'static Context<'static>,
        req: &'static ApiRequest<'static>,
    ) -> impl Send {
        serve(ctx, req)
    }

    use super::*;

    #[test]
    fn token_write_routes_match_promoted_methods() {
        let list = "/api/v3/core/tokens/";
        let detail = "/api/v3/core/tokens/test-token/";
        assert!(handles("POST", list));
        assert!(handles("PATCH", detail));
        assert!(handles("DELETE", detail));
        assert!(!handles("PUT", detail));
        assert!(!handles("GET", "/api/v3/core/tokens/test-token/view_key/"));
        assert!(!handles("POST", "/api/v3/core/tokens/test-token/set_key/"));
    }

    #[test]
    fn oauth2_token_admits_only_post() {
        let path = "/application/o/token/";
        assert!(handles("POST", path));
        assert!(!handles("GET", path));
        assert!(handles("OPTIONS", path));
    }

    #[test]
    fn routes_match_drf_router() {
        assert!(matches!(
            route("/api/v3/rbac/roles/"),
            Some(Route::RolesList)
        ));
        assert!(matches!(
            route("/api/v3/rbac/roles/abc/"),
            Some(Route::RolesRetrieve("abc"))
        ));
        assert!(route("/api/v3/rbac/roles/abc").is_none());
        assert!(route("/api/v3/rbac/roles/a.b/").is_none());
        assert!(route("/api/v3/rbac/roles/abc/used_by/").is_none());
        assert!(route("/api/v3/rbac/roles").is_none());
        assert!(matches!(
            route("/api/v3/core/brands/current/"),
            Some(Route::BrandsCurrent)
        ));
        assert!(handles("GET", "/api/v3/core/brands/current/"));
        assert!(!handles("POST", "/api/v3/core/brands/current/"));
        assert!(route("/api/v3/rbac/permissions/roles/").is_none());
        assert!(matches!(
            route("/api/v3/rbac/permissions/assigned_by_roles/"),
            Some(Route::AssignedByRolesList)
        ));
        assert!(route("/api/v3/rbac/permissions/assigned_by_roles/x/").is_none());
        assert!(matches!(
            route("/api/v3/core/brands/currentx/"),
            Some(Route::BrandsRetrieve("currentx"))
        ));
        assert!(handles("GET", "/api/v3/rbac/roles/"));
        assert!(handles("POST", "/api/v3/rbac/roles/"));
        assert!(handles("PATCH", "/api/v3/rbac/roles/abc/"));
        assert!(handles("DELETE", "/api/v3/rbac/roles/abc/"));
        assert!(!handles("POST", "/api/v3/rbac/roles/abc/"));
        assert!(!handles("PUT", "/api/v3/rbac/roles/"));
        assert!(handles("POST", "/api/v3/core/brands/"));
        assert!(!handles("HEAD", "/api/v3/rbac/roles/"));
        assert!(handles(
            "POST",
            "/api/v3/events/notifications/mark_all_seen/"
        ));
        assert!(!handles(
            "GET",
            "/api/v3/events/notifications/mark_all_seen/"
        ));
        assert!(!handles("POST", "/api/v3/events/notifications/"));
        assert!(handles("PATCH", "/api/v3/events/notifications/abc/"));
    }
}
