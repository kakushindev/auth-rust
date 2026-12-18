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
mod endpoint;
#[cfg(test)]
mod endpoint_samples;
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

/// Whether `serve` might answer `method path`; cheap, for the server to skip
/// everything else.
pub fn handles(method: &str, path: &str) -> bool {
    if is_initial_flow_executor_path(path) {
        return matches!(method, "GET" | "POST");
    }
    if path == views::flow_logout::PATH || path == views::oauth2_authorize::PATH {
        return method == "GET";
    }
    if views::flow_consent::slug(path).is_some() {
        return matches!(method, "GET" | "POST");
    }
    endpoint::find(method, path).is_some()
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
    } else if matches!(req.method, "GET" | "POST")
        && drf::has_session_cookie(req.headers)
        && let Some(slug) = views::flow_consent::slug(req.path)
    {
        let answer = if req.method == "GET" {
            Box::pin(views::flow_consent::get(ctx, req, slug)).await
        } else {
            Box::pin(views::flow_consent::post(ctx, req, slug)).await
        };
        match answer {
            Ok(answer) => Outcome::Serve {
                route: "flow_consent",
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
    Unavailable(&'static str),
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
        "POST" if views::flow_mfa::is_submission(req.body) => {
            Box::pin(views::flow_mfa::post(ctx, req, &query, throttle)).await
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
    let Some((endpoint, param)) = endpoint::find(req.method, req.path) else {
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
    if endpoint.tenant_first
        && let Err(decline) = drf::tenant(ctx, req).await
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
    let (name, result) = (
        endpoint.name,
        (endpoint.serve)(ctx, req, &query, param).await,
    );
    // `user_me` sets `request.session.modified = True`.
    if endpoint.modifies_session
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
        let route = |path| endpoint::find("GET", path).map(|(e, param)| (e.name, param));
        assert_eq!(route("/api/v3/rbac/roles/"), Some(("rbac_roles", "")));
        assert_eq!(
            route("/api/v3/rbac/roles/abc/"),
            Some(("rbac_roles", "abc"))
        );
        assert!(route("/api/v3/rbac/roles/abc").is_none());
        assert!(route("/api/v3/rbac/roles/a.b/").is_none());
        assert!(route("/api/v3/rbac/roles/abc/used_by/").is_none());
        assert!(route("/api/v3/rbac/roles").is_none());
        assert_eq!(
            route("/api/v3/core/brands/current/"),
            Some(("core_brands_current", ""))
        );
        assert!(handles("GET", "/api/v3/core/brands/current/"));
        assert!(!handles("POST", "/api/v3/core/brands/current/"));
        assert!(route("/api/v3/rbac/permissions/roles/").is_none());
        assert_eq!(
            route("/api/v3/rbac/permissions/assigned_by_roles/"),
            Some(("rbac_permissions_assigned_by_roles", ""))
        );
        assert!(route("/api/v3/rbac/permissions/assigned_by_roles/x/").is_none());
        assert_eq!(
            route("/api/v3/core/brands/currentx/"),
            Some(("core_brands", "currentx"))
        );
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
