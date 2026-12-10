//! The default invalidation flow for a logged-in session (P3 / M9).
//!
//! `FlowExecutorView.dispatch` without a stored plan: `request.session[GET]`
//! and an empty history, then `FlowPlanner.plan` for the authenticated user
//! (no flow policy, a cold `goauthentik.io/flows/planner/<flow>#<user>`
//! cache entry, set to the one-binding plan). `UserLogoutStageView.dispatch`
//! sends `flow_pre_user_logout` (whose receivers act only on front-channel
//! `OAuth2` and SAML sessions, declined here) and `logout()`:
//! `user_logged_out` (the LOGOUT event) and the session's flush.
//! `stage_ok()` then finds no binding left and `_flow_done()` reads the
//! flushed session's `GET`, so the redirect is always `root-redirect` (`/`).
//! `cancel()` leaves the session empty, and `SessionMiddleware` deletes
//! the cookie.
//!
//! DRF authenticates the session's user before the view, so the anonymous
//! throttle does not apply.

use ak_auth::session::{Flush, RequestUser};
use ak_events::event::{HttpRequest, SessionUsers, UserRef};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{SubsecRound as _, TimeDelta};
use http::header;
use serde_json::json;
use uuid::Uuid;

use super::{flow_executor, flow_plan};
use crate::{
    Answer, Decline, cache,
    drf::{self, ApiRequest, Context},
    py::QueryDict,
    session, write,
};

/// The executor path this view answers.
pub(crate) const PATH: &str = "/api/v3/flows/executor/default-invalidation-flow/";

const LOGOUT_STAGE: &str = "authentik_stages_user_logout.UserLogoutStage";

async fn flow(conn: &mut sqlx::PgConnection) -> Result<Uuid, Decline> {
    sqlx::query_scalar(
        "SELECT f.flow_uuid FROM authentik_flows_flow f \
         WHERE f.slug = 'default-invalidation-flow' AND f.designation = 'invalidation' \
         AND f.authentication IN ('none', 'require_authenticated') \
         AND NOT EXISTS (SELECT 1 FROM authentik_policies_policybinding p \
                        WHERE p.target_id = f.policybindingmodel_ptr_id AND p.enabled)",
    )
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("invalidation flow designation or policy"))
}

/// The session the middlewares resolve to an active, not impersonating user.
async fn session_user(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    client_ip: &str,
) -> Result<(String, i32), Decline> {
    let settings = ctx.sessions.ok_or(Decline("sessions not configured"))?;
    let cookie = drf::cookie_value(req.headers, ak_auth::session::SESSION_COOKIE_NAME)?
        .ok_or(Decline("logout without a session cookie"))?;
    let resolved = ak_auth::session::resolve(
        ctx.pool,
        Some(&cookie),
        client_ip,
        ctx.secret_key,
        &settings.geoip,
        settings.cookie_age,
        ctx.now,
    )
    .await
    .map_err(|_| Decline("session middleware raised"))?;
    match (resolved.user, resolved.session_key) {
        (RequestUser::User(id), Some(key)) => Ok((key, id)),
        _ => Err(Decline("logout session user")),
    }
}

/// `GET` of the default invalidation flow for a logged-in session.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced, before anything is written.
#[expect(
    clippy::too_many_lines,
    reason = "one Django request, kept in its order"
)]
pub(crate) async fn get(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
) -> Result<Answer, Decline> {
    if ctx.web_path != "/"
        || req.method != "GET"
        || !req.body.is_empty()
        || req.headers.contains_key(header::AUTHORIZATION)
        || req.headers.contains_key("x-authentik-outpost-token")
        || !query.contains_only(&["query"])
    {
        return Err(Decline("invalidation request inputs"));
    }
    // A flow token (`QS_KEY_TOKEN`) would restore a plan.
    let wrapped = QueryDict::parse(query.get("query").unwrap_or_default())
        .map_err(|_| Decline("executor wrapped query"))?;
    if !wrapped.contains_only(&["next"]) {
        return Err(Decline("executor wrapped query keys"));
    }
    let tenant = drf::tenant(ctx, req).await?;
    let brand = write::brand(ctx, req).await?;
    let (ip, agent) = write::client(req)?;
    let (key, user_id) = session_user(ctx, req, &ip).await?;
    let settings = ctx.sessions.ok_or(Decline("executor session settings"))?;
    let config = ctx.root_config.ok_or(Decline("executor cache settings"))?;
    if config.cache_timeout_flows <= 0 {
        return Err(Decline("executor cache settings"));
    }
    let cache_expires = ctx
        .now
        .checked_add_signed(
            TimeDelta::try_seconds(config.cache_timeout_flows)
                .ok_or(Decline("executor cache expiry"))?,
        )
        .ok_or(Decline("executor cache expiry"))?
        .trunc_subsecs(0);

    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    // A busy configuration or a concurrent native planner stays with Django.
    sqlx::query(
        "LOCK TABLE authentik_flows_flow, authentik_flows_flowstagebinding, \
         authentik_policies_policybinding IN SHARE MODE NOWAIT",
    )
    .execute(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let session_data: Vec<u8> = sqlx::query_scalar(
        "SELECT s.session_data FROM authentik_core_session s \
         JOIN authentik_core_authenticatedsession a ON a.session_id = s.session_key \
         WHERE s.session_key = $1 AND s.expires > $2 AND a.user_id = $3 \
         FOR UPDATE OF s NOWAIT",
    )
    .bind(&key)
    .bind(ctx.now)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("logout session changed"))?;
    let session_users = {
        let pickled = ak_pickle::loads(&session_data).map_err(|_| Decline("session pickle"))?;
        // A stored plan would be continued or cancelled first.
        if pickled.get("authentik/flows/plan").is_some() {
            return Err(Decline("logout session with a flow plan"));
        }
        SessionUsers::from_session(&pickled).map_err(|_| Decline("logout session users"))?
    };
    let flow_uuid = flow(&mut tx).await?;
    let cache_key = format!("goauthentik.io/flows/planner/{flow_uuid}#{user_id}");
    let cached = cache::get_live_encoded(&mut tx, ctx.now, &cache_key).await?;
    let plan = flow_plan::build_expecting(&mut tx, flow_uuid, &[(None, LOGOUT_STAGE)]).await?;
    if let Some(cached) = &cached
        && !plan.is_cached_as(cached)
    {
        return Err(Decline("invalidation planner cache content"));
    }

    let http = HttpRequest {
        path: req.path,
        method: req.method,
        query_string: req.query,
        user_agent: &agent,
        request_id: Some(&req.request_id),
        brand,
        user: Some(UserRef::Id(user_id)),
        session: Some(session_users),
        client_ip: &ip,
    };
    let flush = Flush {
        session_key: key,
        user: Some((user_id, true)),
        session_data,
        event_extra: None,
    };
    if ak_events::logout::flow_logout(
        &mut tx,
        tenant.uuid,
        &flush,
        &http,
        &settings.geoip,
        ctx.now,
    )
    .await
    .is_err()
    {
        let _ = tx.rollback().await;
        return Err(Decline("logout not reproduced"));
    }
    // `to_stage_response(redirect_with_qs("authentik_core:root-redirect"), final_redirect=True)`.
    let mut answer = drf::json(
        200,
        &json!({"to": "/", "final_redirect": true, "component": "xak-flow-redirect"}),
        "GET, POST, HEAD, OPTIONS",
    );
    for (name, value) in &mut answer.headers {
        if *name == "x-frame-options" {
            "SAMEORIGIN".clone_into(value);
        }
    }
    let secure = ak_auth::cookie::session_is_secure(
        session::request_is_secure(req),
        req.headers.get(header::HOST).and_then(|h| h.to_str().ok()),
        settings.debug,
        &agent,
    );
    let Ok(effect) = ak_auth::cookie::session_process_response(
        &ak_auth::cookie::SessionResponse {
            had_cookie: true,
            accessed: true,
            modified: true,
            empty: true,
            session_key: None,
            user_uid: None,
            expiry_age: None,
            status: 200,
            secure,
            web_path: ctx.web_path,
            cookie_domain: settings.cookie_domain.as_deref(),
        },
        ctx.secret_key,
        session::now_seconds(ctx),
    ) else {
        let _ = tx.rollback().await;
        return Err(Decline("logout session cookie"));
    };
    answer.headers.extend(
        effect
            .cookies
            .into_iter()
            .map(|value| ("set-cookie", value)),
    );
    let encoded_plan = STANDARD.encode(ak_pickle::write::dumps(&plan.pickle(0, Vec::new())));
    if cached.is_none()
        && flow_executor::publish_cache(&mut tx, &cache_key, encoded_plan, cache_expires, ctx.now)
            .await
            .is_err()
    {
        return flow_executor::abandon(tx, Decline("logout planner cache busy")).await;
    }
    flow_executor::commit(tx, answer).await
}
