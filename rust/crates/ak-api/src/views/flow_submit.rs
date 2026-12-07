//! The ordinary identification POST for a Rust-written default flow session.

use ak_auth::session::{SESSION_COOKIE_NAME, session_key};
use ak_pickle::write::Obj;
use http::header;
use serde::Deserialize;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{flow_executor, flow_pending_user, flow_plan};
use crate::{
    Answer, Decline, ExecutorAdmission,
    drf::{self, ApiRequest, Context},
    py::QueryDict,
    write,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission<'a> {
    component: &'a str,
    uid_field: &'a str,
}

fn submission<'a>(req: &ApiRequest<'a>) -> Result<Submission<'a>, Decline> {
    if req.headers.contains_key(header::AUTHORIZATION)
        || req.headers.contains_key("x-authentik-outpost-token")
        || req
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
    {
        return Err(Decline("identification submission request"));
    }
    if req.body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Decline("identification payload must be an object"));
    }
    let input: Submission<'_> = serde_json::from_slice(req.body)
        .map_err(|_| Decline("identification submission payload"))?;
    if input.component != "ak-stage-identification"
        || input.uid_field.is_empty()
        || input.uid_field.len() > 254
        || !input
            .uid_field
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'@' | b'.' | b'+' | b'-'))
    {
        return Err(Decline("identification submission fields"));
    }
    Ok(input)
}

async fn ordinary_stage(conn: &mut PgConnection, id: Uuid) -> Result<(), Decline> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT i.stage_ptr_id FROM authentik_stages_identification_identificationstage i
         WHERE i.stage_ptr_id = $1 AND i.user_fields::text[] = ARRAY['email','username']
         AND i.case_insensitive_matching AND i.show_matched_user AND NOT i.enable_remember_me
         AND i.password_stage_id IS NULL AND i.captcha_stage_id IS NULL AND i.webauthn_stage_id IS NULL
         AND i.enrollment_flow_id IS NULL AND i.recovery_flow_id IS NULL AND i.passwordless_flow_id IS NULL
         AND NOT EXISTS (
           SELECT FROM authentik_stages_identification_identificationstage_sources AS rel
           WHERE rel.identificationstage_id = i.stage_ptr_id
         ) FOR SHARE OF i NOWAIT",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("identification stage options"))?;
    Ok(())
}

pub(crate) async fn post<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    throttle: F,
) -> Result<Answer, Decline> {
    if ctx.web_path != "/" {
        return Err(Decline("identification path prefix"));
    }
    let input = submission(req)?;
    // Django returns the raw 302 only when its reconstructed URL matches
    // the request. Unusual escaping can instead produce a redirect challenge.
    let params = query.get("query").ok_or(Decline("identification query"))?;
    if req.query != format!("query={}", flow_executor::quote_plus(params)) {
        return Err(Decline("identification request query encoding"));
    }
    let wrapped = QueryDict::parse(params).map_err(|_| Decline("executor wrapped query"))?;
    if !wrapped.contains_only(&["next"]) {
        return Err(Decline("identification query parameters"));
    }
    drf::tenant(ctx, req).await?;
    let cookie = drf::cookie_value(req.headers, SESSION_COOKIE_NAME)?;
    let key = session_key(cookie.as_deref(), ctx.secret_key, ctx.now)
        .map_err(|_| Decline("identification session cookie"))?
        .ok_or(Decline("identification session cookie"))?;
    let (ip, agent) = write::client(req)?;
    let expires = flow_executor::session_expires(ctx)?;
    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    sqlx::query("SET LOCAL statement_timeout = '50ms'")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    sqlx::query(
        "LOCK TABLE authentik_flows_flow, authentik_flows_flowstagebinding,
                    authentik_policies_policybinding IN SHARE MODE NOWAIT",
    )
    .execute(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let data: Vec<u8> = sqlx::query_scalar(
        "SELECT s.session_data FROM authentik_core_session s WHERE s.session_key = $1
         AND s.expires > $2 AND s.expiring AND s.last_ip = $3::inet AND s.last_user_agent = $4
         AND NOT EXISTS (SELECT FROM authentik_core_authenticatedsession a WHERE a.session_id = $1)",
    )
    .bind(&key)
    .bind(ctx.now)
    .bind(&ip)
    .bind(&agent)
    .fetch_optional(&mut *tx)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("identification live anonymous session"))?;
    let flow = flow_executor::flow(&mut tx).await?;
    let plan = flow_plan::build(&mut tx, flow.flow_uuid).await?;
    let initial = flow_executor::encode_session(&wrapped, Vec::new(), plan.pickle(0, Vec::new()));
    if data != initial {
        return Err(Decline("identification session plan"));
    }
    ordinary_stage(&mut tx, plan.initial_stage).await?;
    // Eligibility reads let unsupported requests reach Django without a second
    // charge. No session/account row is locked or changed before admission.
    let user_id = flow_pending_user::eligible(&mut tx, input.uid_field).await?;
    match throttle.await {
        ExecutorAdmission::Allowed => {}
        ExecutorAdmission::Throttled => {
            tx.rollback().await.map_err(flow_plan::db)?;
            return Err(Decline("executor throttle admission"));
        }
        ExecutorAdmission::Unavailable => {
            let _ = tx.rollback().await;
            return Ok(flow_executor::unavailable());
        }
    }
    let advanced = async {
        let current: Vec<u8> = sqlx::query_scalar(
            "SELECT session_data FROM authentik_core_session WHERE session_key = $1
             AND expires > $2 AND expiring AND last_ip = $3::inet AND last_user_agent = $4
             FOR UPDATE NOWAIT",
        )
        .bind(&key)
        .bind(ctx.now)
        .bind(&ip)
        .bind(&agent)
        .fetch_one(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
        if current != initial {
            return Err(Decline("identification session changed"));
        }
        let pending = flow_pending_user::lookup(&mut tx, input.uid_field, user_id).await?;
        let context = vec![(Obj::str("pending_user"), pending)];
        let history = plan.pickle(0, context.clone());
        let remaining = plan.pickle(1, context);
        let data = flow_executor::encode_session(&wrapped, vec![history], remaining);
        let saved = sqlx::query(
            "UPDATE authentik_core_session SET expires = $1, session_data = $2, last_used = $3
             WHERE session_key = $4 AND NOT EXISTS (
               SELECT FROM authentik_core_authenticatedsession WHERE session_id = $4
             )",
        )
        .bind(expires)
        .bind(data)
        .bind(ctx.now)
        .bind(&key)
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
        if saved.rows_affected() != 1 {
            return Err(Decline("identification session changed"));
        }
        Ok(())
    }
    .await;
    if advanced.is_err() {
        // A later state change cannot replay a request already counted by Django.
        let _ = tx.rollback().await;
        return Ok(flow_executor::unavailable());
    }
    let mut answer = drf::raw_json(302, String::new(), "GET, POST, HEAD, OPTIONS");
    for (name, value) in &mut answer.headers {
        match *name {
            "content-type" => "text/html; charset=utf-8".clone_into(value),
            "x-frame-options" => "SAMEORIGIN".clone_into(value),
            _ => {}
        }
    }
    answer
        .headers
        .push(("location", format!("{}?{}", req.path, req.query)));
    if flow_executor::add_session_cookie(ctx, req, &mut answer, &key, &agent, true).is_err() {
        let _ = tx.rollback().await;
        return Ok(flow_executor::unavailable());
    }
    if tx.commit().await.is_err() {
        return Ok(flow_executor::unavailable());
    }
    Ok(answer)
}
