//! The default authentication flow after a correct password (P3 / M9):
//! the authenticator validation stage for a user without devices.
//!
//! `AuthenticatorValidateStageView.get`: `get_device_challenges()` finds no
//! device of the stage's classes, stores the empty list as
//! `PLAN_CONTEXT_DEVICE_CHALLENGES`, and `not_configured_action = skip`
//! calls `stage_ok()`: the plan (with that context) joins the history, the
//! binding is popped, and the executor redirects to itself.

use ak_pickle::write::Obj;
use sqlx::{Postgres, Transaction};

use super::{
    flow_executor,
    flow_password::{
        self, PlanFacts, SessionRequest, authenticated_context, initial_score, reevaluate,
        save_session,
    },
    flow_pending_user, flow_plan,
};
use crate::{
    Answer, Decline, ExecutorAdmission,
    drf::{self, ApiRequest, Context},
};

/// `PLAN_CONTEXT_DEVICE_CHALLENGES`.
pub(super) const DEVICE_CHALLENGES: &str =
    "goauthentik.io/stages/authenticator_validate/device_challenges";

/// Every `Device` model `devices_for_user` reads.
const DEVICE_TABLES: &str = "SELECT EXISTS (SELECT 1 FROM authentik_stages_authenticator_duo_duodevice WHERE user_id = $1) \
     OR EXISTS (SELECT 1 FROM authentik_stages_authenticator_email_emaildevice WHERE user_id = $1) \
     OR EXISTS (SELECT 1 FROM authentik_stages_authenticator_endpoint_gdtc_endpointdevice WHERE user_id = $1) \
     OR EXISTS (SELECT 1 FROM authentik_stages_authenticator_sms_smsdevice WHERE user_id = $1) \
     OR EXISTS (SELECT 1 FROM authentik_stages_authenticator_static_staticdevice WHERE user_id = $1) \
     OR EXISTS (SELECT 1 FROM authentik_stages_authenticator_totp_totpdevice WHERE user_id = $1) \
     OR EXISTS (SELECT 1 FROM authentik_stages_authenticator_webauthn_webauthndevice WHERE user_id = $1)";

/// The executor's raw redirect to itself after `stage_ok()`.
pub(super) fn redirect_to_self(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    key: &str,
    agent: &str,
) -> Result<Answer, Decline> {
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
    flow_executor::add_session_cookie(ctx, req, &mut answer, key, agent, true)?;
    Ok(answer)
}

/// The authenticator validation GET for a user without devices.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
#[expect(
    clippy::too_many_arguments,
    reason = "the executor's shared request state"
)]
pub(super) async fn mfa_get<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    mut tx: Transaction<'_, Postgres>,
    request: SessionRequest,
    data: Vec<u8>,
    user_id: i32,
    username: String,
    throttle: F,
) -> Result<Answer, Decline> {
    // Django answers a raw 302 only when its reconstructed URL is the request's.
    let query = crate::py::QueryDict::parse(req.query).map_err(|_| Decline("executor query"))?;
    let params = query.get("query").ok_or(Decline("executor query"))?;
    if req.query != format!("query={}", flow_executor::quote_plus(params)) {
        return Err(Decline("executor query encoding"));
    }
    let score = initial_score(&data)?;
    let flow = flow_executor::flow(&mut tx).await?;
    let plan = flow_plan::build(&mut tx, flow.flow_uuid).await?;
    let user = flow_pending_user::lookup(&mut tx, &username, user_id).await?;
    let (authenticated, _) = flow_pending_user::lookup_with(
        &mut tx,
        &username,
        user_id,
        Some(flow_password::INBUILT_BACKEND),
    )
    .await?;
    let identified = vec![(Obj::str("pending_user"), user)];
    let context = authenticated_context(authenticated, score);
    let history = vec![
        plan.pickle(0, identified.clone()),
        plan.pickle(1, context.clone()),
    ];
    let expected = flow_executor::encode_session(
        &request.wrapped,
        history.clone(),
        plan.pickle(2, context.clone()),
    );
    if data != expected {
        return Err(Decline("authenticator validation session state"));
    }
    let entry = *plan.entries.get(2).ok_or(Decline("validation binding"))?;
    // `skip` without devices; a threshold would read the MFA cookie.
    let stage: Option<(String, String)> = sqlx::query_as(
        "SELECT not_configured_action, last_auth_threshold \
         FROM authentik_stages_authenticator_validate_authenticatorvalida499c \
         WHERE stage_ptr_id = $1",
    )
    .bind(entry.stage)
    .fetch_optional(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let (action, threshold) = stage.ok_or(Decline("validation stage"))?;
    if action != "skip" || ak_auth::python::timedelta_seconds(&threshold) != Some(0.0_f64) {
        return Err(Decline("validation stage options"));
    }
    let has_devices: bool = sqlx::query_scalar(DEVICE_TABLES)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    if has_devices {
        return Err(Decline("validation devices"));
    }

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
    let written = async {
        let current = flow_password::session_data(&mut tx, ctx, &request, true).await?;
        if current != expected {
            return Err(Decline("validation session changed"));
        }
        let facts = PlanFacts {
            pending_user_has_backend: true,
            passkey_login: false,
        };
        if entry.reevaluate
            && !reevaluate(&mut tx, ctx, &entry, &request.key, user_id, facts).await?
        {
            return Err(Decline("validation binding removed"));
        }
        let mut skipped = context.clone();
        skipped.push((Obj::str(DEVICE_CHALLENGES), Obj::List(Vec::new())));
        let mut history = history.clone();
        history.push(plan.pickle(2, skipped.clone()));
        let data =
            flow_executor::encode_session(&request.wrapped, history, plan.pickle(3, skipped));
        save_session(&mut tx, ctx, &request.key, data).await
    }
    .await;
    if written.is_err() {
        let _ = tx.rollback().await;
        return Ok(flow_executor::unavailable());
    }
    let Ok(answer) = redirect_to_self(ctx, req, &request.key, &request.agent) else {
        let _ = tx.rollback().await;
        return Ok(flow_executor::unavailable());
    };
    if tx.commit().await.is_err() {
        return Ok(flow_executor::unavailable());
    }
    Ok(answer)
}
