//! The password GET of the default authentication flow (P3 / M9), for a
//! session whose stored state is exactly the Rust identification POST's.
//!
//! `FlowExecutorView.dispatch` with an existing plan: `plan.next()` runs the
//! password binding's `ReevaluateMarker` (a `PolicyEngine` with
//! `use_cache = False`, whose `PolicyProcess` still stores each result in
//! the cache), then `PasswordStageView.get_challenge` records the pending
//! user's reputation total as the initial score, and the session is saved.
//!
//! Reproduced: the blueprint's managed expression policies (recognized by
//! the SHA-256 of their text) on the stage bindings, no recovery flow, the
//! tenant's avatar modes as `avatar::resolve` reproduces them. Anything
//! else declines to Django, which can continue a Rust-written session.

use ak_auth::session::{SESSION_COOKIE_NAME, session_key};
use ak_pickle::{Value as Pickle, write::Obj};
use http::header;
use serde_json::json;
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use super::{flow_executor, flow_pending_user, flow_plan};
use crate::{
    Answer, Decline, ExecutorAdmission, avatar,
    drf::{self, ApiRequest, Context},
    policy::{self, Mode, cache_result::Binding},
    py::QueryDict,
    write,
};

/// `PLAN_CONTEXT_INITIAL_SCORE`.
pub(super) const INITIAL_SCORE: &str = "goauthentik.io/stages/password/initial_score";

/// The default flow's "password stage" policy: `not hasattr(pending_user,
/// "backend")`, true for a user identification set.
const PASSWORD_OPTIONAL: &str = "e9c2c4796fe4a32b61bebf25cd860304095717b2f2e19dbf38157fef2965661b";
/// The default flow's "authenticator validate" policy: `not (auth_method ==
/// "auth_webauthn_pwl")`, true without a passkey login.
const VALIDATE_OPTIONAL: &str = "e7dc3a4ebe3448499341f68bdcf1090894e87ee3f845543eed93f689cfa19b3e";

/// What the managed expressions read from the plan context.
#[derive(Clone, Copy)]
pub(super) struct PlanFacts {
    pub(super) pending_user_has_backend: bool,
    pub(super) passkey_login: bool,
}

/// The pending user's `(id, username)` in a Rust-shaped session pickle.
pub(super) fn pending_user(data: &[u8]) -> Result<(i32, String), Decline> {
    let invalid = Decline("flow session pending user");
    let session = ak_pickle::loads(data).map_err(|_| invalid)?;
    let plan = session.get("authentik/flows/plan").ok_or(invalid)?;
    let Pickle::Object(plan) = plan else {
        return Err(invalid);
    };
    let state = plan.borrow().state.clone().ok_or(invalid)?;
    let [_, slots] = state
        .items()
        .ok_or(invalid)?
        .try_into()
        .map_err(|_| invalid)?;
    let user = slots
        .get("context")
        .and_then(|context| context.get("pending_user"))
        .ok_or(invalid)?;
    let Pickle::Object(user) = user else {
        return Err(invalid);
    };
    let fields = user.borrow().state.clone().ok_or(invalid)?;
    let Some(Pickle::Int(id)) = fields.get("id") else {
        return Err(invalid);
    };
    let username = fields
        .get("username")
        .and_then(|name| name.as_str().map(str::to_owned))
        .ok_or(invalid)?;
    Ok((i32::try_from(id).map_err(|_| invalid)?, username))
}

/// `ReevaluateMarker.process` for `entry`: the binding's policies through a
/// `PolicyEngine` for the pending user, each result stored in the cache.
pub(super) async fn reevaluate(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    entry: &flow_plan::Entry,
    session: &str,
    user_id: i32,
    facts: PlanFacts,
) -> Result<bool, Decline> {
    let rows = sqlx::query(
        "SELECT b.policy_binding_uuid, b.policy_id, b.negate, b.timeout, b.failure_result, \
         b.\"order\", b.group_id IS NULL AND b.user_id IS NULL AS dynamic, \
         encode(sha256(convert_to(e.expression, 'UTF8')), 'hex') AS digest, \
         p.execution_logging FROM authentik_policies_policybinding b \
         LEFT JOIN authentik_policies_policy p ON p.policy_uuid = b.policy_id \
         LEFT JOIN authentik_policies_expression_expressionpolicy e ON e.policy_ptr_id = b.policy_id \
         WHERE b.target_id = $1 AND b.enabled ORDER BY b.\"order\"",
    )
    .bind(entry.pbm)
    .fetch_all(&mut *conn)
    .await
    .map_err(flow_plan::db)?;
    let mut results = Vec::with_capacity(rows.len());
    for row in &rows {
        let dynamic: bool = row.try_get("dynamic").map_err(flow_plan::db)?;
        let digest: Option<String> = row.try_get("digest").map_err(flow_plan::db)?;
        let logging: Option<bool> = row.try_get("execution_logging").map_err(flow_plan::db)?;
        if !dynamic || logging != Some(false) {
            return Err(Decline("flow stage binding policies"));
        }
        let raw = match digest.as_deref() {
            Some(PASSWORD_OPTIONAL) => !facts.pending_user_has_backend,
            Some(VALIDATE_OPTIONAL) => !facts.passkey_login,
            _ => return Err(Decline("flow stage policy expression")),
        };
        let binding = Binding {
            id: row.try_get("policy_binding_uuid").map_err(flow_plan::db)?,
            policy_id: row
                .try_get::<Option<Uuid>, _>("policy_id")
                .map_err(flow_plan::db)?
                .ok_or(Decline("flow stage policy"))?,
            target_id: entry.pbm,
            group_id: None,
            user_id: None,
            negate: row.try_get("negate").map_err(flow_plan::db)?,
            timeout: row.try_get("timeout").map_err(flow_plan::db)?,
            failure_result: row.try_get("failure_result").map_err(flow_plan::db)?,
            order: row.try_get("order").map_err(flow_plan::db)?,
        };
        let passing = raw ^ binding.negate;
        // `cache_key(binding, request)`: the session key and the user's pk.
        let key = format!(
            "goauthentik.io/policies/{}__{session}#{user_id}",
            binding.id.simple()
        );
        policy::store_expression_result(conn, ctx, &key, &binding, passing, raw).await?;
        results.push(passing);
    }
    Ok(match entry.policy_engine_mode {
        Mode::All => results.iter().all(|&passing| passing),
        Mode::Any => results.is_empty() || results.iter().any(|&passing| passing),
    })
}

/// Request inputs shared by the session-backed executor steps.
pub(super) struct SessionRequest {
    pub(super) wrapped: QueryDict,
    pub(super) key: String,
    pub(super) ip: String,
    pub(super) agent: String,
}

pub(super) fn session_request(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
) -> Result<SessionRequest, Decline> {
    if ctx.web_path != "/"
        || req.headers.contains_key(header::AUTHORIZATION)
        || req.headers.contains_key("x-authentik-outpost-token")
        || !query.contains_only(&["query"])
    {
        return Err(Decline("executor session request inputs"));
    }
    let wrapped = QueryDict::parse(query.get("query").unwrap_or_default())
        .map_err(|_| Decline("executor wrapped query"))?;
    if !wrapped.contains_only(&["next"]) {
        return Err(Decline("executor wrapped query keys"));
    }
    let cookie = drf::cookie_value(req.headers, SESSION_COOKIE_NAME)?;
    let key = session_key(cookie.as_deref(), ctx.secret_key, ctx.now)
        .map_err(|_| Decline("executor session cookie"))?
        .ok_or(Decline("executor session cookie"))?;
    let (ip, agent) = write::client(req)?;
    Ok(SessionRequest {
        wrapped,
        key,
        ip,
        agent,
    })
}

/// The live anonymous session's data, for the request's client.
pub(super) async fn session_data(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    request: &SessionRequest,
    lock: bool,
) -> Result<Vec<u8>, Decline> {
    let sql = if lock {
        "SELECT s.session_data FROM authentik_core_session s WHERE s.session_key = $1 \
         AND s.expires > $2 AND s.expiring AND s.last_ip = $3::inet AND s.last_user_agent = $4 \
         AND NOT EXISTS (SELECT FROM authentik_core_authenticatedsession a WHERE a.session_id = $1) \
         FOR UPDATE NOWAIT"
    } else {
        "SELECT s.session_data FROM authentik_core_session s WHERE s.session_key = $1 \
         AND s.expires > $2 AND s.expiring AND s.last_ip = $3::inet AND s.last_user_agent = $4 \
         AND NOT EXISTS (SELECT FROM authentik_core_authenticatedsession a WHERE a.session_id = $1)"
    };
    sqlx::query_scalar(sql)
        .bind(&request.key)
        .bind(ctx.now)
        .bind(&request.ip)
        .bind(&request.agent)
        .fetch_optional(conn)
        .await
        .map_err(flow_plan::db)?
        .ok_or(Decline("executor live anonymous session"))
}

/// Save the session as `SessionStore.save` does for a modified session.
pub(super) async fn save_session(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    key: &str,
    data: Vec<u8>,
) -> Result<(), Decline> {
    let expires = flow_executor::session_expires(ctx)?;
    let saved = sqlx::query(
        "UPDATE authentik_core_session SET expires = $1, session_data = $2, last_used = $3 \
         WHERE session_key = $4 AND NOT EXISTS ( \
           SELECT FROM authentik_core_authenticatedsession WHERE session_id = $4)",
    )
    .bind(expires)
    .bind(data)
    .bind(ctx.now)
    .bind(key)
    .execute(conn)
    .await
    .map_err(flow_plan::db)?;
    if saved.rows_affected() == 1 {
        Ok(())
    } else {
        Err(Decline("executor session changed"))
    }
}

/// The executor's JSON answer with Django's headers and the session cookie.
pub(super) fn challenge_answer(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    challenge: &serde_json::Value,
    key: &str,
    agent: &str,
) -> Result<Answer, Decline> {
    let mut answer = drf::json(200, challenge, "GET, POST, HEAD, OPTIONS");
    for (name, value) in &mut answer.headers {
        if *name == "x-frame-options" {
            "SAMEORIGIN".clone_into(value);
        }
    }
    flow_executor::add_session_cookie(ctx, req, &mut answer, key, agent, true)?;
    Ok(answer)
}

/// `GET` of the password challenge.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
#[expect(
    clippy::too_many_lines,
    reason = "one Django request, kept in its order"
)]
pub(crate) async fn get<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    throttle: F,
) -> Result<Answer, Decline> {
    if !req.body.is_empty() {
        return Err(Decline("executor GET body"));
    }
    let request = session_request(ctx, req, query)?;
    let tenant = drf::tenant(ctx, req).await?;
    let brand = write::brand(ctx, req).await?.map(|brand| brand.uuid);
    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    sqlx::query("SET LOCAL statement_timeout = '50ms'")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    sqlx::query(
        "LOCK TABLE authentik_flows_flow, authentik_flows_flowstagebinding, \
         authentik_policies_policybinding IN SHARE MODE NOWAIT",
    )
    .execute(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let data = session_data(&mut tx, ctx, &request, false).await?;
    let (user_id, username) = pending_user(&data)?;
    match remaining_bindings(&data)? {
        3 => {}
        2 => {
            return Box::pin(super::flow_login::mfa_get(
                ctx, req, tx, request, data, user_id, username, throttle,
            ))
            .await;
        }
        1 => {
            return Box::pin(super::flow_login::login_get(
                ctx, req, tx, request, data, user_id, username, throttle,
            ))
            .await;
        }
        _ => return Err(Decline("executor plan position")),
    }
    let flow = flow_executor::flow(&mut tx).await?;
    let plan = flow_plan::build(&mut tx, flow.flow_uuid).await?;
    let user = flow_pending_user::lookup(&mut tx, &username, user_id).await?;
    let identified = vec![(Obj::str("pending_user"), user.clone())];
    let expected = flow_executor::encode_session(
        &request.wrapped,
        vec![plan.pickle(0, identified.clone())],
        plan.pickle(1, identified.clone()),
    );
    if data != expected {
        return Err(Decline("password session state"));
    }
    let entry = *plan.entries.get(1).ok_or(Decline("password binding"))?;
    let password: Option<bool> = sqlx::query_scalar(
        "SELECT allow_show_password FROM authentik_stages_password_passwordstage \
         WHERE stage_ptr_id = $1",
    )
    .bind(entry.stage)
    .fetch_optional(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let allow_show_password = password.ok_or(Decline("password stage"))?;
    if let Some(brand) = brand {
        let recovery: Option<Uuid> = sqlx::query_scalar(
            "SELECT flow_recovery_id FROM authentik_brands_brand WHERE brand_uuid = $1",
        )
        .bind(brand)
        .fetch_one(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
        if recovery.is_some() {
            return Err(Decline("password recovery flow"));
        }
    }
    let profile =
        sqlx::query("SELECT name, email, attributes::text FROM authentik_core_user WHERE id = $1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(flow_plan::db)?;
    let name: String = profile.try_get(0).map_err(flow_plan::db)?;
    let email: String = profile.try_get(1).map_err(flow_plan::db)?;
    let attributes: serde_json::Value =
        serde_json::from_str(&profile.try_get::<String, _>(2).map_err(flow_plan::db)?)
            .map_err(|_| Decline("pending user attributes"))?;
    let score: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(score), 0)::bigint FROM authentik_policies_reputation_reputation \
         WHERE identifier = $1",
    )
    .bind(&username)
    .fetch_one(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let info = flow_executor::flow_info(&mut tx, &flow, brand, request.wrapped.get("next")).await?;
    let mut writes = Vec::new();
    let avatar = avatar::resolve(
        &mut tx,
        ctx.now,
        &tenant.avatars,
        &avatar::AvatarUser {
            username: &username,
            name: &name,
            email: &email,
            attributes: &attributes,
        },
        &mut writes,
    )
    .await?;

    // Charge Django's throttle before anything is written.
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
        let current = session_data(&mut tx, ctx, &request, true).await?;
        if current != expected {
            return Err(Decline("password session changed"));
        }
        let facts = PlanFacts {
            pending_user_has_backend: false,
            passkey_login: false,
        };
        // A plain `StageMarker` keeps the binding without evaluating it.
        if entry.reevaluate
            && !reevaluate(&mut tx, ctx, &entry, &request.key, user_id, facts).await?
        {
            return Err(Decline("password binding removed"));
        }
        crate::cache::apply(&mut tx, &writes).await?;
        let mut context = identified.clone();
        context.push((Obj::str(INITIAL_SCORE), Obj::Int(i128::from(score))));
        let data = flow_executor::encode_session(
            &request.wrapped,
            vec![plan.pickle(0, identified.clone())],
            plan.pickle(1, context),
        );
        save_session(&mut tx, ctx, &request.key, data).await
    }
    .await;
    if written.is_err() {
        // The request is already counted by Django's throttle: never replay it.
        let _ = tx.rollback().await;
        return Ok(flow_executor::unavailable());
    }
    let challenge = json!({
        "flow_info": info,
        "component": "ak-stage-password",
        "pending_user": username,
        "pending_user_avatar": avatar,
        "allow_show_password": allow_show_password,
    });
    let answer = challenge_answer(ctx, req, &challenge, &request.key, &request.agent)?;
    if tx.commit().await.is_err() {
        return Ok(flow_executor::unavailable());
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::{PASSWORD_OPTIONAL, VALIDATE_OPTIONAL};

    #[test]
    fn digests_match_the_blueprint_expressions() {
        use sha2::{Digest as _, Sha256};
        let password = "flow_plan = request.context.get(\"flow_plan\")\nif not flow_plan:\n    return True\n# If the user does not have a backend attached to it, they haven't\n# been authenticated yet and we need the password stage\nreturn not hasattr(flow_plan.context.get(\"pending_user\"), \"backend\")";
        let validate = "flow_plan = request.context.get(\"flow_plan\")\nif not flow_plan:\n    return True\n# if the authentication method is webauthn (passwordless), then we skip the authenticator\n# validation stage by returning false (true will execute the stage)\nreturn not (flow_plan.context.get(\"auth_method\") == \"auth_webauthn_pwl\")";
        assert_eq!(hex::encode(Sha256::digest(password)), PASSWORD_OPTIONAL);
        assert_eq!(hex::encode(Sha256::digest(validate)), VALIDATE_OPTIONAL);
    }
}

/// `PLAN_CONTEXT_AUTHENTICATION_BACKEND`'s value for the inbuilt backend.
pub(super) const INBUILT_BACKEND: &str = "authentik.core.auth.InbuiltBackend";

/// How many bindings the session's plan has left.
pub(super) fn remaining_bindings(data: &[u8]) -> Result<usize, Decline> {
    let invalid = Decline("flow session plan bindings");
    let session = ak_pickle::loads(data).map_err(|_| invalid)?;
    let Some(Pickle::Object(plan)) = session.get("authentik/flows/plan") else {
        return Err(invalid);
    };
    let state = plan.borrow().state.clone().ok_or(invalid)?;
    let [_, slots] = state
        .items()
        .ok_or(invalid)?
        .try_into()
        .map_err(|_| invalid)?;
    slots
        .get("bindings")
        .and_then(|bindings| bindings.items())
        .map(|bindings| bindings.len())
        .ok_or(invalid)
}

/// The plan context after a correct password: `set_method("password")`,
/// then `validate_password`'s assignments.
pub(super) fn authenticated_context(authenticated: Obj, score: i64) -> Vec<(Obj, Obj)> {
    vec![
        (Obj::str("pending_user"), authenticated),
        (Obj::str(INITIAL_SCORE), Obj::Int(i128::from(score))),
        (Obj::str("auth_method"), Obj::str("password")),
        (Obj::str("auth_method_args"), Obj::Dict(Vec::new())),
        (Obj::str("user_backend"), Obj::str(INBUILT_BACKEND)),
    ]
}

/// The initial score a Rust password GET stored in the plan context.
pub(super) fn initial_score(data: &[u8]) -> Result<i64, Decline> {
    let invalid = Decline("flow session initial score");
    let session = ak_pickle::loads(data).map_err(|_| invalid)?;
    let Some(Pickle::Object(plan)) = session.get("authentik/flows/plan") else {
        return Err(invalid);
    };
    let state = plan.borrow().state.clone().ok_or(invalid)?;
    let [_, slots] = state
        .items()
        .ok_or(invalid)?
        .try_into()
        .map_err(|_| invalid)?;
    match slots
        .get("context")
        .and_then(|context| context.get(INITIAL_SCORE))
    {
        Some(Pickle::Int(score)) => i64::try_from(score).map_err(|_| invalid),
        _ => Err(invalid),
    }
}

/// Whether an executor POST answers the password challenge.
pub(crate) fn is_submission(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Component<'a> {
        component: &'a str,
    }
    serde_json::from_slice::<Component<'_>>(body)
        .is_ok_and(|body| body.component == "ak-stage-password")
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordSubmission {
    component: String,
    password: String,
}

/// `POST` of a correct password: `authenticate()` through the inbuilt
/// backend, then `stage_ok()`. A wrong password, an outdated hash (Django
/// re-hashes and saves) and any other input decline before anything is
/// written, so Django records the failure itself.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
#[expect(
    clippy::too_many_lines,
    reason = "one Django request, kept in its order"
)]
pub(crate) async fn post<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    throttle: F,
) -> Result<Answer, Decline> {
    if req
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
        || req.body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{')
    {
        return Err(Decline("password submission request"));
    }
    let input: PasswordSubmission =
        serde_json::from_slice(req.body).map_err(|_| Decline("password submission payload"))?;
    if input.component != "ak-stage-password" || input.password.is_empty() {
        return Err(Decline("password submission fields"));
    }
    let params = query.get("query").ok_or(Decline("password query"))?;
    // Django answers a raw 302 only when its reconstructed URL is the request's.
    if req.query != format!("query={}", flow_executor::quote_plus(params)) {
        return Err(Decline("password request query encoding"));
    }
    let request = session_request(ctx, req, query)?;
    drf::tenant(ctx, req).await?;
    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    sqlx::query("SET LOCAL statement_timeout = '2s'")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    sqlx::query(
        "LOCK TABLE authentik_flows_flow, authentik_flows_flowstagebinding, \
         authentik_policies_policybinding IN SHARE MODE NOWAIT",
    )
    .execute(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let data = session_data(&mut tx, ctx, &request, false).await?;
    let (user_id, username) = pending_user(&data)?;
    let score = initial_score(&data)?;
    let flow = flow_executor::flow(&mut tx).await?;
    let plan = flow_plan::build(&mut tx, flow.flow_uuid).await?;
    let (user, hash) = flow_pending_user::lookup_with(&mut tx, &username, user_id, None).await?;
    let identified = vec![(Obj::str("pending_user"), user)];
    let mut scored = identified.clone();
    scored.push((Obj::str(INITIAL_SCORE), Obj::Int(i128::from(score))));
    let expected = flow_executor::encode_session(
        &request.wrapped,
        vec![plan.pickle(0, identified.clone())],
        plan.pickle(1, scored.clone()),
    );
    if data != expected {
        return Err(Decline("password session state"));
    }
    let entry = *plan.entries.get(1).ok_or(Decline("password binding"))?;
    let backends: Option<Vec<String>> = sqlx::query_scalar(
        "SELECT backends::text[] FROM authentik_stages_password_passwordstage \
         WHERE stage_ptr_id = $1",
    )
    .bind(entry.stage)
    .fetch_optional(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    if backends
        .as_deref()
        .and_then(<[String]>::first)
        .map(String::as_str)
        != Some(INBUILT_BACKEND)
    {
        return Err(Decline("password backends"));
    }
    // `ModelBackend.authenticate`: the user by `username`, `check_password`
    // and `user_can_authenticate` (`lookup_with` requires an active user).
    let exact: Option<i32> =
        sqlx::query_scalar("SELECT id FROM authentik_core_user WHERE username = $1")
            .bind(&username)
            .fetch_optional(&mut *tx)
            .await
            .map_err(flow_plan::db)?;
    if exact != Some(user_id) {
        return Err(Decline("password natural key"));
    }
    let password = input.password;
    let verification = tokio::task::spawn_blocking(move || {
        ak_passwords::PasswordHashers::default().verify_password(Some(&password), Some(&hash))
    })
    .await
    .map_err(|_| Decline("password verification task"))?
    .map_err(|_| Decline("password verification"))?;
    if !verification.is_correct || verification.must_update {
        return Err(Decline("password verification outcome"));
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
        let current = session_data(&mut tx, ctx, &request, true).await?;
        if current != expected {
            return Err(Decline("password session changed"));
        }
        let facts = PlanFacts {
            pending_user_has_backend: false,
            passkey_login: false,
        };
        if entry.reevaluate
            && !reevaluate(&mut tx, ctx, &entry, &request.key, user_id, facts).await?
        {
            return Err(Decline("password binding removed"));
        }
        let (authenticated, _) =
            flow_pending_user::lookup_with(&mut tx, &username, user_id, Some(INBUILT_BACKEND))
                .await?;
        let context = authenticated_context(authenticated, score);
        let data = flow_executor::encode_session(
            &request.wrapped,
            vec![
                plan.pickle(0, identified.clone()),
                plan.pickle(1, context.clone()),
            ],
            plan.pickle(2, context),
        );
        save_session(&mut tx, ctx, &request.key, data).await
    }
    .await;
    if written.is_err() {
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
    if flow_executor::add_session_cookie(ctx, req, &mut answer, &request.key, &request.agent, true)
        .is_err()
    {
        let _ = tx.rollback().await;
        return Ok(flow_executor::unavailable());
    }
    if tx.commit().await.is_err() {
        return Ok(flow_executor::unavailable());
    }
    Ok(answer)
}
