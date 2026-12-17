//! The authenticator validation stage for a user whose one device is a
//! confirmed TOTP device (P3 / M10).
//!
//! `AuthenticatorValidateStageView.get` stores the device's challenge in
//! the plan (`PLAN_CONTEXT_DEVICE_CHALLENGES`, a `ReturnDict` pickled as a
//! `dict`) and answers it. The POST's `validate_code` runs `match_token`:
//! `TOTPDevice.verify_token` saves the device (`last_t`, `drift`, throttle
//! reset; `AuditMiddleware` writes `model_updated`), then `validate()`
//! records the device in `auth_method_args["mfa_devices"]` and saves
//! `last_used`; without `last_auth_threshold` there is no MFA cookie and
//! `stage_ok()` redirects to the executor.
//!
//! Declined to Django: another device of any class, a stage without the
//! `totp` class or with a threshold, a throttled device, a code that is not
//! plain digits, and every wrong code (the failure, its event and the
//! throttle are Django's).

use ak_events::event::{Action, HttpRequest, SessionUsers, UserRef};
use ak_pickle::write::Obj;
use chrono::{DateTime, Utc};
use http::header;
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};

use super::{
    flow_executor,
    flow_login::DEVICE_CHALLENGES,
    flow_password::{
        self, INBUILT_BACKEND, PlanFacts, SessionRequest, authenticated_context, initial_score,
        reevaluate, save_session,
    },
    flow_pending_user::{self, utc_datetime},
    flow_plan,
    flow_session::Origin,
};
use crate::{
    Answer, Decline, ExecutorAdmission,
    drf::{self, ApiRequest, Context},
    py::QueryDict,
    write,
};

/// `PLAN_CONTEXT_METHOD_ARGS`.
const METHOD_ARGS: &str = "auth_method_args";

/// A `TOTPDevice` row, in its concrete field order.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct TotpDevice {
    id: i32,
    created: DateTime<Utc>,
    last_updated: DateTime<Utc>,
    user_id: i32,
    name: String,
    confirmed: bool,
    last_used: Option<DateTime<Utc>>,
    throttling_failure_timestamp: Option<DateTime<Utc>>,
    throttling_failure_count: i32,
    key: String,
    step: i16,
    t0: i64,
    digits: i16,
    tolerance: i16,
    drift: i16,
    last_t: i64,
}

const DEVICE_COLUMNS: &str = "id, created, last_updated, user_id, name, confirmed, last_used, \
     throttling_failure_timestamp, throttling_failure_count, key, step, t0, digits, tolerance, \
     drift, last_t";

/// How many devices of every class `devices_for_user` could return.
const DEVICE_COUNT: &str = "SELECT (SELECT count(*) FROM authentik_stages_authenticator_duo_duodevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_email_emaildevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_endpoint_gdtc_endpointdevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_sms_smsdevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_static_staticdevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_totp_totpdevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_webauthn_webauthndevice WHERE user_id = $1)";

/// The user's only device, when it is a confirmed TOTP device.
pub(super) async fn single_totp(
    conn: &mut PgConnection,
    user_id: i32,
) -> Result<TotpDevice, Decline> {
    let count: i64 = sqlx::query_scalar(DEVICE_COUNT)
        .bind(user_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(flow_plan::db)?;
    if count != 1 {
        return Err(Decline("validation devices"));
    }
    totp_device(conn, user_id, None).await
}

async fn totp_device(
    conn: &mut PgConnection,
    user_id: i32,
    id: Option<i32>,
) -> Result<TotpDevice, Decline> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {DEVICE_COLUMNS} FROM authentik_stages_authenticator_totp_totpdevice \
         WHERE user_id = $1 AND confirmed AND ($2::integer IS NULL OR id = $2)"
    )))
    .bind(user_id)
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("validation device"))
}

fn optional_datetime(value: Option<DateTime<Utc>>) -> Result<Obj, Decline> {
    value.map_or(Ok(Obj::None), utc_datetime)
}

/// The device as Django pickles the instance `match_token` verified.
fn device_obj(device: &TotpDevice) -> Result<Obj, Decline> {
    Ok(Obj::model(
        "authentik_stages_authenticator_totp",
        "TOTPDevice",
        vec![
            ("id", Obj::Int(i128::from(device.id))),
            ("created", utc_datetime(device.created)?),
            ("last_updated", utc_datetime(device.last_updated)?),
            ("user_id", Obj::Int(i128::from(device.user_id))),
            ("name", Obj::str(&device.name)),
            ("confirmed", Obj::Bool(device.confirmed)),
            ("last_used", optional_datetime(device.last_used)?),
            (
                "throttling_failure_timestamp",
                optional_datetime(device.throttling_failure_timestamp)?,
            ),
            (
                "throttling_failure_count",
                Obj::Int(i128::from(device.throttling_failure_count)),
            ),
            ("key", Obj::str(&device.key)),
            ("step", Obj::Int(i128::from(device.step))),
            ("t0", Obj::Int(i128::from(device.t0))),
            ("digits", Obj::Int(i128::from(device.digits))),
            ("tolerance", Obj::Int(i128::from(device.tolerance))),
            ("drift", Obj::Int(i128::from(device.drift))),
            ("last_t", Obj::Int(i128::from(device.last_t))),
            // `verify_is_allowed` reads this `cached_property`, which then
            // sits in the instance's `__dict__` (`OTP_TOTP_THROTTLE_FACTOR`
            // is 1).
            ("throttling_enabled", Obj::Bool(true)),
        ],
        ak_events::DJANGO_VERSION,
    ))
}

/// DRF's `DateTimeField.to_representation` in UTC.
fn drf_datetime(value: DateTime<Utc>) -> String {
    if value.timestamp_subsec_micros() == 0 {
        value.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        value.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
    }
}

/// The `DeviceChallenge` data, as JSON.
fn challenge_json(device: &TotpDevice) -> Value {
    json!({
        "device_class": "totp",
        "device_uid": device.id.to_string(),
        "challenge": {},
        "last_used": device.last_used.map(drf_datetime),
    })
}

/// What the GET's challenge recorded of the device: its id and `last_used`
/// as the serializer wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Challenged {
    pub(super) id: i32,
    last_used: Option<String>,
}

impl Challenged {
    fn of(device: &TotpDevice) -> Self {
        Self {
            id: device.id,
            last_used: device.last_used.map(drf_datetime),
        }
    }
}

/// The challenge's data. The GET stores `challenge.data`, a `ReturnDict`
/// whose `__reduce__` is `dict(...)`; a later save pickles the plain `dict`
/// it unpickled to (`flow_plan::same_values` takes them as equal).
fn challenge_obj(device: &Challenged, fresh: bool) -> Obj {
    let last_used = device.last_used.clone().map_or(Obj::None, Obj::Str);
    let data = Obj::Dict(vec![
        (Obj::str("device_class"), Obj::str("totp")),
        (Obj::str("device_uid"), Obj::Str(device.id.to_string())),
        (Obj::str("challenge"), Obj::Dict(Vec::new())),
        (Obj::str("last_used"), last_used),
    ]);
    if !fresh {
        return data;
    }
    Obj::Reduce {
        callable: Box::new(Obj::global("builtins", "dict")),
        args: vec![data],
        state: None,
    }
}

fn with_challenge(context: &[(Obj, Obj)], device: &Challenged, fresh: bool) -> Vec<(Obj, Obj)> {
    let mut context = context.to_vec();
    context.push((
        Obj::str(DEVICE_CHALLENGES),
        Obj::List(vec![challenge_obj(device, fresh)]),
    ));
    context
}

/// The plan context with the challenge the GET stored, as a later request
/// saves it.
pub(super) fn challenged(context: &[(Obj, Obj)], device: &Challenged) -> Vec<(Obj, Obj)> {
    with_challenge(context, device, false)
}

/// The plan context after `validate()`: `challenged` holds the GET's
/// challenge, and the saved device joins `auth_method_args["mfa_devices"]`.
pub(super) fn validated(
    challenged: &[(Obj, Obj)],
    device: &TotpDevice,
) -> Result<Vec<(Obj, Obj)>, Decline> {
    let mut context = challenged.to_vec();
    let device = device_obj(device)?;
    for (key, value) in &mut context {
        if matches!(key, Obj::Str(k) if k == METHOD_ARGS) {
            let Obj::Dict(items) = value else {
                return Err(Decline("method args"));
            };
            items.push((Obj::str("mfa_devices"), Obj::List(vec![device.clone()])));
        }
    }
    Ok(context)
}

/// `model_to_dict(device)`: the device's `name`.
pub(super) fn device_dict(device: &TotpDevice) -> Value {
    write::model_dict(
        "authentik_stages_authenticator_totp",
        "totpdevice",
        &json!(device.id),
        &device.name,
    )
}

/// The stage's options this port reproduces.
pub(super) async fn stage_allows_totp(
    conn: &mut PgConnection,
    stage: uuid::Uuid,
) -> Result<(), Decline> {
    let row: Option<(Vec<String>, String)> = sqlx::query_as(
        "SELECT device_classes::text[], last_auth_threshold \
         FROM authentik_stages_authenticator_validate_authenticatorvalida499c \
         WHERE stage_ptr_id = $1",
    )
    .bind(stage)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?;
    let (classes, threshold) = row.ok_or(Decline("validation stage"))?;
    if !classes.iter().any(|class| class == "totp")
        || ak_auth::python::timedelta_seconds(&threshold) != Some(0.0_f64)
    {
        return Err(Decline("validation stage options"));
    }
    Ok(())
}

/// The device the session's challenge names, when the validation GET stored
/// one: `None` for the empty list of a user without devices.
pub(super) fn challenged_device(data: &[u8]) -> Result<Option<Challenged>, Decline> {
    use ak_pickle::Value as P;
    let invalid = Decline("flow session device challenges");
    let session = ak_pickle::loads(data).map_err(|_| invalid)?;
    let Some(P::Object(plan)) = session.get("authentik/flows/plan") else {
        return Err(invalid);
    };
    let state = plan.borrow().state.clone().ok_or(invalid)?;
    let [_, slots] = state
        .items()
        .ok_or(invalid)?
        .try_into()
        .map_err(|_| invalid)?;
    let Some(challenges) = slots
        .get("context")
        .and_then(|context| context.get(DEVICE_CHALLENGES))
    else {
        return Err(invalid);
    };
    let challenges = challenges.items().ok_or(invalid)?;
    match challenges.as_slice() {
        [] => Ok(None),
        [challenge] => {
            // `dict(...)` as the GET stored it, or the plain `dict` of a
            // later save.
            let fields = match challenge {
                P::Dict(_) => challenge.clone(),
                P::Object(object) => {
                    let args = object.borrow().args.items().ok_or(invalid)?;
                    match args.as_slice() {
                        [fields @ P::Dict(_)] => fields.clone(),
                        _ => return Err(invalid),
                    }
                }
                _ => return Err(invalid),
            };
            let fields = &fields;
            if fields.get("device_class").as_ref().and_then(P::as_str) != Some("totp") {
                return Err(invalid);
            }
            let id = fields
                .get("device_uid")
                .as_ref()
                .and_then(P::as_str)
                .and_then(|uid| uid.parse().ok())
                .ok_or(invalid)?;
            let last_used = match fields.get("last_used") {
                Some(P::None) => None,
                Some(P::Str(used)) => Some(used),
                _ => return Err(invalid),
            };
            Ok(Some(Challenged { id, last_used }))
        }
        _ => Err(invalid),
    }
}

/// The device a session's validation step stored, read again.
pub(super) async fn stored_device(
    conn: &mut PgConnection,
    user_id: i32,
    id: i32,
) -> Result<TotpDevice, Decline> {
    totp_device(conn, user_id, Some(id)).await
}

/// The GET: the challenge for the device.
#[expect(
    clippy::too_many_arguments,
    reason = "the executor's shared request state"
)]
pub(super) async fn challenge_get<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    mut tx: Transaction<'_, Postgres>,
    request: SessionRequest,
    data: Vec<u8>,
    origin: Origin,
    plan: flow_plan::Plan,
    history: Vec<Obj>,
    context: Vec<(Obj, Obj)>,
    user_id: i32,
    throttle: F,
) -> Result<Answer, Decline> {
    let entry = *plan.entries.get(2).ok_or(Decline("validation binding"))?;
    stage_allows_totp(&mut tx, entry.stage).await?;
    let device = single_totp(&mut tx, user_id).await?;
    let tenant = drf::tenant(ctx, req).await?;
    let brand = write::brand(ctx, req).await?.map(|brand| brand.uuid);
    let flow = flow_executor::flow(&mut tx).await?;
    let mut writes = Vec::new();
    let mut challenge = flow_password::user_info_challenge(
        &mut tx,
        ctx,
        &tenant.avatars,
        brand,
        &flow,
        &request,
        user_id,
        &mut writes,
    )
    .await?;
    challenge["component"] = json!("ak-stage-authenticator-validate");
    challenge["device_challenges"] = json!([challenge_json(&device)]);
    challenge["configuration_stages"] = json!([]);

    let mut tx = flow_executor::admit(tx, throttle).await?;
    let written = async {
        if flow_password::session_data(&mut tx, ctx, &request, true).await? != data {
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
        crate::cache::apply(&mut tx, &writes).await?;
        let data = origin.session(
            &request.wrapped,
            history,
            plan.pickle(2, with_challenge(&context, &Challenged::of(&device), true)),
        );
        save_session(&mut tx, ctx, &request.key, data).await
    }
    .await;
    if let Err(reason) = written {
        return flow_executor::abandon(tx, reason).await;
    }
    let answer =
        flow_password::challenge_answer(ctx, req, &challenge, &request.key, &request.agent)?;
    flow_executor::commit(tx, answer).await
}

/// Whether an executor POST answers the validation challenge.
pub(crate) fn is_submission(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Component<'a> {
        component: &'a str,
    }
    serde_json::from_slice::<Component<'_>>(body)
        .is_ok_and(|body| body.component == "ak-stage-authenticator-validate")
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeSubmission {
    component: String,
    code: String,
}

/// The POST of a code.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced, every wrong code included.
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
        return Err(Decline("validation submission request"));
    }
    let input: CodeSubmission =
        serde_json::from_slice(req.body).map_err(|_| Decline("validation submission payload"))?;
    // `int(token)` takes more than digits; those stay with Django.
    if input.component != "ak-stage-authenticator-validate"
        || input.code.is_empty()
        || input.code.len() > 10
        || !input.code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Decline("validation submission fields"));
    }
    let code: u64 = input.code.parse().map_err(|_| Decline("validation code"))?;
    let params = query.get("query").ok_or(Decline("validation query"))?;
    if req.query != format!("query={}", flow_executor::quote_plus(params)) {
        return Err(Decline("validation request query encoding"));
    }
    let request = flow_password::session_request(ctx, req, query)?;
    let tenant = drf::tenant(ctx, req).await?;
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
    let data = flow_password::session_data(&mut tx, ctx, &request, false).await?;
    if flow_password::remaining_bindings(&data)? != 2 {
        return Err(Decline("validation plan position"));
    }
    let (user_id, username) = flow_password::pending_user(&data)?;
    let score = initial_score(&data)?;
    let flow = flow_executor::flow(&mut tx).await?;
    let plan = flow_plan::build(&mut tx, flow.flow_uuid).await?;
    let user = flow_pending_user::lookup(&mut tx, &username, user_id).await?;
    let (authenticated, _) =
        flow_pending_user::lookup_with(&mut tx, &username, user_id, Some(INBUILT_BACKEND)).await?;
    let origin = Origin::read(&data)?;
    let identified = origin.context(vec![(Obj::str("pending_user"), user)]);
    let context = origin.context(authenticated_context(authenticated, score));
    let history = vec![plan.pickle(0, identified), plan.pickle(1, context.clone())];
    let entry = *plan.entries.get(2).ok_or(Decline("validation binding"))?;
    stage_allows_totp(&mut tx, entry.stage).await?;
    let device = single_totp(&mut tx, user_id).await?;
    if !origin.is_at(
        &data,
        history.clone(),
        plan.pickle(2, challenged(&context, &Challenged::of(&device))),
    ) {
        return Err(Decline("validation session state"));
    }
    // `verify_is_allowed`: a throttled device is Django's.
    if device.throttling_failure_count != 0_i32 {
        return Err(Decline("validation device throttled"));
    }
    let key = hex::decode(&device.key).map_err(|_| Decline("validation device key"))?;
    let totp = ak_auth::otp::Totp {
        key: &key,
        step: i64::from(device.step),
        t0: device.t0,
        digits: u32::try_from(device.digits).map_err(|_| Decline("validation digits"))?,
        drift: i64::from(device.drift),
    };
    // `totp.time = time.time()`, truncated by `int`.
    let (t, drift) = totp
        .verify(
            code,
            ctx.now.timestamp(),
            i64::from(device.tolerance),
            device.last_t.saturating_add(1),
        )
        .ok_or(Decline("validation code refused"))?;
    let drift = i16::try_from(drift).map_err(|_| Decline("validation drift"))?;
    let session_users = SessionUsers::from_session(
        &*ak_pickle::loads(&data).map_err(|_| Decline("session pickle"))?,
    )
    .map_err(|_| Decline("validation session users"))?;
    let brand = write::brand(ctx, req).await?;
    let geoip = &ctx.sessions.ok_or(Decline("no GeoIP settings"))?.geoip;

    let mut tx = flow_executor::admit(tx, throttle).await?;
    let written = async {
        if flow_password::session_data(&mut tx, ctx, &request, true).await? != data {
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
        // `select_for_update()`: the row as it was verified.
        let locked: TotpDevice = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {DEVICE_COLUMNS} FROM authentik_stages_authenticator_totp_totpdevice \
             WHERE id = $1 FOR UPDATE NOWAIT"
        )))
        .bind(device.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
        if locked != device {
            return Err(Decline("validation device changed"));
        }
        // `verify_token`'s save, then `validate()`'s `last_used` save.
        let saved: TotpDevice = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "UPDATE authentik_stages_authenticator_totp_totpdevice SET last_t = $2, drift = $3, \
             throttling_failure_count = 0, throttling_failure_timestamp = NULL, \
             last_used = $4, last_updated = $4 WHERE id = $1 RETURNING {DEVICE_COLUMNS}"
        )))
        .bind(device.id)
        .bind(t)
        .bind(drift)
        .bind(ctx.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
        // `AuditMiddleware`: the first save, by the anonymous request, in a
        // plan whose pending user `from_http` records.
        let http = HttpRequest {
            path: req.path,
            method: req.method,
            query_string: req.query,
            user_agent: &request.agent,
            request_id: Some(&req.request_id),
            brand,
            user: Some(UserRef::Anonymous),
            session: Some(session_users),
            client_ip: &request.ip,
        };
        let kwargs = serde_json::Map::from_iter([("model".to_owned(), device_dict(&saved))]);
        ak_events::event::new_from_http(
            &mut tx,
            tenant.uuid,
            Action::Known("model_updated"),
            "authentik.events.middleware",
            kwargs,
            None,
            Some(&http),
            Some(&UserRef::Anonymous),
            geoip,
            ctx.now,
        )
        .await
        .map_err(|_| Decline("device audit event"))?;
        let context = validated(&challenged(&context, &Challenged::of(&device)), &saved)?;
        let mut history = history;
        history.push(plan.pickle(2, context.clone()));
        let data = origin.session(&request.wrapped, history, plan.pickle(3, context));
        save_session(&mut tx, ctx, &request.key, data).await
    }
    .await;
    if let Err(reason) = written {
        return flow_executor::abandon(tx, reason).await;
    }
    let Ok(answer) = super::flow_login::redirect_to_self(ctx, req, &request.key, &request.agent)
    else {
        return flow_executor::abandon(tx, Decline("validation session cookie")).await;
    };
    flow_executor::commit(tx, answer).await
}
