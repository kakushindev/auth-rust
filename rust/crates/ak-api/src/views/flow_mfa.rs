//! Authenticator validation for one confirmed static device, one confirmed
//! TOTP device, or both (P3 / M10).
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
//! Static devices are checked before TOTP. A recovery code is consumed
//! once; when only TOTP matches, the static attempt still counts as a failure.
//! An ordinary retry records each failed device attempt and keeps the plan
//! at the validation challenge.

use ak_events::event::{Action, HttpRequest, SessionUsers, UserRef};
use ak_pickle::write::Obj;
use chrono::{DateTime, TimeDelta, Utc};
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
    flow_webauthn,
};
use crate::{
    Answer, Decline, ExecutorAdmission,
    drf::{self, ApiRequest, Context},
    py::{self, PyInt, QueryDict},
    write,
};

/// `PLAN_CONTEXT_METHOD_ARGS`.
const METHOD_ARGS: &str = "auth_method_args";

/// Concrete fields inherited by both device models.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct DeviceRow {
    id: i32,
    created: DateTime<Utc>,
    last_updated: DateTime<Utc>,
    user_id: i32,
    name: String,
    confirmed: bool,
    last_used: Option<DateTime<Utc>>,
    throttling_failure_timestamp: Option<DateTime<Utc>>,
    throttling_failure_count: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct TotpDevice {
    #[sqlx(flatten)]
    row: DeviceRow,
    key: String,
    step: i16,
    t0: i64,
    digits: i16,
    tolerance: i16,
    drift: i16,
    last_t: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Static,
    Totp,
}

impl Kind {
    fn class(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Totp => "totp",
        }
    }

    fn model(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Static => (
                "authentik_stages_authenticator_static",
                "StaticDevice",
                "staticdevice",
            ),
            Self::Totp => (
                "authentik_stages_authenticator_totp",
                "TOTPDevice",
                "totpdevice",
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Device {
    Static(DeviceRow),
    Totp(TotpDevice),
}

impl Device {
    fn row(&self) -> &DeviceRow {
        match self {
            Self::Static(row) => row,
            Self::Totp(device) => &device.row,
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Self::Static(_) => Kind::Static,
            Self::Totp(_) => Kind::Totp,
        }
    }
}

const DEVICE_COLUMNS: &str = "id, created, last_updated, user_id, name, confirmed, last_used, \
     throttling_failure_timestamp, throttling_failure_count";
const TOTP_COLUMNS: &str = "key, step, t0, digits, tolerance, drift, last_t";

/// How many devices of every class `devices_for_user` could return.
pub(super) const DEVICE_COUNTS: &str = "SELECT (SELECT count(*) FROM authentik_stages_authenticator_duo_duodevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_email_emaildevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_endpoint_gdtc_endpointdevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_sms_smsdevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_static_staticdevice WHERE user_id = $1) \
     + (SELECT count(*) FROM authentik_stages_authenticator_totp_totpdevice WHERE user_id = $1) \
     , (SELECT count(*) FROM authentik_stages_authenticator_webauthn_webauthndevice WHERE user_id = $1)";

async fn device_counts(conn: &mut PgConnection, user_id: i32) -> Result<(i64, i64), Decline> {
    sqlx::query_as(DEVICE_COUNTS)
        .bind(user_id)
        .fetch_one(conn)
        .await
        .map_err(flow_plan::db)
}

async fn devices(
    conn: &mut PgConnection,
    user_id: i32,
    lock: bool,
) -> Result<Vec<Device>, Decline> {
    let (count, webauthn) = device_counts(conn, user_id).await?;
    if webauthn != 0 {
        return Err(Decline("validation devices"));
    }
    code_devices(conn, user_id, count, lock).await
}

/// The supported code-based devices, in Django's app order.
async fn code_devices(
    conn: &mut PgConnection,
    user_id: i32,
    count: i64,
    lock: bool,
) -> Result<Vec<Device>, Decline> {
    if !(1..=2).contains(&count) {
        return Err(Decline("validation devices"));
    }
    let mut devices = Vec::new();
    for kind in [Kind::Static, Kind::Totp] {
        if let Some(device) = find_device(conn, user_id, kind, None, lock).await? {
            devices.push(device);
        }
    }
    if usize::try_from(count).ok() != Some(devices.len()) {
        return Err(Decline("validation devices"));
    }
    Ok(devices)
}

async fn find_device(
    conn: &mut PgConnection,
    user_id: i32,
    kind: Kind,
    id: Option<i32>,
    lock: bool,
) -> Result<Option<Device>, Decline> {
    let (app, _, model) = kind.model();
    let extra = match kind {
        Kind::Static => String::new(),
        Kind::Totp => format!(", {TOTP_COLUMNS}"),
    };
    let locking = if lock { " FOR UPDATE NOWAIT" } else { "" };
    let sql = sqlx::AssertSqlSafe(format!(
        "SELECT {DEVICE_COLUMNS}{extra} FROM {app}_{model} \
         WHERE user_id = $1 AND confirmed AND ($2::integer IS NULL OR id = $2) ORDER BY id LIMIT 2{locking}"
    ));
    let mut found = match kind {
        Kind::Static => sqlx::query_as(sql)
            .bind(user_id)
            .bind(id)
            .fetch_all(conn)
            .await
            .map_err(flow_plan::db)?
            .into_iter()
            .map(Device::Static)
            .collect::<Vec<_>>(),
        Kind::Totp => sqlx::query_as(sql)
            .bind(user_id)
            .bind(id)
            .fetch_all(conn)
            .await
            .map_err(flow_plan::db)?
            .into_iter()
            .map(Device::Totp)
            .collect::<Vec<_>>(),
    };
    if found.len() > 1 {
        return Err(Decline("multiple devices of the same class"));
    }
    Ok(found.pop())
}

fn optional_datetime(value: Option<DateTime<Utc>>) -> Result<Obj, Decline> {
    value.map_or(Ok(Obj::None), utc_datetime)
}

/// The device as Django pickles the instance `match_token` verified.
fn device_obj(device: &Device) -> Result<Obj, Decline> {
    let row = device.row();
    let mut fields = vec![
        ("id", Obj::Int(i128::from(row.id))),
        ("created", utc_datetime(row.created)?),
        ("last_updated", utc_datetime(row.last_updated)?),
        ("user_id", Obj::Int(i128::from(row.user_id))),
        ("name", Obj::str(&row.name)),
        ("confirmed", Obj::Bool(row.confirmed)),
        ("last_used", optional_datetime(row.last_used)?),
        (
            "throttling_failure_timestamp",
            optional_datetime(row.throttling_failure_timestamp)?,
        ),
        (
            "throttling_failure_count",
            Obj::Int(i128::from(row.throttling_failure_count)),
        ),
    ];
    if let Device::Totp(device) = device {
        fields.extend([
            ("key", Obj::str(&device.key)),
            ("step", Obj::Int(i128::from(device.step))),
            ("t0", Obj::Int(i128::from(device.t0))),
            ("digits", Obj::Int(i128::from(device.digits))),
            ("tolerance", Obj::Int(i128::from(device.tolerance))),
            ("drift", Obj::Int(i128::from(device.drift))),
            ("last_t", Obj::Int(i128::from(device.last_t))),
        ]);
    }
    // `verify_is_allowed` caches this property in the model's dictionary.
    fields.push(("throttling_enabled", Obj::Bool(true)));
    let (app, class, _) = device.kind().model();
    Ok(Obj::model(app, class, fields, ak_events::DJANGO_VERSION))
}

/// DRF's `DateTimeField.to_representation` in UTC.
pub(super) fn drf_datetime(value: DateTime<Utc>) -> String {
    if value.timestamp_subsec_micros() == 0 {
        value.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        value.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
    }
}

/// The `DeviceChallenge` data, as JSON.
fn challenge_json(device: &Challenged) -> Value {
    json!({
        "device_class": device.kind.class(),
        "device_uid": device.id.to_string(),
        "challenge": {},
        "last_used": device.last_used,
    })
}

/// What the GET's challenge recorded of the device: its id and `last_used`
/// as the serializer wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Challenged {
    kind: Kind,
    id: i32,
    last_used: Option<String>,
}

impl Challenged {
    fn of(device: &Device) -> Self {
        Self {
            kind: device.kind(),
            id: device.row().id,
            last_used: device.row().last_used.map(drf_datetime),
        }
    }
}

/// The challenge's data. The GET stores `challenge.data`, a `ReturnDict`
/// whose `__reduce__` is `dict(...)`; a later save pickles the plain `dict`
/// it unpickled to (`flow_plan::same_values` takes them as equal).
fn challenge_obj(device: &Challenged, fresh: bool) -> Obj {
    let last_used = device.last_used.clone().map_or(Obj::None, Obj::Str);
    let data = Obj::Dict(vec![
        (Obj::str("device_class"), Obj::str(device.kind.class())),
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

fn with_challenge(
    context: &[(Obj, Obj)],
    challenges: &[Challenged],
    fresh: bool,
) -> Vec<(Obj, Obj)> {
    let mut context = context.to_vec();
    context.push((
        Obj::str(DEVICE_CHALLENGES),
        Obj::List(
            challenges
                .iter()
                .map(|device| challenge_obj(device, fresh))
                .collect(),
        ),
    ));
    context
}

/// The plan context with the challenge the GET stored, as a later request
/// saves it.
pub(super) fn challenged(context: &[(Obj, Obj)], challenges: &[Challenged]) -> Vec<(Obj, Obj)> {
    with_challenge(context, challenges, false)
}

/// The plan context after `validate()`: `challenged` holds the GET's
/// challenge, and the saved device joins `auth_method_args["mfa_devices"]`.
pub(super) fn validated(
    challenged: &[(Obj, Obj)],
    device: &Device,
) -> Result<Vec<(Obj, Obj)>, Decline> {
    with_verified_device(challenged, &device_obj(device)?)
}

pub(super) fn with_verified_device(
    challenged: &[(Obj, Obj)],
    device: &Obj,
) -> Result<Vec<(Obj, Obj)>, Decline> {
    let mut context = challenged.to_vec();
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
pub(super) fn device_dict(device: &Device) -> Value {
    let (app, _, model) = device.kind().model();
    write::model_dict(app, model, &json!(device.row().id), &device.row().name)
}

/// The stage's options this port reproduces.
async fn stage_allows(
    conn: &mut PgConnection,
    stage: uuid::Uuid,
    devices: &[Device],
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
    if !devices
        .iter()
        .all(|device| classes.iter().any(|class| class == device.kind().class()))
        || ak_auth::python::timedelta_seconds(&threshold) != Some(0.0_f64)
    {
        return Err(Decline("validation stage options"));
    }
    Ok(())
}

fn session_context(data: &[u8]) -> Result<ak_pickle::Value, Decline> {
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
    slots.get("context").ok_or(invalid)
}

/// The ordered challenges the validation GET stored.
pub(super) fn challenged_devices(data: &[u8]) -> Result<Vec<Challenged>, Decline> {
    use ak_pickle::Value as P;
    let invalid = Decline("flow session device challenges");
    let challenges = session_context(data)?
        .get(DEVICE_CHALLENGES)
        .and_then(|value| value.items())
        .ok_or(invalid)?;
    if challenges.len() > 2 {
        return Err(invalid);
    }
    challenges
        .iter()
        .map(|challenge| {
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
            let kind = match fields.get("device_class").as_ref().and_then(P::as_str) {
                Some("static") => Kind::Static,
                Some("totp") => Kind::Totp,
                _ => return Err(invalid),
            };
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
            Ok(Challenged {
                kind,
                id,
                last_used,
            })
        })
        .collect()
}

/// Read back the one device recorded by `validate()`. Its model label is
/// needed because different device tables can have the same primary key.
pub(super) async fn stored_device(
    conn: &mut PgConnection,
    user_id: i32,
    data: &[u8],
    challenges: &[Challenged],
) -> Result<Device, Decline> {
    use ak_pickle::Value as P;
    let invalid = Decline("flow session validated device");
    let (kind, id) = {
        let verified = session_context(data)?
            .get(METHOD_ARGS)
            .and_then(|args| args.get("mfa_devices"))
            .and_then(|items| items.items())
            .ok_or(invalid)?;
        let [P::Object(device)] = verified.as_slice() else {
            return Err(invalid);
        };
        let device = device.borrow();
        let args = device.args.items().ok_or(invalid)?;
        let [P::Tuple(model)] = args.as_slice() else {
            return Err(invalid);
        };
        let [app, class] = model.as_slice() else {
            return Err(invalid);
        };
        let kind = [Kind::Static, Kind::Totp]
            .into_iter()
            .find(|kind| {
                let (expected_app, expected_class, _) = kind.model();
                app.as_str() == Some(expected_app) && class.as_str() == Some(expected_class)
            })
            .ok_or(invalid)?;
        let Some(P::Int(id)) = device.state.as_ref().and_then(|state| state.get("id")) else {
            return Err(invalid);
        };
        (kind, i32::try_from(id).map_err(|_| invalid)?)
    };
    if !challenges
        .iter()
        .any(|device| device.kind == kind && device.id == id)
    {
        return Err(invalid);
    }
    find_device(conn, user_id, kind, Some(id), false)
        .await?
        .ok_or(invalid)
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
    let (count, webauthn) = device_counts(&mut tx, user_id).await?;
    let (device_challenges, context) = if (count, webauthn) == (0, 1) {
        let challenge = flow_webauthn::prepare(&mut tx, req.headers, user_id, entry.stage).await?;
        (json!([challenge.json()]), challenge.into_context(&context))
    } else {
        if webauthn != 0 {
            return Err(Decline("validation devices"));
        }
        let devices = code_devices(&mut tx, user_id, count, false).await?;
        stage_allows(&mut tx, entry.stage, &devices).await?;
        let challenges: Vec<_> = devices.iter().map(Challenged::of).collect();
        (
            json!(challenges.iter().map(challenge_json).collect::<Vec<_>>()),
            with_challenge(&context, &challenges, true),
        )
    };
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
    fill_challenge(&mut challenge, device_challenges);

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
        let data = origin.session(&request.wrapped, history, plan.pickle(2, context));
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

fn fill_challenge(challenge: &mut Value, device_challenges: Value) {
    challenge["component"] = json!("ak-stage-authenticator-validate");
    challenge["device_challenges"] = device_challenges;
    challenge["configuration_stages"] = json!([]);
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

#[derive(PartialEq, Eq)]
enum Match {
    Static { device: i32, token: i32 },
    Totp { device: i32, step: i64, drift: i16 },
}

fn throttle_elapsed(count: i32, failed_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    let Some(failed_at) = failed_at.filter(|_| count > 0_i32) else {
        return true;
    };
    // Both pinned device classes have a factor of one. Stay with Django
    // when the delay cannot be represented.
    let delay = u32::try_from(count - 1_i32)
        .ok()
        .and_then(|exponent| 2_i64.checked_pow(exponent))
        .and_then(TimeDelta::try_seconds);
    delay.is_some_and(|delay| now.signed_duration_since(failed_at) >= delay)
}

async fn match_code(
    conn: &mut PgConnection,
    devices: &[Device],
    code: &str,
    now: DateTime<Utc>,
) -> Result<Option<Match>, Decline> {
    for device in devices {
        let row = device.row();
        if !throttle_elapsed(
            row.throttling_failure_count,
            row.throttling_failure_timestamp,
            now,
        ) {
            return Err(Decline("validation device throttled"));
        }
        match device {
            Device::Static(_) => {
                let token: Option<i32> = sqlx::query_scalar(
                    "SELECT id FROM authentik_stages_authenticator_static_statictoken \
                     WHERE device_id = $1 AND token = $2 ORDER BY id LIMIT 1",
                )
                .bind(row.id)
                .bind(code)
                .fetch_optional(&mut *conn)
                .await
                .map_err(flow_plan::db)?;
                if let Some(token) = token {
                    return Ok(Some(Match::Static {
                        device: row.id,
                        token,
                    }));
                }
            }
            Device::Totp(device) => {
                let Some(PyInt::Small(code)) =
                    py::py_int(code).map_err(|_| Decline("validation code"))?
                else {
                    continue;
                };
                let Ok(code) = u64::try_from(code) else {
                    continue;
                };
                let key = hex::decode(&device.key).map_err(|_| Decline("validation device key"))?;
                let totp = ak_auth::otp::Totp {
                    key: &key,
                    step: i64::from(device.step),
                    t0: device.t0,
                    digits: u32::try_from(device.digits)
                        .map_err(|_| Decline("validation digits"))?,
                    drift: i64::from(device.drift),
                };
                if let Some((step, drift)) = totp.verify(
                    code,
                    now.timestamp(),
                    i64::from(device.tolerance),
                    device.last_t.saturating_add(1),
                ) {
                    let drift = i16::try_from(drift).map_err(|_| Decline("validation drift"))?;
                    return Ok(Some(Match::Totp {
                        device: row.id,
                        step,
                        drift,
                    }));
                }
            }
        }
    }
    Ok(None)
}

async fn save_static(
    conn: &mut PgConnection,
    id: i32,
    now: DateTime<Utc>,
    accepted: bool,
) -> Result<Device, Decline> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE authentik_stages_authenticator_static_staticdevice \
         SET last_updated = $2, last_used = CASE WHEN $3 THEN $2 ELSE last_used END, \
             throttling_failure_count = CASE WHEN $3 THEN 0 ELSE throttling_failure_count + 1 END, \
             throttling_failure_timestamp = CASE WHEN $3 THEN NULL ELSE $2 END \
         WHERE id = $1 RETURNING {DEVICE_COLUMNS}"
    )))
    .bind(id)
    .bind(now)
    .bind(accepted)
    .fetch_one(conn)
    .await
    .map(Device::Static)
    .map_err(flow_plan::db)
}

async fn audit_device(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    tenant: uuid::Uuid,
    http: &HttpRequest<'_>,
    device: &Device,
    now: DateTime<Utc>,
) -> Result<(), Decline> {
    let geoip = &ctx.sessions.ok_or(Decline("no GeoIP settings"))?.geoip;
    let kwargs = serde_json::Map::from_iter([("model".to_owned(), device_dict(device))]);
    ak_events::event::new_from_http(
        conn,
        tenant,
        Action::Known("model_updated"),
        "authentik.events.middleware",
        kwargs,
        None,
        Some(http),
        Some(&UserRef::Anonymous),
        geoip,
        now,
    )
    .await
    .map(|_| ())
    .map_err(|_| Decline("device audit event"))
}

async fn retry_stage_name(
    conn: &mut PgConnection,
    entry: &flow_plan::Entry,
) -> Result<String, Decline> {
    sqlx::query_scalar(
        "SELECT s.name FROM authentik_flows_stage s \
         JOIN authentik_flows_flowstagebinding b ON b.stage_id = s.stage_uuid \
         WHERE s.stage_uuid = $1 AND b.policybindingmodel_ptr_id = $2 \
         AND b.invalid_response_action = 'retry'",
    )
    .bind(entry.stage)
    .bind(entry.pbm)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("validation invalid response action"))
}

async fn fail_totp(
    conn: &mut PgConnection,
    id: i32,
    now: DateTime<Utc>,
) -> Result<Device, Decline> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE authentik_stages_authenticator_totp_totpdevice \
         SET last_updated = $2, throttling_failure_count = throttling_failure_count + 1, \
             throttling_failure_timestamp = $2 \
         WHERE id = $1 RETURNING {DEVICE_COLUMNS}, {TOTP_COLUMNS}"
    )))
    .bind(id)
    .bind(now)
    .fetch_one(conn)
    .await
    .map(Device::Totp)
    .map_err(flow_plan::db)
}

async fn audit_retry(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    tenant: uuid::Uuid,
    http: &HttpRequest<'_>,
    devices: &[Device],
    user: (i32, &str),
    stage: (uuid::Uuid, &str),
) -> Result<(), Decline> {
    let mut event_time = ctx.now;
    for device in devices {
        let id = device.row().id;
        let saved = match device {
            Device::Static(_) => save_static(conn, id, ctx.now, false).await?,
            Device::Totp(_) => fail_totp(conn, id, ctx.now).await?,
        };
        audit_device(conn, ctx, tenant, http, &saved, event_time).await?;
        event_time = event_time
            .checked_add_signed(TimeDelta::microseconds(1))
            .ok_or(Decline("device audit timestamp"))?;
    }
    let (user_id, username) = user;
    let (stage_id, stage_name) = stage;
    let geoip = &ctx.sessions.ok_or(Decline("no GeoIP settings"))?.geoip;
    let kwargs = serde_json::Map::from_iter([
        ("username".to_owned(), json!(username)),
        (
            "stage".to_owned(),
            write::model_dict(
                "authentik_stages_authenticator_validate",
                "authenticatorvalidatestage",
                &json!(stage_id.simple().to_string()),
                stage_name,
            ),
        ),
        (METHOD_ARGS.to_owned(), json!({"device_class": "totp"})),
    ]);
    ak_events::event::new_from_http(
        conn,
        tenant,
        Action::Known("login_failed"),
        "authentik.events.signals",
        kwargs,
        None,
        Some(http),
        Some(&UserRef::Id(user_id)),
        geoip,
        event_time,
    )
    .await
    .map_err(|_| Decline("validation login failed event"))?;
    super::flow_login::update_score(conn, ctx, tenant, http.client_ip, username, -1).await?;
    super::flow_login::update_score(conn, ctx, tenant, http.client_ip, username, -1).await
}

/// The POST of a code.
///
/// # Errors
///
/// A [`Decline`] for a request or device state outside the supported flow.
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
    if let Ok(assertion) = serde_json::from_slice::<flow_webauthn::Submission<'_>>(req.body) {
        return Box::pin(flow_webauthn::post(ctx, req, query, assertion, throttle)).await;
    }
    let input: CodeSubmission =
        serde_json::from_slice(req.body).map_err(|_| Decline("validation submission payload"))?;
    if input.component != "ak-stage-authenticator-validate"
        || input.code.is_empty()
        || input.code.len() > 100
        || !input
            .code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Decline("validation submission fields"));
    }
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
    let before = devices(&mut tx, user_id, false).await?;
    stage_allows(&mut tx, entry.stage, &before).await?;
    let challenges: Vec<_> = before.iter().map(Challenged::of).collect();
    if !origin.is_at(
        &data,
        history.clone(),
        plan.pickle(2, challenged(&context, &challenges)),
    ) {
        return Err(Decline("validation session state"));
    }
    let accepted = match_code(&mut tx, &before, &input.code, ctx.now).await?;
    let retry_stage = if accepted.is_none() {
        if drf::language(req.headers) != Some(drf::Language::English) {
            return Err(Decline("validation retry language"));
        }
        Some(retry_stage_name(&mut tx, &entry).await?)
    } else {
        None
    };
    let session_users = SessionUsers::from_session(
        &*ak_pickle::loads(&data).map_err(|_| Decline("session pickle"))?,
    )
    .map_err(|_| Decline("validation session users"))?;
    let brand = write::brand(ctx, req).await?;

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
        let locked = devices(&mut tx, user_id, true).await?;
        if locked != before || match_code(&mut tx, &locked, &input.code, ctx.now).await? != accepted {
            return Err(Decline("validation device changed"));
        }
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
        let Some(accepted) = accepted else {
            let stage_name = retry_stage.as_deref().ok_or(Decline("validation retry stage"))?;
            audit_retry(
                &mut tx, ctx, tenant.uuid, &http, &locked,
                (user_id, &username), (entry.stage, stage_name),
            )
            .await?;
            let mut writes = Vec::new();
            let mut challenge = flow_password::user_info_challenge(
                &mut tx,
                ctx,
                &tenant.avatars,
                http.brand.as_ref().map(|brand| brand.uuid),
                &flow,
                &request,
                user_id,
                &mut writes,
            )
            .await?;
            fill_challenge(
                &mut challenge,
                json!(challenges.iter().map(challenge_json).collect::<Vec<_>>()),
            );
            challenge["response_errors"] = json!({
                "code": [{
                    "string": "Invalid Token. Please ensure the time on your device is accurate and try again.",
                    "code": "invalid",
                }],
            });
            crate::cache::apply(&mut tx, &writes).await?;
            let data = origin.session(
                &request.wrapped, history, plan.pickle(2, challenged(&context, &challenges)),
            );
            save_session(&mut tx, ctx, &request.key, data).await?;
            return flow_password::challenge_answer(ctx, req, &challenge, &request.key, &request.agent);
        };
        let mut updated_at = ctx.now;
        let saved = match accepted {
            Match::Static { device, token } => {
                // StaticToken is excluded from AuditMiddleware.
                let deleted = sqlx::query(
                    "DELETE FROM authentik_stages_authenticator_static_statictoken \
                     WHERE id = $1 AND device_id = $2 AND token = $3",
                )
                .bind(token)
                .bind(device)
                .bind(&input.code)
                .execute(&mut *tx)
                .await
                .map_err(flow_plan::db)?;
                if deleted.rows_affected() != 1 {
                    return Err(Decline("recovery token changed"));
                }
                save_static(&mut tx, device, ctx.now, true).await?
            }
            Match::Totp { device, step, drift } => {
                if let Some(Device::Static(row)) = locked.first() {
                    let missed = save_static(&mut tx, row.id, ctx.now, false).await?;
                    audit_device(&mut tx, ctx, tenant.uuid, &http, &missed, updated_at).await?;
                    // Store the verification order even at PostgreSQL's
                    // microsecond precision.
                    updated_at = updated_at
                        .checked_add_signed(TimeDelta::microseconds(1))
                        .ok_or(Decline("device audit timestamp"))?;
                }
                // `verify_token` saves first; `validate` saves last_used without audit.
                sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "UPDATE authentik_stages_authenticator_totp_totpdevice SET last_t = $2, drift = $3, \
                     throttling_failure_count = 0, throttling_failure_timestamp = NULL, \
                     last_used = $4, last_updated = $4 WHERE id = $1 RETURNING {DEVICE_COLUMNS}, {TOTP_COLUMNS}"
                )))
                .bind(device)
                .bind(step)
                .bind(drift)
                .bind(ctx.now)
                .fetch_one(&mut *tx)
                .await
                .map(Device::Totp)
                .map_err(flow_plan::db)?
            }
        };
        audit_device(&mut tx, ctx, tenant.uuid, &http, &saved, updated_at).await?;
        let context = validated(&challenged(&context, &challenges), &saved)?;
        let mut history = history;
        history.push(plan.pickle(2, context.clone()));
        let data = origin.session(&request.wrapped, history, plan.pickle(3, context));
        save_session(&mut tx, ctx, &request.key, data).await?;
        super::flow_login::redirect_to_self(ctx, req, &request.key, &request.agent)
    }
    .await;
    match written {
        Ok(answer) => flow_executor::commit(tx, answer).await,
        Err(reason) => flow_executor::abandon(tx, reason).await,
    }
}

#[cfg(test)]
mod tests {
    use super::throttle_elapsed;
    use chrono::{DateTime, TimeDelta};

    #[test]
    fn throttle_uses_django_exponential_delay() {
        let failed_at = DateTime::UNIX_EPOCH;
        let later = |millis| failed_at + TimeDelta::milliseconds(millis);
        assert!(!throttle_elapsed(1, Some(failed_at), later(999)));
        assert!(throttle_elapsed(1, Some(failed_at), later(1000)));
        assert!(!throttle_elapsed(2, Some(failed_at), later(1999)));
        assert!(throttle_elapsed(2, Some(failed_at), later(2000)));
        assert!(throttle_elapsed(2, None, failed_at));
        assert!(!throttle_elapsed(64, Some(failed_at), later(2000)));
    }
}
