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
    flow_session::Origin,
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

/// The authenticator validation GET: skipped for a user without devices,
/// the challenge of a TOTP device (`flow_mfa`).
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
    let origin = Origin::read(&data)?;
    let identified = origin.context(vec![(Obj::str("pending_user"), user)]);
    let context = origin.context(authenticated_context(authenticated, score));
    let history = vec![
        plan.pickle(0, identified.clone()),
        plan.pickle(1, context.clone()),
    ];
    if !origin.is_at(&data, history.clone(), plan.pickle(2, context.clone())) {
        return Err(Decline("authenticator validation session state"));
    }
    let has_devices: bool = sqlx::query_scalar(DEVICE_TABLES)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    if has_devices {
        return Box::pin(super::flow_mfa::challenge_get(
            ctx, req, tx, request, data, origin, plan, history, context, user_id, throttle,
        ))
        .await;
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
        let mut skipped = context.clone();
        skipped.push((Obj::str(DEVICE_CHALLENGES), Obj::List(Vec::new())));
        let mut history = history.clone();
        history.push(plan.pickle(2, skipped.clone()));
        let data = origin.session(&request.wrapped, history, plan.pickle(3, skipped));
        save_session(&mut tx, ctx, &request.key, data).await
    }
    .await;
    if let Err(reason) = written {
        return flow_executor::abandon(tx, reason).await;
    }
    let Ok(answer) = redirect_to_self(ctx, req, &request.key, &request.agent) else {
        return flow_executor::abandon(tx, Decline("validation session cookie")).await;
    };
    flow_executor::commit(tx, answer).await
}

/// `COOKIE_NAME_KNOWN_DEVICE`.
const KNOWN_DEVICE_COOKIE: &str = "authentik_device";

/// A stored JSON value as the Python object `json.loads` gives.
fn json_obj(value: &serde_json::Value) -> Result<Obj, Decline> {
    use serde_json::Value;
    Ok(match value {
        Value::Null => Obj::None,
        Value::Bool(b) => Obj::Bool(*b),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(int), _) => Obj::Int(i128::from(int)),
            // GeoIP coordinates.
            (None, Some(float)) => Obj::Float(float),
            (None, None) => return Err(Decline("login event number")),
        },
        Value::String(s) => Obj::str(s),
        Value::Array(items) => Obj::List(items.iter().map(json_obj).collect::<Result<_, _>>()?),
        Value::Object(map) => Obj::Dict(
            map.iter()
                .map(|(k, v)| Ok((Obj::str(k), json_obj(v)?)))
                .collect::<Result<_, Decline>>()?,
        ),
    })
}

/// The saved `Event` as `request.session[SESSION_LOGIN_EVENT]` pickles it.
async fn event_pickle(conn: &mut sqlx::PgConnection, event: uuid::Uuid) -> Result<Obj, Decline> {
    use sqlx::Row as _;
    let row = sqlx::query(
        "SELECT expiring, \"user\"::text, action, app, context::text, host(client_ip), created, \
         brand::text, expires FROM authentik_events_event WHERE event_uuid = $1",
    )
    .bind(event)
    .fetch_one(conn)
    .await
    .map_err(flow_plan::db)?;
    let json = |i: usize| -> Result<Obj, Decline> {
        let text: String = row.try_get(i).map_err(flow_plan::db)?;
        json_obj(&serde_json::from_str(&text).map_err(|_| Decline("login event JSON"))?)
    };
    let text = |i: usize| -> Result<Obj, Decline> {
        row.try_get::<String, _>(i)
            .map(Obj::Str)
            .map_err(flow_plan::db)
    };
    let date = |i: usize| -> Result<Obj, Decline> {
        flow_pending_user::utc_datetime(row.try_get(i).map_err(flow_plan::db)?)
    };
    // Django's `Event` concrete field order.
    Ok(Obj::model(
        "authentik_events",
        "Event",
        vec![
            (
                "expiring",
                Obj::Bool(row.try_get(0).map_err(flow_plan::db)?),
            ),
            ("event_uuid", Obj::uuid(event.as_u128())),
            ("user", json(1)?),
            ("action", text(2)?),
            ("app", text(3)?),
            ("context", json(4)?),
            ("client_ip", text(5)?),
            ("created", date(6)?),
            ("brand", json(7)?),
            ("expires", date(8)?),
        ],
        ak_events::DJANGO_VERSION,
    ))
}

/// The `user_login` stage's settings the native login reproduces.
struct LoginStage {
    network_binding: String,
    geoip_binding: String,
    /// `remember_device` in whole seconds; under one second sets no cookie.
    remember_device: Option<i64>,
}

async fn login_stage(
    conn: &mut sqlx::PgConnection,
    stage: uuid::Uuid,
) -> Result<LoginStage, Decline> {
    let row: Option<(String, String, bool, String, String, String)> = sqlx::query_as(
        "SELECT session_duration, remember_me_offset, terminate_other_sessions, network_binding, \
         geoip_binding, remember_device FROM authentik_stages_user_login_userloginstage \
         WHERE stage_ptr_id = $1",
    )
    .bind(stage)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?;
    let (duration, offset, terminate, network_binding, geoip_binding, remember) =
        row.ok_or(Decline("login stage"))?;
    let zero = |text: &str| ak_auth::python::timedelta_seconds(text) == Some(0.0_f64);
    // A duration sets `_session_expiry` to an age, an offset asks to be remembered.
    if !zero(&duration) || !zero(&offset) || terminate {
        return Err(Decline("login stage options"));
    }
    let remember = ak_auth::python::timedelta_seconds(&remember)
        .filter(|seconds| seconds.fract() == 0.0_f64 && *seconds >= 0.0_f64)
        .ok_or(Decline("login stage remember device"))?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a whole, checked number of seconds"
    )]
    #[expect(clippy::as_conversions, reason = "a whole, checked number of seconds")]
    let remember = (remember >= 1.0_f64).then_some(remember as i64);
    Ok(LoginStage {
        network_binding,
        geoip_binding,
        remember_device: remember,
    })
}

/// Microseconds since the epoch as `datetime.timestamp()`'s float.
#[expect(
    clippy::cast_precision_loss,
    clippy::as_conversions,
    reason = "CPython computes the same double"
)]
fn micros_to_seconds(micros: i64) -> f64 {
    micros as f64 / 1_000_000.0_f64
}

/// `cookie_jwt_key`: `sha256(f"{install_id}:{stage.pk.hex}")`, hex.
fn known_device_key(install_id: &str, stage: uuid::Uuid) -> aws_lc_rs::hmac::Key {
    use sha2::{Digest as _, Sha256};
    let key = hex::encode(Sha256::digest(
        format!("{install_id}:{}", stage.simple()).as_bytes(),
    ));
    aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key.as_bytes())
}

/// `is_known_device`'s cookie branch: whether the token is a live one this
/// stage signed for the user. A token this stage did not sign is unknown; a
/// signed one of another shape than [`known_device_cookie`] writes declines.
fn is_known_device_token(
    token: &str,
    install_id: &str,
    stage: uuid::Uuid,
    uid: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<bool, Decline> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Claims {
        sub: String,
        exp: f64,
    }
    // `PyJWT`'s base64 is more lenient than ours: leave odd tokens to it.
    let odd = Decline("known device token");
    let (unsigned, signature) = token.rsplit_once('.').ok_or(odd)?;
    let (header, payload) = unsigned.split_once('.').ok_or(odd)?;
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| odd);
    let signature = decode(signature)?;
    if decode(header)? != br#"{"alg":"HS256","typ":"JWT"}"# {
        return Err(odd);
    }
    let payload = decode(payload)?;
    let key = known_device_key(install_id, stage);
    if aws_lc_rs::hmac::verify(&key, unsigned.as_bytes(), &signature).is_err() {
        return Ok(false);
    }
    let claims: Claims = serde_json::from_slice(&payload).map_err(|_| odd)?;
    // `int(exp) <= now`: expired.
    let live = claims.exp.trunc() > micros_to_seconds(now.timestamp_micros());
    Ok(live && claims.sub == uid)
}

/// `set_known_device_cookie`: `{"sub": uid, "exp": (now + delta).timestamp()}`
/// signed with `sha256(f"{install_id}:{stage.pk.hex}")`.
fn known_device_cookie(
    install_id: &str,
    stage: uuid::Uuid,
    uid: &str,
    seconds: i64,
    now: chrono::DateTime<chrono::Utc>,
    now_seconds: f64,
) -> Result<String, Decline> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let expiry = now
        .checked_add_signed(chrono::TimeDelta::seconds(seconds))
        .ok_or(Decline("known device expiry"))?;
    // `datetime.timestamp()`: a float with microseconds, `repr`-formatted.
    let micros = expiry.timestamp_micros();
    let mut exp = format!("{}", micros_to_seconds(micros));
    if !exp.contains(['.', 'e']) {
        exp.push_str(".0");
    }
    let payload = format!(
        "{{\"sub\":{},\"exp\":{exp}}}",
        serde_json::to_string(uid).map_err(|_| Decline("known device subject"))?
    );
    let unsigned = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let mac = aws_lc_rs::hmac::sign(&known_device_key(install_id, stage), unsigned.as_bytes());
    let value = format!("{unsigned}.{}", URL_SAFE_NO_PAD.encode(mac.as_ref()));
    #[expect(clippy::cast_precision_loss, reason = "a cookie age in seconds")]
    #[expect(clippy::as_conversions, reason = "a cookie age in seconds")]
    let max_age = seconds as f64;
    ak_auth::cookie::Cookie {
        name: KNOWN_DEVICE_COOKIE.to_owned(),
        value,
        max_age: Some(max_age),
        expires: None,
        path: Some("/".to_owned()),
        domain: None,
        secure: false,
        httponly: false,
        samesite: Some("Lax"),
    }
    .output(now_seconds)
    .map_err(|_| Decline("known device cookie"))
}

/// `update_score(request, identifier, amount)`: the reputation of this
/// client and identifier, within the tenant's limits.
pub(super) async fn update_score(
    conn: &mut sqlx::PgConnection,
    ctx: &Context<'_>,
    tenant: uuid::Uuid,
    ip: &str,
    identifier: &str,
    amount: i32,
) -> Result<(), Decline> {
    use ak_auth::binding::{asn_to_dict, city_to_dict};
    let geoip = &ctx.sessions.ok_or(Decline("no GeoIP settings"))?.geoip;
    // `city_dict(ip) or {}` and `asn_dict(ip) or {}`.
    let invalid = |_| Decline("reputation GeoIP lookup");
    let city = city_to_dict(geoip.city(ip).map_err(invalid)?.as_ref());
    let asn = asn_to_dict(geoip.asn(ip).map_err(invalid)?.as_ref());
    let expires = ctx
        .now
        .checked_add_signed(chrono::TimeDelta::seconds(86_400))
        .ok_or(Decline("reputation expiry"))?;
    sqlx::query(
        "WITH l AS (SELECT reputation_lower_limit AS low, reputation_upper_limit AS high, \
           GREATEST(reputation_lower_limit, LEAST(reputation_upper_limit, $9)) AS amount \
           FROM authentik_tenants_tenant WHERE tenant_uuid = $6) \
         INSERT INTO authentik_policies_reputation_reputation AS r (expiring, reputation_uuid, \
           identifier, ip, ip_geo_data, ip_asn_data, score, expires, updated) \
         SELECT true, $1, $2, $3::inet, $7, $8, l.amount, $4, $5 FROM l \
         ON CONFLICT (ip, identifier) DO UPDATE SET score = (SELECT GREATEST(l.low, \
           LEAST(l.high, r.score + l.amount)) FROM l), updated = EXCLUDED.updated",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(identifier)
    .bind(ip)
    .bind(expires)
    .bind(ctx.now)
    .bind(tenant)
    .bind(sqlx::types::Json(city))
    .bind(sqlx::types::Json(asn))
    .bind(amount)
    .execute(conn)
    .await
    .map_err(flow_plan::db)?;
    Ok(())
}

/// The `user_login` GET: `do_login`, `login()` and its receivers, then
/// `_flow_done`'s final redirect.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
#[expect(
    clippy::too_many_arguments,
    reason = "the executor's shared request state"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one Django request, kept in its order"
)]
pub(super) async fn login_get<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    mut tx: Transaction<'_, Postgres>,
    request: SessionRequest,
    data: Vec<u8>,
    user_id: i32,
    username: String,
    throttle: F,
) -> Result<Answer, Decline> {
    use ak_events::event::{Action, HttpRequest, UserRef};
    use serde_json::{Map, Value, json};
    // `_flow_done`: `next` must be a relative path `redirect()` keeps.
    let next = request
        .wrapped
        .get("next")
        .ok_or(Decline("login next"))?
        .to_owned();
    if !next.starts_with('/')
        || next.starts_with("//")
        || next.contains(['\\', '\r', '\n'])
        || ak_auth::url::urlsplit(&next)
            .map_or(true, |url| !url.scheme.is_empty() || !url.netloc.is_empty())
    {
        return Err(Decline("login next URL"));
    }
    let tenant = drf::tenant(ctx, req).await?;
    let brand = crate::write::brand(ctx, req).await?;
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
    let origin = Origin::read(&data)?;
    let identified = origin.context(vec![(Obj::str("pending_user"), user)]);
    let context = origin.context(authenticated_context(authenticated, score));
    // After the validation stage: skipped without devices, or a TOTP code.
    let mfa_device = match super::flow_mfa::challenged_device(&data)? {
        Some(challenged) => Some((
            super::flow_mfa::stored_device(&mut tx, user_id, challenged.id).await?,
            challenged,
        )),
        None => None,
    };
    let skipped = if let Some((device, challenged)) = &mfa_device {
        super::flow_mfa::validated(&super::flow_mfa::challenged(&context, challenged), device)?
    } else {
        let mut skipped = context.clone();
        skipped.push((Obj::str(DEVICE_CHALLENGES), Obj::List(Vec::new())));
        skipped
    };
    let mut history = vec![
        plan.pickle(0, identified.clone()),
        plan.pickle(1, context.clone()),
        plan.pickle(2, skipped.clone()),
    ];
    if !origin.is_at(&data, history.clone(), plan.pickle(3, skipped.clone())) {
        return Err(Decline("login session state"));
    }
    let entry = *plan.entries.get(3).ok_or(Decline("login binding"))?;
    let stage = login_stage(&mut tx, entry.stage).await?;
    // `is_known_device`, before `login()` adds this session.
    let known_session: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM authentik_core_authenticatedsession a \
         JOIN authentik_core_session s ON s.session_key = a.session_id \
         WHERE a.user_id = $1 AND s.last_ip = $2::inet)",
    )
    .bind(user_id)
    .bind(&request.ip)
    .fetch_one(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let install_id = ak_auth::session::install_id(&mut *tx)
        .await
        .map_err(|_| Decline("install id"))?;
    let uid = ak_auth::cookie::user_uid(user_id, &install_id);
    let geoip = &ctx.sessions.ok_or(Decline("no GeoIP settings"))?.geoip;
    let device = drf::cookie_value(req.headers, KNOWN_DEVICE_COOKIE)?;
    let known_device = known_session
        || match device {
            Some(token) => is_known_device_token(&token, &install_id, entry.stage, &uid, ctx.now)?,
            None => false,
        };

    let mut tx = flow_executor::admit(tx, throttle).await?;
    let now = ctx.now;
    let written = async {
        if flow_password::session_data(&mut tx, ctx, &request, true).await? != data {
            return Err(Decline("login session changed"));
        }
        let facts = PlanFacts {
            pending_user_has_backend: true,
            passkey_login: false,
        };
        if entry.reevaluate
            && !reevaluate(&mut tx, ctx, &entry, &request.key, user_id, facts).await?
        {
            return Err(Decline("login binding removed"));
        }
        // `do_login`: the known-device flag joins the method arguments.
        let mut final_context = skipped.clone();
        for (key, value) in &mut final_context {
            if matches!(key, Obj::Str(k) if k == "auth_method_args")
                && let Obj::Dict(args) = value
            {
                args.push((Obj::str("known_device"), Obj::Bool(known_device)));
            }
        }
        let mut method_args = Map::new();
        if let Some((device, _)) = &mfa_device {
            method_args.insert(
                "mfa_devices".to_owned(),
                json!([super::flow_mfa::device_dict(device)]),
            );
        }
        method_args.insert("known_device".to_owned(), json!(known_device));
        // `login()`: `cycle_key()` then the `user_logged_in` receivers.
        let new_key = flow_executor::new_session_key()?;
        let http = HttpRequest {
            path: req.path,
            method: req.method,
            query_string: req.query,
            user_agent: &request.agent,
            request_id: Some(&req.request_id),
            brand: brand.clone(),
            user: None,
            session: None,
            client_ip: &request.ip,
        };
        let kwargs = Map::from_iter([
            ("auth_method".to_owned(), json!("password")),
            ("auth_method_args".to_owned(), Value::Object(method_args)),
        ]);
        let written = ak_events::event::new_from_http(
            &mut tx,
            tenant.uuid,
            Action::Known("login"),
            "authentik.events.signals",
            kwargs,
            None,
            Some(&http),
            Some(&UserRef::Id(user_id)),
            geoip,
            now,
        )
        .await
        .map_err(|_| Decline("login event"))?;
        let event = event_pickle(&mut tx, written.event_uuid).await?;
        history.push(plan.pickle(3, final_context));
        let mut session = Vec::new();
        if let Some(history) = origin.history(history) {
            session.push((Obj::str("authentik/flows/history"), Obj::List(history)));
        }
        session.extend([
            (Obj::str("_session_expiry"), Obj::Int(0)),
            (
                Obj::str("authentik/stages/user_login/binding/net"),
                Obj::Str(stage.network_binding.clone()),
            ),
            (
                Obj::str("authentik/stages/user_login/binding/geo"),
                Obj::Str(stage.geoip_binding.clone()),
            ),
            (Obj::str("login_event"), event),
        ]);
        let session = ak_pickle::write::dumps(&Obj::Dict(session));
        sqlx::query(
            "INSERT INTO authentik_core_session (session_key, expires, expiring, session_data, \
             last_ip, last_user_agent, last_used) VALUES ($1, $2, true, $3, $4::inet, $5, $6)",
        )
        .bind(&new_key)
        .bind(flow_executor::session_expires(ctx)?)
        .bind(session)
        .bind(&request.ip)
        .bind(&request.agent)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
        sqlx::query("DELETE FROM authentik_core_session WHERE session_key = $1")
            .bind(&request.key)
            .execute(&mut *tx)
            .await
            .map_err(flow_plan::db)?;
        sqlx::query(
            "INSERT INTO authentik_core_authenticatedsession (session_id, uuid, user_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(&new_key)
        .bind(uuid::Uuid::new_v4())
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
        sqlx::query("UPDATE authentik_core_user SET last_login = $1 WHERE id = $2")
            .bind(now)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(flow_plan::db)?;
        update_score(&mut tx, ctx, tenant.uuid, &request.ip, &username, 1).await?;
        Ok(new_key)
    }
    .await;
    let new_key = match written {
        Ok(new_key) => new_key,
        Err(reason) => return flow_executor::abandon(tx, reason).await,
    };
    // `to_stage_response(..., final_redirect=True)` of `redirect(next)`.
    let mut answer = drf::json(
        200,
        &json!({"component": "xak-flow-redirect", "to": next, "final_redirect": true}),
        "GET, POST, HEAD, OPTIONS",
    );
    for (name, value) in &mut answer.headers {
        match *name {
            "x-frame-options" => "SAMEORIGIN".clone_into(value),
            // `CsrfViewMiddleware` sets the rotated cookie with
            // `patch_vary_headers(response, ("Cookie",))` before
            // `LocaleMiddleware` adds its header.
            "vary" if value == "Accept-Language, Cookie" => {
                "Cookie, Accept-Language".clone_into(value);
            }
            _ => {}
        }
    }
    let cookies = (|| -> Result<Vec<String>, Decline> {
        let settings = ctx.sessions.ok_or(Decline("executor session settings"))?;
        let mut cookies = Vec::new();
        if let Some(seconds) = stage.remember_device {
            cookies.push(known_device_cookie(
                &install_id,
                entry.stage,
                &uid,
                seconds,
                now,
                crate::session::now_seconds(ctx),
            )?);
        }
        let secure = ak_auth::cookie::session_is_secure(
            crate::session::request_is_secure(req),
            req.headers
                .get(http::header::HOST)
                .and_then(|h| h.to_str().ok()),
            settings.debug,
            &request.agent,
        );
        let csrf = ak_auth::csrf::CsrfState {
            cookie: Some(ak_auth::csrf::new_csrf_string()),
            needs_update: true,
        };
        let now_seconds = crate::session::now_seconds(ctx);
        cookies.extend(
            ak_auth::cookie::csrf_process_response(
                &csrf,
                crate::session::request_is_secure(req),
                ctx.web_path,
                now_seconds,
            )
            .map_err(|_| Decline("login csrf cookie"))?,
        );
        let effect = ak_auth::cookie::session_process_response(
            &ak_auth::cookie::SessionResponse {
                had_cookie: true,
                accessed: true,
                modified: true,
                empty: false,
                session_key: Some(&new_key),
                user_uid: Some(&uid),
                expiry_age: None,
                status: 200,
                secure,
                web_path: ctx.web_path,
                cookie_domain: settings.cookie_domain.as_deref(),
            },
            ctx.secret_key,
            now_seconds,
        )
        .map_err(|_| Decline("login session cookie"))?;
        cookies.extend(effect.cookies);
        Ok(cookies)
    })();
    let cookies = match cookies {
        Ok(cookies) => cookies,
        Err(reason) => return flow_executor::abandon(tx, reason).await,
    };
    answer
        .headers
        .extend(cookies.into_iter().map(|value| ("set-cookie", value)));
    flow_executor::commit(tx, answer).await
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::{is_known_device_token, known_device_cookie};

    #[test]
    fn a_known_device_token_is_bound_to_its_user_stage_and_lifetime() {
        let now = chrono::DateTime::from_timestamp(1_700_000_000, 250_000_000).expect("a date");
        let stage = uuid::Uuid::from_u128(7);
        let cookie = known_device_cookie("install", stage, "uid", 60, now, 1_700_000_000.25_f64)
            .expect("a cookie");
        let token = cookie
            .strip_prefix("authentik_device=")
            .and_then(|rest| rest.split(';').next())
            .expect("a token");
        let known = |token: &str, install: &str, stage, uid: &str, after| {
            is_known_device_token(token, install, stage, uid, now + TimeDelta::seconds(after)).ok()
        };
        assert_eq!(known(token, "install", stage, "uid", 0), Some(true));
        assert_eq!(known(token, "install", stage, "uid", 61), Some(false));
        assert_eq!(known(token, "install", stage, "other", 0), Some(false));
        assert_eq!(known(token, "other", stage, "uid", 0), Some(false));
        let other = uuid::Uuid::from_u128(8);
        assert_eq!(known(token, "install", other, "uid", 0), Some(false));
        assert_eq!(known("not-a-token", "install", stage, "uid", 0), None);
    }
}
