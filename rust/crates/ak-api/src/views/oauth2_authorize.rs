//! `OAuth2` `authorize` for a logged-in session (P3 / M11).
//!
//! `AuthorizationFlowInitView` (a `BufferedPolicyAccessView`) for
//! `response_type=code` in query mode: the parameters, the provider and its
//! application, `user_has_access` (static bindings, no cache), the login
//! event, the scope descriptions and `FlowPlanner.plan` of the provider's
//! authorization flow, served only from a warm planner cache whose plan has
//! no binding (so the planner writes nothing), then `plan.to_redirect` with
//! the in-memory `OAuthFulfillmentStage` as the only, silent stage:
//! the `AUTHORIZE_APPLICATION` event, the `AuthorizationCode`, and the
//! redirect to the client. `stage_ok()` runs twice (in the stage's
//! `redirect()` and in `to_redirect`), so two plans join the session's
//! history; `cancel()` deletes the `plan` key `to_redirect` set. See
//! CHECKPOINT Batch 57 for the characterization.
//!
//! PKCE (`code_challenge`, `code_challenge_method`) is stored on the code as
//! `create_code` does.
//!
//! A warm empty authorization flow also supports `prompt=consent`. It
//! saves the in-memory consent and fulfillment stages for Django to run.

use ak_auth::session::{RequestUser, SESSION_COOKIE_NAME};
use ak_events::event::{Action, HttpRequest, SessionUsers, UserRef};
use ak_pickle::{
    Value as Pickle,
    write::{Edit, Obj},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, SubsecRound as _, TimeDelta, TimeZone as _, Utc};
use http::header;
use serde_json::{Map, json};
use sqlx::Row as _;
use uuid::Uuid;

use super::{
    flow_consent::{ApprovedConsent, TOKEN as CONSENT_TOKEN},
    flow_executor,
    flow_password::SessionRequest,
    flow_plan, flows_instances, oauth2_consent_models,
};
use crate::{
    Answer, Decline, cache,
    drf::{self, ApiRequest, Context},
    policy::{self, Mode},
    py::QueryDict,
    pyjson::PyJson,
    session, write,
};

/// The path `AuthorizationFlowInitView` answers.
pub(crate) const PATH: &str = "/application/o/authorize/";

/// The parameters used by the authorization code paths supported here.
const PARAMS: &[&str] = &[
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "prompt",
];

/// `SCOPE_GITHUB`: these get extra, untranslated scope descriptions.
const GITHUB_SCOPES: &[&str] = &["user", "read:user", "user:email", "read:org"];

/// The module `Event.new` records for the authorization event.
const EVENT_APP: &str = "authentik.providers.oauth2.views.authorize";

pub(super) const SESSION_KEY_PLAN: &str = "authentik/flows/plan";
pub(super) const SESSION_KEY_GET: &str = "authentik/flows/get";
pub(super) const SESSION_KEY_HISTORY: &str = "authentik/flows/history";
const SESSION_LOGIN_EVENT: &str = "login_event";

/// The request's `OAuthAuthorizationParams`, as far as reproduced.
struct Params {
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    consent: bool,
    /// The PKCE challenge and its method, when the client sent one.
    challenge: Option<(String, String)>,
}

/// `check_code_challenge`, and what `create_code` stores: a challenge with
/// a supported method (`plain` when none is given). An empty challenge is
/// no challenge; another method is Django's error redirect.
fn code_challenge(
    challenge: Option<String>,
    method: Option<String>,
) -> Result<Option<(String, String)>, Decline> {
    let Some(challenge) = challenge.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    let method = method.unwrap_or_else(|| "plain".to_owned());
    if matches!(method.as_str(), "plain" | "S256") {
        Ok(Some((challenge, method)))
    } else {
        Err(Decline("authorize code challenge method"))
    }
}

fn params(query: &QueryDict) -> Result<Params, Decline> {
    if !query.contains_only(PARAMS) {
        return Err(Decline("authorize parameters"));
    }
    let single = |key: &str| -> Result<Option<String>, Decline> {
        match query.getlist(key).as_slice() {
            [] => Ok(None),
            [value] => Ok(Some((*value).to_owned())),
            _ => Err(Decline("authorize repeated parameter")),
        }
    };
    if single("response_type")?.as_deref() != Some("code") {
        return Err(Decline("authorize response type"));
    }
    let consent = match single("prompt")?.as_deref() {
        None => false,
        Some("consent") => true,
        _ => return Err(Decline("authorize prompt")),
    };
    if consent && (query.contains("code_challenge") || query.contains("code_challenge_method")) {
        return Err(Decline("authorize consent PKCE"));
    }
    Ok(Params {
        consent,
        client_id: single("client_id")?
            .filter(|id| !id.is_empty())
            .ok_or(Decline("authorize client id"))?,
        redirect_uri: single("redirect_uri")?
            .filter(|uri| !uri.is_empty())
            .ok_or(Decline("authorize redirect uri"))?,
        scope: single("scope")?.unwrap_or_default(),
        state: single("state")?,
        nonce: single("nonce")?,
        challenge: code_challenge(single("code_challenge")?, single("code_challenge_method")?)?,
    })
}

/// `set(scope.split())`, for scopes of printable ASCII and spaces only
/// (where `str.split()` and an ASCII split agree), deduplicated.
fn requested_scopes(scope: &str) -> Result<Vec<String>, Decline> {
    if !scope.chars().all(|c| c == ' ' || c.is_ascii_graphic()) {
        return Err(Decline("authorize scope characters"));
    }
    let mut scopes: Vec<String> = Vec::new();
    for item in scope.split(' ').filter(|s| !s.is_empty()) {
        if !scopes.iter().any(|s| s == item) {
            scopes.push(item.to_owned());
        }
    }
    Ok(scopes)
}

/// `check_scope`: no scope asks for every configured one, others are cut
/// down to the configured ones. Sorted: Python's set order is per process.
fn granted_scopes(requested: Vec<String>, configured: &[String]) -> Vec<String> {
    let mut scopes = if requested.is_empty() {
        configured.to_vec()
    } else {
        requested
            .into_iter()
            .filter(|s| configured.contains(s))
            .collect()
    };
    scopes.sort();
    scopes.dedup();
    scopes
}

/// The HTTP(S) redirect shapes both native paths can safely hand off.
fn redirect_parts(redirect_uri: &str) -> Result<(&str, &str), Decline> {
    let invalid = Decline("authorize redirect uri shape");
    let (base, query) = redirect_uri.split_once('?').unwrap_or((redirect_uri, ""));
    let (scheme, rest) = base.split_once("://").ok_or(invalid)?;
    let netloc = rest.split('/').next().unwrap_or_default();
    let safe = |c: char, extra: &str| c.is_ascii_alphanumeric() || extra.contains(c);
    if !matches!(scheme, "http" | "https")
        || netloc.is_empty()
        || !rest.chars().all(|c| safe(c, "-._~/:@!$&'()*+,;="))
        || !query.chars().all(|c| safe(c, "-._~=&"))
    {
        return Err(invalid);
    }
    Ok((base, query))
}

/// `create_response_uri` in query mode: `urlunsplit` of the redirect URI
/// with `urlencode(parse_qs(query) | {"code": code, "state": [state]},
/// doseq=True)`, and `iri_to_uri` for `Location`. Only URIs whose parts
/// these leave as they are (no percent-encoding, no fragment) are served.
fn response_uri(redirect_uri: &str, code: &str, state: &str) -> Result<String, Decline> {
    let (base, query) = redirect_parts(redirect_uri)?;
    // `parse_qs` without blank values: fields without `=` or a value go.
    let mut fields: Vec<(String, Vec<String>)> = Vec::new();
    for field in query.split('&') {
        let Some((name, value)) = field.split_once('=') else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        match fields.iter_mut().find(|(n, _)| n == name) {
            Some((_, values)) => values.push(value.to_owned()),
            None => fields.push((name.to_owned(), vec![value.to_owned()])),
        }
    }
    for (name, value) in [("code", code), ("state", state)] {
        match fields.iter_mut().find(|(n, _)| n == name) {
            Some((_, values)) => *values = vec![value.to_owned()],
            None => fields.push((name.to_owned(), vec![value.to_owned()])),
        }
    }
    let encoded: Vec<String> = fields
        .iter()
        .flat_map(|(name, values)| {
            values.iter().map(move |value| {
                format!(
                    "{}={}",
                    flow_executor::quote_plus(name),
                    flow_executor::quote_plus(value)
                )
            })
        })
        .collect();
    Ok(format!("{base}?{}", encoded.join("&")))
}

fn is_global(value: &Pickle, module: &str, name: &str) -> bool {
    matches!(value, Pickle::Global { module: m, name: n } if m == module && n == name)
}

/// A `datetime` in UTC as `datetime.__reduce_ex__` pickles it: the packed
/// bytes and `timezone(timedelta(0))`.
fn utc_datetime(value: &Pickle) -> Result<DateTime<Utc>, Decline> {
    let invalid = Decline("login event created");
    let Pickle::Object(object) = value else {
        return Err(invalid);
    };
    let object = object.borrow();
    if !is_global(&object.callable, "datetime", "datetime") || object.state.is_some() {
        return Err(invalid);
    }
    let args = object.args.items().ok_or(invalid)?;
    let [Pickle::Bytes(packed), Pickle::Object(tz)] = args.as_slice() else {
        return Err(invalid);
    };
    let tz = tz.borrow();
    let offset = tz.args.items().ok_or(invalid)?;
    let [Pickle::Object(delta)] = offset.as_slice() else {
        return Err(invalid);
    };
    let delta = delta.borrow();
    let zero = delta
        .args
        .items()
        .is_some_and(|parts| parts.iter().all(|p| matches!(p, Pickle::Int(0))));
    if !is_global(&tz.callable, "datetime", "timezone")
        || !is_global(&delta.callable, "datetime", "timedelta")
        || !zero
    {
        return Err(invalid);
    }
    let [y0, y1, month, day, hour, minute, second, m0, m1, m2] = packed.as_slice() else {
        return Err(invalid);
    };
    let year = i32::from(u16::from_be_bytes([*y0, *y1]));
    let micros = u32::from_be_bytes([0, *m0, *m1, *m2]);
    Utc.with_ymd_and_hms(
        year,
        u32::from(*month),
        u32::from(*day),
        u32::from(*hour),
        u32::from(*minute),
        u32::from(*second),
    )
    .single()
    .and_then(|t| t.checked_add_signed(TimeDelta::microseconds(i64::from(micros))))
    .filter(|_| micros < 1_000_000)
    .ok_or(invalid)
}

/// `get_login_event(request).created`: the session's pickled `Event`.
fn login_event_created(session: &Pickle) -> Result<DateTime<Utc>, Decline> {
    let invalid = Decline("session login event");
    let Some(Pickle::Object(event)) = session.get(SESSION_LOGIN_EVENT) else {
        return Err(invalid);
    };
    let event = event.borrow();
    let label = event
        .args
        .items()
        .and_then(|args| args.first().and_then(Pickle::items))
        .ok_or(invalid)?;
    let is_event = matches!(label.as_slice(),
        [Pickle::Str(app), Pickle::Str(model)] if app == "authentik_events" && model == "Event");
    if !is_global(&event.callable, "django.db.models.base", "model_unpickle") || !is_event {
        return Err(invalid);
    }
    let created = event
        .state
        .as_ref()
        .and_then(|state| state.get("created"))
        .ok_or(invalid)?;
    utc_datetime(&created)
}

/// The cached plan `FlowPlanner.plan` returns: one for `flow` without
/// bindings or markers, so the plan is the fulfillment stage alone.
fn empty_cached_plan(encoded: &str, flow: Uuid) -> Result<(), Decline> {
    let invalid = Decline("authorize cached plan");
    let data = STANDARD.decode(encoded).map_err(|_| invalid)?;
    let pickle = ak_pickle::loads(&data).map_err(|_| invalid)?;
    let Pickle::Object(plan) = &*pickle else {
        return Err(invalid);
    };
    let plan = plan.borrow();
    if !is_global(&plan.callable, "authentik.flows.planner", "FlowPlan") {
        return Err(invalid);
    }
    let state = plan.state.as_ref().and_then(Pickle::items).ok_or(invalid)?;
    let [_, slots] = state.as_slice() else {
        return Err(invalid);
    };
    let empty = |key: &str| {
        slots
            .get(key)
            .and_then(|v| v.items())
            .is_some_and(|items| items.is_empty())
    };
    let flow_pk = slots.get("flow_pk");
    if flow_pk.as_ref().and_then(Pickle::as_str) != Some(flow.simple().to_string().as_str())
        || !empty("bindings")
        || !empty("markers")
    {
        return Err(invalid);
    }
    Ok(())
}

/// The provider for `client_id` and its application.
struct Provider {
    id: i32,
    redirect_uris: String,
    access_code_validity: String,
    authorization_flow: Uuid,
    application: Uuid,
    application_name: String,
    policy_engine_mode: String,
}

async fn provider(conn: &mut sqlx::PgConnection, client_id: &str) -> Result<Provider, Decline> {
    // `filter(...).first()` and `get_object_or_404(...)`: a second provider
    // with this client id makes Django answer 500.
    let rows = sqlx::query(
        "SELECT o.provider_ptr_id, o._redirect_uris::text, o.access_code_validity, \
         p.authorization_flow_id, a.policybindingmodel_ptr_id, a.name, m.policy_engine_mode \
         FROM authentik_providers_oauth2_oauth2provider o \
         JOIN authentik_core_provider p ON p.id = o.provider_ptr_id \
         LEFT JOIN authentik_core_application a ON a.provider_id = p.id \
         LEFT JOIN authentik_policies_policybindingmodel m ON m.pbm_uuid = a.policybindingmodel_ptr_id \
         WHERE o.client_id = $1",
    )
    .bind(client_id)
    .fetch_all(conn)
    .await
    .map_err(flow_plan::db)?;
    let [row] = rows.as_slice() else {
        return Err(Decline("authorize provider"));
    };
    let some = |value: Option<Uuid>| value.ok_or(Decline("authorize provider application"));
    Ok(Provider {
        id: row.try_get(0).map_err(flow_plan::db)?,
        redirect_uris: row.try_get(1).map_err(flow_plan::db)?,
        access_code_validity: row.try_get(2).map_err(flow_plan::db)?,
        authorization_flow: some(row.try_get(3).map_err(flow_plan::db)?)?,
        application: some(row.try_get(4).map_err(flow_plan::db)?)?,
        application_name: row
            .try_get::<Option<String>, _>(5)
            .map_err(flow_plan::db)?
            .ok_or(Decline("authorize provider application"))?,
        policy_engine_mode: row
            .try_get::<Option<String>, _>(6)
            .map_err(flow_plan::db)?
            .ok_or(Decline("authorize provider application"))?,
    })
}

/// `check_redirect_uri` against strict entries only: a regex entry is
/// declined, whatever its place.
fn redirect_allowed(redirect_uris: &str, redirect_uri: &str) -> Result<(), Decline> {
    let entries: Vec<serde_json::Value> =
        serde_json::from_str(redirect_uris).map_err(|_| Decline("authorize redirect uris"))?;
    let mut found = false;
    for entry in &entries {
        let mode = entry
            .get("matching_mode")
            .and_then(serde_json::Value::as_str);
        let url = entry.get("url").and_then(serde_json::Value::as_str);
        match (mode, url) {
            (Some("strict"), Some(url)) => found |= url == redirect_uri,
            _ => return Err(Decline("authorize redirect uri mode")),
        }
    }
    if found {
        Ok(())
    } else {
        Err(Decline("authorize redirect uri mismatch"))
    }
}

/// The provider's scope mappings: `(scope_name, description)` by name.
async fn scope_mappings(
    conn: &mut sqlx::PgConnection,
    provider: i32,
) -> Result<Vec<(String, String)>, Decline> {
    sqlx::query_as(
        "SELECT s.scope_name, s.description FROM authentik_core_provider_property_mappings r \
         JOIN authentik_providers_oauth2_scopemapping s ON s.propertymapping_ptr_id = r.propertymapping_id \
         WHERE r.provider_id = $1 ORDER BY s.scope_name",
    )
    .bind(provider)
    .fetch_all(conn)
    .await
    .map_err(flow_plan::db)
}

/// The authorization flow `FlowPlanner` plans without a policy.
async fn authorization_flow(conn: &mut sqlx::PgConnection, flow: Uuid) -> Result<(), Decline> {
    let found: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM authentik_flows_flow f WHERE f.flow_uuid = $1 \
         AND f.designation = 'authorization' \
         AND f.authentication IN ('none', 'require_authenticated') \
         AND NOT EXISTS (SELECT 1 FROM authentik_policies_policybinding p \
                         WHERE p.target_id = f.policybindingmodel_ptr_id AND p.enabled))",
    )
    .bind(flow)
    .fetch_one(conn)
    .await
    .map_err(flow_plan::db)?;
    if found {
        Ok(())
    } else {
        Err(Decline("authorize flow designation or policy"))
    }
}

/// A cold planner cache: the flow plans to nothing without stage bindings.
async fn unbound_flow(conn: &mut sqlx::PgConnection, flow: Uuid) -> Result<(), Decline> {
    let bound: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM authentik_flows_flowstagebinding WHERE target_id = $1)",
    )
    .bind(flow)
    .fetch_one(conn)
    .await
    .map_err(flow_plan::db)?;
    if bound {
        Err(Decline("authorize flow stages"))
    } else {
        Ok(())
    }
}

/// The session the middlewares resolve to the user, with what saving it
/// after the view needs.
pub(super) struct LiveSession {
    pub(super) key: String,
    pub(super) user_id: i32,
    pub(super) data: Vec<u8>,
    save: ak_auth::session::SessionSave,
    expiry_age: Option<f64>,
}

pub(super) async fn live_session(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    tx: &mut sqlx::PgConnection,
    client_ip: &str,
) -> Result<LiveSession, Decline> {
    let settings = ctx.sessions.ok_or(Decline("sessions not configured"))?;
    let cookie = drf::cookie_value(req.headers, SESSION_COOKIE_NAME)?
        .ok_or(Decline("authorize without a session cookie"))?;
    let key = ak_auth::session::session_key(Some(&cookie), ctx.secret_key, ctx.now)
        .map_err(|_| Decline("authorize session cookie"))?
        .ok_or(Decline("authorize session cookie"))?;
    // Locked first: the middlewares then read the row as it stays.
    let row: Option<(Vec<u8>, i32)> = sqlx::query_as(
        "SELECT s.session_data, a.user_id FROM authentik_core_session s \
         JOIN authentik_core_authenticatedsession a ON a.session_id = s.session_key \
         WHERE s.session_key = $1 AND s.expires > $2 FOR UPDATE OF s NOWAIT",
    )
    .bind(&key)
    .bind(ctx.now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let (data, user_id) = row.ok_or(Decline("authorize session"))?;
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
    if resolved.user != RequestUser::User(user_id)
        || resolved.session_key.as_deref() != Some(key.as_str())
        || resolved.set_last_ip.is_some()
    {
        return Err(Decline("authorize session user"));
    }
    let save = resolved
        .save_if_modified
        .ok_or(Decline("authorize session save not reproduced"))?;
    Ok(LiveSession {
        key,
        user_id,
        data,
        save,
        expiry_age: resolved.expiry_age,
    })
}

/// `GET /application/o/authorize/` for a logged-in session.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced, before anything is written.
#[expect(
    clippy::too_many_lines,
    reason = "one Django request, kept in its order"
)]
pub(crate) async fn get(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Answer, Decline> {
    if ctx.web_path != "/"
        || req.method != "GET"
        || !req.body.is_empty()
        || req.headers.contains_key(header::AUTHORIZATION)
    {
        return Err(Decline("authorize request inputs"));
    }
    drf::admit_page(req)?;
    let query = QueryDict::parse(req.query).map_err(|_| Decline("too many fields"))?;
    let params = params(&query)?;
    if params.consent && drf::language(req.headers) != Some(drf::Language::English) {
        return Err(Decline("authorize consent language"));
    }
    let tenant = drf::tenant(ctx, req).await?;
    let brand = write::brand(ctx, req).await?;
    let (ip, agent) = write::client(req)?;
    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    // A busy configuration stays with Django.
    sqlx::query(
        "LOCK TABLE authentik_flows_flow, authentik_flows_flowstagebinding, \
         authentik_policies_policybinding, authentik_policies_policybindingmodel, \
         authentik_core_application, authentik_core_provider, \
         authentik_providers_oauth2_oauth2provider, authentik_core_provider_property_mappings, \
         authentik_providers_oauth2_scopemapping IN SHARE MODE NOWAIT",
    )
    .execute(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let live = live_session(ctx, req, &mut tx, &ip).await?;
    let (auth_time, session_users, keeps_history) = {
        let pickled = ak_pickle::loads(&live.data).map_err(|_| Decline("session pickle"))?;
        // `cancel()` would delete these.
        if pickled.get(SESSION_KEY_PLAN).is_some() || pickled.get(SESSION_KEY_GET).is_some() {
            return Err(Decline("authorize session flow state"));
        }
        // Without one (a login an application started), `stage_ok()`
        // appends to a list nobody keeps.
        let keeps_history = match pickled.get(SESSION_KEY_HISTORY) {
            None => false,
            Some(Pickle::List(_)) => true,
            Some(_) => return Err(Decline("authorize session history")),
        };
        (
            login_event_created(&pickled)?,
            SessionUsers::from_session(&pickled).map_err(|_| Decline("authorize session users"))?,
            keeps_history,
        )
    };

    let provider = provider(&mut tx, &params.client_id).await?;
    redirect_allowed(&provider.redirect_uris, &params.redirect_uri)?;
    let mappings = scope_mappings(&mut tx, provider.id).await?;
    let configured: Vec<String> = mappings.iter().map(|(name, _)| name.clone()).collect();
    let scopes = granted_scopes(requested_scopes(&params.scope)?, &configured);
    if scopes.iter().any(|s| GITHUB_SCOPES.contains(&s.as_str())) {
        return Err(Decline("authorize github scopes"));
    }
    let permissions: Vec<(String, String)> = mappings
        .into_iter()
        .filter(|(name, _)| scopes.contains(name))
        .collect();
    let mode = Mode::parse(&provider.policy_engine_mode)?;
    let policy_ip = (!req.headers.contains_key("x-authentik-outpost-token")).then_some(ip.as_str());
    if !policy::authorize_passing(
        &mut tx,
        ctx,
        provider.application,
        mode,
        live.user_id,
        &live.key,
        policy_ip,
    )
    .await?
    {
        return Err(Decline("authorize access denied"));
    }
    authorization_flow(&mut tx, provider.authorization_flow).await?;
    let cache_key = format!(
        "goauthentik.io/flows/planner/{}#{}",
        provider.authorization_flow, live.user_id
    );
    let cached = cache::get_live_encoded(&mut tx, ctx.now, &cache_key).await?;
    if let Some(cached) = &cached {
        empty_cached_plan(cached, provider.authorization_flow)?;
    } else {
        unbound_flow(&mut tx, provider.authorization_flow).await?;
    }
    if params.consent {
        redirect_parts(&params.redirect_uri)?;
        if cached.is_none() {
            return Err(Decline("authorize consent cache"));
        }
        let (data, location) = consent_plan(
            &mut tx,
            ctx,
            &live,
            &provider,
            &params,
            &query,
            &permissions,
        )
        .await?;
        let answer = redirect_answer(ctx, req, &live, &agent, location).await?;
        save_authorize_session(&mut tx, ctx, &live, data).await?;
        return flow_executor::commit(tx, answer).await;
    }
    let cache_timeout = ctx
        .root_config
        .ok_or(Decline("authorize cache settings"))?
        .cache_timeout_flows;
    if cache_timeout <= 0 {
        return Err(Decline("authorize cache settings"));
    }
    let cache_expires = TimeDelta::try_seconds(cache_timeout)
        .and_then(|timeout| ctx.now.checked_add_signed(timeout))
        .ok_or(Decline("authorize cache expiry"))?
        .trunc_subsecs(0);
    let code = Uuid::new_v4().simple().to_string();
    let location = response_uri(
        &params.redirect_uri,
        &code,
        params.state.as_deref().unwrap_or_default(),
    )?;
    let context = fulfilled_context(&provider.application_name, &permissions);
    let history = history_entries(
        provider.authorization_flow,
        &context,
        ak_events::DJANGO_VERSION,
    );
    let edits = if keeps_history {
        vec![Edit::Append {
            key: SESSION_KEY_HISTORY.to_owned(),
            items: history,
        }]
    } else {
        Vec::new()
    };
    let data = ak_pickle::write::edit(&live.data, &edits)
        .map_err(|_| Decline("authorize session edit"))?;
    let answer = redirect_answer(ctx, req, &live, &agent, location).await?;

    let http = HttpRequest {
        path: req.path,
        method: req.method,
        query_string: req.query,
        user_agent: &agent,
        request_id: Some(&req.request_id),
        brand,
        user: Some(UserRef::Id(live.user_id)),
        session: Some(session_users),
        client_ip: &ip,
    };
    let grant = CodeGrant {
        params: &params,
        provider: &provider,
        live: &live,
        auth_time,
        scopes: &scopes,
    };
    if let Err(reason) = write_code(&mut tx, ctx, tenant.uuid, &http, &code, grant).await {
        return flow_executor::abandon(tx, reason).await;
    }
    save_authorize_session(&mut tx, ctx, &live, data).await?;
    // Django's entry also holds this request's context, which every later
    // `FlowPlanner.plan` replaces; it is not stored here.
    if cached.is_none() {
        let plan = flow_plan(
            provider.authorization_flow,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        let encoded = STANDARD.encode(ak_pickle::write::dumps(&plan));
        if flow_executor::publish_cache(&mut tx, &cache_key, encoded, cache_expires, ctx.now)
            .await
            .is_err()
        {
            return flow_executor::abandon(tx, Decline("authorize planner cache busy")).await;
        }
    }
    flow_executor::commit(tx, answer).await
}

struct CodeGrant<'a> {
    params: &'a Params,
    provider: &'a Provider,
    live: &'a LiveSession,
    auth_time: DateTime<Utc>,
    scopes: &'a [String],
}

async fn write_code(
    conn: &mut sqlx::PgConnection,
    ctx: &Context<'_>,
    tenant: Uuid,
    http: &HttpRequest<'_>,
    code: &str,
    grant: CodeGrant<'_>,
) -> Result<(), Decline> {
    let CodeGrant {
        params,
        provider,
        live,
        auth_time,
        scopes,
    } = grant;
    let settings = ctx.sessions.ok_or(Decline("authorize session settings"))?;
    let validity = ak_auth::python::timedelta_seconds(&provider.access_code_validity)
        .filter(|s| s.is_finite() && *s >= 0.0_f64 && s.fract() == 0.0_f64)
        .ok_or(Decline("authorize access code validity"))?;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::as_conversions,
        reason = "a whole, checked number of seconds"
    )]
    let expires = ctx
        .now
        .checked_add_signed(TimeDelta::try_seconds(validity as i64).ok_or(Decline("validity"))?)
        .ok_or(Decline("authorize code expiry"))?;
    // `InitialPermissionsMiddleware` on the code, the event and its task.
    let subject = ak_rbac::Subject::load(ctx.pool, live.user_id, None)
        .await
        .map_err(|_| Decline("authorize user"))?;
    let mut created_models = vec![("authentik_providers_oauth2", "authorizationcode")];
    created_models.extend_from_slice(write::SIDE_EFFECT_MODELS);
    if write::initial_permissions_apply(ctx, &drf::User::Authenticated(subject), &created_models)
        .await?
    {
        return Err(Decline("authorize initial permissions"));
    }
    let kwargs = Map::from_iter([
        (
            "authorized_application".to_owned(),
            write::model_dict(
                "authentik_core",
                "application",
                &json!(provider.application.simple().to_string()),
                &provider.application_name,
            ),
        ),
        (
            "flow".to_owned(),
            json!(provider.authorization_flow.simple().to_string()),
        ),
        ("scopes".to_owned(), json!(scopes.join(" "))),
    ]);
    ak_events::event::new_from_http(
        conn,
        tenant,
        Action::Known("authorize_application"),
        EVENT_APP,
        kwargs,
        None,
        Some(http),
        Some(&UserRef::Id(live.user_id)),
        &settings.geoip,
        ctx.now,
    )
    .await
    .map_err(|_| Decline("authorize event not reproduced"))?;
    sqlx::query(
        "INSERT INTO authentik_providers_oauth2_authorizationcode (expires, expiring, _scope, \
         code, nonce, code_challenge, code_challenge_method, provider_id, user_id, revoked, \
         auth_time, session_id) VALUES ($1, true, $2, $3, $4, $9, $10, $5, $6, false, $7, $8)",
    )
    .bind(expires)
    .bind(scopes.join(" "))
    .bind(code)
    .bind(params.nonce.as_deref())
    .bind(provider.id)
    .bind(live.user_id)
    .bind(auth_time)
    .bind(&live.key)
    .bind(params.challenge.as_ref().map(|(challenge, _)| challenge))
    .bind(params.challenge.as_ref().map(|(_, method)| method))
    .execute(conn)
    .await
    .map_err(flow_plan::db)?;
    Ok(())
}

pub(super) async fn save_authorize_session(
    conn: &mut sqlx::PgConnection,
    ctx: &Context<'_>,
    live: &LiveSession,
    data: Vec<u8>,
) -> Result<(), Decline> {
    let saved = sqlx::query(
        "UPDATE authentik_core_session SET session_data = $1, expires = $2, expiring = true, \
         last_ip = $3::inet, last_used = $4 WHERE session_key = $5",
    )
    .bind(data)
    .bind(live.save.expires)
    .bind(&live.save.last_ip)
    .bind(ctx.now)
    .bind(&live.key)
    .execute(conn)
    .await
    .map_err(flow_plan::db)?;
    if saved.rows_affected() != 1 {
        return Err(Decline("authorize session changed"));
    }
    Ok(())
}

async fn redirect_answer(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    live: &LiveSession,
    agent: &str,
    location: String,
) -> Result<Answer, Decline> {
    let cookies = session_cookies(ctx, req, live, agent, 302).await?;
    let mut headers = drf::view_headers();
    for (name, value) in &mut headers {
        if *name == "content-type" {
            "text/html; charset=utf-8".clone_into(value);
        }
    }
    headers.push(("location", location));
    headers.extend(cookies.into_iter().map(|c| ("set-cookie", c)));
    Ok(Answer {
        status: 302,
        headers,
        body: Vec::new(),
    })
}

/// Session middleware response for a modified, authenticated session.
pub(super) async fn session_cookies(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    live: &LiveSession,
    agent: &str,
    status: u16,
) -> Result<Vec<String>, Decline> {
    let settings = ctx.sessions.ok_or(Decline("authorize session settings"))?;
    let install_id = ak_auth::session::install_id(ctx.pool)
        .await
        .map_err(|_| Decline("install id"))?;
    let secure = ak_auth::cookie::session_is_secure(
        session::request_is_secure(req),
        req.headers.get(header::HOST).and_then(|h| h.to_str().ok()),
        settings.debug,
        agent,
    );
    let uid = ak_auth::cookie::user_uid(live.user_id, &install_id);
    let effect = ak_auth::cookie::session_process_response(
        &ak_auth::cookie::SessionResponse {
            had_cookie: true,
            accessed: true,
            modified: true,
            empty: false,
            session_key: Some(&live.key),
            user_uid: Some(&uid),
            expiry_age: live.expiry_age,
            status,
            secure,
            web_path: ctx.web_path,
            cookie_domain: settings.cookie_domain.as_deref(),
        },
        ctx.secret_key,
        session::now_seconds(ctx),
    )
    .map_err(|_| Decline("authorize session cookie"))?;

    Ok(effect.cookies)
}

/// The session starts at the consent stage. No code exists before approval.
async fn consent_plan(
    conn: &mut sqlx::PgConnection,
    ctx: &Context<'_>,
    live: &LiveSession,
    provider: &Provider,
    params: &Params,
    query: &QueryDict,
    permissions: &[(String, String)],
) -> Result<(Vec<u8>, String), Decline> {
    let flow = provider.authorization_flow;
    let slug: String =
        sqlx::query_scalar("SELECT slug FROM authentik_flows_flow WHERE flow_uuid = $1")
            .bind(flow)
            .fetch_one(&mut *conn)
            .await
            .map_err(flow_plan::db)?;
    if slug.is_empty()
        || !slug
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Decline("authorize consent flow slug"));
    }
    let context = consent_context(conn, provider, params, permissions).await?;
    let version = ak_events::DJANGO_VERSION;
    let stage = Uuid::new_v4();
    let consent_stage = unsaved_model(
        "authentik_stages_consent",
        "ConsentStage",
        Vec::new(),
        vec![
            ("stage_uuid", Obj::uuid(stage.as_u128())),
            ("name", Obj::str("OAuth2 Provider In-memory consent stage")),
            ("stage_ptr_id", Obj::None),
            (
                "mode",
                enum_member(
                    "authentik.stages.consent.models",
                    "ConsentMode",
                    "always_require",
                ),
            ),
            ("consent_expire_in", Obj::str("weeks=4")),
        ],
        version,
    );
    let bindings = vec![
        in_memory_binding(
            stage,
            Uuid::new_v4(),
            Uuid::new_v4(),
            consent_stage,
            version,
        ),
        fulfillment_binding(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), version),
    ];
    let plan = flow_plan(
        flow,
        bindings,
        context,
        vec![stage_marker(), stage_marker()],
    );
    let data = ak_pickle::write::edit(
        &live.data,
        &[Edit::Set {
            key: SESSION_KEY_PLAN.to_owned(),
            value: plan,
        }],
    )
    .map_err(|_| Decline("authorize consent session edit"))?;

    let subject = ak_rbac::Subject::load(ctx.pool, live.user_id, None)
        .await
        .map_err(|_| Decline("authorize consent user"))?;
    let pk = flow.to_string();
    let object = ak_rbac::Object {
        model: flows_instances::MODEL,
        pk: &pk,
    };
    let perm = "authentik_flows.inspect_flow";
    let inspect = ak_rbac::has_perm(ctx.pool, &subject, perm, Some(&object))
        .await
        .map_err(|_| Decline("authorize consent inspector"))?
        || ak_rbac::has_perm(ctx.pool, &subject, perm, None)
            .await
            .map_err(|_| Decline("authorize consent inspector"))?;
    let mut fields = query
        .keys()
        .into_iter()
        .filter_map(|key| {
            query.get(key).map(|value| {
                format!(
                    "{}={}",
                    flow_executor::quote_plus(key),
                    flow_executor::quote_plus(value)
                )
            })
        })
        .collect::<Vec<_>>();
    if inspect {
        fields.push("inspector=available".to_owned());
    }
    Ok((data, format!("/if/flow/{slug}/?{}", fields.join("&"))))
}

async fn consent_context(
    conn: &mut sqlx::PgConnection,
    provider: &Provider,
    params: &Params,
    permissions: &[(String, String)],
) -> Result<Vec<(Obj, Obj)>, Decline> {
    let (app, oauth_provider) =
        oauth2_consent_models::load(conn, provider.application, provider.id).await?;
    let mut context = fulfilled_context(&provider.application_name, permissions);
    context.insert(1, (Obj::str("application"), app));
    let scope = permissions
        .iter()
        .map(|(id, _)| Obj::str(id))
        .collect::<Vec<_>>();
    context.insert(
        2,
        (
            Obj::str("goauthentik.io/providers/oauth2/params"),
            consent_params(params, scope, oauth_provider),
        ),
    );
    Ok(context)
}

fn fulfillment_params(query: &QueryDict) -> Result<Params, Decline> {
    let mut fields = Vec::new();
    for key in query.keys() {
        if key == "inspector" {
            if query.getlist(key).as_slice() != ["available"] {
                return Err(Decline("consent fulfillment inspector"));
            }
        } else {
            for value in query.getlist(key) {
                fields.push(format!(
                    "{}={}",
                    flow_executor::quote_plus(key),
                    flow_executor::quote_plus(value),
                ));
            }
        }
    }
    let query =
        QueryDict::parse(&fields.join("&")).map_err(|_| Decline("consent fulfillment query"))?;
    let params = params(&query)?;
    if !params.consent {
        return Err(Decline("consent fulfillment prompt"));
    }
    Ok(params)
}

pub(super) async fn fulfill_consent(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    live: &LiveSession,
    request: &SessionRequest,
    approved: ApprovedConsent,
) -> Result<Answer, Decline> {
    let params = fulfillment_params(&request.wrapped)?;
    let provider = provider(&mut tx, &params.client_id).await?;
    if provider.authorization_flow != approved.flow {
        return Err(Decline("consent authorization provider flow"));
    }
    authorization_flow(&mut tx, approved.flow).await?;
    redirect_allowed(&provider.redirect_uris, &params.redirect_uri)?;
    let mappings = scope_mappings(&mut tx, provider.id).await?;
    let configured: Vec<String> = mappings.iter().map(|(name, _)| name.clone()).collect();
    let scopes = granted_scopes(requested_scopes(&params.scope)?, &configured);
    if scopes.iter().any(|s| GITHUB_SCOPES.contains(&s.as_str())) {
        return Err(Decline("consent fulfillment scopes"));
    }
    let permissions: Vec<_> = mappings
        .into_iter()
        .filter(|(name, _)| scopes.contains(name))
        .collect();
    let expected = consent_context(&mut tx, &provider, &params, &permissions).await?;
    let actual = approved
        .context
        .into_iter()
        .filter(|(key, _)| !matches!(key, Obj::Str(name) if name == CONSENT_TOKEN))
        .collect();
    if !flow_plan::same_values(
        &ak_pickle::write::dumps(&Obj::Dict(expected)),
        &ak_pickle::write::dumps(&Obj::Dict(actual)),
        &["_state"],
    ) {
        return Err(Decline("consent fulfillment parameters changed"));
    }
    let (auth_time, session_users) = {
        let session =
            ak_pickle::loads(&live.data).map_err(|_| Decline("consent session pickle"))?;
        (
            login_event_created(&session)?,
            SessionUsers::from_session(&session).map_err(|_| Decline("consent session users"))?,
        )
    };
    let tenant = drf::tenant(ctx, req).await?;
    let brand = write::brand(ctx, req).await?;
    let code = Uuid::new_v4().simple().to_string();
    let location = response_uri(
        &params.redirect_uri,
        &code,
        params.state.as_deref().unwrap_or_default(),
    )?;
    let body = PyJson::Object(vec![
        ("to".to_owned(), PyJson::Str(location)),
        ("final_redirect".to_owned(), PyJson::Bool(false)),
        ("component".to_owned(), PyJson::str("xak-flow-redirect")),
    ])
    .dumps();
    let mut answer = drf::raw_json(200, body, "GET, POST, HEAD, OPTIONS");
    for (name, value) in &mut answer.headers {
        if *name == "x-frame-options" {
            "SAMEORIGIN".clone_into(value);
        }
    }
    let cookies = session_cookies(ctx, req, live, &request.agent, 200).await?;
    answer
        .headers
        .extend(cookies.into_iter().map(|cookie| ("set-cookie", cookie)));
    let http = HttpRequest {
        path: req.path,
        method: req.method,
        query_string: req.query,
        user_agent: &request.agent,
        request_id: Some(&req.request_id),
        brand,
        user: Some(UserRef::Id(live.user_id)),
        session: Some(session_users),
        client_ip: &request.ip,
    };
    let grant = CodeGrant {
        params: &params,
        live,
        provider: &provider,
        auth_time,
        scopes: &scopes,
    };
    if let Err(reason) = write_code(&mut tx, ctx, tenant.uuid, &http, &code, grant).await {
        return flow_executor::abandon(tx, reason).await;
    }
    save_authorize_session(&mut tx, ctx, live, approved.session).await?;
    flow_executor::commit(tx, answer).await
}

fn consent_params(params: &Params, scope: Vec<Obj>, provider: Obj) -> Obj {
    let set = |items| Obj::Reduce {
        callable: Box::new(Obj::global("builtins", "set")),
        args: vec![Obj::List(items)],
        state: None,
    };
    let string = |value: Option<&str>| value.map_or(Obj::None, Obj::str);
    let fields = [
        ("client_id", Obj::str(&params.client_id)),
        ("redirect_uri", Obj::str(&params.redirect_uri)),
        ("response_type", Obj::str("code")),
        (
            "response_mode",
            enum_member("authentik.providers.oauth2.models", "ResponseMode", "query"),
        ),
        ("scope", set(scope)),
        ("state", string(params.state.as_deref())),
        ("nonce", string(params.nonce.as_deref())),
        ("prompt", set(vec![Obj::str("consent")])),
        (
            "grant_type",
            enum_member(
                "authentik.providers.oauth2.models",
                "GrantTypes",
                "authorization_code",
            ),
        ),
        ("provider", provider),
        ("request", Obj::None),
        ("max_age", Obj::None),
        ("code_challenge", Obj::None),
        ("code_challenge_method", Obj::str("plain")),
    ];
    Obj::NewObj {
        cls: Box::new(Obj::global(
            "authentik.providers.oauth2.views.authorize",
            "OAuthAuthorizationParams",
        )),
        args: Vec::new(),
        state: Some(Box::new(Obj::Tuple(vec![
            Obj::None,
            Obj::Dict(
                fields
                    .into_iter()
                    .map(|(key, value)| (Obj::str(key), value))
                    .collect(),
            ),
        ]))),
    }
}

/// `model_unpickle` for an unsaved instance whose relation was assigned:
/// `ModelState` has no `adding` and `db = "default"`.
fn unsaved_model(
    app_label: &str,
    object_name: &str,
    fields_cache: Vec<(Obj, Obj)>,
    fields: Vec<(&str, Obj)>,
    django_version: &str,
) -> Obj {
    let model_state = Obj::NewObj {
        cls: Box::new(Obj::global("django.db.models.base", "ModelState")),
        args: Vec::new(),
        state: Some(Box::new(Obj::Dict(vec![
            (Obj::interned("db"), Obj::interned("default")),
            (Obj::interned("fields_cache"), Obj::Dict(fields_cache)),
        ]))),
    };
    let mut state = vec![(Obj::interned("_state"), model_state)];
    state.extend(fields.into_iter().map(|(k, v)| (Obj::interned(k), v)));
    state.push((Obj::interned("_django_version"), Obj::str(django_version)));
    Obj::Reduce {
        callable: Box::new(Obj::global("django.db.models.base", "model_unpickle")),
        args: vec![Obj::Tuple(vec![Obj::str(app_label), Obj::str(object_name)])],
        state: Some(Box::new(Obj::Dict(state))),
    }
}

/// An enum member as `Enum.__reduce_ex__` pickles it: `cls(value)`.
fn enum_member(module: &str, name: &str, value: &str) -> Obj {
    Obj::Reduce {
        callable: Box::new(Obj::global(module, name)),
        args: vec![Obj::str(value)],
        state: None,
    }
}

/// `FlowStageBinding(stage=in_memory_stage(OAuthFulfillmentStage))`.
pub(super) fn fulfillment_binding(stage: Uuid, pbm: Uuid, fsb: Uuid, django_version: &str) -> Obj {
    let name = Obj::Reduce {
        callable: Box::new(Obj::global(
            "django.utils.functional",
            "_lazy_proxy_unpickle",
        )),
        args: vec![
            Obj::global("django.utils.translation", "gettext"),
            Obj::Tuple(vec![Obj::str(
                "Dynamic In-memory stage: Final stage, restores params from Flow.",
            )]),
            Obj::Dict(Vec::new()),
            Obj::global("builtins", "str"),
        ],
        state: None,
    };
    let stage_obj = unsaved_model(
        "authentik_flows",
        "Stage",
        Vec::new(),
        vec![
            ("stage_uuid", Obj::uuid(stage.as_u128())),
            ("name", name),
            (
                "__in_memory_type",
                Obj::global(
                    "authentik.providers.oauth2.views.authorize",
                    "OAuthFulfillmentStage",
                ),
            ),
        ],
        django_version,
    );
    in_memory_binding(stage, pbm, fsb, stage_obj, django_version)
}

fn in_memory_binding(
    stage: Uuid,
    pbm: Uuid,
    fsb: Uuid,
    stage_obj: Obj,
    django_version: &str,
) -> Obj {
    unsaved_model(
        "authentik_flows",
        "FlowStageBinding",
        vec![(Obj::str("stage"), stage_obj)],
        vec![
            ("pbm_uuid", Obj::uuid(pbm.as_u128())),
            (
                "policy_engine_mode",
                enum_member("authentik.policies.models", "PolicyEngineMode", "any"),
            ),
            ("policybindingmodel_ptr_id", Obj::None),
            ("fsb_uuid", Obj::uuid(fsb.as_u128())),
            ("target_id", Obj::None),
            ("stage_id", Obj::uuid(stage.as_u128())),
            ("evaluate_on_plan", Obj::Bool(false)),
            ("re_evaluate_policies", Obj::Bool(true)),
            (
                "invalid_response_action",
                enum_member("authentik.flows.models", "InvalidResponseAction", "retry"),
            ),
            ("order", Obj::None),
        ],
        django_version,
    )
}

/// The authorization flow's context after the stage popped its params and
/// application.
pub(super) fn fulfilled_context(
    app_name: &str,
    permissions: &[(String, String)],
) -> Vec<(Obj, Obj)> {
    vec![
        (Obj::str("is_sso"), Obj::Bool(true)),
        (
            Obj::str("consent_header"),
            Obj::Str(format!("You're about to sign into {app_name}.")),
        ),
        (
            Obj::str("consent_permissions"),
            Obj::List(
                permissions
                    .iter()
                    .map(|(id, name)| {
                        Obj::Dict(vec![
                            (Obj::str("id"), Obj::str(id)),
                            (Obj::str("name"), Obj::str(name)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]
}

/// A `FlowPlan` as its dataclass `__reduce_ex__` pickles it.
pub(super) fn flow_plan(
    flow: Uuid,
    bindings: Vec<Obj>,
    context: Vec<(Obj, Obj)>,
    markers: Vec<Obj>,
) -> Obj {
    Obj::NewObj {
        cls: Box::new(Obj::global("authentik.flows.planner", "FlowPlan")),
        args: Vec::new(),
        state: Some(Box::new(Obj::Tuple(vec![
            Obj::None,
            Obj::Dict(vec![
                (
                    Obj::interned("flow_pk"),
                    Obj::Str(flow.simple().to_string()),
                ),
                (Obj::interned("bindings"), Obj::List(bindings)),
                (Obj::interned("context"), Obj::Dict(context)),
                (Obj::interned("markers"), Obj::List(markers)),
            ]),
        ]))),
    }
}

/// The two history entries the silent fulfillment's `stage_ok()` calls add.
pub(super) fn history_entries(
    flow: Uuid,
    context: &[(Obj, Obj)],
    django_version: &str,
) -> Vec<Obj> {
    let binding = fulfillment_binding(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        django_version,
    );
    vec![
        flow_plan(flow, vec![binding], context.to_vec(), vec![stage_marker()]),
        flow_plan(flow, Vec::new(), context.to_vec(), Vec::new()),
    ]
}

pub(super) fn stage_marker() -> Obj {
    Obj::NewObj {
        cls: Box::new(Obj::global("authentik.flows.markers", "StageMarker")),
        args: Vec::new(),
        state: None,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn code_challenge_follows_check_code_challenge() {
        let check = |challenge: Option<&str>, method: Option<&str>| {
            super::code_challenge(challenge.map(str::to_owned), method.map(str::to_owned)).ok()
        };
        let stored =
            |challenge: &str, method: &str| Some((challenge.to_owned(), method.to_owned()));
        assert_eq!(check(Some("c"), Some("S256")), Some(stored("c", "S256")));
        assert_eq!(check(Some("c"), None), Some(stored("c", "plain")));
        assert_eq!(check(Some(""), Some("S512")), Some(None));
        assert_eq!(check(None, Some("S256")), Some(None));
        assert_eq!(check(Some("c"), Some("S512")), None);
        assert_eq!(check(Some("c"), Some("")), None);
    }

    #[test]
    fn response_uri_matches_urlencode_of_parse_qs() {
        // `urlunsplit(...)` as CPython computes it for these inputs.
        assert_eq!(
            super::response_uri("https://a.test/cb?x=1", "c0de", "s1").ok(),
            Some("https://a.test/cb?x=1&code=c0de&state=s1".to_owned())
        );
        assert_eq!(
            super::response_uri("https://a.test/cb?x=1", "c0de", "a b/\u{fc}&").ok(),
            Some("https://a.test/cb?x=1&code=c0de&state=a+b%2F%C3%BC%26".to_owned())
        );
        // Blank values go; an existing `code` keeps its place.
        assert_eq!(
            super::response_uri("http://a.test/cb?code=old&y=&z&w=2&w=3", "n", "").ok(),
            Some("http://a.test/cb?code=n&w=2&w=3&state=".to_owned())
        );
        assert_eq!(
            super::response_uri("https://a.test", "n", "").ok(),
            Some("https://a.test?code=n&state=".to_owned())
        );
        for declined in [
            "https://a.test/cb#f",
            "https://a.test/c%20b",
            "HTTPS://a.test/cb",
            "app://cb",
            "https:///cb",
            "https://a.test/cb?x=%41",
        ] {
            assert_eq!(
                super::response_uri(declined, "n", "").ok(),
                None,
                "{declined}"
            );
        }
    }

    #[test]
    fn scopes_follow_check_scope() {
        let configured = [
            "email".to_owned(),
            "openid".to_owned(),
            "profile".to_owned(),
        ];
        let requested = super::requested_scopes("profile  openid offline_access openid").ok();
        assert_eq!(
            requested.map(|r| super::granted_scopes(r, &configured)),
            Some(vec!["openid".to_owned(), "profile".to_owned()])
        );
        assert_eq!(
            super::requested_scopes("")
                .ok()
                .map(|r| super::granted_scopes(r, &configured)),
            Some(configured.to_vec())
        );
        assert_eq!(super::requested_scopes("openid\temail").ok(), None);
    }

    #[test]
    fn login_event_created_reads_a_pickled_datetime() {
        use chrono::TimeZone as _;
        let created = chrono::Utc
            .with_ymd_and_hms(2026, 12, 7, 11, 6, 11)
            .single()
            .and_then(|t| t.checked_add_signed(chrono::TimeDelta::microseconds(405_353)));
        let Some(created) = created else {
            panic!("a valid date");
        };
        let Ok(date) = super::super::flow_pending_user::utc_datetime(created) else {
            panic!("a pickled date");
        };
        let event = ak_pickle::write::Obj::model(
            "authentik_events",
            "Event",
            vec![("created", date)],
            "5.2.17",
        );
        let session = ak_pickle::write::dumps(&ak_pickle::write::Obj::Dict(vec![(
            ak_pickle::write::Obj::str("login_event"),
            event,
        )]));
        let value = ak_pickle::loads(&session).ok();
        assert_eq!(
            value.and_then(|v| super::login_event_created(&v).ok()),
            Some(created)
        );
    }

    #[test]
    fn history_entries_read_back_as_two_plans() {
        let flow = uuid::Uuid::from_u128(7);
        let context = super::fulfilled_context("P3 Implicit", &[("email".into(), "Email".into())]);
        let entries = super::history_entries(flow, &context, "5.2.17");
        let data = ak_pickle::write::dumps(&ak_pickle::write::Obj::List(entries));
        let value = ak_pickle::loads(&data).expect("pickle");
        let plans = value.items().expect("list");
        assert_eq!(plans.len(), 2);
        assert_eq!(
            ak_pickle::type_name(&plans[0]),
            "authentik.flows.planner.FlowPlan"
        );
    }
}
