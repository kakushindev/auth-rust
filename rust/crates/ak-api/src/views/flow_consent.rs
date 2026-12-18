//! The one-time OAuth consent stage of an active authorization plan.

use ak_auth::{csrf, token::compare_digest};
use ak_pickle::{
    Value as Pickle,
    write::{Edit, Obj},
};
use http::header;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    flow_executor::{self, Flow},
    flow_password::{session_request, user_info_challenge},
    flow_plan,
    flow_session::{carry_consent, query_pickle},
    oauth2_authorize::{
        SESSION_KEY_GET, SESSION_KEY_HISTORY, SESSION_KEY_PLAN, flow_plan as plan_obj,
        fulfill_consent, live_session, save_authorize_session, session_cookies, stage_marker,
    },
};
use crate::{
    Answer, Decline,
    drf::{self, ApiRequest, Context},
    ojson::OJson,
    py::QueryDict,
    pyjson::PyJson,
    session, write,
};

pub(super) const TOKEN: &str = "goauthentik.io/stages/consent/token";

pub(crate) fn slug(path: &str) -> Option<&str> {
    let slug = path
        .strip_prefix("/api/v3/flows/executor/")?
        .strip_suffix('/')?;
    (!slug.is_empty()
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then_some(slug)
}

fn global(value: &Pickle, module: &str, name: &str) -> bool {
    matches!(value, Pickle::Global { module: m, name: n } if m == module && n == name)
}

fn object_state(value: &Pickle, module: &str, name: &str) -> Option<Pickle> {
    let Pickle::Object(object) = value else {
        return None;
    };
    let object = object.borrow();
    global(&object.callable, module, name).then_some(())?;
    object.state.clone()
}

fn stage(binding: &Pickle) -> Option<Pickle> {
    let state = object_state(binding, "django.db.models.base", "model_unpickle")?;
    if !matches!(state.get("target_id"), Some(Pickle::None)) {
        return None;
    }
    let model_state = object_state(&state.get("_state")?, "django.db.models.base", "ModelState")?;
    model_state.get("fields_cache")?.get("stage")
}

fn one_time_consent(binding: &Pickle) -> Option<()> {
    let stage = stage(binding)?;
    let fields = object_state(&stage, "django.db.models.base", "model_unpickle")?;
    let Pickle::Object(stage) = stage else {
        return None;
    };
    let args = stage.borrow().args.items()?;
    let [identity] = args.as_slice() else {
        return None;
    };
    let labels = identity.items()?;
    let [app, name] = labels.as_slice() else {
        return None;
    };
    let mode = fields.get("mode")?;
    let mode_value = match mode {
        Pickle::Object(object) => {
            let object = object.borrow();
            if !global(
                &object.callable,
                "authentik.stages.consent.models",
                "ConsentMode",
            ) {
                return None;
            }
            object.args.items()?.first()?.as_str()?.to_owned()
        }
        Pickle::Str(value) => value,
        _ => return None,
    };
    (app.as_str() == Some("authentik_stages_consent")
        && name.as_str() == Some("ConsentStage")
        && matches!(fields.get("stage_ptr_id"), Some(Pickle::None))
        && fields.get("name")?.as_str()? == "OAuth2 Provider In-memory consent stage"
        && mode_value == "always_require")
        .then_some(())
}

fn plain_markers(slots: &Pickle, count: usize) -> Option<()> {
    let markers = slots.get("markers")?.items()?;
    if markers.len() != count
        || !markers.iter().all(|value| {
            let Pickle::Object(marker) = value else {
                return false;
            };
            let marker = marker.borrow();
            marker.state.is_none()
                && global(&marker.callable, "authentik.flows.markers", "StageMarker")
        })
    {
        return None;
    }
    Some(())
}

fn fulfillment_stage(binding: &Pickle) -> Option<()> {
    let fields = object_state(&stage(binding)?, "django.db.models.base", "model_unpickle")?;
    global(
        &fields.get("__in_memory_type")?,
        "authentik.providers.oauth2.views.authorize",
        "OAuthFulfillmentStage",
    )
    .then_some(())
}

struct ActiveConsent {
    flow: Uuid,
    bindings: Vec<Obj>,
    context: Vec<(Obj, Obj)>,
    header: String,
    application_name: String,
    permissions: Vec<Value>,
    token: Option<String>,
    keeps_history: bool,
}

fn read_plan(data: &[u8]) -> Option<ActiveConsent> {
    let session = ak_pickle::loads(data).ok()?;
    let keeps_history = match session.get(SESSION_KEY_HISTORY) {
        None => false,
        Some(Pickle::List(_)) => true,
        Some(_) => return None,
    };
    let plan = session.get(SESSION_KEY_PLAN)?;
    let state = object_state(&plan, "authentik.flows.planner", "FlowPlan")?;
    let slots = state.items()?;
    let [Pickle::None, slots] = slots.as_slice() else {
        return None;
    };
    let flow = Uuid::parse_str(slots.get("flow_pk")?.as_str()?).ok()?;
    let bindings = slots.get("bindings")?.items()?;
    let [consent, fulfillment] = bindings.as_slice() else {
        return None;
    };
    one_time_consent(consent)?;
    fulfillment_stage(fulfillment)?;
    plain_markers(slots, 2)?;
    let context = slots.get("context")?;
    let token = match context.get(TOKEN) {
        None => None,
        Some(Pickle::Str(value)) if Uuid::parse_str(&value).is_ok() => Some(value),
        Some(_) => return None,
    };
    if session.get(SESSION_KEY_GET).is_some() != token.is_some()
        || !matches!(&context, Pickle::Dict(items) if items.borrow().len() == 5 + usize::from(token.is_some()))
        || !matches!(context.get("is_sso"), Some(Pickle::Bool(true)))
        || context
            .get("goauthentik.io/providers/oauth2/params")
            .is_none()
    {
        return None;
    }
    let application = object_state(
        &context.get("application")?,
        "django.db.models.base",
        "model_unpickle",
    )?;
    let application_name = application.get("name")?.as_str()?.to_owned();
    let header = context.get("consent_header")?.as_str()?.to_owned();
    let permissions = context
        .get("consent_permissions")?
        .items()?
        .iter()
        .map(|item| {
            let id = item.get("id")?;
            let id = id.as_str()?;
            if id.is_empty() {
                return None;
            }
            Some(json!({"id": id, "name": item.get("name")?.as_str()?}))
        })
        .collect::<Option<Vec<_>>>()?;
    let Obj::Dict(context) = carry_consent(&context)? else {
        return None;
    };
    let bindings = bindings
        .iter()
        .map(carry_consent)
        .collect::<Option<Vec<_>>>()?;
    Some(ActiveConsent {
        flow,
        bindings,
        context,
        header,
        application_name,
        permissions,
        token,
        keeps_history,
    })
}

/// An active fulfillment stage and the preceding approved consent in history.
pub(super) struct ApprovedConsent {
    pub(super) flow: Uuid,
    pub(super) context: Vec<(Obj, Obj)>,
    pub(super) session: Vec<u8>,
}

fn plan_slots(plan: &Pickle) -> Option<Pickle> {
    let items = object_state(plan, "authentik.flows.planner", "FlowPlan")?.items()?;
    let [Pickle::None, slots] = items.as_slice() else {
        return None;
    };
    Some(slots.clone())
}

struct ApprovedPlan {
    flow: Uuid,
    fulfillment: Obj,
    context: Vec<(Obj, Obj)>,
}

fn approved_plan(data: &[u8]) -> Option<ApprovedPlan> {
    let session = ak_pickle::loads(data).ok()?;
    session.get(SESSION_KEY_GET)?;
    let active = plan_slots(&session.get(SESSION_KEY_PLAN)?)?;
    let flow = Uuid::parse_str(active.get("flow_pk")?.as_str()?).ok()?;
    plain_markers(&active, 1)?;
    let bindings = active.get("bindings")?.items()?;
    let [fulfillment] = bindings.as_slice() else {
        return None;
    };
    fulfillment_stage(fulfillment)?;
    let fulfillment = carry_consent(fulfillment)?;

    let history = session.get(SESSION_KEY_HISTORY)?;
    let Pickle::List(items) = &history else {
        return None;
    };
    let history_items = items.borrow();
    let previous = plan_slots(history_items.last()?)?;
    plain_markers(&previous, 2)?;
    if previous.get("flow_pk")?.as_str()? != flow.simple().to_string() {
        return None;
    }
    let bindings = previous.get("bindings")?.items()?;
    let [consent, previous_fulfillment] = bindings.as_slice() else {
        return None;
    };
    one_time_consent(consent)?;
    if carry_consent(previous_fulfillment)? != fulfillment {
        return None;
    }

    let context = carry_consent(&active.get("context")?)?;
    if carry_consent(&previous.get("context")?)? != context {
        return None;
    }
    let Obj::Dict(context) = context else {
        return None;
    };
    let token = context.iter().find_map(|(key, value)| match (key, value) {
        (Obj::Str(name), Obj::Str(value)) if name == TOKEN => Some(value),
        _ => None,
    })?;
    Uuid::parse_str(token).ok()?;
    Some(ApprovedPlan {
        flow,
        fulfillment,
        context,
    })
}

fn read_approved(data: &[u8]) -> Result<ApprovedConsent, Decline> {
    let ApprovedPlan {
        flow,
        fulfillment,
        context,
    } = approved_plan(data).ok_or(Decline("consent authorization plan"))?;
    let fulfilled = context
        .iter()
        .filter(|(key, _)| {
            !matches!(key, Obj::Str(name) if matches!(name.as_str(), "application" | "goauthentik.io/providers/oauth2/params"))
        })
        .cloned()
        .collect();
    let completed = plan_obj(flow, vec![fulfillment], fulfilled, vec![stage_marker()]);
    let session = ak_pickle::write::edit_omitting(
        data,
        &[Edit::Append {
            key: SESSION_KEY_HISTORY.to_owned(),
            items: vec![completed],
        }],
        &[SESSION_KEY_PLAN, SESSION_KEY_GET],
    )
    .map_err(|_| Decline("consent fulfillment session edit"))?;
    Ok(ApprovedConsent {
        flow,
        context,
        session,
    })
}

async fn load_flow(conn: &mut PgConnection, slug: &str, flow: Uuid) -> Result<Flow, Decline> {
    sqlx::query_as(
        "SELECT flow_uuid, title, background, layout FROM authentik_flows_flow \
         WHERE slug = $1 AND flow_uuid = $2 AND designation = 'authorization' \
         AND authentication IN ('none', 'require_authenticated')",
    )
    .bind(slug)
    .bind(flow)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("consent challenge flow"))
}

pub(crate) async fn get(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    slug: &str,
) -> Result<Answer, Decline> {
    if !req.body.is_empty() || drf::language(req.headers) != Some(drf::Language::English) {
        return Err(Decline("consent challenge request"));
    }
    let query = QueryDict::parse(req.query).map_err(|_| Decline("consent query"))?;
    drf::admit(req, &query)?;
    let request = session_request(ctx, req, &query)?;
    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    let live = live_session(ctx, req, &mut tx, &request.ip).await?;
    let Some(mut consent) = read_plan(&live.data) else {
        let approved = read_approved(&live.data)?;
        load_flow(&mut tx, slug, approved.flow).await?;
        return fulfill_consent(ctx, req, tx, &live, &request, approved).await;
    };
    if consent.token.is_some() {
        return Err(Decline("consent challenge already displayed"));
    }
    let mut flow = load_flow(&mut tx, slug, consent.flow).await?;
    flow.title = flow.title.replace("%(app)s", &consent.application_name);
    let tenant = drf::tenant(ctx, req).await?;
    let brand = write::brand(ctx, req).await?.map(|brand| brand.uuid);
    let mut writes = Vec::new();
    let mut challenge = user_info_challenge(
        &mut tx,
        ctx,
        &tenant.avatars,
        brand,
        &flow,
        &request,
        live.user_id,
        &mut writes,
    )
    .await?;
    let token = Uuid::new_v4().to_string();
    challenge["component"] = json!("ak-stage-consent");
    challenge["header_text"] = json!(consent.header);
    challenge["permissions"] = json!(consent.permissions);
    challenge["additional_permissions"] = json!([]);
    challenge["token"] = json!(token);

    consent.context.push((Obj::str(TOKEN), Obj::Str(token)));
    let plan = plan_obj(
        consent.flow,
        consent.bindings,
        consent.context,
        vec![stage_marker(), stage_marker()],
    );
    let edits = [
        Edit::Set {
            key: SESSION_KEY_PLAN.to_owned(),
            value: plan,
        },
        Edit::Set {
            key: SESSION_KEY_GET.to_owned(),
            value: query_pickle(&request.wrapped),
        },
    ];
    let data =
        ak_pickle::write::edit(&live.data, &edits).map_err(|_| Decline("consent session edit"))?;
    let cookies = session_cookies(ctx, req, &live, &request.agent, 200).await?;
    // HttpChallengeResponse is Django's JsonResponse with Python separators.
    let body = PyJson::from_ojson(&OJson::parse(&challenge.to_string())?)?.dumps();
    let mut answer = drf::raw_json(200, body, "GET, POST, HEAD, OPTIONS");
    for (name, value) in &mut answer.headers {
        if *name == "x-frame-options" {
            "SAMEORIGIN".clone_into(value);
        }
    }
    answer
        .headers
        .extend(cookies.into_iter().map(|cookie| ("set-cookie", cookie)));
    crate::cache::apply(&mut tx, &writes).await?;
    save_authorize_session(&mut tx, ctx, &live, data).await?;
    flow_executor::commit(tx, answer).await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval<'a> {
    component: &'a str,
    token: &'a str,
}

fn admit_approval<'a>(req: &ApiRequest<'a>) -> Result<Approval<'a>, Decline> {
    let request_header = |name| {
        drf::single_header(req.headers, name)?
            .map(|value| {
                value
                    .to_str()
                    .map_err(|_| Decline("consent approval header"))
            })
            .transpose()
    };
    if request_header(header::CONTENT_TYPE)? != Some("application/json") {
        return Err(Decline("consent approval content type"));
    }
    let approval: Approval<'_> =
        serde_json::from_slice(req.body).map_err(|_| Decline("consent approval payload"))?;
    if approval.component != "ak-stage-consent" || approval.token.len() != 36 {
        return Err(Decline("consent approval format"));
    }
    let cookie = drf::cookie_value(req.headers, csrf::CSRF_COOKIE_NAME)?;
    let csrf_request = csrf::Request {
        method: req.method,
        host: request_header(header::HOST)?.ok_or(Decline("consent approval host"))?,
        secure: session::request_is_secure(req),
        origin: request_header(header::ORIGIN)?,
        referer: request_header(header::REFERER)?,
        header_token: request_header(header::HeaderName::from_static("x-authentik-csrf"))?,
        post_token: csrf::PostToken::Absent,
    };
    if csrf::process_view(&csrf_request, cookie.as_deref()) != csrf::Outcome::Accept {
        return Err(Decline("consent approval CSRF"));
    }
    Ok(approval)
}

pub(crate) async fn post(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    slug: &str,
) -> Result<Answer, Decline> {
    if drf::language(req.headers) != Some(drf::Language::English) {
        return Err(Decline("consent approval language"));
    }
    let query = QueryDict::parse(req.query).map_err(|_| Decline("consent query"))?;
    drf::admit(req, &query)?;
    let wrapped = query
        .get("query")
        .ok_or(Decline("consent approval query"))?;
    if req.query != format!("query={}", flow_executor::quote_plus(wrapped)) {
        return Err(Decline("consent approval query encoding"));
    }
    let request = session_request(ctx, req, &query)?;
    let approval = admit_approval(req)?;
    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    let live = live_session(ctx, req, &mut tx, &request.ip).await?;
    let mut consent = read_plan(&live.data).ok_or(Decline("consent approval plan"))?;
    let expected = consent
        .token
        .as_deref()
        .ok_or(Decline("consent approval challenge"))?;
    if !compare_digest(expected, approval.token).map_err(|_| Decline("consent approval token"))? {
        return Err(Decline("consent approval token"));
    }
    load_flow(&mut tx, slug, consent.flow).await?;
    let mut edits = Vec::new();
    if consent.keeps_history {
        let history = plan_obj(
            consent.flow,
            consent.bindings.clone(),
            consent.context.clone(),
            vec![stage_marker(), stage_marker()],
        );
        edits.push(Edit::Append {
            key: SESSION_KEY_HISTORY.to_owned(),
            items: vec![history],
        });
    }
    consent.bindings.remove(0);
    let plan = plan_obj(
        consent.flow,
        consent.bindings,
        consent.context,
        vec![stage_marker()],
    );
    edits.extend([
        Edit::Set {
            key: SESSION_KEY_PLAN.to_owned(),
            value: plan,
        },
        Edit::Set {
            key: SESSION_KEY_GET.to_owned(),
            value: query_pickle(&request.wrapped),
        },
    ]);
    let data = ak_pickle::write::edit(&live.data, &edits)
        .map_err(|_| Decline("consent approval session edit"))?;
    let cookies = session_cookies(ctx, req, &live, &request.agent, 302).await?;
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
    answer
        .headers
        .extend(cookies.into_iter().map(|cookie| ("set-cookie", cookie)));
    save_authorize_session(&mut tx, ctx, &live, data).await?;
    flow_executor::commit(tx, answer).await
}
