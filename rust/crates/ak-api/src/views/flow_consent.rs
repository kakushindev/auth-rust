//! Display the one-time OAuth consent stage of an active authorization plan.

use ak_pickle::{
    Value as Pickle,
    write::{Edit, Obj},
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    flow_executor::{self, Flow},
    flow_password::{session_request, user_info_challenge},
    flow_plan,
    flow_session::{carry_consent, query_pickle},
    oauth2_authorize::{
        SESSION_KEY_GET, SESSION_KEY_PLAN, flow_plan as plan_obj, live_session,
        save_authorize_session, session_cookies, stage_marker,
    },
};
use crate::{
    Answer, Decline,
    drf::{self, ApiRequest, Context},
    ojson::OJson,
    py::QueryDict,
    pyjson::PyJson,
    write,
};

const TOKEN: &str = "goauthentik.io/stages/consent/token";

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

struct ActiveConsent {
    flow: Uuid,
    bindings: Vec<Obj>,
    context: Vec<(Obj, Obj)>,
    header: String,
    application_name: String,
    permissions: Vec<Value>,
}

fn read_plan(data: &[u8]) -> Option<ActiveConsent> {
    let session = ak_pickle::loads(data).ok()?;
    if session.get(SESSION_KEY_GET).is_some() {
        return None;
    }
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
    let fulfillment = object_state(
        &stage(fulfillment)?,
        "django.db.models.base",
        "model_unpickle",
    )?;
    if !global(
        &fulfillment.get("__in_memory_type")?,
        "authentik.providers.oauth2.views.authorize",
        "OAuthFulfillmentStage",
    ) {
        return None;
    }
    let markers = slots.get("markers")?.items()?;
    if markers.len() != 2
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
    let context = slots.get("context")?;
    if !matches!(&context, Pickle::Dict(items) if items.borrow().len() == 5)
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
    })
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
    let live = live_session(ctx, req, &mut tx, &request.ip).await?;
    let mut consent = read_plan(&live.data).ok_or(Decline("consent challenge plan"))?;
    let mut flow: Flow = sqlx::query_as(
        "SELECT flow_uuid, title, background, layout FROM authentik_flows_flow \
         WHERE slug = $1 AND flow_uuid = $2 AND designation = 'authorization' \
         AND authentication IN ('none', 'require_authenticated')",
    )
    .bind(slug)
    .bind(consent.flow)
    .fetch_optional(&mut *tx)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("consent challenge flow"))?;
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
