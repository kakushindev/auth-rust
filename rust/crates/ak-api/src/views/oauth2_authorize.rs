//! `OAuth2` `authorize` for a logged-in session (P3 / M11), silent path:
//! `AuthorizationFlowInitView` → `FlowPlan.to_redirect` with the in-memory
//! `OAuthFulfillmentStage`. See CHECKPOINT Batch 57 for the
//! characterization; the view itself is not wired yet.
//!
//! This module holds the session history entries `stage_ok()` appends.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the authorize view that calls these lands next")
)]

use ak_pickle::write::Obj;
use uuid::Uuid;

/// `model_unpickle` for an unsaved instance whose relation was assigned:
/// `ModelState` has no `adding` and `db = "default"`.
fn unsaved_model(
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
        args: vec![Obj::Tuple(vec![
            Obj::str("authentik_flows"),
            Obj::str(object_name),
        ])],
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
    unsaved_model(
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
pub(super) fn fulfilled_context(app_name: &str, permissions: &[(String, String)]) -> Vec<(Obj, Obj)> {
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
pub(super) fn flow_plan(flow: Uuid, bindings: Vec<Obj>, context: Vec<(Obj, Obj)>, markers: Vec<Obj>) -> Obj {
    Obj::NewObj {
        cls: Box::new(Obj::global("authentik.flows.planner", "FlowPlan")),
        args: Vec::new(),
        state: Some(Box::new(Obj::Tuple(vec![
            Obj::None,
            Obj::Dict(vec![
                (Obj::interned("flow_pk"), Obj::Str(flow.simple().to_string())),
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
    let marker = Obj::NewObj {
        cls: Box::new(Obj::global("authentik.flows.markers", "StageMarker")),
        args: Vec::new(),
        state: None,
    };
    vec![
        flow_plan(flow, vec![binding], context.to_vec(), vec![marker]),
        flow_plan(flow, Vec::new(), context.to_vec(), Vec::new()),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn history_entries_read_back_as_two_plans() {
        let flow = uuid::Uuid::from_u128(7);
        let context = super::fulfilled_context("P3 Implicit", &[("email".into(), "Email".into())]);
        let entries = super::history_entries(flow, &context, "5.2.17");
        let data = ak_pickle::write::dumps(&ak_pickle::write::Obj::List(entries));
        let value = ak_pickle::loads(&data).expect("pickle");
        let plans = value.items().expect("list");
        assert_eq!(plans.len(), 2);
        assert_eq!(ak_pickle::type_name(&plans[0]), "authentik.flows.planner.FlowPlan");
    }
}
