//! Django's stored plan for the initial default-authentication GET.

use std::{collections::BTreeMap, sync::LazyLock};

use ak_pickle::write::Obj;
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::Decline;

#[derive(Deserialize)]
struct Metadata {
    django_version: String,
    stage_bindings: Vec<StageBinding>,
    models: BTreeMap<String, Model>,
}

#[derive(Deserialize)]
struct StageBinding {
    order: i32,
    model: String,
}

#[derive(Deserialize)]
struct Model {
    app_label: String,
    object_name: String,
    concrete_fields: Vec<(String, String)>,
}

static METADATA: LazyLock<Result<Metadata, serde_json::Error>> =
    LazyLock::new(|| serde_json::from_str(include_str!("flow_pickle_metadata.json")));

fn as_pickle(value: &Value, kind: &str) -> Result<Obj, Decline> {
    let invalid = Decline("flow binding model field");
    match kind {
        "UUIDField" | "OneToOneField" | "ForeignKey" | "InheritanceForeignKey" => {
            let id = Uuid::parse_str(value.as_str().ok_or(invalid)?).map_err(|_| invalid)?;
            Ok(Obj::uuid(id.as_u128()))
        }
        "TextField" => Ok(Obj::str(value.as_str().ok_or(invalid)?)),
        "BooleanField" => Ok(Obj::Bool(value.as_bool().ok_or(invalid)?)),
        "IntegerField" => Ok(Obj::Int(i128::from(value.as_i64().ok_or(invalid)?))),
        _ => Err(invalid),
    }
}

fn marker(binding: &Obj, reevaluate: bool) -> Obj {
    let (name, state) = if reevaluate {
        (
            "ReevaluateMarker",
            Some(Box::new(Obj::Tuple(vec![
                Obj::None,
                Obj::Dict(vec![(Obj::interned("binding"), binding.clone())]),
            ]))),
        )
    } else {
        ("StageMarker", None)
    };
    Obj::NewObj {
        cls: Box::new(Obj::global("authentik.flows.markers", name)),
        args: Vec::new(),
        state,
    }
}

// The binding's policy mode lives on the parent row that Django includes in its pickle.
const BINDINGS: &str = "SELECT b.stage_id, b.\"order\", b.evaluate_on_plan, b.re_evaluate_policies, \
   EXISTS (SELECT 1 FROM authentik_policies_policybinding q WHERE q.target_id = p.pbm_uuid AND q.enabled) AS has_policy, \
   to_jsonb(b) || jsonb_build_object('pbm_uuid', p.pbm_uuid, 'policy_engine_mode', p.policy_engine_mode) AS data, \
   array_remove(ARRAY[ \
       CASE WHEN i.stage_ptr_id IS NOT NULL THEN 'authentik_stages_identification.IdentificationStage' END, \
       CASE WHEN w.stage_ptr_id IS NOT NULL THEN 'authentik_stages_password.PasswordStage' END, \
       CASE WHEN a.stage_ptr_id IS NOT NULL THEN 'authentik_stages_authenticator_validate.AuthenticatorValidateStage' END, \
       CASE WHEN l.stage_ptr_id IS NOT NULL THEN 'authentik_stages_user_login.UserLoginStage' END, \
       CASE WHEN o.stage_ptr_id IS NOT NULL THEN 'authentik_stages_user_logout.UserLogoutStage' END \
   ], NULL) AS classes \
   FROM authentik_flows_flowstagebinding b \
   JOIN authentik_policies_policybindingmodel p ON p.pbm_uuid = b.policybindingmodel_ptr_id \
   LEFT JOIN authentik_stages_identification_identificationstage i ON i.stage_ptr_id = b.stage_id \
   LEFT JOIN authentik_stages_password_passwordstage w ON w.stage_ptr_id = b.stage_id \
   LEFT JOIN authentik_stages_authenticator_validate_authenticatorvalida499c a ON a.stage_ptr_id = b.stage_id \
   LEFT JOIN authentik_stages_user_login_userloginstage l ON l.stage_ptr_id = b.stage_id \
   LEFT JOIN authentik_stages_user_logout_userlogoutstage o ON o.stage_ptr_id = b.stage_id \
   WHERE b.target_id = $1 ORDER BY b.\"order\" LIMIT 5 FOR SHARE OF p NOWAIT";

/// A planned binding's identity, for the stage views.
#[derive(Clone, Copy)]
pub(super) struct Entry {
    /// The `FlowStageBinding`'s `PolicyBindingModel` primary key.
    pub(super) pbm: Uuid,
    pub(super) stage: Uuid,
    pub(super) reevaluate: bool,
    pub(super) policy_engine_mode: crate::policy::Mode,
}

pub(super) struct Plan {
    flow: Uuid,
    bindings: Vec<Obj>,
    markers: Vec<Obj>,
    pub(super) initial_stage: Uuid,
    pub(super) entries: Vec<Entry>,
}

impl Plan {
    pub(super) fn pickle(&self, start: usize, context: Vec<(Obj, Obj)>) -> Obj {
        Obj::NewObj {
            cls: Box::new(Obj::global("authentik.flows.planner", "FlowPlan")),
            args: Vec::new(),
            state: Some(Box::new(Obj::Tuple(vec![
                Obj::None,
                Obj::Dict(vec![
                    (
                        Obj::interned("flow_pk"),
                        Obj::Str(self.flow.simple().to_string()),
                    ),
                    (
                        Obj::interned("bindings"),
                        Obj::List(self.bindings[start..].to_vec()),
                    ),
                    (Obj::interned("context"), Obj::Dict(context)),
                    (
                        Obj::interned("markers"),
                        Obj::List(self.markers[start..].to_vec()),
                    ),
                ]),
            ]))),
        }
    }
}

/// The stored plan and the initial stage. Later stage policies are evaluated by Django.
pub(super) async fn build(conn: &mut PgConnection, flow: Uuid) -> Result<Plan, Decline> {
    let meta = METADATA
        .as_ref()
        .map_err(|_| Decline("flow pickle metadata"))?;
    let expected: Vec<(Option<i32>, &str)> = meta
        .stage_bindings
        .iter()
        .map(|binding| (Some(binding.order), binding.model.as_str()))
        .collect();
    build_expecting(conn, flow, &expected).await
}

/// A plan whose bindings are exactly `expected` (an order, when given, and
/// the stage class), in order. Only later bindings may carry policies, and
/// only ones evaluated when the stage is reached.
pub(super) async fn build_expecting(
    conn: &mut PgConnection,
    flow: Uuid,
    expected: &[(Option<i32>, &str)],
) -> Result<Plan, Decline> {
    let meta = METADATA
        .as_ref()
        .map_err(|_| Decline("flow pickle metadata"))?;
    let model = meta
        .models
        .get("authentik_flows.FlowStageBinding")
        .ok_or(Decline("flow binding metadata"))?;
    let rows = sqlx::query(BINDINGS)
        .bind(flow)
        .fetch_all(conn)
        .await
        .map_err(db)?;
    if rows.len() != expected.len() {
        return Err(Decline("default flow binding count"));
    }
    let mut bindings = Vec::with_capacity(rows.len());
    let mut markers = Vec::with_capacity(rows.len());
    let mut entries = Vec::with_capacity(rows.len());
    for (index, (row, &(expected_order, expected_model))) in rows.iter().zip(expected).enumerate() {
        let order: i32 = row.try_get("order").map_err(db)?;
        let classes: Vec<String> = row.try_get("classes").map_err(db)?;
        let has_policy: bool = row.try_get("has_policy").map_err(db)?;
        let evaluate_on_plan: bool = row.try_get("evaluate_on_plan").map_err(db)?;
        if expected_order.is_some_and(|expected| order != expected)
            || classes.len() != 1
            || classes.first().map(String::as_str) != Some(expected_model)
            || (has_policy && (index == 0 || evaluate_on_plan))
        {
            return Err(Decline("default flow stage or policy"));
        }
        let data: sqlx::types::Json<Value> = row.try_get("data").map_err(db)?;
        entries.push(Entry {
            pbm: data["pbm_uuid"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                .ok_or(Decline("flow binding parent"))?,
            stage: row.try_get("stage_id").map_err(db)?,
            reevaluate: row.try_get("re_evaluate_policies").map_err(db)?,
            policy_engine_mode: crate::policy::Mode::parse(
                data["policy_engine_mode"]
                    .as_str()
                    .ok_or(Decline("flow binding mode"))?,
            )?,
        });
        let fields = model
            .concrete_fields
            .iter()
            .map(|(name, kind)| Ok((name.as_str(), as_pickle(&data[name], kind)?)))
            .collect::<Result<Vec<_>, Decline>>()?;
        let binding = Obj::model(
            &model.app_label,
            &model.object_name,
            fields,
            &meta.django_version,
        );
        markers.push(marker(
            &binding,
            row.try_get("re_evaluate_policies").map_err(db)?,
        ));
        bindings.push(binding);
    }
    let initial_stage = rows
        .first()
        .ok_or(Decline("empty flow"))?
        .try_get("stage_id")
        .map_err(db)?;
    Ok(Plan {
        flow,
        bindings,
        markers,
        initial_stage,
        entries,
    })
}

pub(super) fn db(_: sqlx::Error) -> Decline {
    Decline("flow executor database")
}
