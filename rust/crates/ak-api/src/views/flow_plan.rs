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
    /// Whether the planner cache entry is this plan. Django shares objects
    /// its pickle memoizes and orders `_state` otherwise, so the values are
    /// compared, not the bytes. The context is the one of the request that
    /// filled the cache, and `FlowPlanner.plan` replaces it.
    pub(super) fn is_cached_as(&self, encoded: &str) -> bool {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let own = ak_pickle::write::dumps(&self.pickle(0, Vec::new()));
        let Ok(cached) = STANDARD.decode(encoded) else {
            return false;
        };
        cached == own || same_values(&cached, &own, &["_state", "context"])
    }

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

/// How deep a plan of bindings and markers nests, with room to spare: a
/// deeper value (a cycle through a cached relation) is no plan of ours.
const PLAN_DEPTH: usize = 24;

/// A pickled value as text, without the dict entries in `skip` and with
/// dicts ordered by key.
fn canonical(value: &ak_pickle::Value, skip: &[&str], depth: usize) -> Option<String> {
    use ak_pickle::Value as P;
    let depth = depth.checked_sub(1)?;
    let list = |items: &[P]| -> Option<String> {
        let items: Option<Vec<_>> = items
            .iter()
            .map(|item| canonical(item, skip, depth))
            .collect();
        Some(format!("[{}]", items?.join(",")))
    };
    let dict = |items: &[(P, P)]| -> Option<String> {
        let mut entries = items
            .iter()
            .filter(|(key, _)| !key.as_str().is_some_and(|key| skip.contains(&key)))
            .map(|(key, item)| {
                Some(format!(
                    "{}:{}",
                    canonical(key, skip, depth)?,
                    canonical(item, skip, depth)?
                ))
            })
            .collect::<Option<Vec<_>>>()?;
        entries.sort();
        Some(format!("{{{}}}", entries.join(",")))
    };
    let optional =
        |value: Option<&P>| value.map_or(Some(String::new()), |v| canonical(v, skip, depth));
    Some(match value {
        P::None => "None".to_owned(),
        P::Bool(b) => b.to_string(),
        P::Int(i) => i.to_string(),
        // A UUID's 128 bits can exceed `i128`.
        P::BigInt(bytes) => format!("{bytes:?}"),
        P::Str(s) => format!("{s:?}"),
        P::Tuple(items) => list(items)?,
        P::List(items) => list(&items.borrow())?,
        P::Dict(items) => dict(&items.borrow())?,
        P::Global { module, name } => format!("{module}.{name}"),
        P::Object(object) => {
            let object = object.borrow();
            // `dict(d)`, a `ReturnDict`'s reduction, is the `dict` a later
            // save pickles.
            if matches!(&object.callable, P::Global { module, name } if module == "builtins" && name == "dict")
                && object.kwargs.is_none()
                && object.state.is_none()
                && object.list_items.is_empty()
                && object.dict_items.is_empty()
                && let Some([data @ P::Dict(_)]) = object.args.items().as_deref()
            {
                return canonical(data, skip, depth);
            }
            format!(
                "{:?} {}({})({}) {} {}{}",
                object.construct,
                canonical(&object.callable, skip, depth)?,
                canonical(&object.args, skip, depth)?,
                optional(object.kwargs.as_ref())?,
                optional(object.state.as_ref())?,
                list(&object.list_items)?,
                dict(&object.dict_items)?,
            )
        }
        // A datetime's packed fields.
        P::Bytes(bytes) => format!("b{bytes:?}"),
        // No plan field holds these.
        P::Float(_) | P::ByteArray(_) | P::Set(_) | P::FrozenSet(_) => {
            return None;
        }
    })
}

/// Whether two pickles hold the same values, apart from the dict entries in
/// `skip`: a model's `_state` is its database alias and cached relations.
pub(super) fn same_values(left: &[u8], right: &[u8], skip: &[&str]) -> bool {
    let text = |data: &[u8]| canonical(&*ak_pickle::loads(data).ok()?, skip, PLAN_DEPTH);
    matches!((text(left), text(right)), (Some(left), Some(right)) if left == right)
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

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    /// A `ReturnDict` pickles as `dict(d)`; once unpickled and saved again
    /// it is the plain `dict`.
    #[test]
    fn a_dict_reduction_is_its_dict() {
        use ak_pickle::write::{Obj, dumps};
        let data = Obj::Dict(vec![(Obj::str("device_class"), Obj::str("totp"))]);
        let reduced = Obj::Reduce {
            callable: Box::new(Obj::global("builtins", "dict")),
            args: vec![data.clone()],
            state: None,
        };
        let other = Obj::Dict(vec![(Obj::str("device_class"), Obj::str("static"))]);
        assert!(super::same_values(&dumps(&reduced), &dumps(&data), &[]));
        assert!(!super::same_values(&dumps(&reduced), &dumps(&other), &[]));
    }

    /// The planner cache entry each implementation wrote for one flow.
    #[test]
    fn a_plan_django_cached_equals_the_one_rust_caches() {
        let decode = |text: &str| STANDARD.decode(text.trim()).expect("base64");
        let django = decode(include_str!("testdata/planner_cache_django.b64"));
        let rust = decode(include_str!("testdata/planner_cache_rust.b64"));
        assert_ne!(django, rust);
        assert!(super::same_values(&django, &rust, &["_state"]));
        // Another order on the last stage binding is another plan.
        let mut changed = rust;
        let order = changed
            .windows(2)
            .rposition(|bytes| bytes == [b'K', 100])
            .expect("BININT1 100");
        changed[order + 1] = 99;
        assert!(!super::same_values(&django, &changed, &["_state"]));
    }
}
