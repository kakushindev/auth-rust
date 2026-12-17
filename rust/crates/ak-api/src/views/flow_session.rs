//! The session of a login in progress, whichever implementation wrote it.
//!
//! `PolicyAccessView.handle_no_permission` (an application's login) stores a
//! plan whose context names the application, and no history: the executor
//! then appends to a list nobody keeps. A login opened directly has both.
//! Either way a step continues only a plan whose values are today's, and
//! writes the whole session again.

use ak_pickle::{
    Construct, Value as Pickle,
    write::{Obj, dumps},
};

use super::flow_plan;
use crate::{Decline, py::QueryDict};

const PLAN: &str = "authentik/flows/plan";
const GET: &str = "authentik/flows/get";
const HISTORY: &str = "authentik/flows/history";
/// `PLAN_CONTEXT_APPLICATION`.
const APPLICATION: &str = "application";

/// How deep an application nests without its cached relations.
const APPLICATION_DEPTH: usize = 12;

/// What the identification challenge shows of the application.
#[derive(Debug)]
pub(super) struct Application {
    pub(super) name: String,
    pub(super) meta_launch_url: String,
    pub(super) provider: Option<i32>,
}

/// What a session keeps through the login besides the steps' own values.
#[derive(Debug)]
pub(super) struct Origin {
    /// The plan context before the first stage.
    context: Vec<(Obj, Obj)>,
    history: bool,
    pub(super) application: Option<Application>,
}

impl Origin {
    /// The origin of a session holding nothing but the executor's keys.
    pub(super) fn read(data: &[u8]) -> Result<Self, Decline> {
        let invalid = Decline("flow session shape");
        let session = ak_pickle::loads(data).map_err(|_| invalid)?;
        let Pickle::Dict(items) = &*session else {
            return Err(invalid);
        };
        if items
            .borrow()
            .iter()
            .any(|(key, _)| !matches!(key.as_str(), Some(PLAN | GET | HISTORY)))
        {
            return Err(Decline("flow session with other keys"));
        }
        let plan = session.get(PLAN).ok_or(invalid)?;
        let application = plan_context(&plan)
            .ok_or(invalid)?
            .get(APPLICATION)
            .map(|value| {
                let shown = application(&value)?;
                Some((carried(&value, APPLICATION_DEPTH, false)?, shown))
            })
            .map(|read| read.ok_or(Decline("flow session application")))
            .transpose()?;
        let (context, application) = application.map_or_else(
            || (Vec::new(), None),
            |(object, shown)| (vec![(Obj::str(APPLICATION), object)], Some(shown)),
        );
        Ok(Self {
            context,
            history: session.get(HISTORY).is_some(),
            application,
        })
    }

    /// The plan context with a step's values after the origin's.
    pub(super) fn context(&self, step: Vec<(Obj, Obj)>) -> Vec<(Obj, Obj)> {
        self.context.iter().cloned().chain(step).collect()
    }

    /// The session with the request's wrapped query, which the executor
    /// stores again on each request.
    pub(super) fn session(&self, query: &QueryDict, history: Vec<Obj>, plan: Obj) -> Vec<u8> {
        encode(query, self.history(history), plan)
    }

    /// The history to store, if this session keeps one.
    pub(super) fn history(&self, history: Vec<Obj>) -> Option<Vec<Obj>> {
        self.history.then_some(history)
    }

    /// Whether `data` is at this plan and history. The stored query is the
    /// previous request's and decides nothing.
    pub(super) fn is_at(&self, data: &[u8], history: Vec<Obj>, plan: Obj) -> bool {
        let mut items = vec![(Obj::str(PLAN), plan)];
        if let Some(history) = self.history(history) {
            items.push((Obj::str(HISTORY), Obj::List(history)));
        }
        flow_plan::same_values(data, &dumps(&Obj::Dict(items)), &["_state", GET])
    }
}

pub(super) fn encode(query: &QueryDict, history: Option<Vec<Obj>>, plan: Obj) -> Vec<u8> {
    let mut items = vec![(Obj::str(GET), query_pickle(query))];
    items.extend(history.map(|history| (Obj::str(HISTORY), Obj::List(history))));
    items.push((Obj::str(PLAN), plan));
    dumps(&Obj::Dict(items))
}

/// The wrapped query as Django pickles its `QueryDict`.
pub(super) fn query_pickle(query: &QueryDict) -> Obj {
    let mut items = Vec::new();
    let mut data = Vec::new();
    for name in query.keys() {
        let values = query.getlist(name);
        let Some((last, preceding)) = values.split_last() else {
            continue;
        };
        let key = Obj::interned(name);
        let last = Obj::interned(last);
        items.push((key.clone(), last.clone()));
        data.push((
            key,
            Obj::List(
                preceding
                    .iter()
                    .map(|value| Obj::str(value))
                    .chain([last])
                    .collect(),
            ),
        ));
    }
    Obj::newobj_with_dict_items(
        Obj::global("django.http.request", "QueryDict"),
        Vec::new(),
        items,
        Some(Obj::Dict(vec![
            (Obj::interned("_encoding"), Obj::str("utf-8")),
            (Obj::interned("_mutable"), Obj::Bool(false)),
            (Obj::interned("_data"), Obj::Dict(data)),
        ])),
    )
}

/// A pickled `FlowPlan`'s context.
fn plan_context(plan: &Pickle) -> Option<Pickle> {
    let Pickle::Object(plan) = plan else {
        return None;
    };
    let state = plan.borrow().state.clone()?.items()?;
    let [_, slots] = state.as_slice() else {
        return None;
    };
    slots.get("context")
}

/// The fields of a pickled `Application` the challenge reads.
fn application(value: &Pickle) -> Option<Application> {
    let Pickle::Object(object) = value else {
        return None;
    };
    let object = object.borrow();
    let [Pickle::Tuple(model)] = &*object.args.items()? else {
        return None;
    };
    let model: Vec<_> = model.iter().map(Pickle::as_str).collect();
    if !matches!(&object.callable, Pickle::Global { name, .. } if name == "model_unpickle")
        || model != [Some("authentik_core"), Some("Application")]
    {
        return None;
    }
    let fields = object.state.as_ref()?;
    let text = |name| fields.get(name)?.as_str().map(str::to_owned);
    Some(Application {
        name: text("name")?,
        meta_launch_url: text("meta_launch_url")?,
        provider: match fields.get("provider_id")? {
            Pickle::None => None,
            Pickle::Int(id) => Some(i32::try_from(id).ok()?),
            _ => return None,
        },
    })
}

/// A value read from a pickle, to be written again. Model instances lose
/// their cached relations (the application and its provider refer to each
/// other), which Django then reads from the database.
/// Preserve the active consent plan's saved state and unsaved stage relations.
pub(super) fn carry_consent(value: &Pickle) -> Option<Obj> {
    carried(value, 24, true)
}

fn carried(value: &Pickle, depth: usize, keep_model_state: bool) -> Option<Obj> {
    let depth = depth.checked_sub(1)?;
    let list = |items: &[Pickle]| -> Option<Vec<Obj>> {
        items
            .iter()
            .map(|item| carried(item, depth, keep_model_state))
            .collect()
    };
    let dict = |items: &[(Pickle, Pickle)]| -> Option<Vec<(Obj, Obj)>> {
        items
            .iter()
            .map(|(key, item)| {
                let item = if !keep_model_state && key.as_str() == Some("_state") {
                    model_state(item)?
                } else {
                    carried(item, depth, keep_model_state)?
                };
                Some((carried(key, depth, keep_model_state)?, item))
            })
            .collect()
    };
    Some(match value {
        Pickle::None => Obj::None,
        Pickle::Bool(b) => Obj::Bool(*b),
        Pickle::Int(i) => Obj::Int(*i),
        Pickle::BigInt(bytes) => Obj::Long(bytes.clone()),
        Pickle::Float(f) => Obj::Float(*f),
        Pickle::Str(s) => Obj::str(s),
        Pickle::Bytes(bytes) => Obj::Bytes(bytes.clone()),
        Pickle::Tuple(items) => Obj::Tuple(list(items)?),
        Pickle::List(items) => Obj::List(list(&items.borrow())?),
        Pickle::Dict(items) => Obj::Dict(dict(&items.borrow())?),
        Pickle::Global { module, name } => Obj::global(module, name),
        Pickle::Object(object) => {
            let object = object.borrow();
            if object.kwargs.is_some()
                || !object.list_items.is_empty()
                || !object.dict_items.is_empty()
            {
                return None;
            }
            let called = Box::new(carried(&object.callable, depth, keep_model_state)?);
            let args = list(&object.args.items()?)?;
            let state = match &object.state {
                Some(state) => Some(Box::new(carried(state, depth, keep_model_state)?)),
                None => None,
            };
            match object.construct {
                Construct::NewObj => Obj::NewObj {
                    cls: called,
                    args,
                    state,
                },
                Construct::Reduce => Obj::Reduce {
                    callable: called,
                    args,
                    state,
                },
            }
        }
        Pickle::Set(items) if keep_model_state => Obj::Reduce {
            callable: Box::new(Obj::global("builtins", "set")),
            args: vec![Obj::List(list(&items.borrow())?)],
            state: None,
        },
        Pickle::ByteArray(_) | Pickle::Set(_) | Pickle::FrozenSet(_) => return None,
    })
}

/// The `ModelState` of a saved instance, without cached relations.
fn model_state(value: &Pickle) -> Option<Obj> {
    let Pickle::Object(object) = value else {
        return None;
    };
    let object = object.borrow();
    let state = object.state.as_ref()?;
    if !matches!(state.get("adding"), Some(Pickle::Bool(false)))
        || state.get("db")?.as_str() != Some("default")
    {
        return None;
    }
    Some(Obj::NewObj {
        cls: Box::new(Obj::global("django.db.models.base", "ModelState")),
        args: Vec::new(),
        state: Some(Box::new(Obj::Dict(vec![
            (Obj::interned("adding"), Obj::Bool(false)),
            (Obj::interned("db"), Obj::interned("default")),
            (Obj::interned("fields_cache"), Obj::Dict(Vec::new())),
        ]))),
    })
}

#[cfg(test)]
mod tests {
    use super::{Obj, Origin, QueryDict, dumps};

    fn plan(context: Vec<(Obj, Obj)>) -> Obj {
        Obj::NewObj {
            cls: Box::new(Obj::global("authentik.flows.planner", "FlowPlan")),
            args: Vec::new(),
            state: Some(Box::new(Obj::Tuple(vec![
                Obj::None,
                Obj::Dict(vec![(Obj::interned("context"), Obj::Dict(context))]),
            ]))),
        }
    }

    fn app(name: &str) -> Obj {
        Obj::model(
            "authentik_core",
            "Application",
            vec![
                ("name", Obj::str(name)),
                ("meta_launch_url", Obj::str("")),
                ("provider_id", Obj::Int(7)),
            ],
            "5.2.17",
        )
    }

    #[test]
    fn an_application_login_keeps_its_application_and_no_history() {
        let started = plan(vec![(Obj::str("application"), app("Wiki"))]);
        let data = dumps(&Obj::Dict(vec![(
            Obj::str("authentik/flows/plan"),
            started.clone(),
        )]));
        let origin = Origin::read(&data).expect("an origin");
        let shown = origin.application.as_ref().expect("an application");
        assert_eq!((shown.name.as_str(), shown.provider), ("Wiki", Some(7_i32)));
        assert!(origin.is_at(&data, Vec::new(), plan(origin.context(Vec::new()))));
        // The stored query is ignored, another plan is not.
        let query = QueryDict::parse("next=%2Fa&client_id=b&client_id=c").expect("a query");
        let data = origin.session(&query, vec![Obj::None], started);
        assert!(origin.is_at(&data, vec![Obj::None], plan(origin.context(Vec::new()))));
        assert!(!origin.is_at(
            &data,
            Vec::new(),
            plan(vec![(Obj::str("application"), app("Mail"))])
        ));
        assert!(!origin.is_at(&data, Vec::new(), plan(Vec::new())));
    }

    #[test]
    fn a_session_with_other_keys_is_declined() {
        let data = dumps(&Obj::Dict(vec![
            (Obj::str("authentik/flows/plan"), plan(Vec::new())),
            (Obj::str("authentik/flows/post"), Obj::None),
        ]));
        let declined = Origin::read(&data).expect_err("another key");
        assert_eq!(declined.0, "flow session with other keys");
    }
}
