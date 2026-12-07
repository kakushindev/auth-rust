//! The `PolicyEngine` that `event_trigger_handler` builds for a notification
//! rule.
//!
//! Mode forced to `any`, `empty_result = False`, no cached results
//! read, the event in the request context. Static (user and group)
//! bindings are counted in SQL like `compute_static_bindings`; policy
//! bindings must be `EventMatcherPolicy`s, which `PolicyProcess` evaluates
//! and whose results it caches (the request's user is always a `User`
//! row, so `should_cache` holds). Any other policy type, a policy with
//! execution logging, or a root `Policy` declines.

use ak_auth::python::PyValue;
use ak_pickle::write::{Obj, dumps};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::{Decline, db};

/// The event fields an `EventMatcherPolicy` reads.
pub struct EventFacts<'a> {
    pub action: &'a str,
    pub app: &'a str,
    pub client_ip: Option<&'a str>,
    pub context: &'a PyValue,
}

struct Binding {
    id: Uuid,
    policy_id: Uuid,
    target_id: Uuid,
    group_id: Option<Uuid>,
    user_id: Option<i32>,
    negate: bool,
    timeout: i32,
    failure_result: bool,
    order: i32,
}

struct Matcher {
    action: Option<String>,
    client_ip: Option<String>,
    app: Option<String>,
    model: Option<String>,
}

/// A `PolicyResult`: passing, messages, sub-results.
struct Outcome {
    passing: bool,
    messages: Vec<&'static str>,
    source_results: Vec<Self>,
}

/// `User.all_groups()` of `$2`.
const ALL_GROUPS: &str = "WITH g AS (SELECT group_id FROM authentik_core_user_groups WHERE \
                          user_id = $2) SELECT group_id FROM g UNION SELECT ancestor_id FROM \
                          authentik_core_groupancestry WHERE descendant_id IN (SELECT group_id \
                          FROM g)";

/// `compute_static_bindings`' two counts.
fn static_sql() -> String {
    format!(
        "SELECT COUNT(*) FILTER (WHERE (group_id IS NOT NULL OR user_id IS NOT NULL) AND \
         policy_id IS NULL), COUNT(*) FILTER (WHERE (((user_id = $2 OR group_id IN \
         ({ALL_GROUPS})) AND NOT negate) OR (((user_id <> $2 AND user_id IS NOT NULL) OR \
         (NOT (group_id IN ({ALL_GROUPS}) AND group_id IS NOT NULL) AND group_id IS NOT NULL)) \
         AND negate)) AND enabled) FROM authentik_policies_policybinding WHERE target_id = $1 \
         AND enabled"
    )
}

fn py_str(value: Option<&PyValue>) -> Option<String> {
    match value {
        None | Some(PyValue::None) => Some("None".to_owned()),
        Some(PyValue::Str(s)) => s.to_string_lossless(),
        Some(_) => None,
    }
}

impl Matcher {
    /// `EventMatcherPolicy.passes`.
    fn passes(&self, event: &EventFacts<'_>) -> Result<Outcome, Decline> {
        let mut matches = Vec::new();
        if let Some(action) = &self.action {
            matches.push(Outcome::leaf(action == event.action, "Action matched."));
        }
        if let Some(ip) = &self.client_ip {
            matches.push(Outcome::leaf(
                Some(ip.as_str()) == event.client_ip,
                "Client IP matched.",
            ));
        }
        if let Some(app) = &self.app {
            matches.push(Outcome::leaf(app == event.app, "App matched."));
        }
        if let Some(model) = &self.model {
            let info = match event.context.get("model") {
                None => None,
                Some(PyValue::Dict(_)) => event.context.get("model"),
                Some(_) => return Err(Decline("event model context")),
            };
            let field = |key: &str| py_str(info.and_then(|i| i.get(key)));
            let event_model = format!(
                "{}.{}",
                field("app").ok_or(Decline("event model app"))?,
                field("model_name").ok_or(Decline("event model name"))?
            );
            matches.push(Outcome::leaf(&event_model == model, "Model matched."));
        }
        Ok(Outcome {
            passing: matches.iter().all(|m| m.passing),
            messages: matches.iter().flat_map(|m| m.messages.clone()).collect(),
            source_results: matches,
        })
    }
}

impl Outcome {
    fn leaf(passing: bool, message: &'static str) -> Self {
        Self {
            passing,
            messages: vec![message],
            source_results: Vec::new(),
        }
    }

    /// The pickled `PolicyResult` (slots state), `source_binding` set on the
    /// top level only, as `PolicyProcess.execute` caches it.
    fn pickle(&self, binding: Option<&Binding>) -> Obj {
        let source_binding = binding.map_or(Obj::None, binding_obj);
        let slots = Obj::Dict(vec![
            (Obj::interned("passing"), Obj::Bool(self.passing)),
            (
                Obj::interned("messages"),
                Obj::Tuple(self.messages.iter().map(|m| Obj::str(m)).collect()),
            ),
            (Obj::interned("raw_result"), Obj::None),
            (Obj::interned("source_binding"), source_binding),
            (
                Obj::interned("source_results"),
                Obj::List(self.source_results.iter().map(|r| r.pickle(None)).collect()),
            ),
            (Obj::interned("log_messages"), Obj::List(Vec::new())),
            (Obj::interned("_exec_time"), Obj::None),
        ]);
        Obj::NewObj {
            cls: Box::new(Obj::global("authentik.policies.types", "PolicyResult")),
            args: Vec::new(),
            state: Some(Box::new(Obj::Tuple(vec![Obj::None, slots]))),
        }
    }
}

fn binding_obj(binding: &Binding) -> Obj {
    Obj::model(
        "authentik_policies",
        "PolicyBinding",
        vec![
            ("policy_binding_uuid", Obj::uuid(binding.id.as_u128())),
            ("enabled", Obj::Bool(true)),
            ("policy_id", Obj::uuid(binding.policy_id.as_u128())),
            (
                "group_id",
                binding
                    .group_id
                    .map_or(Obj::None, |id| Obj::uuid(id.as_u128())),
            ),
            (
                "user_id",
                binding
                    .user_id
                    .map_or(Obj::None, |id| Obj::Int(i128::from(id))),
            ),
            ("target_id", Obj::uuid(binding.target_id.as_u128())),
            ("negate", Obj::Bool(binding.negate)),
            ("timeout", Obj::Int(i128::from(binding.timeout))),
            ("failure_result", Obj::Bool(binding.failure_result)),
            ("order", Obj::Int(i128::from(binding.order))),
        ],
        ak_events::DJANGO_VERSION,
    )
}

/// `cache.set(key, result, CACHE_TIMEOUT)` in `django_postgres_cache`.
async fn cache_set(
    conn: &mut PgConnection,
    key: &str,
    value: &Obj,
    timeout: i64,
    now: DateTime<Utc>,
) -> Result<(), Decline> {
    // Django's BaseCache turns timeout=0 into an already expired row.
    let ttl = TimeDelta::try_seconds(if timeout == 0 { -1 } else { timeout })
        .ok_or(Decline("policy cache timeout"))?;
    let expires = now
        .checked_add_signed(ttl)
        .ok_or(Decline("policy cache expiry"))?;
    sqlx::query(
        "INSERT INTO django_postgres_cache_cacheentry (cache_key, value, expires) VALUES ($1, $2, \
         $3) ON CONFLICT (cache_key) DO UPDATE SET value = EXCLUDED.value, expires = \
         EXCLUDED.expires",
    )
    .bind(format!("public::1:{key}"))
    .bind(STANDARD.encode(dumps(value)))
    .bind(expires)
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(())
}

/// `PolicyEngine(rule, user)` with the handler's settings: `.build()` and
/// `.result.passing`.
pub async fn rule_passes(
    conn: &mut PgConnection,
    rule: Uuid,
    user_id: i32,
    event: &EventFacts<'_>,
    cache_timeout: i64,
) -> Result<bool, Decline> {
    let rows = sqlx::query(
        "SELECT b.policy_binding_uuid, b.policy_id, b.group_id, b.user_id, b.negate, b.timeout, \
         b.failure_result, b.\"order\", p.execution_logging, m.policy_ptr_id IS NOT NULL, \
         m.action, m.client_ip, m.app, m.model FROM authentik_policies_policybinding b LEFT JOIN \
         authentik_policies_policy p ON p.policy_uuid = b.policy_id LEFT JOIN \
         authentik_policies_event_matcher_eventmatcherpolicy m ON m.policy_ptr_id = b.policy_id \
         WHERE b.target_id = $1 AND b.enabled ORDER BY b.\"order\"",
    )
    .bind(rule)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let mut results = Vec::new();
    let now = Utc::now();
    for row in &rows {
        let Some(policy_id) = row.try_get::<Option<Uuid>, _>(1).map_err(db)? else {
            continue;
        };
        if !row.try_get::<bool, _>(9).map_err(db)? {
            return Err(Decline("policy type other than event matcher"));
        }
        if row.try_get::<bool, _>(8).map_err(db)? {
            return Err(Decline("policy execution logging"));
        }
        let binding = Binding {
            id: row.try_get(0).map_err(db)?,
            policy_id,
            target_id: rule,
            group_id: row.try_get(2).map_err(db)?,
            user_id: row.try_get(3).map_err(db)?,
            negate: row.try_get(4).map_err(db)?,
            timeout: row.try_get(5).map_err(db)?,
            failure_result: row.try_get(6).map_err(db)?,
            order: row.try_get(7).map_err(db)?,
        };
        let matcher = Matcher {
            action: row.try_get(10).map_err(db)?,
            client_ip: row.try_get(11).map_err(db)?,
            app: row.try_get(12).map_err(db)?,
            model: row.try_get(13).map_err(db)?,
        };
        let mut outcome = matcher.passes(event)?;
        if binding.negate {
            outcome.passing = !outcome.passing;
        }
        let key = format!("goauthentik.io/policies/{}_#{user_id}", binding.id.simple());
        cache_set(
            conn,
            &key,
            &outcome.pickle(Some(&binding)),
            cache_timeout,
            now,
        )
        .await?;
        results.push(outcome.passing);
    }
    let (total, matched): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(static_sql()))
        .bind(rule)
        .bind(user_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
    if total != 0 || matched != 0 {
        results.push(matched > 0);
    }
    // `_combine_results` in mode `any` with `empty_result = False`.
    Ok(results.iter().any(|&p| p))
}

#[cfg(test)]
mod tests {
    use ak_auth::python::json_loads;

    use super::*;

    fn facts(context: &PyValue) -> EventFacts<'_> {
        EventFacts {
            action: "configuration_error",
            app: "authentik.events",
            client_ip: Some("10.0.0.1"),
            context,
        }
    }

    #[test]
    fn matcher_combines_checks() {
        let context = json_loads(br#"{"model": {"app": "authentik_core", "model_name": "user"}}"#)
            .expect("json");
        let matcher = Matcher {
            action: Some("configuration_error".to_owned()),
            client_ip: None,
            app: Some("authentik.core".to_owned()),
            model: Some("authentik_core.user".to_owned()),
        };
        let outcome = matcher.passes(&facts(&context)).expect("passes");
        assert!(!outcome.passing);
        assert_eq!(
            outcome.messages,
            ["Action matched.", "App matched.", "Model matched."]
        );
        assert_eq!(
            outcome
                .source_results
                .iter()
                .map(|r| r.passing)
                .collect::<Vec<_>>(),
            [true, false, true]
        );
        let empty = Matcher {
            action: None,
            client_ip: None,
            app: None,
            model: Some("None.None".to_owned()),
        };
        let none = json_loads(b"{}").expect("json");
        assert!(empty.passes(&facts(&none)).expect("passes").passing);
    }
}
