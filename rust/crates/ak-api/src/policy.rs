//! `PolicyEngine` (P3) for static bindings and supported reputation policies.
//!
//! Application searches can reuse cached reputation results. The `check_access`
//! action recomputes and stores those results. Unsupported bindings go to Django.

pub(crate) mod cache_result;

use chrono::{TimeDelta, Utc};
use sqlx::{Connection as _, PgConnection, Row as _};
use uuid::Uuid;

use crate::{
    Decline, cache,
    drf::{self, ApiRequest, Context},
};

use self::cache_result::Binding;

fn db(_: sqlx::Error) -> Decline {
    Decline("policy engine database error")
}

/// `PolicyBindingModel.policy_engine_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    All,
    Any,
}

impl Mode {
    pub(crate) fn parse(value: &str) -> Result<Self, Decline> {
        match value {
            "all" => Ok(Self::All),
            "any" => Ok(Self::Any),
            _ => Err(Decline("policy engine mode")),
        }
    }
}

/// `User.all_groups()`: the user's groups and their ancestors.
const ALL_GROUPS: &str = "WITH g AS (SELECT group_id FROM authentik_core_user_groups WHERE \
                          user_id = $2) SELECT group_id FROM g UNION SELECT ancestor_id FROM \
                          authentik_core_groupancestry WHERE descendant_id IN (SELECT group_id \
                          FROM g)";

/// Check policy support and compute the static result from one DB snapshot.
/// A concurrent edit must not turn a dynamic target into an empty static one.
fn static_sql() -> String {
    format!(
        "SELECT COALESCE(BOOL_OR(policy_id IS NOT NULL), FALSE), \
         COUNT(*) FILTER (WHERE (group_id IS NOT NULL OR user_id IS NOT NULL) AND \
         policy_id IS NULL), COUNT(*) FILTER (WHERE (((user_id = $2 OR group_id IN \
         ({ALL_GROUPS})) AND NOT negate) OR (((user_id <> $2 AND user_id IS NOT NULL) OR \
         (NOT (group_id IN ({ALL_GROUPS}) AND group_id IS NOT NULL) AND group_id IS NOT NULL)) \
         AND negate)) AND enabled) FROM authentik_policies_policybinding WHERE target_id = $1 \
         AND enabled"
    )
}

/// Whether the caller reuses or refreshes cached policy results.
#[derive(Clone, Copy)]
pub(crate) enum CacheUse {
    Existing,
    Refresh,
}

async fn binding_counts(
    conn: &mut PgConnection,
    pbm: Uuid,
    user_id: i32,
) -> Result<(bool, i64, i64), Decline> {
    sqlx::query_as(sqlx::AssertSqlSafe(static_sql()))
        .bind(pbm)
        .bind(user_id)
        .fetch_one(conn)
        .await
        .map_err(db)
}

/// Evaluate an authenticated user against a target with static bindings only.
pub(crate) async fn static_passing(
    conn: &mut PgConnection,
    pbm: Uuid,
    mode: Mode,
    user_id: i32,
) -> Result<bool, Decline> {
    let (dynamic, total, matched) = binding_counts(conn, pbm, user_id).await?;
    if dynamic {
        return Err(Decline("dynamic policy binding"));
    }
    Ok(combine(mode, static_result(mode, total, matched), &[]))
}

struct ReputationBinding {
    binding: Binding,
    check_ip: bool,
    check_username: bool,
    threshold: i32,
    execution_logging: bool,
}

async fn reputation_bindings(
    conn: &mut PgConnection,
    pbm: Uuid,
) -> Result<Vec<ReputationBinding>, Decline> {
    let rows = sqlx::query(
        "SELECT b.policy_binding_uuid, b.policy_id, b.group_id, b.user_id, b.negate, b.timeout, \
         b.failure_result, b.\"order\", p.execution_logging, r.check_ip, r.check_username, r.threshold \
         FROM authentik_policies_policybinding b \
         JOIN authentik_policies_policy p ON p.policy_uuid = b.policy_id \
         LEFT JOIN authentik_policies_reputation_reputationpolicy r ON r.policy_ptr_id = p.policy_uuid \
         WHERE b.target_id = $1 AND b.enabled ORDER BY b.\"order\"",
    )
    .bind(pbm)
    .fetch_all(conn)
    .await
    .map_err(db)?;
    rows.iter()
        .map(|row| {
            Ok(ReputationBinding {
                check_ip: row
                    .try_get::<Option<bool>, _>(9)
                    .map_err(db)?
                    .ok_or(Decline("dynamic policy type"))?,
                check_username: row.try_get(10).map_err(db)?,
                threshold: row.try_get(11).map_err(db)?,
                execution_logging: row.try_get(8).map_err(db)?,
                binding: Binding {
                    id: row.try_get(0).map_err(db)?,
                    policy_id: row.try_get(1).map_err(db)?,
                    target_id: pbm,
                    group_id: row.try_get(2).map_err(db)?,
                    user_id: row.try_get(3).map_err(db)?,
                    negate: row.try_get(4).map_err(db)?,
                    timeout: row.try_get(5).map_err(db)?,
                    failure_result: row.try_get(6).map_err(db)?,
                    order: row.try_get(7).map_err(db)?,
                },
            })
        })
        .collect()
}

/// Authorization's uncached evaluation still publishes the result under
/// the authenticated session's policy cache key, as Django does.
pub(crate) async fn authorize_passing(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    pbm: Uuid,
    mode: Mode,
    user_id: i32,
    session_key: &str,
    ip: Option<&str>,
) -> Result<bool, Decline> {
    let (dynamic, total, matched) = binding_counts(conn, pbm, user_id).await?;
    let static_result = static_result(mode, total, matched);
    if !dynamic {
        return Ok(combine(mode, static_result, &[]));
    }
    let ip = ip
        .filter(|ip| !ip.contains('%'))
        .ok_or(Decline("authorize policy client IP"))?;
    let policies = reputation_bindings(conn, pbm).await?;
    let mut results = Vec::with_capacity(policies.len());
    for policy in policies {
        if policy.execution_logging {
            return Err(Decline("authorize policy execution logging"));
        }
        let passing = reputation(
            conn,
            user_id,
            policy.check_ip.then_some(ip),
            policy.check_username,
            policy.threshold,
        )
        .await?
            ^ policy.binding.negate;
        let key = result_cache_key(policy.binding.id, session_key, user_id);
        store_result(conn, ctx, &key, &policy.binding, passing).await?;
        results.push(passing);
    }
    Ok(combine(mode, static_result, &results))
}

/// Result of the policy engine for an authenticated user.
pub(crate) async fn passing(
    conn: &mut PgConnection,
    pbm: Uuid,
    mode: Mode,
    user_id: i32,
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    cache_use: CacheUse,
) -> Result<bool, Decline> {
    let (dynamic, total, matched) = binding_counts(conn, pbm, user_id).await?;
    if !dynamic {
        return Ok(combine(mode, static_result(mode, total, matched), &[]));
    }
    // Without a session cookie, Django has a SessionStore with its key unset.
    // Outpost tokens can modify the client's IP.
    if drf::has_session_cookie(req.headers) || req.headers.contains_key("x-authentik-outpost-token")
    {
        return Err(Decline("dynamic policy request"));
    }

    let mut tx = conn.begin().await.map_err(db)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    // Use the same snapshot for static counts and dynamic bindings.
    let (_, total, matched) = binding_counts(&mut tx, pbm, user_id).await?;
    let policies = reputation_bindings(&mut tx, pbm).await?;
    let mut results = Vec::with_capacity(policies.len());
    for policy in policies {
        let id = policy.binding.id;
        let key = result_cache_key(id, "None", user_id);
        let passing = match cache_use {
            CacheUse::Existing => {
                let value = cache::get_live_encoded(&mut tx, Utc::now(), &key)
                    .await?
                    .ok_or(Decline("policy cache miss"))?;
                cache_result::decode(&value, id)?
            }
            CacheUse::Refresh => {
                if policy.execution_logging {
                    return Err(Decline("policy execution logging"));
                }
                let ip = policy.check_ip.then(|| reputation_ip(req)).transpose()?;
                let passing = reputation(
                    &mut tx,
                    user_id,
                    ip.as_deref(),
                    policy.check_username,
                    policy.threshold,
                )
                .await?
                    ^ policy.binding.negate;
                store_result(&mut tx, ctx, &key, &policy.binding, passing).await?;
                passing
            }
        };
        results.push(passing);
    }
    tx.commit().await.map_err(db)?;
    Ok(combine(mode, static_result(mode, total, matched), &results))
}

fn result_cache_key(binding_id: Uuid, session_key: &str, user_id: i32) -> String {
    format!(
        "goauthentik.io/policies/{}__{session_key}#{user_id}",
        binding_id.simple()
    )
}

fn reputation_ip(req: &ApiRequest<'_>) -> Result<String, Decline> {
    let name = http::HeaderName::from_static("x-forwarded-for");
    let forwarded = drf::single_header(req.headers, name)?
        .and_then(|value| value.to_str().ok())
        .ok_or(Decline("policy forwarded client IP"))?;
    let ip = ak_auth::client_ip::from_meta(Some(forwarded), None);
    if ip.contains('%') {
        return Err(Decline("policy scoped client IP"));
    }
    Ok(ip)
}

async fn reputation(
    conn: &mut PgConnection,
    user_id: i32,
    ip: Option<&str>,
    check_username: bool,
    threshold: i32,
) -> Result<bool, Decline> {
    // An empty Q() matches every row. Django does not filter by expiry here.
    sqlx::query_scalar(
        "SELECT (SELECT COALESCE(SUM(r.score), 0) <= $4::integer FROM \
         authentik_policies_reputation_reputation r \
         WHERE ($2::text IS NULL AND NOT $3) OR r.ip = $2::text::inet \
         OR ($3 AND r.identifier = u.username)) FROM authentik_core_user u WHERE u.id = $1",
    )
    .bind(user_id)
    .bind(ip)
    .bind(check_username)
    .bind(threshold)
    .fetch_one(conn)
    .await
    .map_err(db)
}

async fn store_result(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    key: &str,
    binding: &Binding,
    passing: bool,
) -> Result<(), Decline> {
    store_encoded(conn, ctx, key, cache_result::encode(binding, passing)).await
}

/// `PolicyProcess.execute`'s `cache.set` of an expression policy's result
/// (`raw_result` is the expression's boolean return value).
pub(crate) async fn store_expression_result(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    key: &str,
    binding: &Binding,
    passing: bool,
    raw_result: bool,
) -> Result<(), Decline> {
    let value =
        cache_result::encode_with(binding, passing, ak_pickle::write::Obj::Bool(raw_result));
    store_encoded(conn, ctx, key, value).await
}

async fn store_encoded(
    conn: &mut PgConnection,
    ctx: &Context<'_>,
    key: &str,
    value: String,
) -> Result<(), Decline> {
    let timeout = ctx
        .root_config
        .ok_or(Decline("policy cache settings"))?
        .cache_timeout_policies;
    // Django's BaseCache turns timeout=0 into an already expired row.
    let ttl = TimeDelta::try_seconds(if timeout == 0 { -1 } else { timeout })
        .ok_or(Decline("policy cache timeout"))?;
    let expires = Utc::now()
        .checked_add_signed(ttl)
        .ok_or(Decline("policy cache expiry"))?;
    sqlx::query(
        "INSERT INTO django_postgres_cache_cacheentry (cache_key, value, expires) VALUES ($1, $2, $3) \
         ON CONFLICT (cache_key) DO UPDATE SET value = EXCLUDED.value, expires = EXCLUDED.expires",
    )
    .bind(cache::make_key(key))
    .bind(value)
    .bind(expires)
    .execute(conn)
    .await
    .map_err(db)?;
    Ok(())
}

fn static_result(mode: Mode, total: i64, matched: i64) -> Option<bool> {
    if total == 0 && matched == 0 {
        return None;
    }
    Some(match mode {
        Mode::Any => matched > 0,
        Mode::All => matched == total,
    })
}

/// Combines the group/user result and individual policy results.
fn combine(mode: Mode, static_result: Option<bool>, dynamic: &[bool]) -> bool {
    match mode {
        Mode::Any => static_result.unwrap_or(dynamic.is_empty()) || dynamic.iter().any(|&x| x),
        Mode::All => static_result.unwrap_or(true) && dynamic.iter().all(|&x| x),
    }
}

#[cfg(test)]
mod tests {
    use super::{Mode, combine, static_result};

    #[test]
    fn combines_like_compute_static_bindings() {
        assert_eq!(static_result(Mode::Any, 0, 0), None);
        assert_eq!(static_result(Mode::All, 0, 0), None);
        assert_eq!(static_result(Mode::Any, 2, 1), Some(true));
        assert_eq!(static_result(Mode::All, 2, 1), Some(false));
        assert_eq!(static_result(Mode::All, 2, 2), Some(true));
        assert_eq!(static_result(Mode::Any, 1, 0), Some(false));
        // A negated binding can match without a positive static total.
        assert_eq!(static_result(Mode::Any, 0, 1), Some(true));
        assert_eq!(static_result(Mode::All, 0, 1), Some(false));
    }

    #[test]
    fn combines_static_and_dynamic_with_default_true_only_when_empty() {
        assert!(combine(Mode::Any, None, &[]));
        assert!(!combine(Mode::Any, None, &[false]));
        assert!(combine(Mode::Any, Some(false), &[false, true]));
        assert!(combine(Mode::Any, Some(true), &[false]));
        assert!(combine(Mode::All, None, &[]));
        assert!(!combine(Mode::All, Some(false), &[true]));
        assert!(!combine(Mode::All, Some(true), &[false]));
        assert!(combine(Mode::All, Some(true), &[true, true]));
    }
}
