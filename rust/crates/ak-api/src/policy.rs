//! `PolicyEngine` (P3), for targets whose enabled bindings are all static:
//! user or group bindings, no policy.
//!
//! `build()` with no policy bindings evaluates no `PolicyProcess`, so it
//! neither reads nor writes the policy cache: the result is
//! `compute_static_bindings` (one aggregate over the bindings) combined by
//! `_combine_results`. A target with a policy binding declines until the
//! policy types and their cached `PolicyResult` pickles are ported.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::Decline;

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

/// `compute_static_bindings`' aggregate: `total`, and `passing` for an
/// authenticated user (`$2`).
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

/// `PolicyEngine(pbm, user).build().passing` for `user_id` (`None` for an
/// anonymous user).
///
/// # Errors
///
/// A [`Decline`] for a target with a policy binding.
pub(crate) async fn passing(
    conn: &mut PgConnection,
    pbm: Uuid,
    mode: Mode,
    user_id: Option<i32>,
) -> Result<bool, Decline> {
    let dynamic: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM authentik_policies_policybinding WHERE target_id = $1 AND \
         enabled AND policy_id IS NOT NULL)",
    )
    .bind(pbm)
    .fetch_one(&mut *conn)
    .await
    .map_err(db)?;
    if dynamic {
        return Err(Decline("policy binding"));
    }
    let (total, passing): (i64, Option<i64>) = if let Some(user_id) = user_id {
        let (total, passing): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(static_sql()))
            .bind(pbm)
            .bind(user_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(db)?;
        (total, Some(passing))
    } else {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM authentik_policies_policybinding WHERE target_id = $1 AND \
             enabled AND (group_id IS NOT NULL OR user_id IS NOT NULL) AND policy_id IS NULL",
        )
        .bind(pbm)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
        (total, None)
    };
    Ok(combine(mode, total, passing))
}

/// `compute_static_bindings`, then `_combine_results` with no dynamic
/// results and `empty_result = True`.
fn combine(mode: Mode, total: i64, passing: Option<i64>) -> bool {
    let matched = passing.unwrap_or(0);
    if total == 0 && matched == 0 {
        // No static result: `PolicyResult(empty_result)`.
        return true;
    }
    match mode {
        Mode::Any => matched > 0,
        Mode::All => matched == total,
    }
}

#[cfg(test)]
mod tests {
    use super::{Mode, combine};

    #[test]
    fn combines_like_compute_static_bindings() {
        assert!(combine(Mode::Any, 0, None));
        assert!(combine(Mode::All, 0, Some(0)));
        assert!(combine(Mode::Any, 2, Some(1)));
        assert!(!combine(Mode::All, 2, Some(1)));
        assert!(combine(Mode::All, 2, Some(2)));
        assert!(!combine(Mode::Any, 1, None));
        // A negated binding can match without a positive static total.
        assert!(combine(Mode::Any, 0, Some(1)));
        assert!(!combine(Mode::All, 0, Some(1)));
    }
}
