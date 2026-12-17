//! `ApplicationViewSet.check_access` (P3):
//! `GET /api/v3/core/applications/{slug}/check_access/`.
//!
//! `ObjectPermissions.has_permission` grants a detail route, and the action
//! skips `get_object`, so any authenticated user may ask. The answer is
//! `PolicyTestResultSerializer(PolicyResult(passing))`. A superuser gets the
//! engine's captured log lines instead, and may pass `for_user`: both
//! decline, as does an anonymous request.

use crate::{
    Answer, Decline,
    drf::{self, ApiRequest, Context},
    policy::{self, CacheUse, Mode},
    py::QueryDict,
};

const ALLOW: &str = "GET, HEAD, OPTIONS";

/// `PolicyTestResultSerializer`, in field order.
#[derive(serde::Serialize)]
struct TestResult {
    passing: bool,
    messages: &'static [&'static str],
    log_messages: &'static [&'static str],
}

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// The slug of `/api/v3/core/applications/{slug}/check_access/`
/// (`lookup_value_regex` `[^/.]+`).
pub(crate) fn slug_of(path: &str) -> Option<&str> {
    let slug = path
        .strip_prefix("/api/v3/core/applications/")?
        .strip_suffix("/check_access/")?;
    (!slug.is_empty() && !slug.contains(['/', '.'])).then_some(slug)
}

/// `GET .../check_access/`.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
pub async fn check_access(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    slug: &str,
) -> Result<Answer, Decline> {
    let _tenant = drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, ALLOW).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    if matches!(
        req.session_user,
        Some(ak_auth::session::RequestUser::Impersonating { .. })
    ) {
        return Err(Decline("impersonation"));
    }
    if !user.is_authenticated() {
        return Err(Decline("anonymous check_access"));
    }
    let subject = user.subject();
    if subject.is_superuser {
        return Err(Decline("superuser log messages"));
    }
    if slug.contains('\0') {
        return Err(Decline("NUL in lookup"));
    }
    let _ = query;
    let mut conn = ctx.pool.acquire().await.map_err(db)?;
    let app: Option<(uuid::Uuid, String)> = sqlx::query_as(
        "SELECT a.policybindingmodel_ptr_id, m.policy_engine_mode FROM \
         authentik_core_application a JOIN authentik_policies_policybindingmodel m ON m.pbm_uuid \
         = a.policybindingmodel_ptr_id WHERE a.slug = $1",
    )
    .bind(slug)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?;
    let Some((pbm, mode)) = app else {
        return Ok(drf::detail(
            404,
            "No Application matches the given query.",
            ALLOW,
        ));
    };
    let passing = policy::passing(
        &mut conn,
        pbm,
        Mode::parse(&mode)?,
        subject.user_id,
        ctx,
        req,
        CacheUse::Refresh,
    )
    .await?;
    Ok(drf::json(
        200,
        &TestResult {
            passing,
            messages: &[],
            log_messages: &[],
        },
        ALLOW,
    ))
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[crate::endpoint::Endpoint::new(
    crate::endpoint::Path::Param(slug_of),
    &["GET"],
    "core_applications_check_access",
    crate::endpoint::serve!(|ctx, req, query, param| {
        check_access(ctx, req, query, param).await
    }),
)];
