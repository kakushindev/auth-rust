//! `GET /api/v3/core/users/me/` (`UserViewSet.user_me`, P1).
//!
//! `SessionUserSerializer`'s `{"user": UserSelfSerializer(request.user)}`.
//! The view also sets `request.session.modified = True`, so a session is
//! saved (and its cookie refreshed) after every call; the caller marks it.
//! An impersonating session (which adds `original`) declines.
//!
//! `UserSelfSerializer`: `groups` and `roles` are `all_groups()` /
//! `all_roles()` ordered by name; `settings` is `group_attributes(request)
//! ["settings"]` (`deepmerge.always_merger` of the brand's, the groups' by
//! name, then the user's attributes); `system_permissions` the
//! `authentik_rbac` part of `get_all_permissions()`, which only guardian's
//! backend answers (inactive: none; superuser: every permission; else the
//! roles' model permissions). Django returns that set in per-process hash
//! order; any order is one of its answers, so it is sorted here.

use http::header;
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::{
    Answer, Decline,
    avatar::{self, AvatarUser},
    cache,
    drf::{self, ApiRequest, Context},
    json::render_jsonb,
    ojson::OJson,
    views::core_users::{agent_auth, is_superuser},
};

const ALLOW: &str = "GET, HEAD, OPTIONS";

#[derive(Serialize)]
struct NamePk {
    name: String,
    pk: String,
}

/// `UserSelfSerializer`, in `Meta.fields` order.
#[derive(Serialize)]
struct SelfData {
    pk: i32,
    username: String,
    name: String,
    is_active: bool,
    is_superuser: bool,
    groups: Vec<NamePk>,
    roles: Vec<NamePk>,
    email: String,
    avatar: String,
    uid: String,
    settings: Box<RawValue>,
    #[serde(rename = "type")]
    user_type: String,
    system_permissions: Vec<String>,
}

#[derive(Serialize)]
struct SessionUser {
    user: SelfData,
}

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

const ALL_GROUPS: &str = "SELECT group_id FROM authentik_core_user_groups WHERE user_id = $1 \
                          UNION SELECT ancestor_id FROM authentik_core_groupancestry WHERE \
                          descendant_id IN (SELECT group_id FROM authentik_core_user_groups WHERE \
                          user_id = $1)";

async fn name_pks(conn: &mut PgConnection, sql: &str, id: i32) -> Result<Vec<NamePk>, Decline> {
    let rows: Vec<(String, Uuid)> = sqlx::query_as(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(id)
        .fetch_all(conn)
        .await
        .map_err(db)?;
    Ok(rows
        .into_iter()
        .map(|(name, pk)| NamePk {
            name,
            pk: pk.to_string(),
        })
        .collect())
}

/// `user.group_attributes(request).get("settings", {})`.
async fn settings(
    conn: &mut PgConnection,
    brand: Option<Uuid>,
    id: i32,
    user_attributes: &str,
) -> Result<String, Decline> {
    let mut merged = OJson::Object(Vec::new());
    if let Some(brand) = brand {
        let text: String = sqlx::query_scalar(
            "SELECT attributes::text FROM authentik_brands_brand WHERE brand_uuid = $1",
        )
        .bind(brand)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
        merged = merged.merge(OJson::parse(&text)?);
    }
    let groups: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT attributes::text FROM authentik_core_group WHERE group_uuid IN ({ALL_GROUPS}) \
         ORDER BY name ASC"
    )))
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    for text in groups {
        merged = merged.merge(OJson::parse(&text)?);
    }
    merged = merged.merge(OJson::parse(user_attributes)?);
    let settings = merged
        .get("settings")
        .map_or_else(|| "{}".to_owned(), OJson::text);
    render_jsonb(&settings)
}

/// The `authentik_rbac` codenames of `get_all_permissions()`, sorted.
async fn system_permissions(
    conn: &mut PgConnection,
    id: i32,
    is_active: bool,
    superuser: bool,
) -> Result<Vec<String>, Decline> {
    if !is_active {
        return Ok(Vec::new());
    }
    let sql = if superuser {
        "SELECT DISTINCT p.codename FROM auth_permission p JOIN django_content_type ct ON ct.id \
         = p.content_type_id WHERE ct.app_label = 'authentik_rbac'"
            .to_owned()
    } else {
        format!(
            "SELECT DISTINCT p.codename FROM auth_permission p JOIN django_content_type ct ON \
             ct.id = p.content_type_id WHERE ct.app_label = 'authentik_rbac' AND p.id IN (SELECT \
             permission_id FROM guardian_rolemodelpermission WHERE role_id IN (SELECT role_id \
             FROM authentik_core_user_roles WHERE user_id = $1 UNION SELECT role_id FROM \
             authentik_core_group_roles WHERE group_id IN ({ALL_GROUPS})))"
        )
    };
    let mut query = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(sql));
    if !superuser {
        query = query.bind(id);
    }
    let mut codenames = query.fetch_all(conn).await.map_err(db)?;
    codenames.sort();
    Ok(codenames)
}

/// `GET /api/v3/core/users/me/`.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced (agent authentication,
/// impersonation, an uncached avatar check).
pub async fn me(ctx: &Context<'_>, req: &ApiRequest<'_>) -> Result<Answer, Decline> {
    if agent_auth(req) {
        return Err(Decline("agent authentication"));
    }
    if matches!(
        req.session_user,
        Some(ak_auth::session::RequestUser::Impersonating { .. })
    ) {
        return Err(Decline("impersonation"));
    }
    let tenant = drf::tenant(ctx, req).await?;
    let user = match drf::authenticate(ctx, req, ALLOW).await? {
        Ok(user) => user,
        Err(answer) => return Ok(answer),
    };
    if !user.is_authenticated() {
        return Ok(drf::permission_denied(&user, ALLOW));
    }
    let id = user.subject().user_id;
    let mut conn = ctx.pool.acquire().await.map_err(db)?;
    let row = sqlx::query(
        "SELECT username, name, is_active, email, attributes::text, type FROM \
         authentik_core_user WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db)?
    .ok_or(Decline("user gone"))?;
    let username: String = row.try_get(0).map_err(db)?;
    let name: String = row.try_get(1).map_err(db)?;
    let is_active: bool = row.try_get(2).map_err(db)?;
    let email: String = row.try_get(3).map_err(db)?;
    let attributes: String = row.try_get(4).map_err(db)?;
    let user_type: String = row.try_get(5).map_err(db)?;
    let superuser = is_superuser(&mut conn, id).await?;
    let groups = name_pks(
        &mut conn,
        &format!(
            "SELECT name, group_uuid FROM authentik_core_group WHERE group_uuid IN \
             ({ALL_GROUPS}) ORDER BY name ASC"
        ),
        id,
    )
    .await?;
    let roles = name_pks(
        &mut conn,
        &format!(
            "SELECT DISTINCT name, uuid FROM authentik_rbac_role WHERE uuid IN (SELECT role_id \
             FROM authentik_core_user_roles WHERE user_id = $1 UNION SELECT role_id FROM \
             authentik_core_group_roles WHERE group_id IN ({ALL_GROUPS})) ORDER BY name ASC"
        ),
        id,
    )
    .await?;
    let attributes_value: serde_json::Value =
        serde_json::from_str(&attributes).map_err(|_| Decline("jsonb"))?;
    let mut writes = Vec::new();
    let avatar = avatar::resolve(
        &mut conn,
        ctx.now,
        &tenant.avatars,
        &AvatarUser {
            username: &username,
            name: &name,
            email: &email,
            attributes: &attributes_value,
        },
        &mut writes,
    )
    .await?;
    let install_id = ak_auth::session::install_id(&mut *conn)
        .await
        .map_err(|_| Decline("database error"))?;
    let host = req
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or(Decline("no host"))?;
    let brand = ak_auth::brand::resolve(&mut *conn, host)
        .await
        .map_err(db)?;
    let settings = settings(&mut conn, brand, id, &attributes).await?;
    let system_permissions = system_permissions(&mut conn, id, is_active, superuser).await?;
    let data = SessionUser {
        user: SelfData {
            pk: id,
            username,
            name,
            is_active,
            is_superuser: superuser,
            groups,
            roles,
            email,
            avatar,
            uid: hex::encode(Sha256::digest(format!("{id}-{install_id}").as_bytes())),
            settings: RawValue::from_string(settings).map_err(|_| Decline("settings"))?,
            user_type,
            system_permissions,
        },
    };
    cache::apply(&mut conn, &writes).await?;
    Ok(drf::json(200, &data, ALLOW))
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[crate::endpoint::Endpoint::new(
    crate::endpoint::Path::Exact("/api/v3/core/users/me/"),
    &["GET"],
    "core_users_me",
    crate::endpoint::serve!(|ctx, req, query, param| me(ctx, req).await),
)
.modifies_session()];
