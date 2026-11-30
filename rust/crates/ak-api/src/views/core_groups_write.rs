//! `GroupViewSet`'s writes on [`crate::crud`], first part: `create`,
//! `partial_update` and `destroy` of the group's own fields.
//!
//! `GroupSerializer` writes `name` (unique), `is_superuser` (with
//! `validate_is_superuser`), `attributes`, and the `parents`, `users`,
//! `roles` and `children` relations. The relations are not reproduced yet:
//! a request naming one declines, and so does a `PUT`, where the `default:
//! list` of `users`, `parents` and `children` would clear them. On a create
//! those defaults set nothing.
//!
//! `post_save` (before `AuditMiddleware`'s event), in app order:
//! `invalidate_policy_cache` deletes the cache entries matching
//! `user_app_cache_key("*")`, then each outgoing sync provider type with a
//! row sends its `*_sync_direct_dispatch(class_to_path(Group), pk)`.
//!
//! A delete takes the members' and roles' through rows with it. Parentage
//! nodes (a real model, with `pre_delete` events) decline; so do the sync
//! providers' object mappings, which reference the group.

use ak_pickle::write::Obj;
use ak_rbac::Object;
use serde_json::{Value, value::RawValue};
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::{
    Answer, Decline, cache,
    crud::{Collected, Field, Found, Kind, Name, Pk, PyDefault, Resource, Row, Spec, Valid},
    drf::{self, Context, User},
    json::render_jsonb,
    py::{QueryDict, UuidLookup, uuid_lookup},
    sql::Bind,
    views::core_groups::{
        ALLOW_DETAIL, ALLOW_LIST, FROM, MODEL, SELECT, filter_queryset, serialize_groups,
    },
    write::{CharField, Data},
};

pub(crate) struct Groups;

const USERS: &str = "authentik_core_user_groups";
const ROLES: &str = "authentik_core_group_roles";

/// The `OutgoingSyncProvider` models whose signals are registered, in
/// `INSTALLED_APPS` order, with their direct dispatch actor.
const SYNC_PROVIDERS: &[(&str, &str)] = &[
    (
        "authentik_providers_scim_scimprovider",
        "authentik.providers.scim.tasks.scim_sync_direct_dispatch",
    ),
    (
        "authentik_providers_google_workspace_googleworkspaceprovider",
        "authentik.enterprise.providers.google_workspace.tasks.google_workspace_sync_direct_dispatch",
    ),
    (
        "authentik_providers_microsoft_entra_microsoftentraprovider",
        "authentik.enterprise.providers.microsoft_entra.tasks.microsoft_entra_sync_direct_dispatch",
    ),
];

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

fn row_uuid(row: &Row) -> Result<Uuid, Decline> {
    row.get("group_uuid")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(Decline("row"))
}

/// The outgoing sync providers' `model_post_save`: `provider_type.objects
/// .exists()`, then `task_sync_direct_dispatch.send(class_path, pk)`.
async fn sync_dispatch(
    ctx: &Context<'_>,
    conn: &mut PgConnection,
    pk: Uuid,
) -> Result<(), Decline> {
    let tenant: Uuid = sqlx::query_scalar(
        "SELECT \"tenant_uuid\" FROM \"authentik_tenants_tenant\" WHERE \"schema_name\" = 'public'",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db)?;
    for (table, actor) in SYNC_PROVIDERS {
        let found: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM \"{table}\")"
        )))
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
        if found {
            ak_events::task::enqueue(
                conn,
                tenant,
                actor,
                vec![
                    Obj::Str("authentik.core.models.Group".to_owned()),
                    Obj::uuid(pk.as_u128()),
                ],
                ctx.now,
            )
            .await
            .map_err(|_| Decline("task enqueue"))?;
        }
    }
    Ok(())
}

impl Resource for Groups {
    const SPEC: Spec = Spec {
        model: MODEL,
        pk: Pk::Uuid4,
        parent: None,
        fields: &[
            Field {
                name: "name",
                column: "name",
                kind: Kind::Char(CharField::new(true)),
                required: true,
                unique: Some("Group with this name already exists."),
            },
            Field {
                name: "is_superuser",
                column: "is_superuser",
                kind: Kind::Bool,
                required: false,
                unique: None,
            },
            Field {
                name: "attributes",
                column: "attributes",
                kind: Kind::Json,
                required: false,
                unique: None,
            },
        ],
        defaults: &[
            ("is_superuser", PyDefault::Bool(false)),
            ("attributes", PyDefault::EmptyObject),
        ],
        unique_together: &[],
        audit: Some(Name::Column("name")),
        decline_keys: &["parents", "users", "roles", "children"],
    };
    const ALLOW_LIST: &'static str = ALLOW_LIST;
    const ALLOW_DETAIL: &'static str = ALLOW_DETAIL;

    async fn find(
        ctx: &Context<'_>,
        query: &QueryDict,
        user: &User,
        pk: &str,
    ) -> Result<Result<Found, Answer>, Decline> {
        let mut qs = match filter_queryset(ctx, query, user, ALLOW_DETAIL).await? {
            Ok(qs) => qs,
            Err(answer) => return Ok(Err(answer)),
        };
        let uuid = match uuid_lookup(pk).map_err(|_| Decline("pk syntax"))? {
            UuidLookup::Valid(uuid) => uuid,
            UuidLookup::Invalid => return Ok(Err(drf::detail(404, "Not found.", ALLOW_DETAIL))),
        };
        let p = qs.bind(Bind::Uuid(uuid));
        qs.filter(format!("\"authentik_core_group\".\"group_uuid\" = {p}"));
        match qs.fetch(ctx.pool, &[], None).await?.len() {
            0 => Ok(Err(drf::detail(
                404,
                "No Group matches the given query.",
                ALLOW_DETAIL,
            ))),
            1 => Ok(Ok(Found {
                pk: uuid.to_string(),
                owner: false,
            })),
            _ => Err(Decline("multiple objects")),
        }
    }

    /// `serializer.data`: relations queried as for a fresh instance (an
    /// update clears `get_object()`'s prefetch cache), `attributes` from the
    /// request when it set them.
    async fn render(
        ctx: &Context<'_>,
        query: &QueryDict,
        row: &Row,
        data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        let uuid = row_uuid(row)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT} FROM {FROM} WHERE \"authentik_core_group\".\"group_uuid\" = $1"
        )))
        .bind(uuid)
        .fetch_all(ctx.pool)
        .await
        .map_err(db)?;
        let mut out = serialize_groups(ctx, query, &rows, false).await?;
        let mut one = out.pop().ok_or(Decline("row gone"))?;
        if let Some(value) = data.and_then(|d| d.get("attributes")) {
            one.attributes =
                RawValue::from_string(render_jsonb(&crate::crud::py_json_text(value)?)?)
                    .map_err(|_| Decline("jsonb rendering"))?;
        }
        Ok(drf::json(status, &one, allow))
    }

    /// The members' and roles' through rows; parentage nodes decline.
    async fn collect(ctx: &Context<'_>, row: &Row) -> Result<Collected, Decline> {
        let uuid = row_uuid(row)?;
        let mut conn = ctx.pool.acquire().await.map_err(db)?;
        let nodes: bool = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM \"authentik_core_groupparentage\" WHERE \
             \"child_id\" = $1 OR \"parent_id\" = $1)",
        )
        .bind(uuid)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?
        .try_get(0)
        .map_err(db)?;
        if nodes {
            return Err(Decline("group parentage"));
        }
        let mut deletes = Vec::new();
        for table in [USERS, ROLES] {
            let ids: Vec<i32> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT \"id\" FROM \"{table}\" WHERE \"group_id\" = $1"
            )))
            .bind(uuid)
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?;
            deletes.push((table, ids));
        }
        Ok(Collected {
            events: Vec::new(),
            deletes,
        })
    }

    /// `validate_is_superuser`.
    async fn validate_field(
        ctx: &Context<'_>,
        user: &User,
        field: &'static str,
        value: &Value,
        current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        if field != "is_superuser" {
            return Ok(None);
        }
        let superuser = value.as_bool().ok_or(Decline("is_superuser value"))?;
        if let Some(row) = current
            && row.get("is_superuser").and_then(Value::as_bool) == Some(superuser)
        {
            return Ok(None);
        }
        if current.is_none() && !superuser {
            return Ok(None);
        }
        let perm = if superuser {
            "authentik_core.enable_group_superuser"
        } else {
            "authentik_core.disable_group_superuser"
        };
        let raised = |_| Decline("permission raised");
        let mut allowed = ak_rbac::has_perm(ctx.pool, user.subject(), perm, None)
            .await
            .map_err(raised)?;
        if !allowed && let Some(row) = current {
            let pk = row_uuid(row)?.to_string();
            allowed = ak_rbac::has_perm(
                ctx.pool,
                user.subject(),
                perm,
                Some(&Object {
                    model: MODEL,
                    pk: &pk,
                }),
            )
            .await
            .map_err(raised)?;
        }
        Ok((!allowed).then(|| {
            format!(
                "User does not have permission to set superuser status to {}.",
                if superuser { "True" } else { "False" }
            )
        }))
    }

    /// No `validate()`.
    async fn validate_attrs(
        _ctx: &Context<'_>,
        _valid: &Valid,
        _current: Option<&Row>,
    ) -> Result<Option<Vec<(&'static str, String)>>, Decline> {
        Ok(None)
    }

    /// `invalidate_policy_cache`, then the sync providers' receivers.
    async fn post_save(
        ctx: &Context<'_>,
        conn: &mut PgConnection,
        row: &Row,
    ) -> Result<(), Decline> {
        // `cache.keys(user_app_cache_key("*"))` is a regex match on the full
        // key (`*` → `.*`), then `delete_many` of what it found.
        sqlx::query(
            "DELETE FROM \"django_postgres_cache_cacheentry\" WHERE \"cache_key\"::text ~ $1",
        )
        .bind(cache::make_key("goauthentik.io/policies/app_access/.*"))
        .execute(&mut *conn)
        .await
        .map_err(db)?;
        sync_dispatch(ctx, conn, row_uuid(row)?).await
    }
}
