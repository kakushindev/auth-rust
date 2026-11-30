//! `GroupViewSet`'s writes on [`crate::crud`]: `create`,
//! `update`/`partial_update` and `destroy`.
//!
//! `GroupSerializer` writes `name` (unique), `is_superuser`
//! (`validate_is_superuser`), `parents` (`validate_parents`), `users`
//! (`default: list`, `validate_users`), `attributes` and `roles`
//! (`validate_roles`). `children` is a reverse relation through a custom
//! model, so DRF makes it read-only and ignores it.
//!
//! `post_save` (before `AuditMiddleware`'s event), in app order:
//! `invalidate_policy_cache` deletes the cache entries matching
//! `user_app_cache_key("*")`, then each outgoing sync provider type with a
//! row sends its `*_sync_direct_dispatch(class_to_path(Group), pk)`.
//!
//! The relations are then `set()` as Django's `ManyRelatedManager` does: in
//! model order on a create (`roles`, `parents`, then the reverse `users`),
//! in serializer order on an update. Each removal and addition sends
//! `m2m_changed`: `pre_remove`/`pre_add` are `AuditMiddleware`'s
//! `model_updated` events for the group, removed `GroupParentageNode`s get
//! the collector's `model_deleted` events, and `post_remove`/`post_add` of
//! `users` send the sync providers' `*_sync_m2m_dispatch`.
//!
//! A delete collects roles, parentage nodes in both directions, and members.
//! The nodes are audited before the group, and their deletes refresh group
//! ancestry through the database trigger. Other references, including the
//! outgoing sync providers' object mappings, decline to Django.

use ak_pickle::write::Obj;
use ak_rbac::Object;
use serde_json::{Value, value::RawValue};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Answer, Decline, cache,
    crud::{
        Collected, DeleteIds, Field, Found, Ids, Kind, Name, Pk, PyDefault, Resource, Row, Session,
        Spec, Through, Valid, audit_model, delete_ids,
    },
    drf::{self, Context, User},
    json::render_jsonb,
    py::{QueryDict, UuidLookup, uuid_lookup},
    pyset::{PyHash, PySet},
    sql::Bind,
    views::core_groups::{
        ALLOW_DETAIL, ALLOW_LIST, FROM, MODEL, SELECT, filter_queryset, serialize_groups,
    },
    write::{CharField, Data, SIDE_EFFECT_MODELS, model_dict},
};

pub(crate) struct Groups;

const USERS: &str = "authentik_core_user_groups";
const ROLES: &str = "authentik_core_group_roles";
const PARENTAGE: &str = "authentik_core_groupparentage";
const ENABLE_SUPERUSER: &str = "authentik_core.enable_group_superuser";
const ADD_MEMBER: &str = "authentik_core.add_user_to_group";

/// The manager's query for `set()` and the through table's columns.
struct Relation {
    current_sql: &'static str,
    through: Through,
}

const PARENTS: Relation = Relation {
    current_sql: "SELECT \"authentik_core_group\".\"group_uuid\" FROM \"authentik_core_group\" \
                  INNER JOIN \"authentik_core_groupparentage\" ON (\"authentik_core_group\".\"group_uuid\" = \
                  \"authentik_core_groupparentage\".\"parent_id\") WHERE \
                  \"authentik_core_groupparentage\".\"child_id\" = $1",
    through: Through {
        table: PARENTAGE,
        source: "child_id",
        target: "parent_id",
    },
};

const MEMBERS: Relation = Relation {
    current_sql: "SELECT \"authentik_core_user\".\"id\" FROM \"authentik_core_user\" INNER JOIN \
                  \"authentik_core_user_groups\" ON (\"authentik_core_user\".\"id\" = \
                  \"authentik_core_user_groups\".\"user_id\") WHERE \
                  \"authentik_core_user_groups\".\"group_id\" = $1",
    through: Through {
        table: USERS,
        source: "group_id",
        target: "user_id",
    },
};

const ROLE_SET: Relation = Relation {
    current_sql: "SELECT \"authentik_rbac_role\".\"uuid\" FROM \"authentik_rbac_role\" INNER JOIN \
                  \"authentik_core_group_roles\" ON (\"authentik_rbac_role\".\"uuid\" = \
                  \"authentik_core_group_roles\".\"role_id\") WHERE \
                  \"authentik_core_group_roles\".\"group_id\" = $1",
    through: Through {
        table: ROLES,
        source: "group_id",
        target: "role_id",
    },
};

/// The `OutgoingSyncProvider` models whose signals are registered, in
/// `INSTALLED_APPS` order, with their direct and membership dispatch actors.
const SYNC_PROVIDERS: &[(&str, &str, &str)] = &[
    (
        "authentik_providers_scim_scimprovider",
        "authentik.providers.scim.tasks.scim_sync_direct_dispatch",
        "authentik.providers.scim.tasks.scim_sync_m2m_dispatch",
    ),
    (
        "authentik_providers_google_workspace_googleworkspaceprovider",
        "authentik.enterprise.providers.google_workspace.tasks.google_workspace_sync_direct_dispatch",
        "authentik.enterprise.providers.google_workspace.tasks.google_workspace_sync_m2m_dispatch",
    ),
    (
        "authentik_providers_microsoft_entra_microsoftentraprovider",
        "authentik.enterprise.providers.microsoft_entra.tasks.microsoft_entra_sync_direct_dispatch",
        "authentik.enterprise.providers.microsoft_entra.tasks.microsoft_entra_sync_m2m_dispatch",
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

async fn has_perm(
    ctx: &Context<'_>,
    user: &User,
    perm: &str,
    group: Option<Uuid>,
) -> Result<bool, Decline> {
    let pk = group.map(|uuid| uuid.to_string());
    let object = pk.as_deref().map(|pk| Object { model: MODEL, pk });
    ak_rbac::has_perm(ctx.pool, user.subject(), perm, object.as_ref())
        .await
        .map_err(|_| Decline("permission raised"))
}

/// `with_ancestors().filter(is_superuser=True).exists()`, optionally
/// excluding already assigned parents from the starting groups.
async fn has_superuser_ancestry(
    ctx: &Context<'_>,
    groups: &[Uuid],
    existing_parents_of: Option<Uuid>,
) -> Result<bool, Decline> {
    sqlx::query_scalar(
        "WITH targets AS (SELECT g.group_uuid FROM authentik_core_group g \
         WHERE g.group_uuid = ANY($1) AND NOT EXISTS (SELECT 1 \
         FROM authentik_core_groupparentage p WHERE p.child_id = $2 AND p.parent_id = g.group_uuid)) \
         SELECT EXISTS (SELECT 1 FROM authentik_core_group g WHERE g.is_superuser AND \
         (g.group_uuid IN (SELECT group_uuid FROM targets) OR g.group_uuid IN \
         (SELECT ancestor_id FROM authentik_core_groupancestry WHERE descendant_id IN \
         (SELECT group_uuid FROM targets))))",
    )
    .bind(groups)
    .bind(existing_parents_of)
    .fetch_one(ctx.pool)
    .await
    .map_err(db)
}

/// The outgoing sync providers' `model_post_save` and `model_m2m_changed`.
async fn sync_dispatch(
    ctx: &Context<'_>,
    conn: &mut PgConnection,
    pk: Uuid,
    membership: Option<(&str, &[String])>,
) -> Result<(), Decline> {
    let tenant: Uuid = sqlx::query_scalar(
        "SELECT \"tenant_uuid\" FROM \"authentik_tenants_tenant\" WHERE \"schema_name\" = 'public'",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db)?;
    let args = if let Some((action, ids)) = membership {
        let ids = ids
            .iter()
            .map(|id| id.parse().map(Obj::Int).map_err(|_| Decline("user pk")))
            .collect::<Result<_, _>>()?;
        vec![
            Obj::uuid(pk.as_u128()),
            Obj::str(action),
            Obj::List(ids),
            Obj::Bool(true), // Reverse side of User.groups.
        ]
    } else {
        vec![
            Obj::str("authentik.core.models.Group"),
            Obj::uuid(pk.as_u128()),
        ]
    };
    for (table, direct_actor, membership_actor) in SYNC_PROVIDERS {
        let found: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM \"{table}\")"
        )))
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
        if found {
            let actor = if membership.is_some() {
                membership_actor
            } else {
                direct_actor
            };
            ak_events::task::enqueue(conn, tenant, actor, args.clone(), ctx.now)
                .await
                .map_err(|_| Decline("task enqueue"))?;
        }
    }
    Ok(())
}

/// `set()` pops retained keys from `old_ids`. `_remove_items()` then inserts
/// the remaining keys into a new set, which supplies the order of `pk_set`.
fn relation_changes<K: PyHash>(
    current: impl IntoIterator<Item = K>,
    requested: impl IntoIterator<Item = K>,
) -> (Vec<K>, Vec<K>) {
    let mut old = PySet::new();
    for id in current {
        old.add(id);
    }
    let mut add = Vec::new();
    for id in requested {
        let before = old.len();
        old.discard(id);
        if old.len() == before {
            add.push(id);
        }
    }
    let mut remove = PySet::new();
    for id in old.iter() {
        remove.add(id);
    }
    (remove.iter().collect(), add)
}

impl Relation {
    async fn changes(
        &self,
        conn: &mut PgConnection,
        group: Uuid,
        requested: &Ids,
    ) -> Result<(Vec<String>, Vec<String>), Decline> {
        match requested {
            Ids::Int(ids) => {
                let current: Vec<i32> = sqlx::query_scalar(self.current_sql)
                    .bind(group)
                    .fetch_all(conn)
                    .await
                    .map_err(db)?;
                let (remove, add) = relation_changes(
                    current.into_iter().map(i64::from),
                    ids.iter().copied().map(i64::from),
                );
                let texts = |keys: Vec<i64>| keys.iter().map(i64::to_string).collect();
                Ok((texts(remove), texts(add)))
            }
            Ids::Uuid(ids) => {
                let current: Vec<Uuid> = sqlx::query_scalar(self.current_sql)
                    .bind(group)
                    .fetch_all(conn)
                    .await
                    .map_err(db)?;
                let (remove, add) = relation_changes(
                    current.iter().map(Uuid::as_u128),
                    ids.iter().map(Uuid::as_u128),
                );
                let texts = |keys: Vec<u128>| {
                    keys.into_iter()
                        .map(|id| Uuid::from_u128(id).to_string())
                        .collect()
                };
                Ok((texts(remove), texts(add)))
            }
        }
    }

    async fn set(
        &self,
        ctx: &Context<'_>,
        session: &mut Session<'_>,
        row: &Row,
        group: Uuid,
        ids: &Ids,
    ) -> Result<(), Decline> {
        let Through {
            table,
            source,
            target,
        } = self.through;
        let ty = ids.sql_type();
        let (remove, add) = self.changes(session.conn(), group, ids).await?;
        if !remove.is_empty() {
            session
                .event(ctx, "model_updated", audit_model(&Groups::SPEC, row)?)
                .await?;
            if table == PARENTAGE {
                remove_parents(ctx, session, group, &remove).await?;
            } else {
                let mut rows: Vec<i32> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT \"id\" FROM \"{table}\" WHERE \"{source}\" = $1 AND \
                     \"{target}\" = ANY($2::text[]::{ty}[])"
                )))
                .bind(group)
                .bind(&remove)
                .fetch_all(session.conn())
                .await
                .map_err(db)?;
                // Django orders each collector batch by descending pk.
                rows.sort_unstable();
                rows.reverse();
                for batch in rows.chunks(100) {
                    delete_ids(session.conn(), table, batch).await?;
                }
                if table == USERS {
                    sync_dispatch(ctx, session.conn(), group, Some(("post_remove", &remove)))
                        .await?;
                }
            }
        }
        if add.is_empty() {
            return Ok(());
        }
        let present: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT \"{target}\"::text FROM \"{table}\" WHERE \"{source}\" = $1 AND \
             \"{target}\" = ANY($2::text[]::{ty}[])"
        )))
        .bind(group)
        .bind(&add)
        .fetch_all(session.conn())
        .await
        .map_err(db)?;
        let missing = ids.missing(&add, &present)?;
        // A repeated retained id can reach `_add_items` with an empty
        // missing set. Django still sends pre_add and post_add.
        session
            .event(ctx, "model_updated", audit_model(&Groups::SPEC, row)?)
            .await?;
        if !missing.is_empty() {
            if table == PARENTAGE {
                let keys: Vec<Uuid> = missing.iter().map(|_| Uuid::new_v4()).collect();
                sqlx::query(
                    "INSERT INTO \"authentik_core_groupparentage\" (\"uuid\", \"child_id\", \"parent_id\") \
                     SELECT u.id, $1, u.parent FROM unnest($2::uuid[], $3::text[]::uuid[]) \
                     WITH ORDINALITY AS u(id, parent, ord) ORDER BY u.ord",
                )
                .bind(group)
                .bind(keys)
                .bind(&missing)
                .execute(session.conn())
                .await
                .map_err(db)?;
            } else {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO \"{table}\" (\"{source}\", \"{target}\") SELECT $1, u.id FROM \
                     unnest($2::text[]::{ty}[]) WITH ORDINALITY AS u(id, ord) \
                     ORDER BY u.ord ON CONFLICT DO NOTHING"
                )))
                .bind(group)
                .bind(&missing)
                .execute(session.conn())
                .await
                .map_err(db)?;
            }
        }
        if table == USERS {
            sync_dispatch(ctx, session.conn(), group, Some(("post_add", &missing))).await?;
        }
        Ok(())
    }
}

fn parentage_model(uuid: Uuid, child: Uuid, parent: Uuid) -> Value {
    model_dict(
        "authentik_core",
        "groupparentagenode",
        &Value::String(uuid.simple().to_string()),
        &format!("Group Parentage Node from #{child} to {parent}"),
    )
}

/// The collector sends `pre_delete` in pk order for the real through model.
async fn remove_parents(
    ctx: &Context<'_>,
    session: &mut Session<'_>,
    group: Uuid,
    removed: &[String],
) -> Result<(), Decline> {
    let nodes: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT \"uuid\", \"parent_id\" FROM \"authentik_core_groupparentage\" WHERE \"child_id\" = $1 \
         AND \"parent_id\" = ANY($2::text[]::uuid[]) ORDER BY \"uuid\"",
    )
    .bind(group)
    .bind(removed)
    .fetch_all(session.conn())
    .await
    .map_err(db)?;
    for (uuid, parent) in &nodes {
        let model = parentage_model(*uuid, group, *parent);
        session.event(ctx, "model_deleted", Some(model)).await?;
    }
    let uuids: Vec<Uuid> = nodes.into_iter().rev().map(|(uuid, _)| uuid).collect();
    for batch in uuids.chunks(100) {
        sqlx::query("DELETE FROM \"authentik_core_groupparentage\" WHERE \"uuid\" = ANY($1)")
            .bind(batch)
            .execute(session.conn())
            .await
            .map_err(db)?;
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
                name: "parents",
                column: "parents",
                kind: Kind::ManyUuid {
                    table: MODEL.db_table,
                    column: MODEL.pk_column,
                    through: PARENTS.through,
                },
                required: false,
                unique: None,
            },
            Field {
                name: "users",
                column: "users",
                kind: Kind::ManyInt {
                    table: "authentik_core_user",
                    column: "id",
                    through: MEMBERS.through,
                },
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
            Field {
                name: "roles",
                column: "roles",
                kind: Kind::ManyUuid {
                    table: "authentik_rbac_role",
                    column: "uuid",
                    through: ROLE_SET.through,
                },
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
        decline_keys: &[],
        auto_now: &[],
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
        conn: &mut PgConnection,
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
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        let mut out = serialize_groups(conn, query, &rows, false).await?;
        let mut one = out.pop().ok_or(Decline("row gone"))?;
        if let Some(value) = data.and_then(|d| d.get("attributes")) {
            one.attributes =
                RawValue::from_string(render_jsonb(&crate::crud::py_json_text(value)?)?)
                    .map_err(|_| Decline("jsonb rendering"))?;
        }
        Ok(drf::json(status, &one, allow))
    }

    /// Django discovers roles first, both parentage FKs next, then members.
    async fn collect(ctx: &Context<'_>, row: &Row) -> Result<Collected, Decline> {
        let uuid = row_uuid(row)?;
        let mut conn = ctx.pool.acquire().await.map_err(db)?;
        let nodes: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
            "SELECT \"uuid\", \"child_id\", \"parent_id\" FROM \"authentik_core_groupparentage\" \
             WHERE \"child_id\" = $1 OR \"parent_id\" = $1 ORDER BY \"uuid\"",
        )
        .bind(uuid)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        // The OR collects a self-edge only once. Collector sorts ascending
        // for pre_delete and reverses the keys for the DELETE batches.
        let events = nodes
            .iter()
            .map(|&(id, child, parent)| parentage_model(id, child, parent))
            .collect();
        let mut deletes = Vec::new();
        for table in [ROLES, PARENTAGE, USERS] {
            if table == PARENTAGE {
                deletes.push((
                    table,
                    DeleteIds::Uuid {
                        column: "uuid",
                        ids: nodes.iter().rev().map(|&(id, _, _)| id).collect(),
                    },
                ));
                continue;
            }
            let ids: Vec<i32> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT \"id\" FROM \"{table}\" WHERE \"group_id\" = $1 ORDER BY \"id\" DESC"
            )))
            .bind(uuid)
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?;
            deletes.extend(ids.chunks(100).map(|batch| (table, batch.to_vec().into())));
        }
        Ok(Collected { events, deletes })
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
            ENABLE_SUPERUSER
        } else {
            "authentik_core.disable_group_superuser"
        };
        let mut allowed = has_perm(ctx, user, perm, None).await?;
        if !allowed && let Some(row) = current {
            allowed = has_perm(ctx, user, perm, Some(row_uuid(row)?)).await?;
        }
        Ok((!allowed).then(|| {
            format!(
                "User does not have permission to set superuser status to {}.",
                if superuser { "True" } else { "False" }
            )
        }))
    }

    async fn validate_many(
        ctx: &Context<'_>,
        user: &User,
        field: &'static str,
        ids: &Ids,
        current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        let group = current.map(row_uuid).transpose()?;
        match (field, ids) {
            ("parents", Ids::Uuid(ids)) => {
                if !ids.is_empty()
                    && has_superuser_ancestry(ctx, ids, group).await?
                    && !has_perm(ctx, user, ENABLE_SUPERUSER, group).await?
                {
                    return Ok(Some(
                        "User does not have permission to add a superuser parent group.".into(),
                    ));
                }
            }
            ("users", Ids::Int(ids)) => {
                let Some(group) = group else {
                    return Ok(None);
                };
                if ids.is_empty() {
                    return Ok(None);
                }
                let adds: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM authentik_core_user u WHERE u.id = ANY($2) \
                     AND NOT EXISTS (SELECT 1 FROM authentik_core_user_groups ug WHERE \
                     ug.group_id = $1 AND ug.user_id = u.id))",
                )
                .bind(group)
                .bind(ids.as_slice())
                .fetch_one(ctx.pool)
                .await
                .map_err(db)?;
                if !adds {
                    return Ok(None);
                }
                if !has_perm(ctx, user, ADD_MEMBER, None).await?
                    && !has_perm(ctx, user, ADD_MEMBER, Some(group)).await?
                {
                    return Ok(Some(
                        "User does not have permission to add members to this group.".into(),
                    ));
                }
                if has_superuser_ancestry(ctx, &[group], None).await?
                    && !has_perm(ctx, user, ENABLE_SUPERUSER, Some(group)).await?
                {
                    return Ok(Some(
                        "User does not have permission to add members to a superuser group.".into(),
                    ));
                }
            }
            ("roles", Ids::Uuid(ids)) => {
                if ids.is_empty() {
                    return Ok(None);
                }
                let adds: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM authentik_rbac_role r WHERE r.uuid = ANY($2) \
                     AND NOT EXISTS (SELECT 1 FROM authentik_core_group_roles gr WHERE \
                     gr.group_id = $1 AND gr.role_id = r.uuid))",
                )
                .bind(group)
                .bind(ids.as_slice())
                .fetch_one(ctx.pool)
                .await
                .map_err(db)?;
                if adds && !has_perm(ctx, user, "authentik_rbac.change_role", None).await? {
                    return Ok(Some(
                        "User does not have permission to assign roles.".into(),
                    ));
                }
            }
            _ => return Err(Decline("group relation kind")),
        }
        Ok(None)
    }

    async fn validate_attrs(
        ctx: &Context<'_>,
        valid: &Valid,
        _current: Option<&Row>,
    ) -> Result<Option<Vec<(&'static str, String)>>, Decline> {
        // Relations can grant the actor new effective roles during the write.
        // Django uses the actor's roles at each event/task save to assign
        // initial permissions, while CRUD preflights the original roles.
        if valid.m2m.iter().any(|(_, ids)| match ids {
            Ids::Int(ids) => !ids.is_empty(),
            Ids::Uuid(ids) => !ids.is_empty(),
        }) {
            let (apps, models): (Vec<_>, Vec<_>) = SIDE_EFFECT_MODELS.iter().copied().unzip();
            let initial_permissions: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM authentik_rbac_initialpermissions_permissions ipp \
                 JOIN auth_permission p ON p.id = ipp.permission_id \
                 JOIN django_content_type c ON c.id = p.content_type_id \
                 JOIN unnest($1::text[], $2::text[]) AS m(app, model) \
                 ON m.app = c.app_label AND m.model = c.model)",
            )
            .bind(&apps)
            .bind(&models)
            .fetch_one(ctx.pool)
            .await
            .map_err(db)?;
            if initial_permissions {
                return Err(Decline("group relation initial permissions"));
            }
        }
        Ok(None)
    }

    async fn set_relations(
        ctx: &Context<'_>,
        session: &mut Session<'_>,
        row: &Row,
        m2m: &[(&'static Through, Ids)],
        created: bool,
        partial: bool,
    ) -> Result<bool, Decline> {
        let group = row_uuid(row)?;
        let order = if created {
            [&ROLE_SET, &PARENTS, &MEMBERS]
        } else {
            [&PARENTS, &MEMBERS, &ROLE_SET]
        };
        let empty_members = Ids::Int(Vec::new());
        for relation in order {
            let table = relation.through.table;
            let ids = m2m
                .iter()
                .find_map(|(through, ids)| (through.table == table).then_some(ids))
                .or_else(|| (table == USERS && !partial && !created).then_some(&empty_members));
            if let Some(ids) = ids {
                relation.set(ctx, session, row, group, ids).await?;
            }
        }
        Ok(true)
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
        sync_dispatch(ctx, conn, row_uuid(row)?, None).await
    }
}
