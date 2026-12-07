//! `UserViewSet`'s standard `create` and `partial_update` on [`crate::crud`].
//!
//! `UserSerializer` writes `username` (150 characters, a plain
//! `UniqueValidator`), `name` (blank allowed), `is_active`, `last_login`,
//! `groups` and `roles` (both `default: list`), `email` (`EmailField`, 254
//! characters), `attributes`, `path` (`validate_path`) and `type`
//! (`validate_type`); its `validate()` refuses changes to internal service
//! accounts. `last_updated` is `auto_now`.
//!
//! Standard `POST` and `PATCH` serve active users without explicit memberships.
//! A superuser can also PATCH another active user's roles. Django handles
//! other membership writes, inactive writes and their `OAuth2` and SAML
//! receivers, `PUT`, and deletes. Standard `POST` ignores blueprint-only
//! fields and saves twice to set an unusable password.
//!
//! `post_save` (before `AuditMiddleware`'s event), in app order:
//! `invalidate_policy_cache`, then each outgoing sync provider type with a
//! row sends `*_sync_direct_dispatch("authentik.core.models.User", pk)`.
//! `roles.set()` follows that save and audit event. Its pre-remove and
//! pre-add each audit the updated user. Outgoing m2m sync listens to
//! `User.groups.through`. Updating another user leaves the actor's roles
//! stable for CRUD's initial permissions preflight.

use ak_pickle::write::Obj;
use serde_json::{Value, value::RawValue};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Answer, Decline, avatar, cache,
    crud::{
        AdmitData, Collected, Field, Found, Ids, Kind, Name, Pk, PrepareSave, PyDefault, Resource,
        Row, Session, Spec, Through, Valid, audit_model, delete_ids,
    },
    drf::{self, Context, User},
    emailvalidator,
    json::render_jsonb,
    py::{QueryDict, int4, py_int},
    pyset::UuidSet,
    sql::Bind,
    urlvalidator::Verdict,
    views::core_users::{
        ALLOW_DETAIL, ALLOW_LIST, FROM, MODEL, SELECT, filter_queryset, serialize_users_on,
    },
    write::{CharField, Data},
};

pub(crate) struct Users;

const INTERNAL_SERVICE_ACCOUNT: &str = "internal_service_account";
const ROLES: &str = "authentik_core_user_roles";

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

/// Active-user save receivers shared by the API and the generated OAuth service user.
pub(super) async fn user_post_save(
    conn: &mut PgConnection,
    tenant: Uuid,
    user_id: i32,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), Decline> {
    sqlx::query("DELETE FROM \"django_postgres_cache_cacheentry\" WHERE \"cache_key\"::text ~ $1")
        .bind(cache::make_key("goauthentik.io/policies/app_access/.*"))
        .execute(&mut *conn)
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
                    Obj::Str("authentik.core.models.User".to_owned()),
                    Obj::Int(i128::from(user_id)),
                ],
                now,
            )
            .await
            .map_err(|_| Decline("task enqueue"))?;
        }
    }
    Ok(())
}

/// `EmailValidator()`, declining what it does not reproduce.
fn email(value: &str) -> Result<Option<String>, Decline> {
    match emailvalidator::validate(value) {
        Verdict::Valid => Ok(None),
        Verdict::Invalid => Ok(Some(emailvalidator::MESSAGE.to_owned())),
        Verdict::Unsure => Err(Decline("email validation not reproduced")),
    }
}

/// `make_password(None)`: `"!"` and `get_random_string(40)`.
fn unusable_password() -> String {
    use ak_passwords::{
        UNUSABLE_PASSWORD_PREFIX, UNUSABLE_PASSWORD_SUFFIX_LENGTH, get_random_string,
    };

    format!(
        "{UNUSABLE_PASSWORD_PREFIX}{}",
        get_random_string(UNUSABLE_PASSWORD_SUFFIX_LENGTH)
    )
}

fn row_id(row: &Row) -> Result<i32, Decline> {
    row.get("id")
        .and_then(Value::as_i64)
        .and_then(|id| i32::try_from(id).ok())
        .ok_or(Decline("row"))
}

async fn tenant_avatars(conn: &mut PgConnection) -> Result<String, Decline> {
    sqlx::query_scalar(
        "SELECT \"avatars\" FROM \"authentik_tenants_tenant\" WHERE \"schema_name\" = 'public'",
    )
    .fetch_one(conn)
    .await
    .map_err(db)
}

fn render_attributes(value: &ak_auth::python::PyValue) -> Result<Box<RawValue>, Decline> {
    RawValue::from_string(render_jsonb(&crate::crud::py_json_text(value)?)?)
        .map_err(|_| Decline("jsonb rendering"))
}

/// DRF's `ModelSerializer.update()` sets the relation after saving the user.
async fn set_roles(
    ctx: &Context<'_>,
    session: &mut Session<'_>,
    row: &Row,
    ids: &Ids,
    requested: &[Uuid],
) -> Result<(), Decline> {
    let user = row_id(row)?;
    let current: Vec<Uuid> = sqlx::query_scalar(
        "SELECT \"role_id\" FROM \"authentik_core_user_roles\" WHERE \"user_id\" = $1",
    )
    .bind(user)
    .fetch_all(session.conn())
    .await
    .map_err(db)?;
    let mut old = UuidSet::new();
    for id in current {
        old.add(id.as_u128());
    }
    let mut add = Vec::new();
    for id in requested {
        let before = old.len();
        old.discard(id.as_u128());
        if old.len() == before {
            add.push(id.to_string());
        }
    }
    if !old.is_empty() {
        session
            .event(ctx, "model_updated", audit_model(&Users::SPEC, row)?)
            .await?;
        let remove: Vec<Uuid> = old.iter().map(Uuid::from_u128).collect();
        let rows: Vec<i32> = sqlx::query_scalar(
            "SELECT \"id\" FROM \"authentik_core_user_roles\" WHERE \"user_id\" = $1 AND \
             \"role_id\" = ANY($2) ORDER BY \"id\" DESC",
        )
        .bind(user)
        .bind(&remove)
        .fetch_all(session.conn())
        .await
        .map_err(db)?;
        for batch in rows.chunks(100) {
            delete_ids(session.conn(), ROLES, batch).await?;
        }
    }
    if add.is_empty() {
        return Ok(());
    }
    let present: Vec<String> = sqlx::query_scalar(
        "SELECT \"role_id\"::text FROM \"authentik_core_user_roles\" WHERE \"user_id\" = $1 AND \
         \"role_id\" = ANY($2::text[]::uuid[])",
    )
    .bind(user)
    .bind(&add)
    .fetch_all(session.conn())
    .await
    .map_err(db)?;
    let missing = ids.missing(&add, &present)?;
    // A repeat of a retained key reaches pre_add even when missing is empty.
    session
        .event(ctx, "model_updated", audit_model(&Users::SPEC, row)?)
        .await?;
    if !missing.is_empty() {
        sqlx::query(
            "INSERT INTO \"authentik_core_user_roles\" (\"user_id\", \"role_id\") SELECT $1, r.id \
             FROM unnest($2::text[]::uuid[]) WITH ORDINALITY AS r(id, ord) ORDER BY r.ord \
             ON CONFLICT DO NOTHING",
        )
        .bind(user)
        .bind(&missing)
        .execute(session.conn())
        .await
        .map_err(db)?;
    }
    Ok(())
}

async fn preflight_avatar(ctx: &Context<'_>, user: &avatar::AvatarUser<'_>) -> Result<(), Decline> {
    let mut conn = ctx.pool.acquire().await.map_err(db)?;
    let avatars = tenant_avatars(&mut conn).await?;
    // The response serializer applies any cache writes inside the transaction.
    avatar::resolve(
        &mut conn,
        chrono::Utc::now(),
        &avatars,
        user,
        &mut Vec::new(),
    )
    .await?;
    Ok(())
}

async fn prepare_create(ctx: &Context<'_>, data: &Data, values: &mut Row) -> Result<(), Decline> {
    if values.get("is_active").and_then(Value::as_bool) == Some(false) {
        return Err(Decline("inactive user create"));
    }
    // Decline unsupported serializer output before consuming a serial ID.
    if let Some(value) = data.get("attributes") {
        render_attributes(value)?;
    }
    let empty_attributes = Value::Object(serde_json::Map::default());
    let avatar_user = avatar::AvatarUser {
        username: values
            .get("username")
            .and_then(Value::as_str)
            .ok_or(Decline("username"))?,
        name: values
            .get("name")
            .and_then(Value::as_str)
            .ok_or(Decline("name"))?,
        email: values.get("email").and_then(Value::as_str).unwrap_or(""),
        attributes: values.get("attributes").unwrap_or(&empty_attributes),
    };
    preflight_avatar(ctx, &avatar_user).await?;

    let now = Value::String(drf::datetime(ctx.now));
    values.insert("date_joined".into(), now.clone());
    values.insert("password_change_date".into(), now);
    values.insert("uuid".into(), Value::String(Uuid::new_v4().to_string()));
    Ok(())
}

impl Resource for Users {
    const SPEC: Spec = Spec {
        model: MODEL,
        pk: Pk::Serial,
        parent: None,
        fields: &[
            Field {
                name: "username",
                column: "username",
                kind: Kind::Char(CharField {
                    required: true,
                    allow_blank: false,
                    allow_null: false,
                    max_length: Some(150),
                }),
                required: true,
                unique: Some("This field must be unique."),
            },
            Field {
                name: "name",
                column: "name",
                kind: Kind::Char(CharField {
                    required: true,
                    allow_blank: true,
                    allow_null: false,
                    max_length: None,
                }),
                required: true,
                unique: None,
            },
            Field {
                name: "is_active",
                column: "is_active",
                kind: Kind::Bool,
                required: false,
                unique: None,
            },
            Field {
                name: "last_login",
                column: "last_login",
                kind: Kind::NullableDateTime,
                required: false,
                unique: None,
            },
            Field {
                name: "roles",
                column: "roles",
                kind: Kind::ManyUuid {
                    table: "authentik_rbac_role",
                    column: "uuid",
                    through: Through {
                        table: ROLES,
                        source: "user_id",
                        target: "role_id",
                    },
                },
                required: false,
                unique: None,
            },
            Field {
                name: "email",
                column: "email",
                kind: Kind::CharWith(
                    CharField {
                        required: false,
                        allow_blank: true,
                        allow_null: false,
                        max_length: Some(254),
                    },
                    email,
                ),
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
                name: "path",
                column: "path",
                kind: Kind::Char(CharField::new(false)),
                required: false,
                unique: None,
            },
            Field {
                name: "type",
                column: "type",
                kind: Kind::Choice(&[
                    "internal",
                    "external",
                    "service_account",
                    INTERNAL_SERVICE_ACCOUNT,
                ]),
                required: false,
                unique: None,
            },
        ],
        defaults: &[
            ("password", PyDefault::Text("")),
            ("first_name", PyDefault::Text("")),
            ("last_name", PyDefault::Text("")),
            ("email", PyDefault::Text("")),
            ("is_active", PyDefault::Bool(true)),
            ("attributes", PyDefault::EmptyObject),
            ("path", PyDefault::Text("users")),
            ("type", PyDefault::Text("internal")),
        ],
        unique_together: &[],
        audit: Some(Name::Column("name")),
        decline_keys: &["groups"],
        auto_now: &["last_updated"],
    };
    const ALLOW_LIST: &'static str = ALLOW_LIST;
    const ALLOW_DETAIL: &'static str = ALLOW_DETAIL;

    const ADMIT_DATA: Option<AdmitData> = Some(|user, query, data, current| {
        if data.get("roles").is_none() {
            return Ok(());
        }
        let row = current.ok_or(Decline("user role create"))?;
        let actor = user.subject();
        if !user.is_authenticated()
            || !actor.is_active
            || !actor.is_superuser
            || actor.user_id == row_id(row)?
            || row.get("is_active").and_then(Value::as_bool) != Some(true)
        {
            return Err(Decline("user role write"));
        }
        // Django performs the filtered lookup again after saving. A PATCH can
        // remove the target from the result set while the write persists.
        if !query.contains_only(&["include_groups", "include_roles"]) {
            return Err(Decline("filtered user role write"));
        }
        Ok(())
    });

    const PREPARE_SAVE: Option<PrepareSave> = Some(|ctx, _tenant, _user, data, values, created| {
        Box::pin(async move {
            if created {
                prepare_create(ctx, data, values).await?;
            } else if data.get("roles").is_some()
                && let Some(value) = data.get("attributes")
            {
                render_attributes(value)?;
            }
            Ok(())
        })
    });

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
        let not_found = "No User matches the given query.";
        let id = match py_int(pk).map_err(|_| Decline("pk digits"))? {
            None => return Ok(Err(drf::detail(404, "Not found.", ALLOW_DETAIL))),
            Some(value) => int4(value),
        };
        let Some(id) = id else {
            return Ok(Err(drf::detail(404, not_found, ALLOW_DETAIL)));
        };
        let p = qs.bind(Bind::Int(id));
        qs.filter(format!("\"authentik_core_user\".\"id\" = {p}"));
        match qs.fetch(ctx.pool, &[], None).await?.len() {
            0 => Ok(Err(drf::detail(404, not_found, ALLOW_DETAIL))),
            1 => Ok(Ok(Found {
                pk: id.to_string(),
                owner: false,
            })),
            _ => Err(Decline("multiple objects")),
        }
    }

    /// `serializer.data`: the stored row (the update cleared the prefetch
    /// cache), `attributes` from the request when it set them.
    async fn render(
        conn: &mut PgConnection,
        query: &QueryDict,
        row: &Row,
        data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        let id = row_id(row)?;
        let avatars = tenant_avatars(conn).await?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT} FROM {FROM} WHERE \"authentik_core_user\".\"id\" = $1"
        )))
        .bind(id)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        let mut out =
            serialize_users_on(conn, chrono::Utc::now(), &avatars, query, &rows, false).await?;
        let mut one = out.pop().ok_or(Decline("row gone"))?;
        if let Some(value) = data.and_then(|d| d.get("attributes")) {
            one.attributes = render_attributes(value)?;
        }
        Ok(drf::json(status, &one, allow))
    }

    /// Deletes stay with Django (routing never sends one here).
    async fn collect(_ctx: &Context<'_>, _row: &Row) -> Result<Collected, Decline> {
        Err(Decline("user delete"))
    }

    /// `validate_path` and `validate_type`.
    async fn validate_field(
        _ctx: &Context<'_>,
        _user: &User,
        field: &'static str,
        value: &Value,
        current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        match field {
            "path" => {
                let path = value.as_str().ok_or(Decline("path value"))?;
                if path.starts_with('/') || path.ends_with('/') {
                    return Ok(Some("No leading or trailing slashes allowed.".to_owned()));
                }
                if path.split('/').any(str::is_empty) {
                    return Ok(Some("No empty segments in user path allowed.".to_owned()));
                }
                Ok(None)
            }
            "type" => {
                let new = value.as_str().ok_or(Decline("type value"))?;
                let old = current
                    .and_then(|row| row.get("type"))
                    .and_then(Value::as_str);
                if old == Some(INTERNAL_SERVICE_ACCOUNT) && new != INTERNAL_SERVICE_ACCOUNT {
                    return Ok(Some(
                        "Can't change internal service account to other user type.".to_owned(),
                    ));
                }
                if current.is_none() && new == INTERNAL_SERVICE_ACCOUNT {
                    return Ok(Some(
                        "Setting a user to internal service account is not allowed.".to_owned(),
                    ));
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// `validate()`: internal service accounts cannot be modified.
    async fn validate_attrs(
        ctx: &Context<'_>,
        valid: &Valid,
        current: Option<&Row>,
    ) -> Result<Option<Vec<(&'static str, String)>>, Decline> {
        let Some(row) = current else {
            return Ok(None);
        };
        if row.get("type").and_then(Value::as_str) == Some(INTERNAL_SERVICE_ACCOUNT) {
            return Ok(Some(vec![(
                "non_field_errors",
                "Can't modify internal service account users".to_owned(),
            )]));
        }
        if !valid.m2m.is_empty() {
            let value = |key| valid.values.get(key).or_else(|| row.get(key));
            if value("is_active").and_then(Value::as_bool) != Some(true) {
                return Err(Decline("user deactivation"));
            }
            // Preflight before relation inserts consume serial IDs.
            let avatar_user = avatar::AvatarUser {
                username: value("username")
                    .and_then(Value::as_str)
                    .ok_or(Decline("username"))?,
                name: value("name")
                    .and_then(Value::as_str)
                    .ok_or(Decline("name"))?,
                email: value("email").and_then(Value::as_str).unwrap_or(""),
                attributes: value("attributes").ok_or(Decline("attributes"))?,
            };
            preflight_avatar(ctx, &avatar_user).await?;
        }
        Ok(None)
    }

    /// `invalidate_policy_cache`, the deactivation receivers (declined) and
    /// the sync providers' receivers.
    async fn post_save(
        ctx: &Context<'_>,
        conn: &mut PgConnection,
        row: &Row,
    ) -> Result<(), Decline> {
        if row.get("is_active").and_then(Value::as_bool) != Some(true) {
            return Err(Decline("user deactivation"));
        }
        let tenant: Uuid = sqlx::query_scalar(
            "SELECT \"tenant_uuid\" FROM \"authentik_tenants_tenant\" WHERE \"schema_name\" = 'public'",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
        user_post_save(conn, tenant, row_id(row)?, ctx.now).await
    }

    /// `validate_roles`: only a newly assigned direct role needs `change_role`.
    async fn validate_many(
        ctx: &Context<'_>,
        user: &User,
        field: &'static str,
        ids: &Ids,
        current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        let ("roles", Ids::Uuid(ids), Some(row)) = (field, ids, current) else {
            return Err(Decline("user role write"));
        };
        let target = row_id(row)?;
        let actor = user.subject();
        if ids.is_empty() {
            return Ok(None);
        }
        let adds: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM unnest($2::uuid[]) AS requested(role_id) WHERE NOT EXISTS \
             (SELECT 1 FROM \"authentik_core_user_roles\" WHERE \"user_id\" = $1 AND \
             \"role_id\" = requested.role_id))",
        )
        .bind(target)
        .bind(ids.as_slice())
        .fetch_one(ctx.pool)
        .await
        .map_err(db)?;
        if adds
            && !ak_rbac::has_perm(ctx.pool, actor, "authentik_rbac.change_role", None)
                .await
                .map_err(|_| Decline("permission raised"))?
        {
            return Ok(Some(
                "User does not have permission to assign roles.".into(),
            ));
        }
        Ok(None)
    }

    /// After roles, `_set_password` saves again if the password was empty.
    async fn set_relations(
        ctx: &Context<'_>,
        session: &mut Session<'_>,
        row: &Row,
        m2m: &[(&'static Through, Ids)],
        created: bool,
        partial: bool,
    ) -> Result<bool, Decline> {
        for (through, ids) in m2m {
            let Ids::Uuid(requested) = ids else {
                return Err(Decline("user role ids"));
            };
            if through.table != ROLES || created || !partial {
                return Err(Decline("user role write"));
            }
            set_roles(ctx, session, row, ids, requested).await?;
        }
        if row.get("password").and_then(Value::as_str) != Some("") {
            return Ok(!m2m.is_empty());
        }
        let saved: Option<Value> = sqlx::query_scalar(
            "UPDATE \"authentik_core_user\" AS x SET \"password\" = $1, \"last_updated\" = $2 \
             WHERE x.\"id\" = $3 RETURNING to_jsonb(x)",
        )
        .bind(unusable_password())
        .bind(chrono::Utc::now())
        .bind(row_id(row)?)
        .fetch_optional(session.conn())
        .await
        .map_err(db)?;
        let Some(Value::Object(saved)) = saved else {
            return Err(Decline("row gone"));
        };
        Self::post_save(ctx, session.conn(), &saved).await?;
        session
            .event(ctx, "model_updated", audit_model(&Self::SPEC, &saved)?)
            .await?;
        Ok(!m2m.is_empty())
    }
}
