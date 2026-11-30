//! `NotificationRuleViewSet`'s writes on [`crate::crud`]: `create`,
//! `update`/`partial_update`, `destroy`.
//!
//! `NotificationRule` is a `PolicyBindingModel` child and a `TasksModel`.
//! `NotificationRuleSerializer` writes `name` (`TextField(unique=True)`),
//! `transports` (a UUID-keyed `ManyRelatedField`, set in `CPython`'s UUID
//! set order), `severity` (a `ChoiceField`, default "notice"),
//! `destination_group` (a nullable FK) and `destination_event_user`
//! (default `False`). No `validate()` and no custom `create`/`update`.
//!
//! A delete removes the `transports` through rows (a fast delete), the rule
//! and then its parent. Policy bindings on it, and tasks attached to it
//! through `TasksModel`'s `GenericRelation` (which the collector deletes
//! with their logs), are not reproduced: such a delete stays with Django.

use serde_json::Value;
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::{
    Answer, Decline,
    crud::{
        Collected, Field, Found, Kind, Name, Parent, Pk, PyDefault, Resource, Row, Spec, Through,
    },
    drf::{self, Context, User},
    py::{QueryDict, UuidLookup, uuid_lookup},
    sql::Bind,
    views::events_notification_rules::{
        ALLOW_DETAIL, ALLOW_LIST, FROM, JOIN_PARENT, MODEL, SELECT, filter_queryset, serialize,
    },
    write::{CharField, Data},
};

pub(crate) struct Rules;

const THROUGH: &str = "authentik_events_notificationrule_transports";

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

fn row_uuid(row: &Row) -> Result<Uuid, Decline> {
    row.get("policybindingmodel_ptr_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(Decline("row"))
}

impl Resource for Rules {
    const SPEC: Spec = Spec {
        model: MODEL,
        pk: Pk::Uuid4,
        parent: Some(Parent {
            table: "authentik_policies_policybindingmodel",
            pk_column: "pbm_uuid",
            defaults: &[("policy_engine_mode", PyDefault::Text("any"))],
        }),
        fields: &[
            Field {
                name: "name",
                column: "name",
                kind: Kind::Char(CharField::new(true)),
                required: true,
                unique: Some("Notification Rule with this name already exists."),
            },
            Field {
                name: "transports",
                column: "",
                kind: Kind::ManyUuid {
                    table: "authentik_events_notificationtransport",
                    column: "uuid",
                    through: Through {
                        table: THROUGH,
                        source: "notificationrule_id",
                        target: "notificationtransport_id",
                    },
                },
                required: false,
                unique: None,
            },
            Field {
                name: "severity",
                column: "severity",
                kind: Kind::Choice(&["notice", "warning", "alert"]),
                required: false,
                unique: None,
            },
            Field {
                name: "destination_group",
                column: "destination_group_id",
                kind: Kind::ForeignUuid {
                    table: "authentik_core_group",
                    column: "group_uuid",
                    null: true,
                },
                required: false,
                unique: None,
            },
            Field {
                name: "destination_event_user",
                column: "destination_event_user",
                kind: Kind::Bool,
                required: false,
                unique: None,
            },
        ],
        defaults: &[
            ("severity", PyDefault::Text("notice")),
            ("destination_event_user", PyDefault::Bool(false)),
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
        qs.filter(format!(
            "\"authentik_events_notificationrule\".\"policybindingmodel_ptr_id\" = {p}"
        ));
        match qs.fetch(ctx.pool, &[], None).await?.len() {
            0 => Ok(Err(drf::detail(
                404,
                "No NotificationRule matches the given query.",
                ALLOW_DETAIL,
            ))),
            1 => Ok(Ok(Found {
                pk: uuid.to_string(),
                owner: false,
            })),
            _ => Err(Decline("multiple objects")),
        }
    }

    /// `serializer.data` of the saved instance: every field is the stored
    /// value (no JSON field keeps a request's key order), `transports` and
    /// `destination_group_obj` are queried as the read view does.
    async fn render(
        conn: &mut PgConnection,
        query: &QueryDict,
        row: &Row,
        _data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        let uuid = row_uuid(row)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT} FROM {FROM} {JOIN_PARENT} WHERE \
             \"authentik_events_notificationrule\".\"policybindingmodel_ptr_id\" = $1"
        )))
        .bind(uuid)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        let mut out = serialize(conn, query, &rows).await?;
        let one = out.pop().ok_or(Decline("row gone"))?;
        Ok(drf::json(status, &one, allow))
    }

    /// The `transports` through rows; tasks attached to the rule decline.
    async fn collect(ctx: &Context<'_>, row: &Row) -> Result<Collected, Decline> {
        let uuid = row_uuid(row)?;
        let tasks: bool = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM \"authentik_tasks_task\" t JOIN \
             \"django_content_type\" c ON c.\"id\" = t.\"rel_obj_content_type_id\" WHERE \
             c.\"app_label\" = 'authentik_events' AND c.\"model\" = 'notificationrule' AND \
             t.\"rel_obj_id\" = $1)",
        )
        .bind(uuid.to_string())
        .fetch_one(ctx.pool)
        .await
        .map_err(db)?
        .try_get(0)
        .map_err(db)?;
        if tasks {
            return Err(Decline("rule has tasks"));
        }
        let ids: Vec<i32> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT \"id\" FROM \"{THROUGH}\" WHERE \"notificationrule_id\" = $1"
        )))
        .bind(uuid)
        .fetch_all(ctx.pool)
        .await
        .map_err(db)?;
        Ok(Collected {
            events: Vec::new(),
            deletes: vec![(THROUGH, ids.into())],
        })
    }

    /// No `validate_<field>` methods.
    async fn validate_field(
        _ctx: &Context<'_>,
        _user: &User,
        _field: &'static str,
        _value: &Value,
        _current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        Ok(None)
    }

    /// No `validate()`.
    async fn validate_attrs(
        _ctx: &Context<'_>,
        _valid: &crate::crud::Valid,
        _current: Option<&Row>,
    ) -> Result<Option<Vec<(&'static str, String)>>, Decline> {
        Ok(None)
    }

    /// No `post_save` receivers before `AuditMiddleware`'s.
    async fn post_save(
        _ctx: &Context<'_>,
        _conn: &mut PgConnection,
        _row: &Row,
    ) -> Result<(), Decline> {
        Ok(())
    }

    /// No `validate_<field>` on many-to-many fields.
    async fn validate_many(
        _ctx: &Context<'_>,
        _user: &User,
        _field: &'static str,
        _ids: &crate::crud::Ids,
        _current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        Ok(None)
    }

    /// Many-to-many fields are set by the engine.
    async fn set_relations(
        _ctx: &Context<'_>,
        _session: &mut crate::crud::Session<'_>,
        _row: &Row,
        _m2m: &[(&'static Through, crate::crud::Ids)],
        _created: bool,
        _partial: bool,
    ) -> Result<bool, Decline> {
        Ok(false)
    }
}
