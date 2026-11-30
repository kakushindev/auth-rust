//! `NotificationTransportViewSet`'s writes on [`crate::crud`]: `create`,
//! `update`/`partial_update`, `destroy`.
//!
//! `NotificationTransportSerializer` writes `name` (unique), `mode` (a
//! `ChoiceField`, default "local"), `webhook_url` (blank allowed, with
//! `DomainlessURLValidator`), the two nullable webhook mapping keys,
//! `email_subject_prefix` (blank allowed), `email_template` (with
//! `validate_email_template`) and `send_once`. Its `validate()` requires a
//! `webhook_url` in the request for the webhook modes.
//!
//! `validate_email_template` accepts `get_template_choices()`: the four
//! built-in templates plus every `**/*.html` under `email.template_dir`.
//! Custom templates are not reproduced: any value that is not built in
//! declines while that directory holds an `.html` file.
//!
//! A delete removes the rules' `transports` through rows, then the
//! transport. Tasks attached to it (`TasksModel`) decline.

use std::path::Path;

use serde_json::Value;
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::{
    Answer, Decline,
    crud::{Collected, Field, Found, Kind, Name, Pk, PyDefault, Resource, Row, Spec, Valid},
    drf::{self, Context, User},
    py::{QueryDict, UuidLookup, uuid_lookup},
    sql::Bind,
    urlvalidator::{self, Verdict},
    views::events_notification_transports::{
        ALLOW_DETAIL, ALLOW_LIST, FROM, MODEL, SELECT, filter_queryset, transport,
    },
    write::{CharField, Data},
};

pub(crate) struct Transports;

/// The rules' `transports` through table.
const THROUGH: &str = "authentik_events_notificationrule_transports";

/// `EmailTemplates.choices`' values.
const BUILT_IN_TEMPLATES: &[&str] = &[
    "email/password_reset.html",
    "email/account_confirmation.html",
    "email/email_otp.html",
    "email/event_notification.html",
];

const BLANK_CHAR: CharField = CharField {
    required: false,
    allow_blank: true,
    allow_null: false,
    max_length: None,
};

const MAPPING: Kind = Kind::ForeignUuid {
    table: "authentik_events_notificationwebhookmapping",
    column: "propertymapping_ptr_id",
    null: true,
};

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// `DomainlessURLValidator`, declining what it does not reproduce.
fn webhook_url(value: &str) -> Result<Option<String>, Decline> {
    match urlvalidator::validate(value) {
        Verdict::Valid => Ok(None),
        Verdict::Invalid => Ok(Some(urlvalidator::MESSAGE.to_owned())),
        Verdict::Unsure => Err(Decline("URL validation not reproduced")),
    }
}

/// Whether `dir` (recursively, not following symlinked directories) holds
/// anything named `*.html`; an unreadable entry counts as one.
fn has_html(dir: &Path, depth: usize) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return true;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        if entry.file_name().to_string_lossy().ends_with(".html") {
            return true;
        }
        let Ok(kind) = entry.file_type() else {
            return true;
        };
        if kind.is_dir() && (depth > 32 || has_html(&entry.path(), depth + 1)) {
            return true;
        }
    }
    false
}

fn row_uuid(row: &Row) -> Result<Uuid, Decline> {
    row.get("uuid")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(Decline("row"))
}

impl Resource for Transports {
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
                unique: Some("Notification Transport with this name already exists."),
            },
            Field {
                name: "mode",
                column: "mode",
                kind: Kind::Choice(&["local", "webhook", "webhook_slack", "email"]),
                required: false,
                unique: None,
            },
            Field {
                name: "webhook_url",
                column: "webhook_url",
                kind: Kind::CharWith(BLANK_CHAR, webhook_url),
                required: false,
                unique: None,
            },
            Field {
                name: "webhook_mapping_body",
                column: "webhook_mapping_body_id",
                kind: MAPPING,
                required: false,
                unique: None,
            },
            Field {
                name: "webhook_mapping_headers",
                column: "webhook_mapping_headers_id",
                kind: MAPPING,
                required: false,
                unique: None,
            },
            Field {
                name: "email_subject_prefix",
                column: "email_subject_prefix",
                kind: Kind::Char(BLANK_CHAR),
                required: false,
                unique: None,
            },
            Field {
                name: "email_template",
                column: "email_template",
                kind: Kind::Char(CharField::new(false)),
                required: false,
                unique: None,
            },
            Field {
                name: "send_once",
                column: "send_once",
                kind: Kind::Bool,
                required: false,
                unique: None,
            },
        ],
        defaults: &[
            ("mode", PyDefault::Text("local")),
            ("send_once", PyDefault::Bool(false)),
            (
                "email_subject_prefix",
                PyDefault::Text("authentik Notification: "),
            ),
            (
                "email_template",
                PyDefault::Text("email/event_notification.html"),
            ),
            ("webhook_url", PyDefault::Text("")),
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
            "\"authentik_events_notificationtransport\".\"uuid\" = {p}"
        ));
        match qs.fetch(ctx.pool, &[], None).await?.len() {
            0 => Ok(Err(drf::detail(
                404,
                "No NotificationTransport matches the given query.",
                ALLOW_DETAIL,
            ))),
            1 => Ok(Ok(Found {
                pk: uuid.to_string(),
                owner: false,
            })),
            _ => Err(Decline("multiple objects")),
        }
    }

    /// `serializer.data`: every field is the stored value.
    async fn render(
        conn: &mut PgConnection,
        _query: &QueryDict,
        row: &Row,
        _data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        let uuid = row_uuid(row)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT} FROM {FROM} WHERE \
             \"authentik_events_notificationtransport\".\"uuid\" = $1"
        )))
        .bind(uuid)
        .fetch_all(conn)
        .await
        .map_err(db)?;
        let one = transport(rows.first().ok_or(Decline("row gone"))?)?;
        Ok(drf::json(status, &one, allow))
    }

    /// The rules' through rows; tasks attached to the transport decline.
    async fn collect(ctx: &Context<'_>, row: &Row) -> Result<Collected, Decline> {
        let uuid = row_uuid(row)?;
        let tasks: bool = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM \"authentik_tasks_task\" t JOIN \
             \"django_content_type\" c ON c.\"id\" = t.\"rel_obj_content_type_id\" WHERE \
             c.\"app_label\" = 'authentik_events' AND c.\"model\" = 'notificationtransport' AND \
             t.\"rel_obj_id\" = $1)",
        )
        .bind(uuid.to_string())
        .fetch_one(ctx.pool)
        .await
        .map_err(db)?
        .try_get(0)
        .map_err(db)?;
        if tasks {
            return Err(Decline("transport has tasks"));
        }
        let ids: Vec<i32> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT \"id\" FROM \"{THROUGH}\" WHERE \"notificationtransport_id\" = $1"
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

    /// `validate_email_template`.
    async fn validate_field(
        ctx: &Context<'_>,
        _user: &User,
        field: &'static str,
        value: &Value,
        _current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        if field != "email_template" {
            return Ok(None);
        }
        let value = value.as_str().ok_or(Decline("template value"))?;
        if BUILT_IN_TEMPLATES.contains(&value) {
            return Ok(None);
        }
        let dir = Path::new(ctx.template_dir);
        if dir.is_dir() && has_html(dir, 0) {
            return Err(Decline("custom email templates"));
        }
        Ok(Some(format!("Invalid template '{value}' specified.")))
    }

    /// `validate()`: the webhook modes need a non-empty `webhook_url` in
    /// the request.
    async fn validate_attrs(
        _ctx: &Context<'_>,
        valid: &Valid,
        _current: Option<&Row>,
    ) -> Result<Option<Vec<(&'static str, String)>>, Decline> {
        let mode = valid.values.get("mode").and_then(Value::as_str);
        let url = valid.values.get("webhook_url").and_then(Value::as_str);
        let webhook = matches!(mode, Some("webhook" | "webhook_slack"));
        Ok((webhook && url.is_none_or(str::is_empty))
            .then(|| vec![("webhook_url", "Webhook URL may not be empty.".to_owned())]))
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
        _m2m: &[(&'static crate::crud::Through, crate::crud::Ids)],
        _created: bool,
        _partial: bool,
    ) -> Result<bool, Decline> {
        Ok(false)
    }
}
