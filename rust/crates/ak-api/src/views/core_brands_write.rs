//! `BrandViewSet`'s writes on [`crate::crud`]: `create`,
//! `update`/`partial_update`, `destroy`.
//!
//! `BrandSerializer` writes `domain` (its validators replaced by a plain
//! `UniqueValidator`), `default`, the branding texts (the three files with
//! `validate_file_name`), six nullable flow keys, `default_application`,
//! `web_certificate`, the `client_certificates` m2m and `attributes`. Its
//! `validate()` allows one default brand. `Brand.__str__` names the audit
//! event ("Default brand" or "Brand <domain>").
//!
//! `outpost_reverse_related_post_save` runs on every save, but no field of
//! `Brand` points at an `OutpostModel`, so it does nothing.

use serde_json::{Value, value::RawValue};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Answer, Decline,
    crud::{
        Collected, Field, Found, Kind, Name, Pk, PyDefault, Resource, Row, Spec, Through, Valid,
        py_json_text,
    },
    drf::{self, Context, User},
    filename,
    json::render_jsonb,
    py::{QueryDict, UuidLookup, uuid_lookup},
    sql::Bind,
    views::core_brands::{
        ALLOW_DETAIL, ALLOW_LIST, FROM, MODEL, SELECT, filter_queryset, serialize,
    },
    write::{CharField, Data},
};

pub(crate) struct Brands;

const THROUGH: &str = "authentik_brands_brand_client_certificates";

const TEXT: CharField = CharField::new(false);

const BLANK: CharField = CharField {
    required: false,
    allow_blank: true,
    allow_null: false,
    max_length: None,
};

const FLOW: Kind = Kind::ForeignUuid {
    table: "authentik_flows_flow",
    column: "flow_uuid",
    null: true,
};

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// `FileField`'s `validate_file_name`.
#[expect(clippy::unnecessary_wraps, reason = "the shape of `crud::Validator`")]
fn file_name(value: &str) -> Result<Option<String>, Decline> {
    Ok(filename::validate(value))
}

/// `str(brand)`.
fn brand_str(row: &Row) -> Result<String, Decline> {
    if row
        .get("default")
        .and_then(Value::as_bool)
        .ok_or(Decline("default"))?
    {
        return Ok("Default brand".to_owned());
    }
    let domain = row
        .get("domain")
        .and_then(Value::as_str)
        .ok_or(Decline("domain"))?;
    Ok(format!("Brand {domain}"))
}

fn row_uuid(row: &Row) -> Result<Uuid, Decline> {
    row.get("brand_uuid")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(Decline("row"))
}

const fn field(name: &'static str, column: &'static str, kind: Kind) -> Field {
    Field {
        name,
        column,
        kind,
        required: false,
        unique: None,
    }
}

impl Resource for Brands {
    const SPEC: Spec = Spec {
        model: MODEL,
        pk: Pk::Uuid4,
        parent: None,
        fields: &[
            Field {
                name: "domain",
                column: "domain",
                kind: Kind::Char(CharField::new(true)),
                required: true,
                unique: Some("This field must be unique."),
            },
            field("default", "default", Kind::Bool),
            field("branding_title", "branding_title", Kind::Char(TEXT)),
            field(
                "branding_logo",
                "branding_logo",
                Kind::CharWith(TEXT, file_name),
            ),
            field(
                "branding_favicon",
                "branding_favicon",
                Kind::CharWith(TEXT, file_name),
            ),
            field(
                "branding_custom_css",
                "branding_custom_css",
                Kind::Char(BLANK),
            ),
            field(
                "branding_default_flow_background",
                "branding_default_flow_background",
                Kind::CharWith(TEXT, file_name),
            ),
            field("flow_authentication", "flow_authentication_id", FLOW),
            field("flow_invalidation", "flow_invalidation_id", FLOW),
            field("flow_recovery", "flow_recovery_id", FLOW),
            field("flow_unenrollment", "flow_unenrollment_id", FLOW),
            field("flow_user_settings", "flow_user_settings_id", FLOW),
            field("flow_device_code", "flow_device_code_id", FLOW),
            field(
                "default_application",
                "default_application_id",
                Kind::ForeignUuid {
                    table: "authentik_core_application",
                    column: "policybindingmodel_ptr_id",
                    null: true,
                },
            ),
            field(
                "web_certificate",
                "web_certificate_id",
                Kind::ForeignUuid {
                    table: "authentik_crypto_certificatekeypair",
                    column: "kp_uuid",
                    null: true,
                },
            ),
            field(
                "client_certificates",
                "",
                Kind::ManyUuid {
                    table: "authentik_crypto_certificatekeypair",
                    column: "kp_uuid",
                    through: Through {
                        table: THROUGH,
                        source: "brand_id",
                        target: "certificatekeypair_id",
                    },
                },
            ),
            field("attributes", "attributes", Kind::Json),
        ],
        defaults: &[
            ("default", PyDefault::Bool(false)),
            ("branding_title", PyDefault::Text("authentik")),
            (
                "branding_logo",
                PyDefault::Text("/static/dist/assets/icons/icon_left_brand.svg"),
            ),
            (
                "branding_favicon",
                PyDefault::Text("/static/dist/assets/icons/icon.png"),
            ),
            ("branding_custom_css", PyDefault::Text("")),
            (
                "branding_default_flow_background",
                PyDefault::Text("/static/dist/assets/images/flow_background.jpg"),
            ),
            ("attributes", PyDefault::EmptyObject),
        ],
        unique_together: &[],
        audit: Some(Name::Fn(brand_str)),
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
        qs.filter(format!("\"authentik_brands_brand\".\"brand_uuid\" = {p}"));
        match qs.fetch(ctx.pool, &[], None).await?.len() {
            0 => Ok(Err(drf::detail(
                404,
                "No Brand matches the given query.",
                ALLOW_DETAIL,
            ))),
            1 => Ok(Ok(Found {
                pk: uuid.to_string(),
                owner: false,
            })),
            _ => Err(Decline("multiple objects")),
        }
    }

    /// `serializer.data`: the stored row, except `attributes` when the
    /// request set it (the in-memory value keeps the request's key order).
    async fn render(
        conn: &mut PgConnection,
        _query: &QueryDict,
        row: &Row,
        data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        let uuid = row_uuid(row)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT} FROM {FROM} WHERE \"authentik_brands_brand\".\"brand_uuid\" = $1"
        )))
        .bind(uuid)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        let mut out = serialize(conn, rows.first().ok_or(Decline("row gone"))?).await?;
        if let Some(value) = data.and_then(|d| d.get("attributes")) {
            out.attributes = RawValue::from_string(render_jsonb(&py_json_text(value)?)?)
                .map_err(|_| Decline("jsonb rendering"))?;
        }
        Ok(drf::json(status, &out, allow))
    }

    /// The `client_certificates` through rows.
    async fn collect(ctx: &Context<'_>, row: &Row) -> Result<Collected, Decline> {
        let ids: Vec<i32> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT \"id\" FROM \"{THROUGH}\" WHERE \"brand_id\" = $1"
        )))
        .bind(row_uuid(row)?)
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

    /// `validate()`: one default brand.
    async fn validate_attrs(
        ctx: &Context<'_>,
        valid: &Valid,
        current: Option<&Row>,
    ) -> Result<Option<Vec<(&'static str, String)>>, Decline> {
        if valid.values.get("default").and_then(Value::as_bool) != Some(true) {
            return Ok(None);
        }
        let except = current.map(row_uuid).transpose()?;
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM \"authentik_brands_brand\" WHERE \"default\" AND \
             \"brand_uuid\" IS DISTINCT FROM $1)",
        )
        .bind(except)
        .fetch_one(ctx.pool)
        .await
        .map_err(db)?;
        Ok(taken.then(|| {
            vec![(
                "default",
                "Only a single brand can be set as default.".to_owned(),
            )]
        }))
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
