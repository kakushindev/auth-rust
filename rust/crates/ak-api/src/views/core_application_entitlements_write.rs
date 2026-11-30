//! `ApplicationEntitlementViewSet`'s writes on [`crate::crud`]: `create`,
//! `update`/`partial_update`, `destroy`.
//!
//! `ApplicationEntitlement` is a `PolicyBindingModel` child: a create
//! inserts the parent (`policy_engine_mode` "any") first, an update writes
//! the parent row back before the child, a delete removes the parent last.
//! `ApplicationEntitlementSerializer` writes `name`, `app` (with
//! `validate_app`: the user must be able to view the application) and
//! `attributes` (a `JSONField`), under `unique_together = (app, name)`.
//! A delete with policy bindings (or anything else referencing the row)
//! stays with Django.

use ak_rbac::{Model, Object, PkCast};
use serde_json::value::RawValue;
use sqlx::PgConnection;

use crate::{
    Answer, Decline,
    crud::{
        Field, Found, Kind, Name, Parent, Pk, PyDefault, Resource, Row, Spec, UniqueTogether,
        py_json_text,
    },
    drf::{self, Context, User},
    json::render_jsonb,
    py::{QueryDict, UuidLookup, uuid_lookup},
    sql::Bind,
    views::core_application_entitlements::{
        ALLOW_DETAIL, ALLOW_LIST, FROM, JOIN_PARENT, MODEL, SELECT, entitlement, filter_queryset,
    },
    write::{CharField, Data},
};

pub(crate) struct Entitlements;

const APPLICATION: Model<'static> = Model {
    app_label: "authentik_core",
    model_name: "application",
    ctype_app_label: "authentik_core",
    ctype_model: "application",
    pk_cast: PkCast::Uuid,
    db_table: "authentik_core_application",
    pk_column: "policybindingmodel_ptr_id",
};

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

impl Resource for Entitlements {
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
                unique: None,
            },
            Field {
                name: "app",
                column: "app_id",
                kind: Kind::ForeignUuid {
                    table: "authentik_core_application",
                    column: "policybindingmodel_ptr_id",
                    null: false,
                },
                required: true,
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
        defaults: &[("attributes", PyDefault::EmptyObject)],
        unique_together: &[UniqueTogether {
            fields: &[("app", "app_id"), ("name", "name")],
        }],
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
            "\"authentik_core_applicationentitlement\".\"policybindingmodel_ptr_id\" = {p}"
        ));
        match qs.fetch(ctx.pool, &[], None).await?.len() {
            0 => Ok(Err(drf::detail(
                404,
                "No ApplicationEntitlement matches the given query.",
                ALLOW_DETAIL,
            ))),
            1 => Ok(Ok(Found {
                pk: uuid.to_string(),
                owner: false,
            })),
            _ => Err(Decline("multiple objects")),
        }
    }

    /// `serializer.data` of the saved instance: the stored row, except
    /// `attributes` when the request set it (the in-memory value keeps the
    /// request's key order, which `jsonb` does not).
    async fn render(
        conn: &mut PgConnection,
        _query: &QueryDict,
        row: &Row,
        data: Option<&Data>,
        status: u16,
        allow: &'static str,
    ) -> Result<Answer, Decline> {
        let uuid = row
            .get("policybindingmodel_ptr_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .ok_or(Decline("row"))?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SELECT} FROM {FROM} {JOIN_PARENT} WHERE \
             \"authentik_core_applicationentitlement\".\"policybindingmodel_ptr_id\" = $1"
        )))
        .bind(uuid)
        .fetch_all(conn)
        .await
        .map_err(db)?;
        let mut out = entitlement(rows.first().ok_or(Decline("row gone"))?)?;
        if let Some(value) = data.and_then(|d| d.get("attributes")) {
            out.attributes = RawValue::from_string(render_jsonb(&py_json_text(value)?)?)
                .map_err(|_| Decline("jsonb rendering"))?;
        }
        Ok(drf::json(status, &out, allow))
    }

    /// Nothing but policy bindings references an entitlement (the delete
    /// guard declines those).
    async fn collect(_ctx: &Context<'_>, _row: &Row) -> Result<crate::crud::Collected, Decline> {
        Ok(crate::crud::Collected::default())
    }

    /// `validate_app`: `view_application` on the application, or
    /// model-wide.
    async fn validate_field(
        ctx: &Context<'_>,
        user: &User,
        field: &'static str,
        value: &serde_json::Value,
        _current: Option<&Row>,
    ) -> Result<Option<String>, Decline> {
        if field != "app" {
            return Ok(None);
        }
        let pk = value.as_str().ok_or(Decline("app value"))?;
        let raised = |_| Decline("permission raised");
        let allowed = ak_rbac::has_perm(
            ctx.pool,
            user.subject(),
            "view_application",
            Some(&Object {
                model: APPLICATION,
                pk,
            }),
        )
        .await
        .map_err(raised)?
            || ak_rbac::has_perm(
                ctx.pool,
                user.subject(),
                "authentik_core.view_application",
                None,
            )
            .await
            .map_err(raised)?;
        Ok((!allowed).then(|| "User does not have access to application.".to_owned()))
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
        _m2m: &[(&'static crate::crud::Through, crate::crud::Ids)],
        _created: bool,
        _partial: bool,
    ) -> Result<bool, Decline> {
        Ok(false)
    }
}
