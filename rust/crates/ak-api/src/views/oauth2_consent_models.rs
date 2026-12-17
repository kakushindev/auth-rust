//! Django model state carried through the consent plan.

use std::collections::BTreeMap;

use ak_pickle::write::Obj;
use sqlx::{PgConnection, Row as _, postgres::PgRow};
use uuid::Uuid;

use super::flow_plan;
use crate::Decline;

fn text(row: &PgRow, column: &str) -> Result<Obj, Decline> {
    row.try_get(column).map(Obj::Str).map_err(flow_plan::db)
}

fn boolean(row: &PgRow, column: &str) -> Result<Obj, Decline> {
    row.try_get(column).map(Obj::Bool).map_err(flow_plan::db)
}

fn integer(row: &PgRow, column: &str) -> Result<Obj, Decline> {
    row.try_get::<i32, _>(column)
        .map(|value| Obj::Int(i128::from(value)))
        .map_err(flow_plan::db)
}

fn uuid(row: &PgRow, column: &str) -> Result<Obj, Decline> {
    row.try_get::<Option<Uuid>, _>(column)
        .map(|value| value.map_or(Obj::None, |value| Obj::uuid(value.as_u128())))
        .map_err(flow_plan::db)
}

/// The models in the planner's session context after a direct ORM load.
pub(super) async fn load(
    conn: &mut PgConnection,
    application: Uuid,
    provider: i32,
) -> Result<(Obj, Obj), Decline> {
    let app = sqlx::query(
        "SELECT p.pbm_uuid, p.policy_engine_mode, a.policybindingmodel_ptr_id, a.name, \
         a.slug, a.\"group\", a.provider_id, a.meta_launch_url, a.open_in_new_tab, \
         a.meta_icon, a.meta_description, a.meta_publisher \
         FROM authentik_core_application a \
         JOIN authentik_policies_policybindingmodel p ON p.pbm_uuid = a.policybindingmodel_ptr_id \
         WHERE a.policybindingmodel_ptr_id = $1 AND a.provider_id = $2",
    )
    .bind(application)
    .bind(provider)
    .fetch_one(&mut *conn)
    .await
    .map_err(flow_plan::db)?;
    let app = Obj::model(
        "authentik_core",
        "Application",
        vec![
            ("pbm_uuid", uuid(&app, "pbm_uuid")?),
            ("policy_engine_mode", text(&app, "policy_engine_mode")?),
            (
                "policybindingmodel_ptr_id",
                uuid(&app, "policybindingmodel_ptr_id")?,
            ),
            ("name", text(&app, "name")?),
            ("slug", text(&app, "slug")?),
            ("group", text(&app, "group")?),
            ("provider_id", integer(&app, "provider_id")?),
            ("meta_launch_url", text(&app, "meta_launch_url")?),
            ("open_in_new_tab", boolean(&app, "open_in_new_tab")?),
            ("meta_icon", text(&app, "meta_icon")?),
            ("meta_description", text(&app, "meta_description")?),
            ("meta_publisher", text(&app, "meta_publisher")?),
        ],
        ak_events::DJANGO_VERSION,
    );
    let provider = load_provider(conn, provider).await?;
    Ok((app, provider))
}

async fn load_provider(conn: &mut PgConnection, provider: i32) -> Result<Obj, Decline> {
    let row = sqlx::query(
        "SELECT p.id, p.name, p.authentication_flow_id, p.authorization_flow_id, \
         p.invalidation_flow_id, p.backchannel_application_id, p.is_backchannel, \
         o.provider_ptr_id, o.client_type, o.client_id, o.client_secret, \
         o._redirect_uris, o.logout_uri, o.logout_method, o.include_claims_in_id_token, \
         o.access_code_validity, o.access_token_validity, o.refresh_token_validity, \
         o.refresh_token_threshold, o.sub_mode, o.issuer_mode, o.signing_key_id, o.encryption_key_id \
         FROM authentik_providers_oauth2_oauth2provider o \
         JOIN authentik_core_provider p ON p.id = o.provider_ptr_id WHERE p.id = $1",
    )
    .bind(provider)
    .fetch_one(conn)
    .await
    .map_err(flow_plan::db)?;
    let urls: sqlx::types::Json<Vec<BTreeMap<String, String>>> =
        row.try_get("_redirect_uris").map_err(flow_plan::db)?;
    let urls = urls.0.into_iter().map(|entry| {
        Obj::Dict(
            entry
                .into_iter()
                .map(|(key, value)| (Obj::Str(key), Obj::Str(value)))
                .collect(),
        )
    });
    Ok(Obj::model(
        "authentik_providers_oauth2",
        "OAuth2Provider",
        vec![
            ("id", integer(&row, "id")?),
            ("name", text(&row, "name")?),
            (
                "authentication_flow_id",
                uuid(&row, "authentication_flow_id")?,
            ),
            (
                "authorization_flow_id",
                uuid(&row, "authorization_flow_id")?,
            ),
            ("invalidation_flow_id", uuid(&row, "invalidation_flow_id")?),
            (
                "backchannel_application_id",
                uuid(&row, "backchannel_application_id")?,
            ),
            ("is_backchannel", boolean(&row, "is_backchannel")?),
            ("provider_ptr_id", integer(&row, "provider_ptr_id")?),
            ("client_type", text(&row, "client_type")?),
            ("client_id", text(&row, "client_id")?),
            ("client_secret", text(&row, "client_secret")?),
            ("_redirect_uris", Obj::List(urls.collect())),
            ("logout_uri", text(&row, "logout_uri")?),
            ("logout_method", text(&row, "logout_method")?),
            (
                "include_claims_in_id_token",
                boolean(&row, "include_claims_in_id_token")?,
            ),
            ("access_code_validity", text(&row, "access_code_validity")?),
            (
                "access_token_validity",
                text(&row, "access_token_validity")?,
            ),
            (
                "refresh_token_validity",
                text(&row, "refresh_token_validity")?,
            ),
            (
                "refresh_token_threshold",
                text(&row, "refresh_token_threshold")?,
            ),
            ("sub_mode", text(&row, "sub_mode")?),
            ("issuer_mode", text(&row, "issuer_mode")?),
            ("signing_key_id", uuid(&row, "signing_key_id")?),
            ("encryption_key_id", uuid(&row, "encryption_key_id")?),
        ],
        ak_events::DJANGO_VERSION,
    ))
}
