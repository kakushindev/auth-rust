//! The `OAuthSource` branch of an OAuth client assertion.

use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{oauth2_assertion_signature, oauth2_issue::db};
use crate::{Decline, write::model_dict};

pub(super) struct SourceAssertion {
    pub subject: String,
    pub expiry: i64,
    pub path: String,
    pub args: Value,
}

pub(super) async fn authenticate(
    conn: &mut PgConnection,
    recipient: i32,
    assertion: &str,
) -> Result<SourceAssertion, Decline> {
    let sources: Vec<(Uuid, String, String, String, Value)> = sqlx::query_as(
        "SELECT s.policybindingmodel_ptr_id, s.name, s.slug, s.user_path_template, o.oidc_jwks \
         FROM authentik_providers_oauth2_oauth2provider_jwt_federation_so2b48 f \
         JOIN authentik_sources_oauth_oauthsource o ON o.source_ptr_id = f.oauthsource_id \
         JOIN authentik_core_source s ON s.policybindingmodel_ptr_id = o.source_ptr_id \
         WHERE f.oauth2provider_id = $1 ORDER BY f.id LIMIT 2 FOR SHARE OF f, o, s",
    )
    .bind(recipient)
    .fetch_all(conn)
    .await
    .map_err(db)?;
    let [(id, name, slug, template, jwks)] = sources.as_slice() else {
        return Err(Decline("JWT federation source count"));
    };
    if template != "goauthentik.io/sources/%(slug)s" {
        return Err(Decline("JWT federation source path template"));
    }
    // Keep source precedence: if this source cannot establish the identity,
    // Django runs the rest of the source/provider chain.
    let claims =
        oauth2_assertion_signature::verify_source(jwks, assertion, || Utc::now().timestamp())?
            .ok_or(Decline("JWT federation source verification"))?;
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|sub| !sub.is_empty())
        .ok_or(Decline("JWT federation source subject"))?
        .to_owned();
    let expiry = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(Decline("JWT federation source expiry"))?;
    let source = model_dict(
        "authentik_sources_oauth",
        "oauthsource",
        &json!(id.simple().to_string()),
        name,
    );
    Ok(SourceAssertion {
        subject,
        expiry,
        path: format!("goauthentik.io/sources/{slug}"),
        args: json!({"jwt": claims, "source": source}),
    })
}
