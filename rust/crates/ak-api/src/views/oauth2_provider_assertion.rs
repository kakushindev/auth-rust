//! The existing-access-token branch of an OAuth client assertion.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use super::{
    oauth2_assertion_signature,
    oauth2_issue::db,
    oauth2_source_assertion::{self, SourceAssertion},
};
use crate::{Decline, py::QueryDict, write::model_dict};

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

pub(super) enum AssertionPrincipal {
    Provider(i32, Value),
    Source(SourceAssertion),
}

/// The authentication result and audit context for a verified federated LOGIN.
pub(super) async fn authenticate(
    conn: &mut PgConnection,
    form: &QueryDict,
    recipient: i32,
) -> Result<Option<AssertionPrincipal>, Decline> {
    if form.get("client_assertion_type") != Some(ASSERTION_TYPE) {
        return Ok(None);
    }
    let Some(assertion) = form
        .get("client_assertion")
        .or_else(|| form.get("client_secret"))
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    if assertion.contains('\0') {
        return Err(Decline("client assertion encoding"));
    }

    // Source federation has precedence. Read its presence and the exact
    // stored token in one statement, keeping the matched account and provider
    // relationship stable until the caller commits the new token.
    let row = sqlx::query(
        "SELECT s.configured, matched.* FROM (SELECT EXISTS (SELECT 1 FROM \
         authentik_providers_oauth2_oauth2provider_jwt_federation_so2b48 WHERE \
         oauth2provider_id = $2) AS configured) s LEFT JOIN LATERAL ( \
         SELECT t.user_id, p.provider_ptr_id, base.name, p.signing_key_id, \
         t.revoked, t.expiring, t.expires, u.is_active \
         FROM authentik_providers_oauth2_accesstoken t \
         JOIN authentik_providers_oauth2_oauth2provider_jwt_federation_pr9002 f \
         ON f.from_oauth2provider_id = $2 AND f.to_oauth2provider_id = t.provider_id \
         JOIN authentik_providers_oauth2_oauth2provider p ON p.provider_ptr_id = t.provider_id \
         JOIN authentik_core_provider base ON base.id = p.provider_ptr_id \
         JOIN authentik_core_user u ON u.id = t.user_id \
         WHERE NOT s.configured AND t.token = $1 \
         ORDER BY t.id LIMIT 1 FOR SHARE OF t, f, p, base, u \
         ) matched ON TRUE",
    )
    .bind(assertion)
    .bind(recipient)
    .fetch_one(&mut *conn)
    .await
    .map_err(db)?;
    if row.try_get::<bool, _>(0).map_err(db)? {
        let identity = oauth2_source_assertion::authenticate(conn, recipient, assertion).await?;
        return Ok(Some(AssertionPrincipal::Source(identity)));
    }
    let Some(user_id) = row.try_get::<Option<i32>, _>(1).map_err(db)? else {
        return Ok(None);
    };
    let provider_id: i32 = row.try_get(2).map_err(db)?;
    let provider_name: String = row.try_get(3).map_err(db)?;
    let key_id = row
        .try_get::<Option<Uuid>, _>(4)
        .map_err(db)?
        .ok_or(Decline("client assertion signing key"))?;
    let revoked: bool = row.try_get(5).map_err(db)?;
    let expiring: bool = row.try_get(6).map_err(db)?;
    let expiry: Option<DateTime<Utc>> = row.try_get(7).map_err(db)?;
    let active: bool = row.try_get(8).map_err(db)?;
    if revoked || !active || (expiring && expiry.is_none_or(|value| value <= Utc::now())) {
        return Err(Decline("federated token state"));
    }
    let key_data: String = sqlx::query_scalar(
        "SELECT key_data FROM authentik_crypto_certificatekeypair WHERE kp_uuid = $1 FOR SHARE",
    )
    .bind(key_id)
    .fetch_one(conn)
    .await
    .map_err(db)?;
    let Some(claims) =
        oauth2_assertion_signature::verify(&key_data, assertion, || Utc::now().timestamp())?
    else {
        return Ok(None);
    };
    let provider = model_dict(
        "authentik_providers_oauth2",
        "oauth2provider",
        &json!(provider_id),
        &provider_name,
    );
    Ok(Some(AssertionPrincipal::Provider(
        user_id,
        json!({"jwt": claims, "provider": provider}),
    )))
}
