//! A known user's single-device `WebAuthn` challenge and assertion (P3 / M10).

mod assertion;

pub(super) use assertion::{Submission, post};

use ak_pickle::write::Obj;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use http::{HeaderMap, header};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    flow_login::DEVICE_CHALLENGES,
    flow_mfa::{DEVICE_COUNTS, drf_datetime},
    flow_plan,
};
use crate::Decline;

/// `PLAN_CONTEXT_WEBAUTHN_CHALLENGE` is shared with the Django verifier.
const CHALLENGE_KEY: &str = "goauthentik.io/stages/authenticator_webauthn/challenge";

pub(super) struct Challenge {
    device_id: i32,
    credential_id: String,
    user_verification: String,
    last_used: Option<DateTime<Utc>>,
    rp_id: String,
    random: [u8; 64],
}

/// `get_rp_id` for DNS hosts, with or without a port. The server already
/// applied the same trusted-proxy rules to Host as the Django proxy path.
fn rp_id(headers: &HeaderMap) -> Result<String, Decline> {
    let invalid = Decline("WebAuthn host");
    let mut hosts = headers.get_all(header::HOST).iter();
    let header = hosts.next().ok_or(invalid)?.to_str().map_err(|_| invalid)?;
    if hosts.next().is_some() {
        return Err(invalid);
    }
    let (host, port) = header
        .split_once(':')
        .map_or((header, None), |(host, port)| (host, Some(port)));
    if host.len() > 253
        || !host.split('.').all(|name| {
            !name.is_empty()
                && name.len() <= 63
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !name.starts_with('-')
                && !name.ends_with('-')
        })
        || port.is_some_and(|port| {
            !port.bytes().all(|byte| byte.is_ascii_digit()) || port.parse::<u16>().is_err()
        })
    {
        return Err(invalid);
    }
    Ok(host.to_owned())
}

#[derive(sqlx::FromRow)]
struct Options {
    device_id: i32,
    credential_id: String,
    last_used: Option<DateTime<Utc>>,
    user_verification: String,
    threshold: String,
}

pub(super) async fn prepare(
    conn: &mut PgConnection,
    headers: &HeaderMap,
    user: i32,
    stage: Uuid,
) -> Result<Challenge, Decline> {
    let rp_id = rp_id(headers)?;
    let options = sqlx::query_as::<_, Options>(sqlx::AssertSqlSafe(format!(
        "WITH inventory (other_devices, webauthn_devices) AS ({DEVICE_COUNTS}) \
         SELECT d.id AS device_id, d.credential_id, d.last_used, \
         s.webauthn_user_verification AS user_verification, s.last_auth_threshold AS threshold \
         FROM authentik_stages_authenticator_webauthn_webauthndevice d \
         CROSS JOIN inventory \
         JOIN authentik_stages_authenticator_validate_authenticatorvalida499c s ON s.stage_ptr_id = $2 \
         WHERE d.user_id = $1 AND d.confirmed AND d.device_type_id IS NULL \
         AND inventory.other_devices = 0 AND inventory.webauthn_devices = 1 \
         AND 'webauthn' = ANY(s.device_classes::text[])"
    )))
    .bind(user)
    .bind(stage)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("WebAuthn challenge device or stage"))?;
    let Options {
        device_id,
        credential_id,
        last_used,
        user_verification,
        threshold,
    } = options;
    if !matches!(
        user_verification.as_str(),
        "preferred" | "discouraged" | "required"
    ) || ak_auth::python::timedelta_seconds(&threshold) != Some(0.0_f64)
    {
        return Err(Decline("WebAuthn stage options"));
    }
    let credential = URL_SAFE_NO_PAD
        .decode(&credential_id)
        .map_err(|_| Decline("WebAuthn credential ID"))?;
    if credential.is_empty() {
        return Err(Decline("WebAuthn credential ID"));
    }
    let mut random = [0; 64];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| Decline("WebAuthn challenge random source"))?;
    Ok(Challenge {
        device_id,
        credential_id,
        user_verification,
        last_used,
        rp_id,
        random,
    })
}

impl Challenge {
    pub(super) fn json(&self) -> Value {
        json!({
            "device_class": "webauthn",
            "device_uid": self.device_id.to_string(),
            "challenge": {
                "challenge": URL_SAFE_NO_PAD.encode(self.random),
                "timeout": 60_000,
                "rpId": self.rp_id,
                "allowCredentials": [{"id": self.credential_id, "type": "public-key"}],
                "userVerification": self.user_verification,
            },
            "last_used": self.last_used.map(drf_datetime),
        })
    }

    pub(super) fn into_context(self, context: &[(Obj, Obj)]) -> Vec<(Obj, Obj)> {
        let descriptor = Obj::Dict(vec![
            (Obj::str("id"), Obj::Str(self.credential_id)),
            (Obj::str("type"), Obj::str("public-key")),
        ]);
        let data = Obj::Dict(vec![
            (
                Obj::str("challenge"),
                Obj::Str(URL_SAFE_NO_PAD.encode(self.random)),
            ),
            (Obj::str("timeout"), Obj::Int(60_000)),
            (Obj::str("rpId"), Obj::Str(self.rp_id)),
            (Obj::str("allowCredentials"), Obj::List(vec![descriptor])),
            (
                Obj::str("userVerification"),
                Obj::Str(self.user_verification),
            ),
        ]);
        let challenge = Obj::Dict(vec![
            (Obj::str("device_class"), Obj::str("webauthn")),
            (Obj::str("device_uid"), Obj::Str(self.device_id.to_string())),
            (Obj::str("challenge"), data),
            (
                Obj::str("last_used"),
                self.last_used
                    .map_or(Obj::None, |value| Obj::Str(drf_datetime(value))),
            ),
        ]);
        let return_dict = Obj::Reduce {
            callable: Box::new(Obj::global("builtins", "dict")),
            args: vec![challenge],
            state: None,
        };
        let mut context = context.to_vec();
        context.push((Obj::str(CHALLENGE_KEY), Obj::Bytes(self.random.to_vec())));
        context.push((Obj::str(DEVICE_CHALLENGES), Obj::List(vec![return_dict])));
        context
    }
}
