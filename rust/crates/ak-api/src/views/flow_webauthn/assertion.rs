//! Verify an ES256 assertion for the known user's single security key.

use ak_pickle::{Value as Pickle, write::Obj};
use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ciborium::value::Value as Cbor;
use http::header;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{CHALLENGE_KEY, Challenge, rp_id};
use crate::{
    Answer, Decline, ExecutorAdmission,
    drf::{self, ApiRequest, Context},
    py::QueryDict,
    session,
    views::{
        flow_executor, flow_login,
        flow_mfa::{DEVICE_COUNTS, with_verified_device},
        flow_password::{self, INBUILT_BACKEND, PlanFacts, authenticated_context, initial_score},
        flow_pending_user::{self, utc_datetime},
        flow_plan,
        flow_session::Origin,
    },
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::views) struct Submission<'a> {
    component: &'a str,
    #[serde(borrow)]
    webauthn: Credential<'a>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Credential<'a> {
    id: &'a str,
    raw_id: &'a str,
    #[serde(rename = "type")]
    credential_type: &'a str,
    #[serde(borrow)]
    response: Assertion<'a>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Assertion<'a> {
    #[serde(rename = "clientDataJSON")]
    client_data: &'a str,
    authenticator_data: &'a str,
    signature: &'a str,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClientData<'a> {
    #[serde(rename = "type")]
    ceremony: &'a str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(default)]
    cross_origin: bool,
}

fn decode(value: &str) -> Result<Vec<u8>, Decline> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Decline("WebAuthn base64url"))
}

/// Parse the registered key and pass the uncompressed point to AWS-LC.
fn public_point(encoded: &str) -> Result<[u8; 65], Decline> {
    let invalid = Decline("WebAuthn COSE ES256 key");
    let decoded = decode(encoded)?;
    if decoded.len() > 256 {
        return Err(invalid);
    }
    let mut bytes = decoded.as_slice();
    let Cbor::Map(fields) = ciborium::from_reader::<Cbor, _>(&mut bytes).map_err(|_| invalid)?
    else {
        return Err(invalid);
    };
    if !bytes.is_empty() || fields.len() != 5 {
        return Err(invalid);
    }
    let key = |label: i64| {
        let mut matching = fields
            .iter()
            .filter(|(key, _)| key.as_integer() == Some(label.into()));
        let (_, value) = matching.next()?;
        matching.next().is_none().then_some(value)
    };
    if key(1).and_then(Cbor::as_integer) != Some(2_i64.into())
        || key(3).and_then(Cbor::as_integer) != Some((-7_i64).into())
        || key(-1).and_then(Cbor::as_integer) != Some(1_i64.into())
    {
        return Err(invalid);
    }
    let coordinate = |label| {
        key(label)
            .and_then(Cbor::as_bytes)
            .filter(|bytes| bytes.len() == 32)
            .ok_or(invalid)
    };
    let mut point = [0_u8; 65];
    point[0] = 4;
    point[1..33].copy_from_slice(coordinate(-2)?);
    point[33..].copy_from_slice(coordinate(-3)?);
    Ok(point)
}

impl Credential<'_> {
    fn verify(
        &self,
        device: &Registered,
        challenge: &Challenge,
        origin: &str,
    ) -> Result<i32, Decline> {
        let credential_id = self.id;
        let matches_device = credential_id == device.credential_id && self.raw_id == credential_id;
        if !matches_device || self.credential_type != "public-key" {
            return Err(Decline("WebAuthn assertion credential"));
        }
        let client_bytes = decode(self.response.client_data)?;
        let client: ClientData<'_> =
            serde_json::from_slice(&client_bytes).map_err(|_| Decline("WebAuthn client data"))?;
        if client.ceremony != "webauthn.get"
            || client.cross_origin
            || client.origin != origin
            || decode(client.challenge)? != challenge.random
        {
            return Err(Decline("WebAuthn assertion binding"));
        }
        let data: [u8; 37] = decode(self.response.authenticator_data)?
            .try_into()
            .map_err(|_| Decline("WebAuthn authenticator data"))?;
        let flags = data[32];
        if data[..32] != *digest(&SHA256, challenge.rp_id.as_bytes()).as_ref()
            || flags & !0x05 != 0
            || flags & 0x01 == 0
            || (device.user_verification == "required" && flags & 0x04 == 0)
        {
            return Err(Decline("WebAuthn authenticator verification"));
        }
        let counter = u32::from_be_bytes(
            data[33..]
                .try_into()
                .map_err(|_| Decline("WebAuthn counter"))?,
        );
        let counter = i32::try_from(counter).map_err(|_| Decline("WebAuthn counter range"))?;
        if device.sign_count < 0_i32
            || ((counter != 0_i32 || device.sign_count != 0_i32) && counter <= device.sign_count)
        {
            return Err(Decline("WebAuthn counter progression"));
        }
        let mut signed = [0_u8; 69];
        signed[..37].copy_from_slice(&data);
        signed[37..].copy_from_slice(digest(&SHA256, &client_bytes).as_ref());
        let signature = decode(self.response.signature)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_point(&device.public_key)?)
            .verify(&signed, &signature)
            .map_err(|_| Decline("WebAuthn assertion signature"))?;
        Ok(counter)
    }
}

#[derive(PartialEq, Eq, sqlx::FromRow)]
struct Registered {
    id: i32,
    created: DateTime<Utc>,
    last_updated: DateTime<Utc>,
    user_id: i32,
    name: String,
    last_used: Option<DateTime<Utc>>,
    credential_id: String,
    public_key: String,
    sign_count: i32,
    rp_id: String,
    created_on: DateTime<Utc>,
    last_t: DateTime<Utc>,
    aaguid: String,
    user_verification: String,
    threshold: String,
}

async fn registered(
    conn: &mut PgConnection,
    user: i32,
    stage: Uuid,
    lock: bool,
) -> Result<Registered, Decline> {
    let locking = if lock { " FOR UPDATE OF d NOWAIT" } else { "" };
    let device = sqlx::query_as::<_, Registered>(sqlx::AssertSqlSafe(format!(
        "WITH inventory (other_devices, webauthn_devices) AS ({DEVICE_COUNTS}) \
         SELECT d.id, d.created, d.last_updated, d.user_id, d.name, d.last_used, \
         d.credential_id, d.public_key, d.sign_count, d.rp_id, d.created_on, d.last_t, d.aaguid, \
         s.webauthn_user_verification AS user_verification, s.last_auth_threshold AS threshold \
         FROM authentik_stages_authenticator_webauthn_webauthndevice d \
         CROSS JOIN inventory JOIN authentik_stages_authenticator_validate_authenticatorvalida499c s \
         ON s.stage_ptr_id = $2 WHERE d.user_id = $1 AND d.confirmed AND d.device_type_id IS NULL \
         AND inventory.other_devices = 0 AND inventory.webauthn_devices = 1 \
         AND 'webauthn' = ANY(s.device_classes::text[]){locking}"
    )))
    .bind(user)
    .bind(stage)
    .fetch_optional(conn)
    .await
    .map_err(flow_plan::db)?
    .ok_or(Decline("WebAuthn assertion device or stage"))?;
    if !matches!(
        device.user_verification.as_str(),
        "preferred" | "discouraged" | "required"
    ) || ak_auth::python::timedelta_seconds(&device.threshold) != Some(0.0_f64)
    {
        return Err(Decline("WebAuthn stage options"));
    }
    Ok(device)
}

impl Registered {
    fn challenge(&self, rp_id: String, random: [u8; 64]) -> Challenge {
        Challenge {
            device_id: self.id,
            credential_id: self.credential_id.clone(),
            user_verification: self.user_verification.clone(),
            last_used: self.last_used,
            rp_id,
            random,
        }
    }

    async fn save(
        &self,
        conn: &mut PgConnection,
        counter: i32,
        now: DateTime<Utc>,
    ) -> Result<Obj, Decline> {
        // Use the PostgreSQL value in the pickle too. Django datetimes and
        // PostgreSQL timestamps both store microseconds, while `now` may
        // contain nanoseconds.
        let used: DateTime<Utc> = sqlx::query_scalar(
            "UPDATE authentik_stages_authenticator_webauthn_webauthndevice \
             SET sign_count = $2, last_t = $3, last_used = $3, last_updated = $3 WHERE id = $1 \
             RETURNING last_used",
        )
        .bind(self.id)
        .bind(counter)
        .bind(now)
        .fetch_one(conn)
        .await
        .map_err(flow_plan::db)?;
        let used = utc_datetime(used)?;
        Ok(Obj::model(
            "authentik_stages_authenticator_webauthn",
            "WebAuthnDevice",
            vec![
                ("id", Obj::Int(i128::from(self.id))),
                ("created", utc_datetime(self.created)?),
                ("last_updated", used.clone()),
                ("user_id", Obj::Int(i128::from(self.user_id))),
                ("name", Obj::str(&self.name)),
                ("confirmed", Obj::Bool(true)),
                ("last_used", used.clone()),
                ("credential_id", Obj::str(&self.credential_id)),
                ("public_key", Obj::str(&self.public_key)),
                ("sign_count", Obj::Int(i128::from(counter))),
                ("rp_id", Obj::str(&self.rp_id)),
                ("created_on", utc_datetime(self.created_on)?),
                ("last_t", used),
                ("aaguid", Obj::str(&self.aaguid)),
                ("device_type_id", Obj::None),
            ],
            ak_events::DJANGO_VERSION,
        ))
    }
}

fn stored_challenge(data: &[u8]) -> Option<[u8; 64]> {
    let session = ak_pickle::loads(data).ok()?;
    let Pickle::Object(plan) = session.get("authentik/flows/plan")? else {
        return None;
    };
    let state = plan.borrow().state.as_ref()?.items()?;
    let [Pickle::None, slots] = state.as_slice() else {
        return None;
    };
    let Pickle::Bytes(random) = slots.get("context")?.get(CHALLENGE_KEY)? else {
        return None;
    };
    random.as_slice().try_into().ok()
}

pub(in crate::views) async fn post<F: Future<Output = ExecutorAdmission>>(
    ctx: &Context<'_>,
    req: &ApiRequest<'_>,
    query: &QueryDict,
    submission: Submission<'_>,
    throttle: F,
) -> Result<Answer, Decline> {
    if submission.component != "ak-stage-authenticator-validate" {
        return Err(Decline("WebAuthn assertion component"));
    }
    let params = query
        .get("query")
        .ok_or(Decline("WebAuthn assertion query"))?;
    if req.query != format!("query={}", flow_executor::quote_plus(params)) {
        return Err(Decline("WebAuthn assertion query encoding"));
    }
    let relying_party = rp_id(req.headers)?;
    let host = drf::single_header(req.headers, header::HOST)?
        .and_then(|value| value.to_str().ok())
        .ok_or(Decline("WebAuthn origin host"))?;
    let scheme = if session::request_is_secure(req) {
        "https"
    } else {
        "http"
    };
    let expected_origin = format!("{scheme}://{host}");
    let request = flow_password::session_request(ctx, req, query)?;
    let mut tx = ctx.pool.begin().await.map_err(flow_plan::db)?;
    sqlx::query("SET LOCAL statement_timeout = '2s'")
        .execute(&mut *tx)
        .await
        .map_err(flow_plan::db)?;
    sqlx::query(
        "LOCK TABLE authentik_flows_flow, authentik_flows_flowstagebinding, \
         authentik_policies_policybinding IN SHARE MODE NOWAIT",
    )
    .execute(&mut *tx)
    .await
    .map_err(flow_plan::db)?;
    let data = flow_password::session_data(&mut tx, ctx, &request, false).await?;
    if flow_password::remaining_bindings(&data)? != 2 {
        return Err(Decline("WebAuthn assertion plan position"));
    }
    let random = stored_challenge(&data).ok_or(Decline("WebAuthn stored challenge"))?;
    let (user_id, username) = flow_password::pending_user(&data)?;
    let score = initial_score(&data)?;
    let flow = flow_executor::flow(&mut tx).await?;
    let plan = flow_plan::build(&mut tx, flow.flow_uuid).await?;
    let user = flow_pending_user::lookup(&mut tx, &username, user_id).await?;
    let (authenticated, _) =
        flow_pending_user::lookup_with(&mut tx, &username, user_id, Some(INBUILT_BACKEND)).await?;
    let origin = Origin::read(&data)?;
    let identified = origin.context(vec![(Obj::str("pending_user"), user)]);
    let context = origin.context(authenticated_context(authenticated, score));
    let mut history = vec![plan.pickle(0, identified), plan.pickle(1, context.clone())];
    let entry = *plan
        .entries
        .get(2)
        .ok_or(Decline("WebAuthn assertion binding"))?;
    let before = registered(&mut tx, user_id, entry.stage, false).await?;
    if before.rp_id != relying_party {
        return Err(Decline("WebAuthn registered relying party"));
    }
    let challenge = before.challenge(relying_party, random);
    let counter = submission
        .webauthn
        .verify(&before, &challenge, &expected_origin)?;
    let context = challenge.into_context(&context);
    if !origin.is_at(&data, history.clone(), plan.pickle(2, context.clone())) {
        return Err(Decline("WebAuthn assertion session state"));
    }

    let mut tx = flow_executor::admit(tx, throttle).await?;
    let written = async {
        if flow_password::session_data(&mut tx, ctx, &request, true).await? != data {
            return Err(Decline("WebAuthn assertion session changed"));
        }
        let facts = PlanFacts {
            pending_user_has_backend: true,
            passkey_login: false,
        };
        if entry.reevaluate
            && !flow_password::reevaluate(&mut tx, ctx, &entry, &request.key, user_id, facts)
                .await?
        {
            return Err(Decline("WebAuthn assertion binding removed"));
        }
        let locked = registered(&mut tx, user_id, entry.stage, true).await?;
        if locked != before {
            return Err(Decline("WebAuthn assertion device changed"));
        }
        let saved = locked.save(&mut tx, counter, ctx.now).await?;
        let context = with_verified_device(&context, &saved)?;
        history.push(plan.pickle(2, context.clone()));
        let data = origin.session(&request.wrapped, history, plan.pickle(3, context));
        flow_password::save_session(&mut tx, ctx, &request.key, data).await?;
        flow_login::redirect_to_self(ctx, req, &request.key, &request.agent)
    }
    .await;
    match written {
        Ok(answer) => flow_executor::commit(tx, answer).await,
        Err(reason) => flow_executor::abandon(tx, reason).await,
    }
}
