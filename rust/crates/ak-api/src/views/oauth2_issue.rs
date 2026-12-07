//! Token issuance shared by the `TokenView` grants (P2): the provider's
//! signer and issuer, `IDToken.new`, `to_access_token` and the grant rows.
//!
//! Reproduced: HS256 and the RSA/EC signing keys of [`keys`], every
//! `sub_mode`, both issuer modes, `include_claims_in_id_token` with the
//! managed scope mappings, sessions (`sid`, the login event's `amr`).
//! Declined: encryption keys, custom mappings, unusual session data.

use aws_lc_rs::{
    hmac,
    rand::{SecureRandom as _, SystemRandom},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, DurationRound as _, TimeDelta, Utc};
use http::header;
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Decline,
    drf::ApiRequest,
    keys,
    pyjson::PyJson,
    session::request_is_secure,
    views::oauth2_userinfo::{self, ClaimMapping, mapped_claims},
};

const ACR_AUTHENTIK_DEFAULT: &str = "goauthentik.io/providers/oauth2/default";

pub(super) fn db(_: sqlx::Error) -> Decline {
    Decline("token issuance database error")
}

/// The provider fields issuance reads.
#[derive(sqlx::FromRow)]
pub(super) struct Provider {
    client_secret: String,
    issuer_mode: String,
    sub_mode: String,
    include_claims_in_id_token: bool,
    pub(super) access_token_validity: String,
    pub(super) refresh_token_validity: String,
    pub(super) refresh_token_threshold: String,
    key_data: Option<String>,
    kid: Option<String>,
    has_signing_key: bool,
    has_encryption_key: bool,
    slug: Option<String>,
}

impl Provider {
    /// Load the configured native claim mappings only when they go in the ID token.
    pub(super) async fn claim_mappings(
        &self,
        conn: &mut PgConnection,
        provider_id: i32,
        scopes: &[String],
    ) -> Result<Vec<ClaimMapping>, Decline> {
        if self.include_claims_in_id_token {
            oauth2_userinfo::claim_mappings(conn, provider_id, scopes).await
        } else {
            Ok(Vec::new())
        }
    }
}

/// A grant's owner and context: the code or refresh token being exchanged.
pub(super) struct Grant {
    pub(super) user_id: i32,
    pub(super) auth_time: DateTime<Utc>,
    pub(super) session_id: Option<String>,
    /// `grant.scope`: `_scope.split()`.
    pub(super) scopes: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct User {
    username: String,
    name: String,
    email: String,
    uuid: Uuid,
    attributes: serde_json::Value,
}

/// `str.split()` of a stored `_scope`.
pub(super) fn split_scope(scope: &str) -> Vec<String> {
    scope
        .split(ak_auth::python::isspace)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `generate_id(length)`: `SystemRandom().choice` over letters and digits.
pub(super) fn generate_id(rng: &SystemRandom, length: usize) -> Result<String, Decline> {
    const ALPHABET: &[u8; 62] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut result = String::with_capacity(length);
    while result.len() < length {
        let mut bytes = [0; 64];
        rng.fill(&mut bytes)
            .map_err(|_| Decline("token issuance random source"))?;
        // 248 = 4 * 62: rejection keeps the choice uniform.
        for byte in bytes
            .into_iter()
            .filter(|byte| *byte < 248)
            .take(length - result.len())
        {
            result.push(char::from(ALPHABET[usize::from(byte % 62)]));
        }
    }
    Ok(result)
}

/// `timedelta_from_string(value)` as a whole, positive number of seconds.
pub(super) fn validity(value: &str) -> Result<TimeDelta, Decline> {
    ak_auth::python::timedelta_seconds(value)
        .filter(|seconds| *seconds > 0.0_f64 && seconds.fract() == 0.0_f64)
        .and_then(|seconds| std::time::Duration::try_from_secs_f64(seconds).ok())
        .and_then(|duration| TimeDelta::from_std(duration).ok())
        .ok_or(Decline("token validity"))
}

/// `AccessToken.at_hash`: the first half of the SHA-256, base64url.
pub(super) fn half_hash(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2])
}

/// `timezone.now()` at the database's precision.
pub(super) fn now() -> Result<DateTime<Utc>, Decline> {
    Utc::now()
        .duration_trunc(TimeDelta::microseconds(1))
        .map_err(|_| Decline("clock"))
}

/// How `Provider.encode` signs.
pub(super) enum Signer {
    Hmac(Box<hmac::Key>),
    Key { key: keys::PrivateKey, kid: String },
}

impl Signer {
    fn new(provider: &Provider) -> Result<Self, Decline> {
        if provider.has_encryption_key {
            return Err(Decline("token encryption key"));
        }
        if !provider.has_signing_key {
            let secret = &provider.client_secret;
            // PyJWT refuses PEM or SSH keys as HMAC secrets and warns on
            // short ones; neither is reproduced.
            if secret.len() < 32 || secret.contains("-----BEGIN") || secret.starts_with("ssh-") {
                return Err(Decline("token HMAC secret"));
            }
            return Ok(Self::Hmac(Box::new(hmac::Key::new(
                hmac::HMAC_SHA256,
                secret.as_bytes(),
            ))));
        }
        let key = provider
            .key_data
            .as_deref()
            .and_then(keys::load)
            .ok_or(Decline("token signing key"))?;
        let kid = provider
            .kid
            .clone()
            .ok_or(Decline("token signing key id"))?;
        Ok(Self::Key { key, kid })
    }

    /// `jwt.encode(payload, key, algorithm=alg, headers=headers)`.
    pub(super) fn encode(&self, payload: Vec<(String, PyJson)>) -> Result<String, Decline> {
        // PyJWT sorts the header keys.
        let header = match self {
            Self::Hmac(_) => vec![("alg", PyJson::str("HS256")), ("typ", PyJson::str("JWT"))],
            Self::Key { key, kid } => vec![
                ("alg", PyJson::str(key.jwt_algorithm())),
                ("kid", PyJson::str(kid)),
                ("typ", PyJson::str("JWT")),
            ],
        };
        let header = PyJson::Object(header.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
        let unsigned = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.dumps_jwt()),
            URL_SAFE_NO_PAD.encode(PyJson::Object(payload).dumps_jwt())
        );
        let signature = match self {
            Self::Hmac(key) => hmac::sign(key, unsigned.as_bytes()).as_ref().to_vec(),
            Self::Key { key, .. } => key
                .sign_jwt(unsigned.as_bytes())
                .ok_or(Decline("token signature"))?,
        };
        Ok(format!("{unsigned}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// An `IDToken` dataclass, in field order.
pub(super) struct IdToken {
    pub(super) iss: String,
    pub(super) sub: String,
    pub(super) aud: String,
    pub(super) exp: i64,
    pub(super) iat: i64,
    pub(super) auth_time: i64,
    pub(super) amr: Option<Vec<&'static str>>,
    pub(super) nonce: Option<String>,
    pub(super) at_hash: Option<String>,
    pub(super) sid: Option<String>,
    pub(super) jti: String,
    pub(super) claims: Vec<(String, PyJson)>,
}

impl IdToken {
    fn fields(&self) -> Vec<(String, PyJson)> {
        let opt = |value: Option<&String>| value.map_or(PyJson::Null, |v| PyJson::str(v));
        [
            ("iss", PyJson::str(&self.iss)),
            ("sub", PyJson::str(&self.sub)),
            ("aud", PyJson::str(&self.aud)),
            ("exp", PyJson::Int(self.exp)),
            ("iat", PyJson::Int(self.iat)),
            ("auth_time", PyJson::Int(self.auth_time)),
            ("acr", PyJson::str(ACR_AUTHENTIK_DEFAULT)),
            (
                "amr",
                self.amr
                    .as_ref()
                    .map_or(PyJson::Null, |amr| PyJson::strs(amr.iter().copied())),
            ),
            ("c_hash", PyJson::Null),
            ("nonce", opt(self.nonce.as_ref())),
            ("at_hash", opt(self.at_hash.as_ref())),
            ("sid", opt(self.sid.as_ref())),
            ("jti", PyJson::str(&self.jti)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    /// `json.dumps(asdict(self))`, the stored `_id_token`.
    pub(super) fn stored(&self) -> String {
        let mut fields = self.fields();
        fields.push(("claims".to_owned(), PyJson::Object(self.claims.clone())));
        PyJson::Object(fields).dumps()
    }

    /// `to_dict()`: `None` fields dropped, then updated with `claims`.
    pub(super) fn to_dict(&self) -> Vec<(String, PyJson)> {
        let mut fields: Vec<_> = self
            .fields()
            .into_iter()
            .filter(|(_, v)| *v != PyJson::Null)
            .collect();
        for (key, value) in &self.claims {
            match fields.iter_mut().find(|(k, _)| k == key) {
                Some((_, old)) => old.clone_from(value),
                None => fields.push((key.clone(), value.clone())),
            }
        }
        fields
    }
}

/// `get_login_event(session)`'s authentication methods (`amr`).
async fn login_amr(
    conn: &mut PgConnection,
    session_key: &str,
    now: DateTime<Utc>,
) -> Result<Option<Vec<&'static str>>, Decline> {
    // `SessionStore(session_key)`: an expired or unreadable session is empty.
    let data: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT session_data FROM authentik_core_session WHERE session_key = $1 AND expires > $2",
    )
    .bind(session_key)
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(db)?;
    let Some(event) = data
        .and_then(|data| ak_pickle::loads(&data).ok())
        .and_then(|data| data.get("login_event"))
    else {
        return Ok(None);
    };
    let ak_pickle::Value::Object(event) = event else {
        return Err(Decline("login event type"));
    };
    let context = event
        .borrow()
        .state
        .as_ref()
        .and_then(|state| state.get("context"))
        .ok_or(Decline("login event context"))?;
    if !matches!(context, ak_pickle::Value::Dict(_)) {
        return Err(Decline("login event context"));
    }
    let method = match context.get("auth_method") {
        None => String::new(),
        Some(ak_pickle::Value::Str(method)) => method,
        Some(_) => return Err(Decline("login event method")),
    };
    let has_arg = |name: &str| -> Result<bool, Decline> {
        match context.get("auth_method_args") {
            None => Ok(false),
            Some(args @ ak_pickle::Value::Dict(_)) => Ok(args.get(name).is_some()),
            Some(_) => Err(Decline("login event method args")),
        }
    };
    let mut amr = Vec::new();
    if method == "password" {
        amr.push("pwd");
    }
    if method == "auth_webauthn_pwl" {
        amr.push("user");
    }
    if has_arg("certificate")? {
        amr.push("sc");
    }
    if has_arg("mfa_devices")? {
        amr.push("mfa");
    }
    Ok((!amr.is_empty()).then_some(amr))
}

/// The provider's signer and `get_issuer(request)`.
pub(super) async fn load_provider(
    conn: &mut PgConnection,
    req: &ApiRequest<'_>,
    provider_id: i32,
) -> Result<(Provider, Signer, String), Decline> {
    let host = req
        .headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .ok_or(Decline("token host"))?;
    let provider: Provider = sqlx::query_as(
        "SELECT p.client_secret, p.issuer_mode, p.sub_mode, p.include_claims_in_id_token, \
         p.access_token_validity, p.refresh_token_validity, p.refresh_token_threshold, \
         sk.key_data, sk.kid, p.signing_key_id IS NOT NULL AS has_signing_key, \
         p.encryption_key_id IS NOT NULL AS has_encryption_key, a.slug \
         FROM authentik_providers_oauth2_oauth2provider p \
         LEFT JOIN authentik_crypto_certificatekeypair sk ON sk.kp_uuid = p.signing_key_id \
         LEFT JOIN authentik_core_application a ON a.provider_id = p.provider_ptr_id \
         WHERE p.provider_ptr_id = $1",
    )
    .bind(provider_id)
    .fetch_optional(conn)
    .await
    .map_err(db)?
    .ok_or(Decline("token provider"))?;
    let signer = Signer::new(&provider)?;
    let scheme = if request_is_secure(req) {
        "https"
    } else {
        "http"
    };
    let issuer = match (provider.issuer_mode.as_str(), provider.slug.as_deref()) {
        ("global", _) => format!("{scheme}://{host}/"),
        ("per_provider", Some(slug))
            if !slug.is_empty()
                && slug
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) =>
        {
            format!("{scheme}://{host}/application/o/{slug}/")
        }
        _ => return Err(Decline("token issuer")),
    };
    Ok((provider, signer, issuer))
}

/// What every `IDToken.new` for one grant shares.
pub(super) struct Minter<'a> {
    signer: &'a Signer,
    issuer: &'a str,
    client_id: &'a str,
    sub: String,
    claims: Vec<(String, PyJson)>,
    sid: Option<String>,
    amr: Option<Vec<&'static str>>,
    auth_time: i64,
    pub(super) now: DateTime<Utc>,
    rng: SystemRandom,
}

impl<'a> Minter<'a> {
    /// The subject, claims and session values for `grant`. Every read uses
    /// `conn`: callers hold a row lock on it.
    pub(super) async fn new(
        conn: &mut PgConnection,
        provider: &Provider,
        provider_id: i32,
        signer: &'a Signer,
        issuer: &'a str,
        client_id: &'a str,
        grant: &Grant,
    ) -> Result<Self, Decline> {
        let mappings = provider
            .claim_mappings(conn, provider_id, &grant.scopes)
            .await?;
        Self::with_mappings(conn, provider, signer, issuer, client_id, grant, &mappings).await
    }

    /// Mint from an already loaded mapping set, even if the request has to create the user first.
    pub(super) async fn with_mappings(
        conn: &mut PgConnection,
        provider: &Provider,
        signer: &'a Signer,
        issuer: &'a str,
        client_id: &'a str,
        grant: &Grant,
        mappings: &[ClaimMapping],
    ) -> Result<Self, Decline> {
        let user: User = sqlx::query_as(
            "SELECT username, name, email, uuid, attributes FROM authentik_core_user WHERE id = $1",
        )
        .bind(grant.user_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
        let sub = match provider.sub_mode.as_str() {
            "user_id" => grant.user_id.to_string(),
            "user_uuid" => user.uuid.to_string(),
            "user_email" => user.email.clone(),
            "user_username" => user.username.clone(),
            mode @ ("hashed_user_id" | "user_upn") => {
                let install_id = ak_auth::session::install_id(&mut *conn)
                    .await
                    .map_err(|_| Decline("install id"))?;
                // `User.uid`.
                let hashed = hex::encode(Sha256::digest(
                    format!("{}-{install_id}", grant.user_id).as_bytes(),
                ));
                match (mode, user.attributes.get("upn")) {
                    ("hashed_user_id", _) | (_, None) => hashed,
                    (_, Some(serde_json::Value::String(upn))) => upn.clone(),
                    (_, Some(_)) => return Err(Decline("token upn attribute")),
                }
            }
            _ => return Err(Decline("token sub mode")),
        };
        let names = (user.username, user.name, user.email);
        let claims = mapped_claims(conn, mappings, grant.user_id, &names).await?;
        let now = now()?;
        let (sid, amr) = match grant.session_id.as_deref() {
            Some(key) => (
                Some(hex::encode(Sha256::digest(key.as_bytes()))),
                login_amr(conn, key, now).await?,
            ),
            None => (None, None),
        };
        Ok(Self {
            signer,
            issuer,
            client_id,
            sub,
            claims,
            sid,
            amr,
            auth_time: grant.auth_time.timestamp(),
            now,
            rng: SystemRandom::new(),
        })
    }

    /// `IDToken.new(provider, token, request)` with its `nonce` and `at_hash`.
    pub(super) fn id_token(
        &self,
        expires: DateTime<Utc>,
        nonce: Option<String>,
        at_hash: Option<String>,
    ) -> Result<IdToken, Decline> {
        Ok(IdToken {
            iss: self.issuer.to_owned(),
            sub: self.sub.clone(),
            aud: self.client_id.to_owned(),
            exp: expires.timestamp(),
            iat: self.now.timestamp(),
            auth_time: self.auth_time,
            amr: self.amr.clone(),
            nonce,
            at_hash,
            sid: self.sid.clone(),
            jti: generate_id(&self.rng, 40)?,
            claims: self.claims.clone(),
        })
    }

    /// `to_access_token`: the access token's JWT for its ID token.
    pub(super) fn access_token(&self, id_token: &IdToken, scope: &str) -> Result<String, Decline> {
        let mut payload = id_token.to_dict();
        payload.push(("azp".to_owned(), PyJson::str(self.client_id)));
        payload.push(("uid".to_owned(), PyJson::Str(generate_id(&self.rng, 40)?)));
        if !payload.iter().any(|(k, _)| k == "scope") {
            payload.push(("scope".to_owned(), PyJson::str(scope)));
        }
        self.signer.encode(payload)
    }

    /// `to_jwt(provider)`.
    pub(super) fn jwt(&self, id_token: &IdToken) -> Result<String, Decline> {
        self.signer.encode(id_token.to_dict())
    }

    /// A new refresh token string (`generate_client_secret()`).
    pub(super) fn refresh_token(&self) -> Result<String, Decline> {
        generate_id(&self.rng, 128)
    }
}

/// `AccessToken.save()` or `RefreshToken.save()` of a new grant row.
pub(super) async fn insert_grant(
    conn: &mut PgConnection,
    table: GrantTable,
    provider_id: i32,
    grant: &Grant,
    expires: DateTime<Utc>,
    token: &str,
    id_token: &IdToken,
) -> Result<(), Decline> {
    let sql = match table {
        GrantTable::Access => {
            "INSERT INTO authentik_providers_oauth2_accesstoken (provider_id, user_id, expires, \
             expiring, revoked, _scope, auth_time, session_id, token, _id_token) \
             VALUES ($1, $2, $3, true, false, $4, $5, $6, $7, $8)"
        }
        GrantTable::Refresh => {
            "INSERT INTO authentik_providers_oauth2_refreshtoken (provider_id, user_id, expires, \
             expiring, revoked, _scope, auth_time, session_id, token, _id_token) \
             VALUES ($1, $2, $3, true, false, $4, $5, $6, $7, $8)"
        }
    };
    sqlx::query(sql)
        .bind(provider_id)
        .bind(grant.user_id)
        .bind(expires)
        .bind(grant.scopes.join(" "))
        .bind(grant.auth_time)
        .bind(&grant.session_id)
        .bind(token)
        .bind(id_token.stored())
        .execute(conn)
        .await
        .map_err(db)?;
    Ok(())
}

/// Which grant table [`insert_grant`] writes.
#[derive(Clone, Copy)]
pub(super) enum GrantTable {
    Access,
    Refresh,
}

#[cfg(test)]
mod tests {
    use super::{IdToken, PyJson, Signer, hmac};

    #[test]
    fn encodes_like_pyjwt() {
        let token = IdToken {
            iss: "https://h/application/o/a/".to_owned(),
            sub: "7".to_owned(),
            aud: "c".to_owned(),
            exp: 1_700_003_600,
            iat: 1_700_000_000,
            auth_time: 1_699_990_000,
            amr: Some(vec!["pwd", "mfa"]),
            nonce: Some("n\u{e9}".to_owned()),
            at_hash: None,
            sid: Some("s".to_owned()),
            jti: "j".to_owned(),
            claims: vec![
                ("email".to_owned(), PyJson::str("a@b")),
                ("email_verified".to_owned(), PyJson::Bool(false)),
                ("groups".to_owned(), PyJson::strs(["g1"])),
            ],
        };
        let signer = Signer::Hmac(Box::new(hmac::Key::new(
            hmac::HMAC_SHA256,
            b"0123456789abcdef0123456789abcdef",
        )));
        // `jwt.encode(payload, secret, algorithm="HS256", headers={})`, PyJWT 2.11.0.
        assert_eq!(
            signer.encode(token.to_dict()).expect("signed"),
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2gvYXBwbGljYXRpb24vby9hLyIsInN1YiI6IjciLCJhdWQiOiJjIiwiZXhwIjoxNzAwMDAzNjAwLCJpYXQiOjE3MDAwMDAwMDAsImF1dGhfdGltZSI6MTY5OTk5MDAwMCwiYWNyIjoiZ29hdXRoZW50aWsuaW8vcHJvdmlkZXJzL29hdXRoMi9kZWZhdWx0IiwiYW1yIjpbInB3ZCIsIm1mYSJdLCJub25jZSI6Im5cdTAwZTkiLCJzaWQiOiJzIiwianRpIjoiaiIsImVtYWlsIjoiYUBiIiwiZW1haWxfdmVyaWZpZWQiOmZhbHNlLCJncm91cHMiOlsiZzEiXX0.eRToyF3oNvlFWQ98KI1uGe-vsHsb0QxI_-Ba4sl4e2s"
        );
        // `json.dumps(asdict(id_token))`.
        assert_eq!(
            token.stored(),
            "{\"iss\": \"https://h/application/o/a/\", \"sub\": \"7\", \"aud\": \"c\", \"exp\": 1700003600, \"iat\": 1700000000, \"auth_time\": 1699990000, \"acr\": \"goauthentik.io/providers/oauth2/default\", \"amr\": [\"pwd\", \"mfa\"], \"c_hash\": null, \"nonce\": \"n\\u00e9\", \"at_hash\": null, \"sid\": \"s\", \"jti\": \"j\", \"claims\": {\"email\": \"a@b\", \"email_verified\": false, \"groups\": [\"g1\"]}}"
        );
    }
}
