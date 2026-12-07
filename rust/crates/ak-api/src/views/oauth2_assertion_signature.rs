//! JWT validation against the signing authority selected by OAuth federation.

use std::fmt;

use aws_lc_rs::{
    rsa::PublicKeyComponents,
    signature::{ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value};

use crate::{
    Decline,
    keys::{self, Curve, PublicNumbers},
};

// The provider grant also converts exp to a Python datetime after PyJWT.
const MAX_EXP: i64 = 253_402_300_799;
const MAX_JSON_INT: u64 = 9_007_199_254_740_991;

fn decode_segment(segment: &str) -> Result<Vec<u8>, Decline> {
    if segment.is_empty() {
        return Err(Decline("JWT assertion compact JWS"));
    }
    // This engine rejects padding and nonzero trailing bits.
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| Decline("JWT assertion base64url"))
}

struct Assertion<'a> {
    signed: &'a str,
    header: Map<String, Value>,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl<'a> Assertion<'a> {
    fn parse(token: &'a str) -> Result<Self, Decline> {
        let (signed, signature) = token
            .rsplit_once('.')
            .ok_or(Decline("JWT assertion compact JWS"))?;
        let (header, payload) = signed
            .split_once('.')
            .ok_or(Decline("JWT assertion compact JWS"))?;
        let header = json_object(&decode_segment(header)?, Decline("JWT assertion header"))?;
        if header.contains_key("crit") || header.contains_key("b64") {
            return Err(Decline("JWT assertion JOSE extension"));
        }
        Ok(Self {
            signed,
            header,
            payload: decode_segment(payload)?,
            signature: decode_segment(signature)?,
        })
    }

    fn rsa_valid(&self, n: &[u8], e: &[u8]) -> bool {
        PublicKeyComponents { n, e }
            .verify(
                &RSA_PKCS1_2048_8192_SHA256,
                self.signed.as_bytes(),
                &self.signature,
            )
            .is_ok()
    }
}

/// The exact stored token and its provider are established by the caller.
pub(super) fn verify(
    key_data: &str,
    token: &str,
    now_seconds: impl FnOnce() -> i64,
) -> Result<Option<Map<String, Value>>, Decline> {
    let assertion = Assertion::parse(token)?;
    let key = keys::load(key_data).ok_or(Decline("JWT assertion provider key"))?;
    let alg = assertion.header.get("alg").and_then(Value::as_str);
    let verified = match (alg, key.public_numbers()) {
        (Some("RS256"), Some(PublicNumbers::Rsa { n, e })) => assertion.rsa_valid(n, e),
        (
            Some("ES256"),
            Some(PublicNumbers::Ec {
                curve: Curve::P256,
                x,
                y,
            }),
        ) => {
            let point = [&[4_u8][..], x, y].concat();
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(assertion.signed.as_bytes(), &assertion.signature)
                .is_ok()
        }
        _ => return Err(Decline("JWT assertion key or algorithm")),
    };
    if !verified {
        return Ok(None);
    }
    validate_claims(&assertion.payload, now_seconds)
}

/// Verify against the sole matching public key in the configured source's JWKS.
pub(super) fn verify_source(
    jwks: &Value,
    token: &str,
    now_seconds: impl FnOnce() -> i64,
) -> Result<Option<Map<String, Value>>, Decline> {
    let assertion = Assertion::parse(token)?;
    let reason = Decline("JWT assertion source key");
    let kid = assertion
        .header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|kid| !kid.is_empty())
        .ok_or(reason)?;
    if assertion.header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(reason);
    }
    let keys = jwks.get("keys").and_then(Value::as_array).ok_or(reason)?;
    let mut matching = None;
    for key in keys {
        let key = key.as_object().ok_or(reason)?;
        // Django can also try entries without a kid, so defer ambiguous sets.
        let key_id = key
            .get("kid")
            .and_then(Value::as_str)
            .filter(|key_id| !key_id.is_empty())
            .ok_or(reason)?;
        if key_id == kid && matching.replace(key).is_some() {
            return Err(reason);
        }
    }
    let jwk = matching.ok_or(reason)?;
    if jwk
        .get("alg")
        .is_some_and(|value| value.as_str() != Some("RS256"))
        || jwk.get("kty").and_then(Value::as_str) != Some("RSA")
        || jwk
            .get("use")
            .is_some_and(|value| value.as_str() != Some("sig"))
        || jwk.keys().any(|name| {
            !matches!(
                name.as_str(),
                "kid" | "alg" | "kty" | "use" | "key_ops" | "n" | "e"
            )
        })
    {
        return Err(reason);
    }
    if let Some(ops) = jwk.get("key_ops")
        && !matches!(ops.as_array().map(Vec::as_slice), Some([op]) if op.as_str() == Some("verify"))
    {
        return Err(reason);
    }
    let n = decode_segment(jwk.get("n").and_then(Value::as_str).ok_or(reason)?)?;
    let e = decode_segment(jwk.get("e").and_then(Value::as_str).ok_or(reason)?)?;
    if !assertion.rsa_valid(&n, &e) {
        return Ok(None);
    }
    validate_claims(&assertion.payload, now_seconds)
}

fn validate_claims(
    payload: &[u8],
    now_seconds: impl FnOnce() -> i64,
) -> Result<Option<Map<String, Value>>, Decline> {
    let claims = json_object(payload, Decline("JWT assertion claims JSON"))?;
    let exp = time_claim(&claims, "exp")?
        .filter(|exp| *exp <= MAX_EXP)
        .ok_or(Decline("JWT assertion expiration"))?;
    let iat = time_claim(&claims, "iat")?;
    let nbf = time_claim(&claims, "nbf")?;
    for name in ["sub", "jti"] {
        if claims.get(name).is_some_and(|claim| !claim.is_string()) {
            return Err(Decline("JWT assertion string claim"));
        }
    }
    let now = now_seconds();
    if exp <= now || iat.is_some_and(|iat| iat > now) || nbf.is_some_and(|nbf| nbf > now) {
        return Ok(None);
    }
    Ok(Some(claims))
}

fn time_claim(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, Decline> {
    claims
        .get(name)
        .map(|claim| claim.as_i64().ok_or(Decline("JWT assertion time claim")))
        .transpose()
}

fn json_object(bytes: &[u8], reason: Decline) -> Result<Map<String, Value>, Decline> {
    match serde_json::from_slice(bytes).map_err(|_| reason)? {
        InteroperableJson(Value::Object(object)) => Ok(object),
        _ => Err(reason),
    }
}

/// JSON suitable for passing claims into the audit event. Accept printable
/// ASCII member names so Django's Unicode regex folding and anchors cannot
/// change the audit redaction. Reject duplicate names and NUL in values, and
/// accept only integer literals in the interoperable range from RFC 8259 §6.
struct InteroperableJson(Value);

#[expect(
    clippy::missing_trait_methods,
    reason = "The default in-place implementation uses the same validated visitor"
)]
impl<'de> Deserialize<'de> for InteroperableJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

#[expect(
    clippy::missing_trait_methods,
    reason = "Serde defaults reject floats and other unsupported values"
)]
impl<'de> de::Visitor<'de> for JsonVisitor {
    type Value = InteroperableJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("interoperable JWT JSON")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(InteroperableJson(Value::Null))
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(InteroperableJson(Value::Bool(v)))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        if v.unsigned_abs() > MAX_JSON_INT {
            return Err(E::custom("JWT JSON integer out of range"));
        }
        Ok(InteroperableJson(Value::from(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.visit_i64(i64::try_from(v).map_err(|_| E::custom("JWT JSON integer out of range"))?)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.contains('\0') {
            return Err(E::custom("JWT JSON contains NUL"));
        }
        Ok(InteroperableJson(Value::String(v.to_owned())))
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(InteroperableJson(value)) = seq.next_element()? {
            values.push(value);
        }
        Ok(InteroperableJson(Value::Array(values)))
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        use serde::de::Error as _;

        let mut object = Map::new();
        while let Some((name, InteroperableJson(value))) = map.next_entry::<String, _>()? {
            if !name
                .bytes()
                .all(|byte| byte == b' ' || byte.is_ascii_graphic())
                || object.insert(name, value).is_some()
            {
                return Err(A::Error::custom("JWT JSON object member"));
            }
        }
        Ok(InteroperableJson(Value::Object(object)))
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        encoding::{AsDer as _, Pkcs8V1Der},
        rand::SystemRandom,
        rsa::{KeyPair, KeySize},
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
    };
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use serde_json::json;

    use super::{verify, verify_source};
    use crate::keys;

    fn pem(der: &[u8]) -> String {
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    }

    fn ec_pem() -> String {
        let der =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .expect("P-256 key generation");
        pem(der.as_ref())
    }

    fn signed(key_data: &str, alg: &str, payload: &str) -> String {
        let key = keys::load(key_data).expect("test signing key");
        let header = json!({"alg": alg, "typ": "JWT", "kid": "test"});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(payload),
        );
        let signature = key.sign_jwt(input.as_bytes()).expect("test signature");
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    #[test]
    fn verifies_rs256_and_es256_provider_assertions() {
        let rsa = KeyPair::generate(KeySize::Rsa2048).expect("RSA key generation");
        let rsa_der: Pkcs8V1Der<'_> = rsa.as_der().expect("RSA PKCS#8");
        let payload = json!({
            "exp": 200_i64, "sub": "service-user", "jti": "id", "iss": "provider",
            "aud": ["other-client"], "extra": {"data": [true, null, 42_i64, "日本語"]},
        });
        for (alg, key_data) in [("RS256", pem(rsa_der.as_ref())), ("ES256", ec_pem())] {
            let token = signed(&key_data, alg, &payload.to_string());
            let claims = verify(&key_data, &token, || 100).expect("supported token");
            assert_eq!(claims.as_ref(), payload.as_object(), "{alg}");
        }
    }

    #[test]
    fn verifies_source_assertions_against_the_configured_public_jwk() {
        let rsa = KeyPair::generate(KeySize::Rsa2048).expect("RSA key generation");
        let der: Pkcs8V1Der<'_> = rsa.as_der().expect("RSA PKCS#8");
        let key_data = pem(der.as_ref());
        let key = keys::load(&key_data).expect("fixture key");
        let Some(keys::PublicNumbers::Rsa { n, e }) = key.public_numbers() else {
            panic!("fixture RSA public numbers");
        };
        let jwk = json!({
            "kty": "RSA", "kid": "test", "use": "sig", "key_ops": ["verify"],
            "n": URL_SAFE_NO_PAD.encode(n), "e": URL_SAFE_NO_PAD.encode(e),
        });
        let token = signed(&key_data, "RS256", r#"{"exp":101,"sub":"fixture"}"#);
        let jwks = json!({"keys": [{"kid": "retired"}, jwk]});
        assert!(
            verify_source(&jwks, &token, || 100)
                .expect("matching source key")
                .is_some()
        );
        assert_eq!(verify_source(&jwks, &token, || 101), Ok(None));
        for jwks in [
            json!({"keys": [{"kid": "wrong"}]}),
            json!({"keys": [jwk, jwk]}),
            json!({"keys": [jwk, {}]}),
        ] {
            assert_eq!(
                verify_source(&jwks, &token, || 100),
                Err(crate::Decline("JWT assertion source key")),
            );
        }
    }

    #[test]
    fn checks_signed_time_claims_at_second_boundaries() {
        let key_data = ec_pem();
        for (payload, accepted) in [
            (r#"{"exp":101,"iat":100,"nbf":100}"#, true),
            (r#"{"exp":253402300799}"#, true),
            (r#"{"exp":100}"#, false),
            (r#"{"exp":101,"iat":101}"#, false),
            (r#"{"exp":101,"nbf":101}"#, false),
        ] {
            let token = signed(&key_data, "ES256", payload);
            let claims = verify(&key_data, &token, || 100).expect("supported time claims");
            assert_eq!(claims.is_some(), accepted, "{payload}");
        }
    }

    #[test]
    fn rejects_an_assertion_signed_by_a_different_provider_key() {
        let issuer_key = ec_pem();
        let configured_key = ec_pem();
        let token = signed(&issuer_key, "ES256", r#"{"exp":101}"#);
        assert_eq!(verify(&configured_key, &token, || 100), Ok(None));
    }

    #[test]
    fn declines_claim_names_with_different_audit_redaction() {
        let key_data = ec_pem();
        for payload in [
            r#"{"exp":101,"details":[{"SİGNATURE":"fixture"}]}"#,
            r#"{"exp":101,"auth_method\n":"fixture"}"#,
        ] {
            let token = signed(&key_data, "ES256", payload);
            assert!(verify(&key_data, &token, || 100).is_err(), "{payload}");
        }
    }

    #[test]
    fn declines_signed_time_claims_outside_the_native_shape() {
        let key_data = ec_pem();
        for payload in [
            "{}",
            r#"{"exp":1e2}"#,
            r#"{"exp":253402300800}"#,
            r#"{"exp":101,"iat":"100"}"#,
            r#"{"exp":101,"nbf":true}"#,
        ] {
            let token = signed(&key_data, "ES256", payload);
            assert!(verify(&key_data, &token, || 100).is_err(), "{payload}");
        }
    }
}
