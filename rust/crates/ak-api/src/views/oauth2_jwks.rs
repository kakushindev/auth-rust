//! `JWKSView` (P2): `GET /application/o/<slug>/jwks/`.
//!
//! The provider of the application with that slug (none: Django's 404
//! page, declined), then a JWK for its signing key (`use: sig`) and its
//! encryption key (`use: enc`), each skipped when it has no private key.
//! `JsonResponse(response_data)` (plain `json.dumps`) with
//! `Access-Control-Allow-Origin: *`. Keys `keys::load` cannot load, and
//! certificates that do not parse, decline (Django raises on them).

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;

use crate::{
    Answer, Decline,
    drf::{ApiRequest, Context},
    keys::{self, PublicNumbers},
    pyjson::PyJson,
};

fn db(_: sqlx::Error) -> Decline {
    Decline("database error")
}

/// The application slug of a JWKS path (`<slug:application_slug>`).
pub(crate) fn slug_of(path: &str) -> Option<&str> {
    let slug = path
        .strip_prefix("/application/o/")?
        .strip_suffix("/jwks/")?;
    (!slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(slug)
}

/// `to_base64url_uint(val)` of a big-endian value without leading zeros.
fn uint(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return URL_SAFE_NO_PAD.encode([0_u8]);
    }
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `get_jwk_for_key(key, use)`: `None` for a key without a private key.
fn jwk(
    key_data: &str,
    kid: Option<String>,
    certificate_data: &str,
    use_: &str,
) -> Result<Option<PyJson>, Decline> {
    if key_data.is_empty() {
        return Ok(None);
    }
    let key = keys::load(key_data).ok_or(Decline("key not loadable"))?;
    let mut members: Vec<(String, PyJson)> = Vec::new();
    let mut push = |k: &str, v: PyJson| members.push((k.to_owned(), v));
    if use_ == "sig" {
        push("alg", PyJson::str(key.jwt_algorithm()));
    } else {
        push("alg", PyJson::str("RSA-OAEP-256"));
        push("enc", PyJson::str("A256CBC-HS512"));
    }
    let kid = kid.ok_or(Decline("null kid"))?;
    match key.public_numbers().ok_or(Decline("public numbers"))? {
        PublicNumbers::Rsa { n, e } => {
            push("kid", PyJson::Str(kid));
            push("kty", PyJson::str("RSA"));
            push("use", PyJson::str(use_));
            push("n", PyJson::Str(uint(n)));
            push("e", PyJson::Str(uint(e)));
        }
        PublicNumbers::Ec { curve, x, y } => {
            push("kid", PyJson::Str(kid));
            push("kty", PyJson::str("EC"));
            push("use", PyJson::str(use_));
            push("x", PyJson::Str(URL_SAFE_NO_PAD.encode(x)));
            push("y", PyJson::Str(URL_SAFE_NO_PAD.encode(y)));
            push("crv", PyJson::str(curve.jwk_name()));
        }
    }
    // `key.certificate`: `load_pem_x509_certificate`.
    let (label, der) = keys::pem(certificate_data).ok_or(Decline("certificate PEM"))?;
    if label != "CERTIFICATE" {
        return Err(Decline("certificate PEM label"));
    }
    match x509_parser::parse_x509_certificate(&der) {
        Ok(([], _)) => {}
        _ => return Err(Decline("certificate DER")),
    }
    push(
        "x5c",
        PyJson::List(vec![PyJson::Str(STANDARD.encode(&der))]),
    );
    push(
        "x5t",
        PyJson::Str(URL_SAFE_NO_PAD.encode(Sha1::digest(&der))),
    );
    push(
        "x5t#S256",
        PyJson::Str(URL_SAFE_NO_PAD.encode(Sha256::digest(&der))),
    );
    Ok(Some(PyJson::Object(members)))
}

/// `GET /application/o/<slug>/jwks/`.
///
/// # Errors
///
/// A [`Decline`] for what is not reproduced.
pub async fn jwks(ctx: &Context<'_>, _req: &ApiRequest<'_>, slug: &str) -> Result<Answer, Decline> {
    let provider: Option<Option<i32>> =
        sqlx::query_scalar("SELECT provider_id FROM authentik_core_application WHERE slug = $1")
            .bind(slug)
            .fetch_optional(ctx.pool)
            .await
            .map_err(db)?;
    let provider = provider.flatten().ok_or(Decline("404 page"))?;
    let row = sqlx::query(
        "SELECT sk.key_data, sk.kid, sk.certificate_data, ek.key_data, ek.kid, \
         ek.certificate_data FROM authentik_providers_oauth2_oauth2provider p LEFT JOIN \
         authentik_crypto_certificatekeypair sk ON sk.kp_uuid = p.signing_key_id LEFT JOIN \
         authentik_crypto_certificatekeypair ek ON ek.kp_uuid = p.encryption_key_id WHERE \
         p.provider_ptr_id = $1",
    )
    .bind(provider)
    .fetch_optional(ctx.pool)
    .await
    .map_err(db)?
    .ok_or(Decline("404 page"))?;
    let mut keys_out = Vec::new();
    for (offset, use_) in [(0, "sig"), (3, "enc")] {
        let key_data: Option<String> = row.try_get(offset).map_err(db)?;
        let Some(key_data) = key_data else {
            continue;
        };
        let kid: Option<String> = row.try_get(offset + 1).map_err(db)?;
        let certificate: String = row.try_get(offset + 2).map_err(db)?;
        if let Some(jwk) = jwk(&key_data, kid, &certificate, use_)? {
            keys_out.push(jwk);
        }
    }
    let data = if keys_out.is_empty() {
        PyJson::Object(Vec::new())
    } else {
        PyJson::Object(vec![("keys".to_owned(), PyJson::List(keys_out))])
    };
    let mut headers = crate::drf::view_headers();
    headers.push(("access-control-allow-origin", "*".to_owned()));
    Ok(Answer {
        status: 200,
        headers,
        body: data.dumps().into_bytes(),
    })
}

/// The routes this module answers (`crate::endpoint`).
pub(crate) const ENDPOINTS: &[crate::endpoint::Endpoint] = &[crate::endpoint::Endpoint::new(
    crate::endpoint::Path::Param(slug_of),
    &["GET"],
    "oauth2_jwks",
    crate::endpoint::serve!(|ctx, req, query, param| jwks(ctx, req, param).await),
)
.tenant_first()];
