//! `CertificateKeyPair.private_key`: `load_pem_private_key` of the key data
//! with each line stripped, unencrypted.
//!
//! Only the PEM types and key kinds that sign authentik's JWTs are
//! reproduced: `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` (PKCS#1) and
//! `EC PRIVATE KEY` (SEC1), RSA of 2048 to 8192 bits and EC on P-256,
//! P-384 or P-521, each loaded (and so validated) by aws-lc. Anything else
//! is `None`, which callers decline: Django's own outcome for it is either
//! a `None` private key or a key kind the port does not handle.

use aws_lc_rs::{
    rsa::KeyPair as RsaKeyPair,
    signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
        ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// An elliptic curve authentik's JWT algorithms name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Curve {
    P256,
    P384,
    P521,
}

/// A loaded private key.
pub(crate) enum PrivateKey {
    Rsa(RsaKeyPair),
    Ec(Curve, EcdsaKeyPair),
}

/// A public key's JWK members.
pub(crate) enum PublicNumbers<'a> {
    /// `n` and `e`, big-endian without leading zeros.
    Rsa { n: &'a [u8], e: &'a [u8] },
    /// The fixed-length coordinates of the uncompressed point.
    Ec {
        curve: Curve,
        x: &'a [u8],
        y: &'a [u8],
    },
}

impl Curve {
    /// `ec_crv_map`.
    pub(crate) const fn jwk_name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }
}

impl PrivateKey {
    /// `private_key.public_key().public_numbers()`.
    pub(crate) fn public_numbers(&self) -> Option<PublicNumbers<'_>> {
        use aws_lc_rs::signature::KeyPair as _;
        match self {
            Self::Rsa(key) => {
                let public = key.public_key();
                Some(PublicNumbers::Rsa {
                    n: public.modulus().big_endian_without_leading_zero(),
                    e: public.exponent().big_endian_without_leading_zero(),
                })
            }
            Self::Ec(curve, key) => {
                let point = key.public_key().as_ref();
                let rest = point.strip_prefix(&[4_u8])?;
                if rest.len() % 2 != 0 {
                    return None;
                }
                let (x, y) = rest.split_at(rest.len() / 2);
                Some(PublicNumbers::Ec {
                    curve: *curve,
                    x,
                    y,
                })
            }
        }
    }

    /// The signature `PyJWT`'s `encode` appends for [`Self::jwt_algorithm`]:
    /// PKCS#1 v1.5 with SHA-256 for RSA, the fixed-length `r || s` for EC
    /// (`der_to_raw_signature`). `None` if signing fails.
    pub(crate) fn sign_jwt(&self, message: &[u8]) -> Option<Vec<u8>> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        match self {
            Self::Rsa(key) => {
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(
                    &aws_lc_rs::signature::RSA_PKCS1_SHA256,
                    &rng,
                    message,
                    &mut signature,
                )
                .ok()?;
                Some(signature)
            }
            Self::Ec(curve, key) => {
                let der = key.sign(&rng, message).ok()?;
                let size = match curve {
                    Curve::P256 => 32,
                    Curve::P384 => 48,
                    Curve::P521 => 66,
                };
                der_to_raw(der.as_ref(), size)
            }
        }
    }

    /// `JWTAlgorithms.from_private_key(key)`.
    pub(crate) const fn jwt_algorithm(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "RS256",
            Self::Ec(Curve::P256, _) => "ES256",
            Self::Ec(Curve::P384, _) => "ES384",
            Self::Ec(Curve::P521, _) => "ES512",
        }
    }
}

/// One DER `INTEGER` from the front of `der`, and the rest.
fn der_integer(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&len, rest) = rest.split_first()?;
    if tag != 0x02 || len >= 0x80 || rest.len() < usize::from(len) {
        return None;
    }
    Some(rest.split_at(usize::from(len)))
}

/// An ECDSA `SEQUENCE { r, s }` as `r || s`, each left-padded to `size`.
fn der_to_raw(der: &[u8], size: usize) -> Option<Vec<u8>> {
    let (&tag, rest) = der.split_first()?;
    if tag != 0x30 {
        return None;
    }
    // P-521 signatures exceed 127 bytes: a one-byte long form length.
    let body = match rest.split_first()? {
        (&0x81, rest) => {
            let (&len, rest) = rest.split_first()?;
            (usize::from(len) == rest.len()).then_some(rest)?
        }
        (&len, rest) if len < 0x80 && usize::from(len) == rest.len() => rest,
        _ => return None,
    };
    let (r, rest) = der_integer(body)?;
    let (s, rest) = der_integer(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(size * 2);
    for part in [r, s] {
        let part = part.strip_prefix(&[0]).unwrap_or(part);
        if part.len() > size {
            return None;
        }
        out.resize(out.len() + size - part.len(), 0);
        out.extend_from_slice(part);
    }
    Some(out)
}

const CURVES: &[(Curve, &EcdsaSigningAlgorithm)] = &[
    (Curve::P256, &ECDSA_P256_SHA256_ASN1_SIGNING),
    (Curve::P384, &ECDSA_P384_SHA384_ASN1_SIGNING),
    (Curve::P521, &ECDSA_P521_SHA512_ASN1_SIGNING),
];

/// The PEM block's label and DER bytes, for a single block.
pub(crate) fn pem(text: &str) -> Option<(String, Vec<u8>)> {
    let lines: Vec<&str> = text.split('\n').map(str::trim).collect();
    let begin = lines.iter().position(|l| l.starts_with("-----BEGIN "))?;
    let label = lines[begin]
        .strip_prefix("-----BEGIN ")?
        .strip_suffix("-----")?
        .to_owned();
    let end_marker = format!("-----END {label}-----");
    let end = lines
        .iter()
        .skip(begin + 1)
        .position(|l| *l == end_marker)?
        + begin
        + 1;
    let body: String = lines.get(begin + 1..end)?.concat();
    // Headers (`Proc-Type`, encrypted PEM) are not reproduced.
    if body.contains(':') {
        return None;
    }
    let der = STANDARD.decode(body).ok()?;
    Some((label, der))
}

fn ec(der: &[u8]) -> Option<PrivateKey> {
    CURVES.iter().find_map(|(curve, alg)| {
        EcdsaKeyPair::from_private_key_der(alg, der)
            .ok()
            .map(|key| PrivateKey::Ec(*curve, key))
    })
}

/// `CertificateKeyPair.private_key` for `key_data`, when reproduced.
pub(crate) fn load(key_data: &str) -> Option<PrivateKey> {
    if key_data.is_empty() {
        return None;
    }
    let (label, der) = pem(key_data)?;
    match label.as_str() {
        "PRIVATE KEY" => RsaKeyPair::from_pkcs8(&der)
            .ok()
            .map(PrivateKey::Rsa)
            .or_else(|| ec(&der)),
        "RSA PRIVATE KEY" => RsaKeyPair::from_der(&der).ok().map(PrivateKey::Rsa),
        "EC PRIVATE KEY" => ec(&der),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{
            self, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED,
            ECDSA_P521_SHA512_ASN1_SIGNING, ECDSA_P521_SHA512_FIXED, EcdsaKeyPair, KeyPair as _,
        },
    };

    use super::{Curve, PrivateKey};

    #[test]
    fn ec_jwt_signatures_are_fixed_length_r_s() {
        let cases: [(
            Curve,
            &'static signature::EcdsaSigningAlgorithm,
            &'static signature::EcdsaVerificationAlgorithm,
            usize,
        ); 2] = [
            (
                Curve::P256,
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                &ECDSA_P256_SHA256_FIXED,
                64,
            ),
            (
                Curve::P521,
                &ECDSA_P521_SHA512_ASN1_SIGNING,
                &ECDSA_P521_SHA512_FIXED,
                132,
            ),
        ];
        for (curve, signing, verifying, length) in cases {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(signing, &SystemRandom::new()).expect("key");
            let pair = EcdsaKeyPair::from_pkcs8(signing, pkcs8.as_ref()).expect("parsed");
            let public = pair.public_key().as_ref().to_vec();
            let key = PrivateKey::Ec(curve, pair);
            for _ in 0_u8..32 {
                let raw = key.sign_jwt(b"header.payload").expect("signature");
                assert_eq!(raw.len(), length);
                signature::UnparsedPublicKey::new(verifying, &public)
                    .verify(b"header.payload", &raw)
                    .expect("verifies as r || s");
            }
        }
    }
}
