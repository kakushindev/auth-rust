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
