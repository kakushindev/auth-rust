//! django-otp's OATH helpers (`authentik.stages.authenticator.oath`), for
//! the TOTP devices the authenticator validation stage checks.

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha1::Sha1;

/// `hotp(key, counter, digits)`: RFC 4226 with HMAC-SHA1.
#[must_use]
pub fn hotp(key: &[u8], counter: u64, digits: u32) -> u64 {
    // HMAC takes a key of any length.
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(key) else {
        return u64::MAX;
    };
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let hs = digest.as_slice();
    // SHA-1 digests are 20 bytes: the offset is at most 15.
    let offset = usize::from(hs.get(19).copied().unwrap_or_default() & 0x0f);
    let mut word = [0_u8; 4];
    word.copy_from_slice(hs.get(offset..offset + 4).unwrap_or(&[0; 4]));
    let code = u64::from(u32::from_be_bytes(word) & 0x7fff_ffff);
    code % 10_u64.pow(digits)
}

/// A `TOTPDevice`'s parameters.
#[derive(Debug, Clone, Copy)]
pub struct Totp<'a> {
    pub key: &'a [u8],
    pub step: i64,
    pub t0: i64,
    pub digits: u32,
    pub drift: i64,
}

impl Totp<'_> {
    /// `TOTP.t()` at `time` (`time.time()`, truncated by `int`), Python's
    /// floor division.
    #[must_use]
    pub fn t(&self, time: i64, drift: i64) -> Option<i64> {
        if self.step <= 0 {
            return None;
        }
        time.checked_sub(self.t0)?
            .div_euclid(self.step)
            .checked_add(drift)
    }

    /// `TOTP.verify(token, tolerance, min_t)`: the matching `(t, drift)`,
    /// which the device stores as `last_t` and `drift`.
    #[must_use]
    pub fn verify(&self, token: u64, time: i64, tolerance: i64, min_t: i64) -> Option<(i64, i64)> {
        for offset in -tolerance..=tolerance {
            let drift = self.drift.checked_add(offset)?;
            let t = self.t(time, drift)?;
            if t < min_t {
                continue;
            }
            // A negative counter would be `struct.pack(">Q")`'s error.
            let counter = u64::try_from(t).ok()?;
            if hotp(self.key, counter, self.digits) == token {
                return Some((t, drift));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{Totp, hotp};

    const KEY: &[u8] = b"12345678901234567890";

    #[test]
    fn hotp_matches_the_rfc_vectors() {
        let codes: Vec<u64> = (0..10).map(|c| hotp(KEY, c, 6)).collect();
        assert_eq!(
            codes,
            [
                755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871,
                520_489
            ]
        );
    }

    #[test]
    fn totp_verify_follows_the_doctest() {
        let totp = Totp {
            key: KEY,
            step: 30,
            t0: 0,
            digits: 6,
            drift: 0,
        };
        assert_eq!(totp.t(30, 0), Some(1));
        assert_eq!(totp.verify(287_082, 30, 0, -1), Some((1, 0)));
        assert_eq!(totp.verify(359_152, 30, 0, -1), None);
        assert_eq!(totp.verify(359_152, 30, 1, -1), Some((2, 1)));
        assert_eq!(totp.verify(359_152, 30, 1, 3), None);
        // Floor division before the epoch's start.
        let late = Totp { t0: 100, ..totp };
        assert_eq!(late.t(99, 0), Some(-1));
    }
}
