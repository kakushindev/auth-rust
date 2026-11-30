//! authentik's `DomainlessURLValidator` on Django 5.2.17's `URLValidator`.
//!
//! `__call__` prefixes "default" to a value whose scheme is not one of
//! `http`, `https`, `blank`, `ftp`, `ftps`, which then fails Django's own
//! scheme check, so a value is valid when:
//! 1. it is at most 2048 characters and holds no tab, CR or LF;
//! 2. `value.split("://")[0].lower()` is one of those schemes;
//! 3. `urlsplit(value)` does not raise;
//! 4. the regex below matches (`re.IGNORECASE`);
//! 5. a bracketed netloc holds a valid IPv6 address;
//! 6. `urlsplit(value).hostname` is set and at most 253 characters.
//!
//! The regex's Unicode classes (`\s`, `[a-z¡-￿]` under
//! `IGNORECASE`) and IPv6 validation are only reproduced for ASCII values:
//! anything else is [`Verdict::Unsure`] and its caller declines.
//! The label lookarounds `(?!-)[a-z0-9-]{1,63}(?<!-)` are written as
//! `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`, which matches the same labels.

use std::sync::OnceLock;

use ak_auth::url::urlsplit;
use regex::Regex;

/// Whether the validator accepts a value.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Valid,
    Invalid,
    Unsure,
}

pub(crate) const MESSAGE: &str = "Enter a valid URL.";

const SCHEMES: &[&str] = &["http", "https", "blank", "ftp", "ftps"];

/// Python's `\s` on ASCII text: whitespace plus the separators
/// `\x1c`-`\x1f`.
const SPACE: &str = r"\t\n\x0B\x0C\r \x1C-\x1F";

fn regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let ipv4 = r"(?:0|25[0-5]|2[0-4][0-9]|1[0-9]?[0-9]?|[1-9][0-9]?)(?:\.(?:0|25[0-5]|2[0-4][0-9]|1[0-9]?[0-9]?|[1-9][0-9]?)){3}";
        let ipv6 = r"\[[0-9a-f:.]+\]";
        let label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
        let host = format!(r"(?:{label}(?:\.{label})*|localhost)");
        // Unicode mode is harmless: only ASCII values reach the regex.
        let pattern = format!(
            r"(?i)\A(?:[a-z0-9.+-]*)://(?:[^{SPACE}:@/]+(?::[^{SPACE}:@/]*)?@)?(?:{ipv4}|{ipv6}|{host})(?::[0-9]{{1,5}})?(?:[/?#][^{SPACE}]*)?\z"
        );
        // INFALLIBLE: a constant pattern, covered by the tests below.
        #[expect(clippy::expect_used, reason = "constant pattern")]
        Regex::new(&pattern).expect("URL pattern")
    })
}

/// `SplitResult.hostname` up to its lowercasing (which keeps the length):
/// `_hostinfo`'s host, or `None` when empty.
fn hostname(netloc: &str) -> Option<&str> {
    let hostinfo = netloc.rsplit_once('@').map_or(netloc, |(_, h)| h);
    let host = match hostinfo.split_once('[') {
        Some((_, bracketed)) => bracketed.split_once(']').map_or(bracketed, |(h, _)| h),
        None => hostinfo.split_once(':').map_or(hostinfo, |(h, _)| h),
    };
    (!host.is_empty()).then_some(host)
}

/// `is_valid_ipv6_address`, for the ASCII forms `ipaddress` accepts
/// without a scope; anything with `%` is not reproduced.
fn ipv6(text: &str) -> Option<bool> {
    if text.contains('%') {
        return None;
    }
    Some(text.parse::<std::net::Ipv6Addr>().is_ok())
}

/// `DomainlessURLValidator()(value)`.
pub(crate) fn validate(value: &str) -> Verdict {
    if !value.is_ascii() {
        return Verdict::Unsure;
    }
    if value.len() > 2048 || value.contains(['\t', '\r', '\n']) {
        return Verdict::Invalid;
    }
    let scheme = value
        .split("://")
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !SCHEMES.contains(&scheme.as_str()) {
        return Verdict::Invalid;
    }
    let Ok(parts) = urlsplit(value) else {
        return Verdict::Invalid;
    };
    if !regex().is_match(value) {
        return Verdict::Invalid;
    }
    // `^\[(.+)\](?::[0-9]{1,5})?$` on the netloc (`$` also before a final
    // newline, which step 1 rules out).
    let netloc = parts.netloc.as_str();
    if let Some(rest) = netloc.strip_prefix('[')
        && let Some(close) = rest.rfind(']')
        && close > 0
    {
        let tail = &rest[close + 1..];
        let port_ok = tail.is_empty()
            || tail.strip_prefix(':').is_some_and(|p| {
                (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())
            });
        if port_ok {
            match ipv6(&rest[..close]) {
                Some(true) => {}
                Some(false) => return Verdict::Invalid,
                None => return Verdict::Unsure,
            }
        }
    }
    match hostname(netloc) {
        Some(host) if host.chars().count() <= 253 => Verdict::Valid,
        _ => Verdict::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::{Verdict, validate};

    #[test]
    fn matches_django_vectors() {
        let raw = include_str!("../tests/urlvalidator_vectors.json");
        let doc: serde_json::Value = serde_json::from_str(raw).expect("vectors");
        let cases = doc["cases"].as_array().expect("cases");
        assert!(cases.len() > 100);
        let (mut valid, mut invalid) = (0_usize, 0_usize);
        for case in cases {
            let value = case["value"].as_str().expect("value");
            let want = case["valid"].as_bool().expect("valid");
            match validate(value) {
                Verdict::Valid => {
                    assert!(want, "{value:?} accepted, Django refuses it");
                    valid += 1;
                }
                Verdict::Invalid => {
                    assert!(!want, "{value:?} refused, Django accepts it");
                    invalid += 1;
                }
                Verdict::Unsure => {}
            }
        }
        // Both outcomes are exercised, not just declined.
        assert!(
            valid > 30 && invalid > 30,
            "{valid} valid, {invalid} invalid"
        );
    }
}
