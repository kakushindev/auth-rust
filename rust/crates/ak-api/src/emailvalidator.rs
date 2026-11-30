//! Django 5.2.17's `EmailValidator()` (DRF's `EmailField`).
//!
//! `user_regex` (dot-atom or quoted string), then the domain: `localhost`,
//! or `domain_regex` (`hostname_re + domain_re + tld_no_fqdn_re`, all under
//! `re.IGNORECASE`), or an address literal. Only ASCII values are decided
//! (the domain classes take `¡-￿` too); non-ASCII values and
//! address literals (`[...]`, `validate_ipv46_address`) are
//! [`Verdict::Unsure`] and their caller declines. The label lookarounds are
//! written without lookaround, matching the same labels.

use std::sync::OnceLock;

use regex::Regex;

use crate::urlvalidator::Verdict;

pub(crate) const MESSAGE: &str = "Enter a valid email address.";

fn user_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // INFALLIBLE: a constant pattern, covered by the tests below.
        #[expect(clippy::expect_used, reason = "constant pattern")]
        Regex::new(
            r#"(?i)\A(?:[-!#$%&'*+/=?^_`{}|~0-9A-Z]+(?:\.[-!#$%&'*+/=?^_`{}|~0-9A-Z]+)*|"(?:[\x01-\x08\x0B\x0C\x0E-\x1F!#-\[\]-\x7F]|\\[\x01-\x09\x0B\x0C\x0E-\x7F])*")\z"#,
        )
        .expect("user pattern")
    })
}

fn domain_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
        // `\.(?!-)(?:[a-z-]{2,63}|xn--[a-z0-9]{1,59})(?<!-)`.
        let tld = "(?:[a-z][a-z-]{0,61}[a-z]|xn--[a-z0-9]{1,59})";
        // INFALLIBLE: a constant pattern, covered by the tests below.
        #[expect(clippy::expect_used, reason = "constant pattern")]
        Regex::new(&format!(r"(?i)\A{label}(?:\.{label})*\.{tld}\z")).expect("domain pattern")
    })
}

/// `EmailValidator()(value)`.
pub(crate) fn validate(value: &str) -> Verdict {
    if !value.is_ascii() {
        return Verdict::Unsure;
    }
    if value.is_empty() || !value.contains('@') || value.len() > 320 {
        return Verdict::Invalid;
    }
    let Some((user, domain)) = value.rsplit_once('@') else {
        return Verdict::Invalid;
    };
    if !user_regex().is_match(user) {
        return Verdict::Invalid;
    }
    if domain == "localhost" || domain_regex().is_match(domain) {
        return Verdict::Valid;
    }
    // `literal_regex` (`\[([A-F0-9:.]+)\]\Z`), whose address check is not
    // reproduced.
    if domain.starts_with('[') && domain.ends_with(']') {
        return Verdict::Unsure;
    }
    Verdict::Invalid
}

#[cfg(test)]
mod tests {
    use super::{Verdict, validate};

    #[test]
    fn matches_django_vectors() {
        let raw = include_str!("../tests/emailvalidator_vectors.json");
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
        assert!(
            valid > 30 && invalid > 30,
            "{valid} valid, {invalid} invalid"
        );
    }
}
