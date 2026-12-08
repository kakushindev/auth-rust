//! `str()` of the values `json.loads` returns.
//!
//! F-strings format a JSON field so (`f"{self.action}: {self.context}"`):
//! Python's `repr` for containers, strings and floats. Printability is
//! Python's own (the table in [`crate::printable`]).

use std::fmt::Write as _;

use ak_auth::python::{PyStr, PyValue};

use crate::printable::RANGES;

/// `Py_UNICODE_ISPRINTABLE` above ASCII.
fn printable(cp: u32) -> bool {
    let (ranges, _) = RANGES.as_chunks::<2>();
    // The last range starting at or below `cp`.
    let after = ranges.partition_point(|&[start, _]| start <= cp);
    after
        .checked_sub(1)
        .and_then(|i| ranges.get(i))
        .is_some_and(|&[_, end]| cp <= end)
}

/// `repr(s)` (`unicode_repr`).
fn repr_str(s: &PyStr, out: &mut String) {
    let has = |c: char| s.0.contains(&u32::from(c));
    let quote = if has('\'') && !has('"') { '"' } else { '\'' };
    out.push(quote);
    for &cp in &s.0 {
        match char::from_u32(cp) {
            Some('\\') => out.push_str("\\\\"),
            Some('\t') => out.push_str("\\t"),
            Some('\n') => out.push_str("\\n"),
            Some('\r') => out.push_str("\\r"),
            Some(c) if c == quote => {
                out.push('\\');
                out.push(c);
            }
            Some(c) if (' '..'\x7f').contains(&c) => out.push(c),
            Some(c) if cp > 0x7f && printable(cp) => out.push(c),
            // Lone surrogates are not printable either.
            _ if cp <= 0xff => {
                let _ = write!(out, "\\x{cp:02x}");
            }
            _ if cp <= 0xffff => {
                let _ = write!(out, "\\u{cp:04x}");
            }
            _ => {
                let _ = write!(out, "\\U{cp:08x}");
            }
        }
    }
    out.push(quote);
}

/// `float.__repr__` (`format_float_short(x, 'r', 0, Py_DTSF_ADD_DOT_0)`):
/// the shortest round-tripping digits, in exponent notation when the
/// decimal point would sit more than 16 places right or 4 left.
fn repr_float(value: f64, out: &mut String) -> Option<()> {
    if value.is_nan() {
        out.push_str("nan");
        return Some(());
    }
    if value.is_infinite() {
        out.push_str(if value > 0.0_f64 { "inf" } else { "-inf" });
        return Some(());
    }
    if value.is_sign_negative() {
        out.push('-');
    }
    // `{:e}` is the shortest round-tripping form too: `d[.ddd]e<exp>`.
    let sci = format!("{:e}", value.abs());
    let (mantissa, exponent) = sci.split_once('e')?;
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let exponent: i32 = exponent.parse().ok()?;
    let decpt = exponent.checked_add(1)?;
    let len = i32::try_from(digits.len()).ok()?;
    if decpt <= -4_i32 || decpt > 16_i32 {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        let sign = if exponent < 0_i32 { '-' } else { '+' };
        let _ = write!(out, "e{sign}{:02}", exponent.unsigned_abs());
    } else if decpt <= 0_i32 {
        out.push_str("0.");
        out.push_str(&"0".repeat(usize::try_from(-decpt).ok()?));
        out.push_str(&digits);
    } else if decpt >= len {
        out.push_str(&digits);
        out.push_str(&"0".repeat(usize::try_from(decpt - len).ok()?));
        out.push_str(".0");
    } else {
        let (whole, fraction) = digits.split_at(usize::try_from(decpt).ok()?);
        out.push_str(whole);
        out.push('.');
        out.push_str(fraction);
    }
    Some(())
}

fn repr_into(value: &PyValue, out: &mut String) -> Option<()> {
    match value {
        PyValue::None => out.push_str("None"),
        PyValue::Bool(true) => out.push_str("True"),
        PyValue::Bool(false) => out.push_str("False"),
        PyValue::Int(digits) => out.push_str(digits),
        PyValue::Float(f) => repr_float(*f, out)?,
        PyValue::Str(s) => repr_str(s, out),
        PyValue::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                repr_into(item, out)?;
            }
            out.push(']');
        }
        PyValue::Dict(items) => {
            out.push('{');
            for (i, (key, item)) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                repr_str(key, out);
                out.push_str(": ");
                repr_into(item, out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

/// `str(value)`: the text itself for a `str`, `repr` otherwise.
pub fn str_of(value: &PyValue) -> Option<String> {
    if let PyValue::Str(s) = value {
        return s.to_string_lossless();
    }
    let mut out = String::new();
    repr_into(value, &mut out)?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use ak_auth::python::json_loads;

    use super::*;

    fn repr(json: &str) -> Option<String> {
        str_of(&json_loads(json.as_bytes()).expect("json"))
    }

    #[test]
    fn matches_python_repr() {
        assert_eq!(
            repr(r#"{"a": [1, true, null, "x'y"], "b": {"c": "it's \"q\""}, "d": "\né"}"#)
                .as_deref(),
            Some(r#"{'a': [1, True, None, "x'y"], 'b': {'c': 'it\'s "q"'}, 'd': '\né'}"#)
        );
        assert_eq!(repr(r#""plain""#).as_deref(), Some("plain"));
        assert_eq!(
            repr(r#"{"k": "\u0001\\"}"#).as_deref(),
            Some(r"{'k': '\x01\\'}")
        );
        assert_eq!(
            repr(r#"{"f": [1.5, 1e16, 1e-5, 0.0001, 123.0, -0.0, 1e22, 12345678901234567.0]}"#)
                .as_deref(),
            Some("{'f': [1.5, 1e+16, 1e-05, 0.0001, 123.0, -0.0, 1e+22, 1.2345678901234568e+16]}")
        );
        // A format character, an emoji, an unassigned code point and a lone
        // surrogate.
        assert_eq!(
            repr(r#"{"z": "\u200b\ud83d\udeaa\u0378\ud800 \u00a0x"}"#).as_deref(),
            Some("{'z': '\\u200b\u{1F6AA}\\u0378\\ud800 \\xa0x'}")
        );
    }
}
