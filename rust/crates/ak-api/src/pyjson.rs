//! Python's `json.dumps(value, indent=2)` (`ensure_ascii=True`), which
//! Django's `JsonResponse(..., json_dumps_params={"indent": 2})` writes.

use std::fmt::Write as _;

/// A JSON value with Python's key order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PyJson {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<Self>),
    Object(Vec<(String, Self)>),
}

/// `json.encoder.py_encode_basestring_ascii`.
fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0_u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    // Writing to a `String` cannot fail.
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

fn write(value: &PyJson, depth: usize, out: &mut String) {
    let pad = |depth: usize, out: &mut String| {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    };
    match value {
        PyJson::Null => out.push_str("null"),
        PyJson::Bool(true) => out.push_str("true"),
        PyJson::Bool(false) => out.push_str("false"),
        PyJson::Int(value) => {
            let _ = write!(out, "{value}");
        }
        PyJson::Str(s) => string(s, out),
        PyJson::List(items) if items.is_empty() => out.push_str("[]"),
        PyJson::Object(items) if items.is_empty() => out.push_str("{}"),
        PyJson::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                pad(depth + 1, out);
                write(item, depth + 1, out);
            }
            pad(depth, out);
            out.push(']');
        }
        PyJson::Object(items) => {
            out.push('{');
            for (i, (key, item)) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                pad(depth + 1, out);
                string(key, out);
                out.push_str(": ");
                write(item, depth + 1, out);
            }
            pad(depth, out);
            out.push('}');
        }
    }
}

fn write_compact(value: &PyJson, out: &mut String, separators: (&str, &str)) {
    match value {
        PyJson::Null => out.push_str("null"),
        PyJson::Bool(true) => out.push_str("true"),
        PyJson::Bool(false) => out.push_str("false"),
        PyJson::Int(value) => {
            let _ = write!(out, "{value}");
        }
        PyJson::Str(s) => string(s, out),
        PyJson::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(separators.0);
                }
                write_compact(item, out, separators);
            }
            out.push(']');
        }
        PyJson::Object(items) => {
            out.push('{');
            for (i, (key, item)) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(separators.0);
                }
                string(key, out);
                out.push_str(separators.1);
                write_compact(item, out, separators);
            }
            out.push('}');
        }
    }
}

impl PyJson {
    /// `json.dumps(self)`: separators `", "` and `": "`.
    pub(crate) fn dumps(&self) -> String {
        let mut out = String::new();
        write_compact(self, &mut out, (", ", ": "));
        out
    }

    /// `json.dumps(self, separators=(",", ":"))`: `PyJWT`'s JSON segments.
    pub(crate) fn dumps_jwt(&self) -> String {
        let mut out = String::new();
        write_compact(self, &mut out, (",", ":"));
        out
    }

    /// `json.dumps(self, indent=2)`.
    pub(crate) fn dumps_indent2(&self) -> String {
        let mut out = String::new();
        write(self, 0, &mut out);
        out
    }

    /// `json.loads(text)` of stored JSON, for the values reproduced: no
    /// floats, integers within `i64`.
    pub(crate) fn from_ojson(value: &crate::ojson::OJson) -> Result<Self, crate::Decline> {
        use crate::ojson::OJson;
        let bad = || crate::Decline("stored JSON value");
        match value {
            OJson::Object(items) => {
                let mut out: Vec<(String, Self)> = Vec::with_capacity(items.len());
                for (key, item) in items {
                    let key: String = serde_json::from_str(key).map_err(|_| bad())?;
                    // Differently escaped duplicates are not reproduced.
                    if out.iter().any(|(k, _)| *k == key) {
                        return Err(bad());
                    }
                    out.push((key, Self::from_ojson(item)?));
                }
                Ok(Self::Object(out))
            }
            OJson::Array(items) => items
                .iter()
                .map(Self::from_ojson)
                .collect::<Result<_, _>>()
                .map(Self::List),
            OJson::Scalar(raw) => match raw.as_str() {
                "null" => Ok(Self::Null),
                "true" => Ok(Self::Bool(true)),
                "false" => Ok(Self::Bool(false)),
                s if s.starts_with('"') => {
                    serde_json::from_str(s).map(Self::Str).map_err(|_| bad())
                }
                s if s
                    .bytes()
                    .enumerate()
                    .all(|(i, b)| b.is_ascii_digit() || (i == 0 && b == b'-')) =>
                {
                    s.parse().map(Self::Int).map_err(|_| bad())
                }
                _ => Err(bad()),
            },
        }
    }

    pub(crate) fn str(s: &str) -> Self {
        Self::Str(s.to_owned())
    }

    pub(crate) fn strs<'a>(items: impl IntoIterator<Item = &'a str>) -> Self {
        Self::List(items.into_iter().map(Self::str).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::PyJson;

    #[test]
    fn writes_like_json_dumps_indent_2() {
        let value = PyJson::Object(vec![
            ("a".to_owned(), PyJson::strs(["x", "\u{e9}\u{1f600}\"\n"])),
            ("b".to_owned(), PyJson::List(Vec::new())),
            (
                "c".to_owned(),
                PyJson::Object(vec![("d".to_owned(), PyJson::Bool(true))]),
            ),
        ]);
        // `json.dumps({"a": ["x", "\u00e9\U0001f600\"\n"], "b": [], "c": {"d": True}}, indent=2)`
        assert_eq!(
            value.dumps_indent2(),
            "{\n  \"a\": [\n    \"x\",\n    \"\\u00e9\\ud83d\\ude00\\\"\\n\"\n  ],\n  \"b\": [],\n  \"c\": {\n    \"d\": true\n  }\n}"
        );
    }
}
