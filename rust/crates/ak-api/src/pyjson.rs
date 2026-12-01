//! Python's `json.dumps(value, indent=2)` (`ensure_ascii=True`), which
//! Django's `JsonResponse(..., json_dumps_params={"indent": 2})` writes.

use std::fmt::Write as _;

/// A JSON value with Python's key order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PyJson {
    Null,
    Bool(bool),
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

fn write_compact(value: &PyJson, out: &mut String) {
    match value {
        PyJson::Null => out.push_str("null"),
        PyJson::Bool(true) => out.push_str("true"),
        PyJson::Bool(false) => out.push_str("false"),
        PyJson::Str(s) => string(s, out),
        PyJson::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_compact(item, out);
            }
            out.push(']');
        }
        PyJson::Object(items) => {
            out.push('{');
            for (i, (key, item)) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                string(key, out);
                out.push_str(": ");
                write_compact(item, out);
            }
            out.push('}');
        }
    }
}

impl PyJson {
    /// `json.dumps(self)`: separators `", "` and `": "`.
    pub(crate) fn dumps(&self) -> String {
        let mut out = String::new();
        write_compact(self, &mut out);
        out
    }

    /// `json.dumps(self, indent=2)`.
    pub(crate) fn dumps_indent2(&self) -> String {
        let mut out = String::new();
        write(self, 0, &mut out);
        out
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
