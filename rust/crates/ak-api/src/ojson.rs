//! JSON that keeps key order and scalar text, for merging stored `jsonb`
//! values as Python does (`json.loads` keeps the text's key order) and then
//! rendering them with [`crate::json::render_jsonb`].

use crate::Decline;

/// A parsed value: objects keep their key order, scalars their text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OJson {
    Object(Vec<(String, Self)>),
    Array(Vec<Self>),
    /// A string (with its quotes and escapes), number, `true`, `false` or
    /// `null`, as written.
    Scalar(String),
}

fn bad() -> Decline {
    Decline("JSON text")
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.s.get(self.i).is_some_and(u8::is_ascii_whitespace) {
            self.i += 1;
        }
    }

    fn string(&mut self) -> Result<String, Decline> {
        let start = self.i;
        self.i += 1;
        loop {
            match self.s.get(self.i) {
                None => return Err(bad()),
                Some(b'\\') => self.i += 2,
                Some(b'"') => {
                    self.i += 1;
                    break;
                }
                Some(_) => self.i += 1,
            }
        }
        let raw = self.s.get(start..self.i).ok_or_else(bad)?;
        String::from_utf8(raw.to_vec()).map_err(|_| bad())
    }

    fn value(&mut self) -> Result<OJson, Decline> {
        self.ws();
        match self.s.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(OJson::Object(items));
                }
                loop {
                    self.ws();
                    if self.s.get(self.i) != Some(&b'"') {
                        return Err(bad());
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return Err(bad());
                    }
                    self.i += 1;
                    let value = self.value()?;
                    // `json.loads`: a repeated key keeps its first place
                    // and its last value.
                    if let Some(slot) = items.iter_mut().find(|(k, _)| *k == key) {
                        slot.1 = value;
                    } else {
                        items.push((key, value));
                    }
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(OJson::Object(items));
                        }
                        _ => return Err(bad()),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(OJson::Array(items));
                }
                loop {
                    items.push(self.value()?);
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(OJson::Array(items));
                        }
                        _ => return Err(bad()),
                    }
                }
            }
            Some(b'"') => Ok(OJson::Scalar(self.string()?)),
            Some(_) => {
                let start = self.i;
                while self
                    .s
                    .get(self.i)
                    .is_some_and(|b| !matches!(b, b',' | b'}' | b']') && !b.is_ascii_whitespace())
                {
                    self.i += 1;
                }
                let raw = self.s.get(start..self.i).ok_or_else(bad)?;
                if raw.is_empty() {
                    return Err(bad());
                }
                String::from_utf8(raw.to_vec())
                    .map(OJson::Scalar)
                    .map_err(|_| bad())
            }
            None => Err(bad()),
        }
    }
}

impl OJson {
    /// `json.loads(text)`, keeping order and scalar text.
    ///
    /// # Errors
    ///
    /// A [`Decline`] for text that is not JSON.
    pub(crate) fn parse(text: &str) -> Result<Self, Decline> {
        let mut parser = Parser {
            s: text.as_bytes(),
            i: 0,
        };
        let value = parser.value()?;
        parser.ws();
        if parser.i == parser.s.len() {
            Ok(value)
        } else {
            Err(bad())
        }
    }

    /// JSON text (to render with `render_jsonb`).
    pub(crate) fn text(&self) -> String {
        match self {
            Self::Scalar(raw) => raw.clone(),
            Self::Array(items) => format!(
                "[{}]",
                items.iter().map(Self::text).collect::<Vec<_>>().join(",")
            ),
            Self::Object(items) => format!(
                "{{{}}}",
                items
                    .iter()
                    .map(|(k, v)| format!("{k}:{}", v.text()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        }
    }

    /// `value.get(key)` of an object, by the key's text.
    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        let Self::Object(items) = self else {
            return None;
        };
        let quoted = serde_json::to_string(key).ok()?;
        items.iter().find(|(k, _)| *k == quoted).map(|(_, v)| v)
    }

    /// `deepmerge.always_merger.merge(self, other)`: dicts merge key by key
    /// (an existing key keeps its place), lists append, anything else (and
    /// a type conflict) takes `other`.
    pub(crate) fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Object(mut base), Self::Object(next)) => {
                for (key, value) in next {
                    if let Some(at) = base.iter().position(|(k, _)| *k == key) {
                        let (_, old) = base.remove(at);
                        base.insert(at, (key, old.merge(value)));
                    } else {
                        base.push((key, value));
                    }
                }
                Self::Object(base)
            }
            (Self::Array(mut base), Self::Array(next)) => {
                base.extend(next);
                Self::Array(base)
            }
            (_, other) => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OJson;

    fn j(s: &str) -> OJson {
        OJson::parse(s).expect("json")
    }

    #[test]
    fn merges_like_always_merger() {
        let merged = j(r#"{"b": {"x": 1, "l": [1]}, "a": "s"}"#).merge(j(
            r#"{"a": {"n": 2}, "b": {"l": [2, 3], "y": 1e400}, "c": null}"#,
        ));
        assert_eq!(
            merged.text(),
            r#"{"b":{"x":1,"l":[1,2,3],"y":1e400},"a":{"n":2},"c":null}"#
        );
        // A type conflict takes the new value.
        assert_eq!(j("[1]").merge(j(r#"{"k": 1}"#)).text(), r#"{"k":1}"#);
        assert_eq!(j(r#"{"k": 1}"#).merge(j("[1]")).text(), "[1]");
    }

    #[test]
    fn keeps_scalars_and_order() {
        let v = j(r#"{"z": 123456789012345678901234567890, "a": "é\"", "m": [true, false]}"#);
        assert_eq!(
            v.text(),
            r#"{"z":123456789012345678901234567890,"a":"é\"","m":[true,false]}"#
        );
        assert_eq!(v.get("a").map(OJson::text).as_deref(), Some(r#""é\"""#));
        OJson::parse("{").expect_err("unterminated object");
    }
}
