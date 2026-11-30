//! `authentik.admin.files.validation.validate_file_name`, the validator of
//! every `FileField` (brand logos, favicons, flow backgrounds).
//!
//! A name the passthrough backend (`fa://`, `http:`, `https://`) or the
//! static backend (`/static`) serves is valid as it is; any other name must
//! be a safe relative upload path. `PurePosixPath` is reproduced for the
//! names that reach it, which the character check limits to ASCII.

const THEME_VARIABLE: &str = "%(theme)s";
const MAX_FILE_NAME_LENGTH: usize = 1024;
const MAX_PATH_COMPONENT_LENGTH: usize = 255;

/// `validate_file_name(name)`: its message, or `None`.
pub(crate) fn validate(name: &str) -> Option<String> {
    if name.starts_with("fa://")
        || name.starts_with("http:")
        || name.starts_with("https://")
        || name.starts_with("/static")
    {
        return None;
    }
    if name.is_empty() {
        return Some("File name cannot be empty".to_owned());
    }
    // `re.match(r"^[a-zA-Z0-9._/-]+$")`: `$` also matches before a final
    // newline.
    let checked = name.replace(THEME_VARIABLE, "theme");
    let body = checked.strip_suffix('\n').unwrap_or(&checked);
    if body.is_empty()
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Some(
            "File name can only contain letters (a-z, A-Z), numbers (0-9), dots (.), hyphens \
             (-), underscores (_), forward slashes (/), and the placeholder %(theme)s for \
             theme-specific files"
                .to_owned(),
        );
    }
    if name.contains("//") {
        return Some("File name cannot contain duplicate /".to_owned());
    }
    if name.starts_with('/') {
        return Some("Absolute paths are not allowed".to_owned());
    }
    // `PurePosixPath(name).parts` of a relative path: empty and `.`
    // components dropped.
    let parts: Vec<&str> = name
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") {
        return Some("Parent directory references ('..') are not allowed".to_owned());
    }
    let normalized = if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    };
    if normalized.starts_with('.') {
        return Some("Paths cannot start with '.'".to_owned());
    }
    if normalized.chars().count() > MAX_FILE_NAME_LENGTH {
        return Some(format!(
            "File name too long (max {MAX_FILE_NAME_LENGTH} characters)"
        ));
    }
    if parts
        .iter()
        .any(|p| p.chars().count() > MAX_PATH_COMPONENT_LENGTH)
    {
        return Some(format!(
            "Path component too long (max {MAX_PATH_COMPONENT_LENGTH} characters)"
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::validate;

    #[test]
    fn matches_authentik_vectors() {
        let raw = include_str!("../tests/filename_vectors.json");
        let doc: serde_json::Value = serde_json::from_str(raw).expect("vectors");
        let cases = doc["cases"].as_array().expect("cases");
        assert!(cases.len() > 50);
        for case in cases {
            let name = case["name"].as_str().expect("name");
            let want = case["message"].as_str().map(str::to_owned);
            assert_eq!(validate(name), want, "{name:?}");
        }
    }
}
