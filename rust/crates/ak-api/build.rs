//! Collects the `ENDPOINTS` list of every module under `src/views/`.

use std::{fs, path::Path};

const MARKER: &str = "pub(crate) const ENDPOINTS: &[";

fn visit(dir: &Path, module: &str, found: &mut Vec<String>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .expect("src/views")
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("a UTF-8 name");
        if path.is_dir() {
            visit(&path, &format!("{module}::{name}"), found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            println!("cargo::rerun-if-changed={}", path.display());
            let text = fs::read_to_string(&path).expect("a source file");
            if text.lines().any(|line| line.starts_with(MARKER)) {
                let module = if name == "mod" {
                    module.to_owned()
                } else {
                    format!("{module}::{name}")
                };
                found.push(format!("{module}::ENDPOINTS"));
            }
        }
    }
}

fn main() {
    let root = Path::new("src/views");
    println!("cargo::rerun-if-changed={}", root.display());
    let mut found = Vec::new();
    visit(root, "crate::views", &mut found);
    let out = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("endpoints.rs");
    fs::write(out, format!("&[{}]", found.join(", "))).expect("endpoints.rs");
}
