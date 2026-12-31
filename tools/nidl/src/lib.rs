//! nidl — the schema compiler for server protocols.
//!
//! A schema (`include/proto/*.nidl`) is the source of truth for one protocol:
//! its opcodes, statuses, constants, the words and capabilities each
//! request and reply carries, and the byte layout of every frame
//! record. nidl turns it into a Rust module (the `include/abi/*` crates include
//! it) and a freestanding C header, so a client in any language that
//! can call C, or that gets its own backend, speaks the same bytes.
//! The language is described in `IDL.md`.

pub mod c;
pub mod parse;
pub mod rust;

use std::path::{Path, PathBuf};

pub use parse::{parse, Schema};

/// The directory the schemas live in, relative to the workspace root.
pub const SCHEMA_DIR: &str = "include/proto";

/// Every file the schemas in `root/proto` generate, with its contents.
pub fn render_tree(root: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let mut sources: Vec<PathBuf> = std::fs::read_dir(root.join(SCHEMA_DIR))
        .map_err(|e| format!("{SCHEMA_DIR}: {e}"))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "nidl"))
        .collect();
    sources.sort();
    let mut out = Vec::new();
    let mut runtime_dirs = Vec::new();
    for path in sources {
        let rel = path.strip_prefix(root).unwrap_or(&path).display().to_string();
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{rel}: {e}"))?;
        let schema = parse(&text).map_err(|e| format!("{rel}: {e}"))?;
        if let Some(target) = &schema.rust_out {
            out.push((root.join(target), rust::generate(&schema, &rel)));
        }
        if let Some(target) = &schema.c_out {
            let target = root.join(target);
            if let Some(dir) = target.parent() {
                if !runtime_dirs.contains(&dir.to_path_buf()) {
                    runtime_dirs.push(dir.to_path_buf());
                }
            }
            out.push((target, c::generate(&schema, &rel)));
        }
    }
    for dir in runtime_dirs {
        out.push((dir.join("nidl.h"), c::RUNTIME.to_string()));
    }
    Ok(out)
}

/// The generated files whose checked-in copy differs from the schema.
pub fn stale(root: &Path) -> Result<Vec<PathBuf>, String> {
    Ok(render_tree(root)?
        .into_iter()
        .filter(|(path, text)| std::fs::read_to_string(path).ok().as_deref() != Some(text.as_str()))
        .map(|(path, _)| path)
        .collect())
}

/// Writes every generated file; returns the ones that changed.
pub fn write_tree(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut changed = Vec::new();
    for (path, text) in render_tree(root)? {
        if std::fs::read_to_string(&path).ok().as_deref() == Some(text.as_str()) {
            continue;
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        changed.push(path);
    }
    Ok(changed)
}

/// The workspace root this crate was built in.
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("workspace root")
}

#[cfg(test)]
mod tests;
