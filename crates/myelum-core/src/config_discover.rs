//! Project `myelum.toml` discovery, Git-root anchoring, and bounded config file reading.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::config::{MAX_CONFIG_BYTES, PROJECT_CONFIG_FILENAME};
use crate::config_toml::{ParsedConfig, parse_config_toml_with_keys};
use crate::egress::{resolve_git_pointer_roots, resolve_git_symlink_roots};
use crate::egress_fs::{GitMarkerKind, classify_git_marker};
use crate::redact::{expand_tilde_with_env, scrub_home_paths};

pub(crate) fn resolve_anchor_dir<F>(
    cwd: &Path,
    anchor_root: Option<&Path>,
    env_lookup: &F,
) -> Result<(PathBuf, Option<PathBuf>), String>
where
    F: Fn(&str) -> Option<String>,
{
    let (raw_abs, raw_opt) = match anchor_root {
        Some(raw) => {
            let expanded = expand_explicit_path(raw, env_lookup);
            let joined = if expanded.is_absolute() {
                expanded
            } else {
                cwd.join(expanded)
            };
            (joined.clone(), Some(joined))
        }
        None => (cwd.to_path_buf(), None),
    };
    let canonical = fs::canonicalize(&raw_abs).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to resolve anchor path {}: {err}",
            raw_abs.display()
        ))
    })?;
    let anchor_dir = if canonical.is_file()
        && let Some(parent) = canonical.parent()
    {
        parent.to_path_buf()
    } else {
        canonical
    };
    Ok((anchor_dir, raw_opt))
}

pub(crate) fn discover_project_configs(anchor: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut enclosing_git: Option<(PathBuf, Vec<PathBuf>)> = None;
    for dir in anchor.ancestors() {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let git_marker = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&git_marker) {
            match classify_git_marker(&git_marker, &meta) {
                GitMarkerKind::Dir => {
                    enclosing_git = Some((dir.to_path_buf(), Vec::new()));
                    break;
                }
                GitMarkerKind::SymlinkDir => {
                    let linked = resolve_git_symlink_roots(dir, &git_marker).unwrap_or_default();
                    enclosing_git = Some((dir.to_path_buf(), linked));
                    break;
                }
                GitMarkerKind::PointerFile => {
                    let linked = resolve_git_pointer_roots(dir, &git_marker).unwrap_or_default();
                    enclosing_git = Some((dir.to_path_buf(), linked));
                    break;
                }
                GitMarkerKind::Error(_) => {}
            }
        }
    }

    let Some((git_root, linked_roots)) = enclosing_git else {
        let local = anchor.join(PROJECT_CONFIG_FILENAME);
        if local.is_file() {
            found.push(local);
        }
        return found;
    };

    for dir in anchor.ancestors() {
        let candidate = dir.join(PROJECT_CONFIG_FILENAME);
        if candidate.is_file() {
            found.push(candidate);
        }
        if dir == git_root {
            break;
        }
    }
    for parent_root in linked_roots {
        let candidate = parent_root.join(PROJECT_CONFIG_FILENAME);
        if candidate.is_file() && !found.iter().any(|p| p == &candidate) {
            found.push(candidate);
        }
    }
    found
}

pub(crate) fn is_same_canonical_file(a: &Path, b: Option<&Path>) -> bool {
    let Some(other) = b else {
        return false;
    };
    match (fs::canonicalize(a), fs::canonicalize(other)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == other,
    }
}

pub(crate) fn expand_explicit_path<F>(path: &Path, env_lookup: &F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    match path.to_str() {
        Some(s) if s == "~" || s.starts_with("~/") || s.starts_with("~\\") => {
            expand_tilde_with_env(s, env_lookup)
        }
        _ => path.to_path_buf(),
    }
}

pub(crate) fn parse_file_with_keys(path: &Path) -> Result<ParsedConfig, String> {
    let bytes = read_bounded_config_bytes(path)?;
    let raw = String::from_utf8(bytes).map_err(|_| {
        scrub_home_paths(&format!(
            "failed to read config {}: invalid UTF-8",
            path.display()
        ))
    })?;
    parse_config_toml_with_keys(&raw)
        .map_err(|err| scrub_home_paths(&format!("failed to parse {}: {err}", path.display())))
}

pub(crate) fn read_bounded_config_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|err| {
        scrub_home_paths(&format!("failed to read config {}: {err}", path.display()))
    })?;
    let mut buf = Vec::new();
    file.take((MAX_CONFIG_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            scrub_home_paths(&format!("failed to read config {}: {err}", path.display()))
        })?;
    if buf.len() > MAX_CONFIG_BYTES {
        return Err(scrub_home_paths(&format!(
            "config {} exceeds max size of {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}
