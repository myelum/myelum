//! Deterministic Thymic Antibody scanner for unified diffs and repository trees.
//!
//! Parses unified diffs (`--stdin`) or walks a canonicalized repository root (`--root`)
//! strictly without following symlinks and delegates line screening to [`crate::guard_rules`].

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::guard_lexer::{
    is_test_path, screen_adapter_unit, screen_cargo_toml_unit, screen_generic_unit,
    screen_workflow_unit,
};
use crate::guard_rules::screen_rust_unit;

/// Maximum files walked during `--root` repository screening.
const MAX_REPO_SCAN_FILES: usize = 2_048;
/// Maximum file size scanned per file during `--root` screening (512 KiB).
const MAX_SCAN_FILE_BYTES: u64 = 512 * 1024;
/// Maximum recursion depth when walking a repository tree.
const MAX_WALK_DEPTH: usize = 24;

/// One deterministic antibody violation hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AntibodyHit {
    pub rule: &'static str,
    pub path: String,
    pub line: usize,
    pub detail: &'static str,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanLine {
    pub(crate) line_no: usize,
    pub(crate) raw: String,
    pub(crate) is_added: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanUnit {
    pub(crate) path: String,
    pub(crate) lines: Vec<ScanLine>,
    pub(crate) removed_lines: Vec<String>,
    pub(crate) is_diff: bool,
}

/// Screens a unified diff string (`--stdin`) and returns deterministic sorted hits.
#[must_use]
pub fn scan_unified_diff(diff: &str) -> Vec<AntibodyHit> {
    let units = parse_unified_diff(diff);
    let mut hits = Vec::new();
    for unit in &units {
        screen_unit(unit, &mut hits);
    }
    sort_and_dedup_hits(&mut hits);
    hits
}

/// Walks a repository root (`--root`) strictly inside canonical root without following symlinks.
pub fn scan_repo_root(root: &Path) -> Result<Vec<AntibodyHit>, String> {
    let canon_root = root
        .canonicalize()
        .map_err(|err| format!("failed to canonicalize root: {err}"))?;
    if !canon_root.is_dir() {
        return Err("guard --root target must be a directory".to_owned());
    }
    let mut files = Vec::new();
    collect_repo_files(&canon_root, &canon_root, 0, &mut files);
    files.sort();

    let mut hits = Vec::new();
    for (rel, full) in files {
        let Some(text) = read_bounded_utf8(&full, MAX_SCAN_FILE_BYTES) else {
            continue;
        };
        let lines = text
            .lines()
            .enumerate()
            .map(|(idx, l)| ScanLine {
                line_no: idx + 1,
                raw: l.to_owned(),
                is_added: true,
            })
            .collect();
        let unit = ScanUnit {
            path: rel,
            lines,
            removed_lines: Vec::new(),
            is_diff: false,
        };
        screen_unit(&unit, &mut hits);
    }
    sort_and_dedup_hits(&mut hits);
    Ok(hits)
}

fn screen_unit(unit: &ScanUnit, hits: &mut Vec<AntibodyHit>) {
    if unit.path.ends_with(".rs") {
        screen_rust_unit(unit, hits);
    } else if unit.path.ends_with("Cargo.toml") {
        screen_cargo_toml_unit(unit, hits);
    } else if unit.path.starts_with("adapters/") {
        screen_adapter_unit(unit, hits);
    } else if unit.path.starts_with(".github/workflows/")
        && (unit.path.ends_with(".yml") || unit.path.ends_with(".yaml"))
    {
        screen_workflow_unit(unit, hits);
    }
    screen_generic_unit(unit, hits);
}

fn collect_repo_files(
    canon_root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_REPO_SCAN_FILES {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);

    for entry in entries {
        if out.len() >= MAX_REPO_SCAN_FILES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(rel_path) = path.strip_prefix(canon_root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if ft.is_dir() {
            if !is_skipped_dir(name_str, &rel) {
                collect_repo_files(canon_root, &path, depth + 1, out);
            }
            continue;
        }
        if ft.is_file() && is_scannable_repo_file(&rel) {
            out.push((rel, path));
        }
    }
}

fn is_skipped_dir(name: &str, rel: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | "dist"
            | "build"
            | ".venv"
            | "venv"
            | "tests"
            | "benches"
            | "examples"
            | "fixtures"
            | "testdata"
            | "docs"
            | "experiments"
    ) || rel == "tools/rsi_oracle"
        || rel.starts_with("tools/rsi_oracle/")
        || rel == "data"
        || rel.starts_with("data/")
}

fn is_scannable_repo_file(rel: &str) -> bool {
    if is_test_path(rel) || rel.starts_with("src/bin/") || rel.contains("/src/bin/") {
        return false;
    }
    rel.ends_with(".rs")
        || rel.ends_with("Cargo.toml")
        || rel.starts_with("adapters/")
        || (rel.starts_with(".github/workflows/")
            && (rel.ends_with(".yml") || rel.ends_with(".yaml")))
}

fn read_bounded_utf8(path: &Path, limit: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > limit {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > limit {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn parse_unified_diff(diff: &str) -> Vec<ScanUnit> {
    let mut units: Vec<ScanUnit> = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut cur_lines: Vec<ScanLine> = Vec::new();
    let mut cur_removed: Vec<String> = Vec::new();
    let mut cur_line_no = 1usize;

    for raw in diff.lines() {
        if let Some(rest) = raw.strip_prefix("+++ ") {
            flush_unit(&mut cur_path, &mut cur_lines, &mut cur_removed, &mut units);
            let trimmed = rest.split('\t').next().unwrap_or(rest).trim();
            if trimmed == "/dev/null" {
                continue;
            }
            cur_path = Some(trimmed.strip_prefix("b/").unwrap_or(trimmed).to_owned());
            cur_line_no = 1;
            continue;
        }
        if raw.starts_with("--- ") || raw.starts_with("diff --git ") || raw.starts_with("index ") {
            continue;
        }
        if let Some(new_start) = parse_hunk_new_start(raw) {
            cur_line_no = new_start;
            continue;
        }
        if cur_path.is_none() {
            continue;
        }
        if let Some(added) = raw.strip_prefix('+') {
            cur_lines.push(ScanLine {
                line_no: cur_line_no,
                raw: added.to_owned(),
                is_added: true,
            });
            cur_line_no += 1;
        } else if let Some(ctx) = raw.strip_prefix(' ') {
            cur_lines.push(ScanLine {
                line_no: cur_line_no,
                raw: ctx.to_owned(),
                is_added: false,
            });
            cur_line_no += 1;
        } else if let Some(rem) = raw.strip_prefix('-') {
            cur_removed.push(rem.to_owned());
        }
    }
    flush_unit(&mut cur_path, &mut cur_lines, &mut cur_removed, &mut units);
    units
}

fn flush_unit(
    path: &mut Option<String>,
    lines: &mut Vec<ScanLine>,
    removed: &mut Vec<String>,
    out: &mut Vec<ScanUnit>,
) {
    if let Some(p) = path.take()
        && (!lines.is_empty() || !removed.is_empty())
    {
        out.push(ScanUnit {
            path: p,
            lines: std::mem::take(lines),
            removed_lines: std::mem::take(removed),
            is_diff: true,
        });
    } else {
        lines.clear();
        removed.clear();
    }
}

fn parse_hunk_new_start(line: &str) -> Option<usize> {
    let rest = line.strip_prefix("@@ ")?;
    let plus_pos = rest.find('+')?;
    let digits: String = rest[plus_pos + 1..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn sort_and_dedup_hits(hits: &mut Vec<AntibodyHit>) {
    hits.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(b.rule))
    });
    hits.dedup_by(|a, b| a.path == b.path && a.line == b.line && a.rule == b.rule);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_store_unwrap_and_ignores_cfg_test_block() {
        let bad = "+++ b/crates/myelum-memory/src/store/ledger.rs\n@@ -10,2 +10,3 @@\n+let x = foo().unwrap();\n";
        assert_eq!(scan_unified_diff(bad).len(), 1);
        assert_eq!(scan_unified_diff(bad)[0].rule, "store_unwrap");

        let clean = "+++ b/crates/myelum-memory/src/store/ledger.rs\n@@ -200,3 +200,6 @@\n #[cfg(test)]\n mod tests {\n+    let x = foo().unwrap();\n }\n";
        assert!(scan_unified_diff(clean).is_empty());
    }

    #[test]
    fn detects_unsafe_and_ignores_comments() {
        let bad = "+++ b/crates/myelum-lens/src/pack/clip.rs\n@@ -1,2 +1,4 @@\n+unsafe {\n+    foo();\n+}\n";
        assert_eq!(scan_unified_diff(bad)[0].rule, "forbid_unsafe");

        let clean = "+++ b/crates/myelum-lens/src/pack/clip.rs\n@@ -1,2 +1,3 @@\n+// never add unsafe { ... } or unwrap()\n";
        assert!(scan_unified_diff(clean).is_empty());
    }
}
