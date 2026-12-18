//! Bounded filesystem walking, manifest parsing, and date helpers for Evalkit auto-detection.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const MAX_WALK_FILES: usize = 1_024;
pub(super) const MAX_WALK_ENTRIES: usize = 2_048;
const MAX_WALK_DEPTH: usize = 12;

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "vendor",
];

pub(super) struct WalkResult {
    pub(super) files: Vec<(String, PathBuf)>,
    #[cfg(test)]
    pub(super) entries_seen: usize,
    pub(super) truncated: bool,
}

struct WalkState {
    files: Vec<(String, PathBuf)>,
    entries_seen: usize,
    max_files: usize,
    max_entries: usize,
    truncated: bool,
}

pub(super) fn collect_files_bounded(
    root: &Path,
    max_files: usize,
    max_entries: usize,
) -> WalkResult {
    let mut state = WalkState {
        files: Vec::new(),
        entries_seen: 0,
        max_files,
        max_entries,
        truncated: false,
    };
    walk_dir_bounded(root, root, 0, &mut state);
    WalkResult {
        files: state.files,
        #[cfg(test)]
        entries_seen: state.entries_seen,
        truncated: state.truncated,
    }
}

fn walk_dir_bounded(root: &Path, dir: &Path, depth: usize, state: &mut WalkState) {
    if state.files.len() >= state.max_files || state.entries_seen >= state.max_entries {
        state.truncated = true;
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        state.truncated = true;
        return;
    };
    let mut entries = Vec::new();
    for item in rd {
        let Ok(entry) = item else {
            state.truncated = true;
            continue;
        };
        if state.entries_seen >= state.max_entries {
            state.truncated = true;
            break;
        }
        state.entries_seen += 1;
        entries.push(entry);
    }
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            state.truncated = true;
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
        if ft.is_dir() && !SKIP_DIRS.contains(&name_str) {
            if depth >= MAX_WALK_DEPTH {
                state.truncated = true;
            } else {
                walk_dir_bounded(root, &path, depth + 1, state);
            }
        } else if ft.is_file() {
            if state.files.len() >= state.max_files {
                state.truncated = true;
                break;
            }
            if let Ok(rel) = path.strip_prefix(root) {
                state
                    .files
                    .push((rel.to_string_lossy().replace('\\', "/"), path));
            }
        }
    }
}

pub(super) fn detect_project_name(root: &Path) -> String {
    let from_cargo = read_bounded(&root.join("Cargo.toml"), 65_536)
        .and_then(|t| toml_section_key(&t, "package", "name"));
    let from_py = read_bounded(&root.join("pyproject.toml"), 65_536)
        .and_then(|t| toml_section_key(&t, "project", "name"));
    let from_pkg = read_bounded(&root.join("package.json"), 65_536).and_then(|t| {
        serde_json::from_str::<serde_json::Value>(&t)
            .ok()
            .and_then(|v| v.get("name")?.as_str().map(str::to_owned))
    });
    let from_go = read_bounded(&root.join("go.mod"), 65_536).and_then(|t| {
        t.lines()
            .find_map(|l| l.trim().strip_prefix("module ").map(str::trim))
            .map(|m| m.rsplit('/').next().unwrap_or(m).to_owned())
    });
    let fallback = root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project")
        .to_owned();
    let raw = from_cargo
        .or(from_py)
        .or(from_pkg)
        .or(from_go)
        .unwrap_or(fallback);
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if clean.is_empty() {
        "project".to_owned()
    } else {
        clean
    }
}

fn toml_section_key(text: &str, section: &str, key: &str) -> Option<String> {
    let target = format!("[{section}]");
    let mut in_sec = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_sec = line == target;
            continue;
        }
        if !in_sec || line.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            let val = rhs.trim().trim_matches(['"', '\'']);
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

pub(super) fn parse_sha256_manifest(root: &Path, text: &str, out: &mut BTreeMap<String, String>) {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(hex), Some(rel)) = (parts.next(), parts.next()) else {
            continue;
        };
        let norm_rel = rel.trim_start_matches('*').trim_start_matches("./");
        if hex.len() == 64
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && !norm_rel.starts_with('/')
            && !norm_rel.split('/').any(|s| s == "..")
            && root.join(norm_rel).is_file()
        {
            out.insert(norm_rel.to_owned(), hex.to_ascii_lowercase());
        }
    }
}

pub(super) fn classify_bench_json(
    rel: &str,
    text: &str,
    reports: &mut Vec<String>,
    pin_manifest: &mut Option<String>,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    if let Some(obj) = val.as_object() {
        if let Some(files) = obj.get("files").and_then(serde_json::Value::as_object)
            && !files.is_empty()
            && files.values().all(|v| {
                v.as_str()
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            })
        {
            if pin_manifest.is_none() {
                *pin_manifest = Some(rel.to_owned());
            }
            return;
        }
        if obj.contains_key("records")
            || obj.contains_key("ranking")
            || obj.contains_key("rankings")
        {
            reports.push(rel.to_owned());
        }
    } else if val.is_array() {
        reports.push(rel.to_owned());
    }
}

pub(super) fn is_bench_dir_rel(rel: &str) -> bool {
    ["benchmarks/", "benches/", "tools/bench/"]
        .iter()
        .any(|p| rel.starts_with(p) || rel.contains(&format!("/{p}")))
}

pub(super) fn is_python_test_rel(rel: &str) -> bool {
    if !rel.ends_with(".py") {
        return false;
    }
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name.starts_with("test_")
        || name.ends_with("_test.py")
        || rel.starts_with("tests/")
        || rel.contains("/tests/")
}

pub(super) fn is_test_rel(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    [
        "tests/",
        "test/",
        "__tests__/",
        "benches/",
        "benchmarks/",
        "examples/",
    ]
    .iter()
    .any(|p| rel.starts_with(p) || rel.contains(&format!("/{p}")))
        || name.starts_with("test_")
        || name.ends_with("_test.py")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.go")
}

pub(super) fn is_scannable_text(rel: &str) -> bool {
    [
        ".rs", ".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".c", ".cc", ".cpp", ".h", ".sql",
        ".toml", ".json", ".yml", ".yaml", ".md",
    ]
    .iter()
    .any(|ext| rel.ends_with(ext))
}

pub(super) fn is_prod_loc_ext(rel: &str) -> bool {
    [".rs", ".py", ".go", ".ts", ".tsx", ".js", ".jsx"]
        .iter()
        .any(|ext| rel.ends_with(ext))
}

pub(super) fn count_rough_nbnc(text: &str, rel: &str) -> usize {
    let hash_comment = rel.ends_with(".py");
    let mut n = 0usize;
    for raw in text.lines() {
        let s = raw.trim();
        if rel.ends_with(".rs") && s.starts_with("#[cfg(test)]") {
            break;
        }
        if s.is_empty() || s.starts_with("//") || (hash_comment && s.starts_with('#')) {
            continue;
        }
        n += 1;
    }
    n
}

pub(super) fn read_bounded(path: &Path, limit: u64) -> Option<String> {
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

pub(super) fn iso_date_plus_days(offset_days: i64) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let z = secs.div_euclid(86_400) + offset_days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "unit tests assert bounded directory enumeration"
)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn collect_files_bounded_caps_enumeration_and_marks_truncated() {
        let tmp = TempDir::new().expect("tempdir");
        for i in 0..80 {
            fs::write(tmp.path().join(format!("file_{i:03}.txt")), "x").expect("write");
        }
        let capped = collect_files_bounded(tmp.path(), 16, 32);
        assert!(capped.truncated, "exceeding entry cap must set truncated");
        assert!(
            capped.entries_seen <= 32,
            "enumeration must stop at max_entries=32, saw {}",
            capped.entries_seen
        );
        assert!(
            capped.files.len() <= 16,
            "collected files must stay <= max_files=16, got {}",
            capped.files.len()
        );

        let full = collect_files_bounded(tmp.path(), 100, 200);
        assert!(!full.truncated, "within caps must not report truncated");
        assert_eq!(full.files.len(), 80);
    }
}
