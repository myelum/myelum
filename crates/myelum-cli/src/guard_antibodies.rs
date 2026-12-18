//! Deterministic Thymic Antibody scanner for unified diffs and repository trees.
//!
//! Parses unified diffs (`--stdin`) or walks a canonicalized repository root (`--root`)
//! strictly without following symlinks and delegates line screening to [`crate::guard_rules`].

use std::borrow::Cow;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::guard_diff_parse::{TRIG_GENERIC, TRIG_RUST, line_antibody_mask};
use crate::guard_lexer::{
    RustLexState, hunk_test_flags_from, is_generic_skip_path, is_test_path, screen_generic_line,
    screen_generic_unit, strip_rust_lines_from,
};
use crate::guard_rules::{screen_diff_removals, screen_rust_flagged_lines};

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
pub(crate) struct ScanLine<'a> {
    pub(crate) line_no: usize,
    pub(crate) raw: &'a str,
    pub(crate) is_added: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanUnit<'a> {
    pub(crate) path: Cow<'a, str>,
    pub(crate) lines: Vec<ScanLine<'a>>,
    pub(crate) removed_lines: Vec<&'a str>,
    pub(crate) is_diff: bool,
    pub(crate) initial_rust_state: Option<RustLexState>,
}

#[cfg(test)]
/// Screens a unified diff string (`--stdin`) and returns deterministic sorted hits.
#[must_use]
pub fn scan_unified_diff(diff: &str) -> Vec<AntibodyHit> {
    scan_units(&parse_unified_diff(diff), None)
}

pub(crate) fn scan_units(units: &[ScanUnit<'_>], root: Option<&Path>) -> Vec<AntibodyHit> {
    let mut hits = Vec::new();
    let mut context = crate::guard_postimage::Postimage::new(root);
    let mut current = Vec::new();
    for unit in units {
        screen_unit(unit, &mut current);
        context.check(unit, &mut current);
        hits.append(&mut current);
    }
    sort_and_dedup_hits(&mut hits);
    hits
}

/// Result of scanning a repository root (`--root`), including whether any cap or read error occurred.
#[derive(Debug, Clone)]
pub struct RepoScanReport {
    pub hits: Vec<AntibodyHit>,
    pub incomplete: bool,
}

/// Walks a repository root (`--root`) strictly inside canonical root without following symlinks.
pub fn scan_repo_root(root: &Path) -> Result<Vec<AntibodyHit>, String> {
    Ok(scan_repo_root_report(root)?.hits)
}

/// Walks a repository root (`--root`) and reports both hits and whether any scan cap or read error hit.
pub fn scan_repo_root_report(root: &Path) -> Result<RepoScanReport, String> {
    let canon_root = root
        .canonicalize()
        .map_err(|err| format!("failed to canonicalize root: {err}"))?;
    if !canon_root.is_dir() {
        return Err("guard --root target must be a directory".to_owned());
    }
    let mut files = Vec::new();
    let mut incomplete = false;
    collect_repo_files(&canon_root, &canon_root, 0, &mut files, &mut incomplete);
    files.sort();

    let mut hits = Vec::new();
    // Owned buffer arena reused across `--root` file reads so ScanLine<'_> borrows zero-copy.
    let mut arena: Vec<String> = Vec::with_capacity(1);
    for (rel, full) in files {
        let Some(text) = read_bounded_utf8(&full, MAX_SCAN_FILE_BYTES) else {
            incomplete = true;
            continue;
        };
        arena.clear();
        arena.push(text);
        let borrowed = arena[0].as_str();
        let lines = borrowed
            .lines()
            .enumerate()
            .map(|(idx, l)| ScanLine {
                line_no: idx + 1,
                raw: l,
                is_added: true,
            })
            .collect();
        let unit = ScanUnit {
            path: Cow::Borrowed(&rel),
            lines,
            removed_lines: Vec::new(),
            is_diff: false,
            initial_rust_state: None,
        };
        screen_unit(&unit, &mut hits);
    }
    sort_and_dedup_hits(&mut hits);
    Ok(RepoScanReport { hits, incomplete })
}

fn screen_unit(unit: &ScanUnit<'_>, hits: &mut Vec<AntibodyHit>) {
    if unit.path.ends_with(".rs") {
        if is_test_path(&unit.path) {
            return;
        }
        screen_diff_removals(unit, hits);
        let skip_generic = is_generic_skip_path(&unit.path);
        let mut rust_flagged: Vec<usize> = Vec::new();
        let mut generic_flagged: Vec<usize> = Vec::new();
        for (idx, line) in unit.lines.iter().enumerate() {
            if !line.is_added {
                continue;
            }
            let mask = line_antibody_mask(line.raw);
            if (mask & TRIG_RUST) != 0 {
                rust_flagged.push(idx);
            }
            if !skip_generic && (mask & TRIG_GENERIC) != 0 {
                generic_flagged.push(idx);
            }
        }
        if rust_flagged.is_empty() && generic_flagged.is_empty() {
            return;
        }
        let stripped = strip_rust_lines_from(&unit.lines, unit.initial_rust_state);
        let in_test_flags = hunk_test_flags_from(&unit.lines, &stripped, unit.initial_rust_state);
        if !rust_flagged.is_empty() {
            screen_rust_flagged_lines(unit, &stripped, &in_test_flags, &rust_flagged, hits);
        }
        for idx in generic_flagged {
            if !in_test_flags[idx] {
                screen_generic_line(&unit.path, &unit.lines[idx], hits);
            }
        }
        return;
    }
    if unit.path.ends_with("Cargo.toml") {
        screen_cargo_toml_unit(unit, hits);
    } else if unit.path.starts_with("adapters/") {
        screen_adapter_unit(unit, hits);
    } else if unit.path.starts_with(".github/workflows/")
        && (unit.path.ends_with(".yml") || unit.path.ends_with(".yaml"))
    {
        screen_workflow_unit(unit, hits);
    }
    screen_generic_unit(unit, None, hits);
}

fn collect_repo_files(
    canon_root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
    incomplete: &mut bool,
) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_REPO_SCAN_FILES {
        *incomplete = true;
        return;
    }
    if dir
        .canonicalize()
        .map_or(true, |c| !c.starts_with(canon_root))
    {
        *incomplete = true;
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        *incomplete = true;
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);

    for entry in entries {
        if out.len() >= MAX_REPO_SCAN_FILES {
            *incomplete = true;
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
                collect_repo_files(canon_root, &path, depth + 1, out, incomplete);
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

pub(crate) fn read_bounded_utf8(path: &Path, limit: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > limit {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.file_type().is_file() || !same_file_identity(&meta, &opened) {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > limit {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.len() == b.len()
    }
}

pub(crate) use crate::guard_diff_parse::parse_unified_diff;

fn screen_cargo_toml_unit(unit: &ScanUnit<'_>, hits: &mut Vec<AntibodyHit>) {
    if unit.path.contains("myelum-reflex/") {
        return;
    }
    const NET_CRATES: &[&str] = &["ureq", "reqwest", "hyper", "surf", "isahc", "curl"];
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let lhs = trimmed.split('=').next().unwrap_or("").trim();
        let renamed_net =
            extract_toml_package_alias(trimmed).is_some_and(|pkg| NET_CRATES.contains(&pkg));
        if NET_CRATES.contains(&lhs) || renamed_net {
            hits.push(AntibodyHit {
                rule: "ureq_firewall_breach",
                path: unit.path.as_ref().to_owned(),
                line: line.line_no,
                detail: "outbound HTTP crate added to air-gapped Cargo.toml",
            });
        }
    }
}

fn extract_toml_package_alias(line: &str) -> Option<&str> {
    let pos = line.find("package")?;
    let after = line[pos + 7..].trim_start().strip_prefix('=')?.trim_start();
    let quote = after.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &after[1..];
    let end = rest.find(quote as char)?;
    Some(&rest[..end])
}

fn screen_adapter_unit(unit: &ScanUnit<'_>, hits: &mut Vec<AntibodyHit>) {
    const REMOVED: &str = "engram telemetry|myelum telemetry|engram resume|myelum resume|\
        engram brief|myelum brief|engram lease|myelum lease|engram recall|myelum recall|\
        engram graph|myelum graph|decide route|decide serve|--enable-visual";
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if REMOVED.split('|').any(|p| trimmed.contains(p))
            || (trimmed.contains("boot ") && trimmed.contains("--story"))
        {
            hits.push(AntibodyHit {
                rule: "removed_cli_adapter",
                path: unit.path.as_ref().to_owned(),
                line: line.line_no,
                detail: "adapter invokes removed/legacy CLI subcommand or flag",
            });
        }
    }
}

fn screen_workflow_unit(unit: &ScanUnit<'_>, hits: &mut Vec<AntibodyHit>) {
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(after) = trimmed
            .strip_prefix("uses:")
            .or_else(|| trimmed.strip_prefix("- uses:"))
        else {
            continue;
        };
        let target = after
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['\'', '"']);
        if target.is_empty() || target.starts_with("./") || target.starts_with("docker://") {
            continue;
        }
        let pinned = target.split_once('@').is_some_and(|(_, git_ref)| {
            git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if !pinned {
            hits.push(AntibodyHit {
                rule: "gha_unpinned_action",
                path: unit.path.as_ref().to_owned(),
                line: line.line_no,
                detail: "third-party GitHub Action is not pinned to a 40-hex commit SHA",
            });
        }
    }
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

    #[test]
    fn fake_plus_header_inside_hunk_cannot_bypass_rust_rules() {
        let diff = "\
--- a/crates/myelum-lens/src/pack/clip.rs
+++ b/crates/myelum-lens/src/pack/clip.rs
@@ -1,1 +1,5 @@
 fn ok() {}
+++ b/notes.md
+unsafe {
+    danger();
+}
";
        let hits = scan_unified_diff(diff);
        assert!(
            hits.iter().any(|h| h.rule == "forbid_unsafe"),
            "fake +++ header bypassed Rust rule: {hits:?}"
        );
    }

    #[test]
    fn single_line_cfg_test_and_cfg_any_do_not_hide_prod_unsafe() {
        let single_line = "\
+++ b/crates/myelum-lens/src/pack/a.rs
@@ -1,1 +1,4 @@
+#[cfg(test)] mod tests {}
+pub fn prod() {
+    unsafe { bad(); }
+}
";
        assert!(
            scan_unified_diff(single_line)
                .iter()
                .any(|h| h.rule == "forbid_unsafe"),
            "single-line #[cfg(test)] hid prod unsafe"
        );

        let cfg_any = "\
+++ b/crates/myelum-lens/src/pack/b.rs
@@ -1,1 +1,4 @@
+#[cfg(any(test, feature = \"prod\"))]
+pub fn prod2() {
+    unsafe { bad(); }
+}
";
        assert!(
            scan_unified_diff(cfg_any)
                .iter()
                .any(|h| h.rule == "forbid_unsafe"),
            "#[cfg(any(test, ...))] hid prod unsafe"
        );
    }

    #[test]
    fn char_literal_quote_and_multiline_string_handled_accurately() {
        let char_quote = "\
+++ b/crates/myelum-memory/src/store/x.rs
@@ -1,1 +1,2 @@
+if c == '\"' { return s.parse().unwrap(); }
";
        assert!(
            scan_unified_diff(char_quote)
                .iter()
                .any(|h| h.rule == "store_unwrap"),
            "char literal quote hid store_unwrap"
        );

        let multiline_str = "\
+++ b/crates/myelum-cli/src/help.rs
@@ -1,1 +1,4 @@
+const HELP: &str = \"\\
+Never call .unwrap() here
+or unsafe { foo() }\";
";
        assert!(
            scan_unified_diff(multiline_str).is_empty(),
            "multiline string caused false hit: {:?}",
            scan_unified_diff(multiline_str)
        );
    }

    #[test]
    fn renamed_cargo_package_triggers_firewall_and_curl_sha256sum_allowed() {
        let renamed = "\
+++ b/crates/myelum-cli/Cargo.toml
@@ -10,1 +10,2 @@
+http_client = { package = \"reqwest\", version = \"1\" }
";
        assert!(
            scan_unified_diff(renamed)
                .iter()
                .any(|h| h.rule == "ureq_firewall_breach"),
            "renamed Cargo package bypassed firewall"
        );

        let checksum = "\
+++ b/.github/workflows/ci.yml
@@ -10,1 +10,2 @@
+      - run: curl -fsSL \"$U\" | sha256sum
";
        assert!(
            scan_unified_diff(checksum).is_empty(),
            "curl | sha256sum falsely triggered: {:?}",
            scan_unified_diff(checksum)
        );
    }

    #[test]
    fn workflow_uses_without_at_sign_is_rejected_while_empty_and_local_allow() {
        for bad in [
            "      - uses: actions/checkout\n",
            "      - uses: \"actions/checkout\" # no pin\n",
            "      - uses: a/b # short unpinned\n",
            "      - uses: \"  \"\n",
        ] {
            let diff = format!("+++ b/.github/workflows/ci.yml\n@@ -1,0 +1,1 @@\n+{bad}");
            assert!(
                scan_unified_diff(&diff)
                    .iter()
                    .any(|h| h.rule == "gha_unpinned_action"),
                "unpinned uses line missed: {bad:?}"
            );
        }
        for ok in [
            "      - uses:\n",
            "      - uses:   # empty comment\n",
            "      - uses: \"\"   \n",
            "      - uses: ./local-action\n",
            "      - uses: docker://alpine:3.18\n",
            "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9b6839\n",
        ] {
            let diff = format!("+++ b/.github/workflows/ci.yml\n@@ -1,0 +1,1 @@\n+{ok}");
            assert!(
                scan_unified_diff(&diff).is_empty(),
                "valid/empty uses line falsely rejected: {ok:?} -> {:?}",
                scan_unified_diff(&diff)
            );
        }
    }
}
