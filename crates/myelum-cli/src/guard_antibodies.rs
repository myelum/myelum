//! Deterministic Thymic Antibody scanner for unified diffs and repository trees.
//!
//! Parses unified diffs (`--stdin`) or walks a canonicalized repository root (`--root`)
//! strictly without following symlinks and delegates line screening to [`crate::guard_rules`].

mod walk;

use std::borrow::Cow;
use std::path::Path;

use serde::Serialize;

use crate::guard_diff_parse::{
    TRIG_GENERIC, TRIG_RUST, file_has_antibody_anchor, line_antibody_mask,
};
use crate::guard_lexer::{
    RustLexState, hunk_test_flags_from, is_generic_skip_path, is_test_path, screen_generic_line,
    screen_generic_unit, strip_rust_lines_from,
};
use crate::guard_rules::{screen_diff_removals, screen_rust_flagged_lines};

pub(crate) use crate::guard_diff_parse::parse_unified_diff;
pub(crate) use walk::read_bounded_utf8;
use walk::{collect_repo_files, screen_adapter_unit, screen_cargo_toml_unit, screen_workflow_unit};

/// Maximum file size scanned per file during `--root` screening (512 KiB).
const MAX_SCAN_FILE_BYTES: u64 = 512 * 1024;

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
        if rel.ends_with(".rs") && !file_has_antibody_anchor(&text) {
            continue;
        }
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
