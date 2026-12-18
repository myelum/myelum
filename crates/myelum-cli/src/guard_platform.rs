//! Cross-platform `UNTESTED_PLATFORM` advisory analyzer and repo-agnostic cross-check discovery.
//!
//! Strictly read-only, root-confined via `canonicalize` + `read_bounded_utf8`, zero unsafe, zero egress.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use myelum_core::{
    HostTarget, PlatformSpan, find_submodule_cfg_in_parent, infer_path_platform,
    is_platform_active, scan_rust_platform_spans,
};
use serde::Serialize;

use crate::guard_antibodies::{ScanUnit, read_bounded_utf8};

const MAX_CONTEXT_FILE_BYTES: u64 = 512 * 1024;
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Non-blocking cross-platform advisory emitted by `guard antibodies` and `guard risk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformAdvisory {
    pub code: &'static str,
    pub path: String,
    pub line: usize,
    pub host_os: &'static str,
    pub target_platform: String,
    pub gate: String,
    #[serde(rename = "crate", skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    pub verify_cmd: String,
}

/// Returns `true` if `text` contains any Rust content signal inspected by `scan_rust_platform_spans`.
#[must_use]
pub(crate) fn has_rust_platform_signal(text: &str) -> bool {
    let has_cfg = text.contains("cfg") && (text.contains("cfg(") || text.contains("cfg!("));
    if has_cfg {
        return true;
    }
    if !text.contains("::") {
        return false;
    }
    text.contains("windows::")
        || text.contains("windows_sys::")
        || text.contains("winapi::")
        || text.contains("std::os::")
        || text.contains("objc2::")
        || text.contains("core_foundation::")
        || text.contains("cocoa::")
}

/// Provably sound fast pre-check for `advisory_band` (`root == None`): returns `false` ONLY when
/// NO `+++ ` header carries an inactive path platform AND `diff` contains ZERO Rust platform content
/// signals inspected by `scan_rust_platform_spans`.
#[must_use]
pub(crate) fn diff_may_have_platform_advisory(diff: &str, host: HostTarget) -> bool {
    if has_rust_platform_signal(diff) {
        return true;
    }
    for (pos, _) in diff.match_indices("+++ ") {
        if pos > 0 && diff.as_bytes()[pos - 1] != b'\n' {
            continue;
        }
        let rest = &diff[pos + 4..];
        let line = rest
            .split('\n')
            .next()
            .unwrap_or(rest)
            .trim_end_matches('\r');
        let trimmed = line.split('\t').next().unwrap_or(line).trim();
        if trimmed == "/dev/null" {
            continue;
        }
        let path = trimmed.strip_prefix("b/").unwrap_or(trimmed);
        if infer_path_platform(path).is_some_and(|p| !is_platform_active(p, host)) {
            return true;
        }
    }
    false
}

/// Scans unified diff units for edits landing inside host-inactive platform gates (`UNTESTED_PLATFORM`).
#[must_use]
pub(crate) fn scan_diff_platform_advisories(
    units: &[ScanUnit<'_>],
    root: Option<&Path>,
    host: HostTarget,
) -> Vec<PlatformAdvisory> {
    let canon_root = root.and_then(|r| r.canonicalize().ok().filter(|p| p.is_dir()));
    let mut dedup: BTreeMap<(String, String), PlatformAdvisory> = BTreeMap::new();
    for unit in units {
        if unit.lines.iter().all(|l| !l.is_added) {
            continue;
        }
        for adv in analyze_unit_platform(unit, canon_root.as_deref(), host) {
            insert_preferred_advisory(&mut dedup, adv);
        }
    }
    dedup.into_values().collect()
}

fn insert_preferred_advisory(
    dedup: &mut BTreeMap<(String, String), PlatformAdvisory>,
    adv: PlatformAdvisory,
) {
    let key = (adv.path.clone(), adv.target_platform.clone());
    match dedup.get_mut(&key) {
        Some(cur) if prefer_gate(&adv.gate, &cur.gate) => *cur = adv,
        Some(_) => {}
        None => {
            dedup.insert(key, adv);
        }
    }
}

fn analyze_unit_platform(
    unit: &ScanUnit<'_>,
    canon_root: Option<&Path>,
    host: HostTarget,
) -> Vec<PlatformAdvisory> {
    let first_added = unit
        .lines
        .iter()
        .find(|l| l.is_added)
        .map_or(1, |l| l.line_no);

    let mut inactive: Vec<(usize, String, String)> = Vec::new();
    if let Some(root) = canon_root
        && let Some(live) = read_confined_rel(root, &unit.path, MAX_CONTEXT_FILE_BYTES)
    {
        let added_lines: Vec<usize> = unit
            .lines
            .iter()
            .filter(|l| l.is_added)
            .map(|l| l.line_no)
            .collect();
        collect_matching_spans(
            &scan_rust_platform_spans(&unit.path, &live, host),
            &added_lines,
            &mut inactive,
        );
        if unit.path.ends_with(".rs")
            && let Some(parent_span) = check_parent_mod_cfg(root, &unit.path, host)
        {
            inactive.push((first_added, parent_span.target_platform, parent_span.gate));
        }
    }

    // Also inspect hunk lines directly (covers --stdin without --root or newly added #[cfg] lines).
    let needs_rust_hunk_scan =
        unit.path.ends_with(".rs") && unit.lines.iter().any(|l| has_rust_platform_signal(l.raw));
    if needs_rust_hunk_scan {
        let total_bytes: usize = unit.lines.iter().map(|l| l.raw.len() + 1).sum();
        let mut hunk_text = String::with_capacity(total_bytes);
        for (idx, line) in unit.lines.iter().enumerate() {
            if idx > 0 {
                hunk_text.push('\n');
            }
            hunk_text.push_str(line.raw);
        }
        for span in scan_rust_platform_spans(&unit.path, &hunk_text, host) {
            if span.active_on_host {
                continue;
            }
            let line_no = unit
                .lines
                .get(span.start_line.saturating_sub(1))
                .map_or(first_added, |l| l.line_no);
            inactive.push((line_no, span.target_platform, span.gate));
        }
    } else if let Some(plat) = infer_path_platform(&unit.path)
        && !is_platform_active(plat, host)
    {
        let line_no = unit.lines.first().map_or(first_added, |l| l.line_no);
        inactive.push((line_no, plat.to_owned(), format!("path({plat})")));
    }

    if inactive.is_empty() {
        return Vec::new();
    }
    let crate_name = canon_root.and_then(|r| discover_crate_name(r, &unit.path));
    inactive
        .into_iter()
        .map(|(line, target_platform, gate)| {
            let verify_cmd =
                discover_cross_verify_cmd(canon_root, crate_name.as_deref(), &target_platform);
            PlatformAdvisory {
                code: "UNTESTED_PLATFORM",
                path: unit.path.as_ref().to_owned(),
                line,
                host_os: host.os,
                target_platform,
                gate,
                crate_name: crate_name.clone(),
                verify_cmd,
            }
        })
        .collect()
}

fn collect_matching_spans(
    spans: &[PlatformSpan],
    added_lines: &[usize],
    out: &mut Vec<(usize, String, String)>,
) {
    for span in spans {
        if span.active_on_host {
            continue;
        }
        if let Some(&hit_line) = added_lines
            .iter()
            .find(|&&ln| ln >= span.start_line && ln <= span.end_line)
        {
            out.push((hit_line, span.target_platform.clone(), span.gate.clone()));
        }
    }
}

fn prefer_gate(candidate: &str, existing: &str) -> bool {
    let score = |g: &str| -> u8 {
        if g.starts_with("#![cfg(") || g.starts_with("#[cfg(") {
            3
        } else if g.starts_with("cfg!(") {
            2
        } else if g.starts_with("path(") {
            0
        } else {
            1
        }
    };
    score(candidate) > score(existing)
}

fn check_parent_mod_cfg(canon_root: &Path, rel: &str, host: HostTarget) -> Option<PlatformSpan> {
    let path = Path::new(rel);
    let file_name = path.file_name()?.to_str()?;
    let (mod_name, search_dir) = if file_name == "mod.rs" {
        let dir = path.parent()?;
        let name = dir.file_name()?.to_str()?.to_owned();
        (name, dir.parent()?)
    } else {
        let stem = file_name.strip_suffix(".rs")?.to_owned();
        (stem, path.parent()?)
    };
    if matches!(mod_name.as_str(), "lib" | "main" | "mod") {
        return None;
    }
    let mut candidates = vec![search_dir.join("mod.rs"), search_dir.join("lib.rs")];
    if let Some(dir_name) = search_dir.file_name().and_then(|s| s.to_str())
        && let Some(grand) = search_dir.parent()
    {
        candidates.push(grand.join(format!("{dir_name}.rs")));
    }
    for cand in candidates {
        let cand_rel = cand.to_string_lossy().replace('\\', "/");
        if let Some(text) = read_confined_rel(canon_root, &cand_rel, MAX_CONTEXT_FILE_BYTES)
            && let Some(span) = find_submodule_cfg_in_parent(&text, &mod_name, host)
        {
            return Some(span);
        }
    }
    None
}

/// Discovers the nearest enclosing Cargo `[package] name` by walking upward inside `canon_root`.
#[must_use]
pub(crate) fn discover_crate_name(canon_root: &Path, rel: &str) -> Option<String> {
    let mut cur = Path::new(rel).parent();
    while let Some(dir) = cur {
        let toml_rel = if dir.as_os_str().is_empty() {
            "Cargo.toml".to_owned()
        } else {
            format!("{}/Cargo.toml", dir.to_string_lossy().replace('\\', "/"))
        };
        if let Some(text) = read_confined_rel(canon_root, &toml_rel, MAX_CONFIG_BYTES)
            && let Some(name) = parse_cargo_package_name(&text)
        {
            return Some(name);
        }
        cur = dir.parent();
    }
    None
}

/// Resolves a repo-agnostic cross-compilation or platform verification command.
#[must_use]
pub(crate) fn discover_cross_verify_cmd(
    canon_root: Option<&Path>,
    crate_name: Option<&str>,
    target_platform: &str,
) -> String {
    let primary = target_platform.split('|').next().unwrap_or(target_platform);
    if let Some(root) = canon_root {
        let probes: &[(&str, &str)] = match primary {
            "windows" => &[
                ("wincheck.sh", "./wincheck.sh"),
                ("scripts/wincheck.sh", "scripts/wincheck.sh"),
                ("tools/wincheck.sh", "tools/wincheck.sh"),
            ],
            "macos" => &[
                ("maccheck.sh", "./maccheck.sh"),
                ("scripts/maccheck.sh", "scripts/maccheck.sh"),
                ("tools/maccheck.sh", "tools/maccheck.sh"),
            ],
            _ => &[],
        };
        for &(rel, cmd) in probes {
            if confined_file_exists(root, rel) {
                return cmd.to_owned();
            }
        }
        if let Some(triple) = discover_configured_target_triple(root, primary) {
            return format_cargo_check_target(crate_name, &triple);
        }
    }
    let fallback_triple = match primary {
        "windows" => "x86_64-pc-windows-msvc",
        "macos" => "aarch64-apple-darwin",
        "linux" | "unix" => "x86_64-unknown-linux-gnu",
        _ => "x86_64-pc-windows-msvc",
    };
    format_cargo_check_target(crate_name, fallback_triple)
}

fn format_cargo_check_target(crate_name: Option<&str>, triple: &str) -> String {
    match crate_name.filter(|n| is_safe_pkg_name(n)) {
        Some(pkg) => format!("cargo check -p {pkg} --target {triple}"),
        None => format!("cargo check --target {triple}"),
    }
}

fn discover_configured_target_triple(canon_root: &Path, platform: &str) -> Option<String> {
    for rel in [".cargo/config.toml", ".cargo/config"] {
        let Some(text) = read_confined_rel(canon_root, rel, MAX_CONFIG_BYTES) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            let Some(rest) = trimmed
                .strip_prefix("[target.")
                .and_then(|s| s.strip_suffix(']'))
            else {
                continue;
            };
            let triple = rest.trim().trim_matches('"').trim_matches('\'');
            let matches_plat = match platform {
                "windows" => triple.contains("windows"),
                "macos" => triple.contains("apple-darwin"),
                "linux" => triple.contains("linux"),
                _ => false,
            };
            if matches_plat && is_safe_pkg_name(triple) {
                return Some(triple.to_owned());
            }
        }
    }
    None
}

fn parse_cargo_package_name(toml_text: &str) -> Option<String> {
    let mut in_pkg = false;
    for raw in toml_text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_pkg = line == "[package]";
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name") {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=').map(str::trim)
                && let Some(unq) = val
                    .strip_prefix('"')
                    .and_then(|s| s.split_once('"').map(|(a, _)| a))
                    .or_else(|| {
                        val.strip_prefix('\'')
                            .and_then(|s| s.split_once('\'').map(|(a, _)| a))
                    })
                && is_safe_pkg_name(unq)
            {
                return Some(unq.to_owned());
            }
        }
    }
    None
}

fn is_safe_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn resolve_confined_path(canon_root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.starts_with('/') || rel.contains('\\') {
        return None;
    }
    for comp in rel.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return None;
        }
    }
    let candidate = canon_root.join(rel);
    let canon = candidate.canonicalize().ok()?;
    canon.starts_with(canon_root).then_some(canon)
}

pub(crate) fn read_confined_rel(canon_root: &Path, rel: &str, limit: u64) -> Option<String> {
    let canon = resolve_confined_path(canon_root, rel)?;
    read_bounded_utf8(&canon, limit)
}

pub(crate) fn confined_file_exists(canon_root: &Path, rel: &str) -> bool {
    resolve_confined_path(canon_root, rel).is_some_and(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard_antibodies::parse_unified_diff;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn catches_deep_edit_inside_cfg_windows_mod_and_discovers_verify_cmd() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/demo/src")).expect("mkdir");
        fs::write(
            root.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("cargo");

        let mut body = String::from("#[cfg(windows)]\nmod imp {\n");
        for i in 0..150 {
            body.push_str(&format!("    pub fn f_{i}() -> i32 {{ {i} }}\n"));
        }
        body.push_str("}\n");
        fs::write(root.join("crates/demo/src/lib.rs"), &body).expect("lib.rs");

        // Diff hunk at line 120 has NO #[cfg(windows)] text anywhere in the hunk!
        let diff = "\
--- a/crates/demo/src/lib.rs
+++ b/crates/demo/src/lib.rs
@@ -120,2 +120,2 @@
-    pub fn f_117() -> i32 { 117 }
+    pub fn f_117() -> i32 { 999 }
";
        let units = parse_unified_diff(diff);
        let advs = scan_diff_platform_advisories(&units, Some(root), HostTarget::linux());
        assert_eq!(advs.len(), 1, "advs={advs:?}");
        assert_eq!(advs[0].code, "UNTESTED_PLATFORM");
        assert_eq!(advs[0].target_platform, "windows");
        assert_eq!(advs[0].gate, "#[cfg(windows)]");
        assert_eq!(advs[0].crate_name.as_deref(), Some("demo"));
        assert_eq!(
            advs[0].verify_cmd,
            "cargo check -p demo --target x86_64-pc-windows-msvc"
        );

        // Adding scripts/wincheck.sh switches verifyCmd dynamically without hardcoding repo names.
        fs::create_dir_all(root.join("scripts")).expect("mkdir scripts");
        fs::write(root.join("scripts/wincheck.sh"), "#!/bin/sh\nexit 0\n").expect("wincheck");
        let advs2 = scan_diff_platform_advisories(&units, Some(root), HostTarget::linux());
        assert_eq!(advs2[0].verify_cmd, "scripts/wincheck.sh");
    }

    #[test]
    fn catches_parent_mod_cfg_windows_and_win_dir_path() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("src/shell_menu/win")).expect("mkdir");
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"shell-demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("cargo");
        fs::write(
            root.join("src/shell_menu/mod.rs"),
            "#[cfg(windows)]\npub mod win;\n",
        )
        .expect("mod.rs");
        fs::write(
            root.join("src/shell_menu/win/mod.rs"),
            "pub fn open_menu() {}\n",
        )
        .expect("win/mod.rs");

        let diff = "\
--- a/src/shell_menu/win/mod.rs
+++ b/src/shell_menu/win/mod.rs
@@ -1,1 +1,2 @@
 pub fn open_menu() {}
+pub fn close_menu() {}
";
        let units = parse_unified_diff(diff);
        let advs = scan_diff_platform_advisories(&units, Some(root), HostTarget::linux());
        assert_eq!(advs.len(), 1, "advs={advs:?}");
        assert_eq!(advs[0].gate, "#[cfg(windows)]");
        assert_eq!(advs[0].crate_name.as_deref(), Some("shell-demo"));
    }
}
