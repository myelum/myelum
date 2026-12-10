//! Pure deterministic Rust `#[cfg(...)]` and cross-platform path analyzer.
//!
//! Zero I/O, zero unsafe, zero dependencies beyond `serde`. Shared by `myelum-memory`
//! (`impact --blast`) and `myelum-cli` (`guard antibodies`, `guard risk`, `context`).

use serde::Serialize;

pub use crate::cfg_platform_scan::{find_submodule_cfg_in_parent, scan_rust_platform_spans};

const MAX_CFG_DEPTH: usize = 16;

/// Target platform tuple used to evaluate Rust `cfg(...)` expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostTarget {
    pub os: &'static str,
    pub family: &'static str,
}

impl HostTarget {
    /// Returns the compile-time host target (`std::env::consts::OS`, `FAMILY`).
    #[must_use]
    pub const fn current() -> Self {
        Self {
            os: std::env::consts::OS,
            family: std::env::consts::FAMILY,
        }
    }

    /// Linux/Unix host fixture helper for deterministic cross-platform tests.
    #[must_use]
    pub const fn linux() -> Self {
        Self {
            os: "linux",
            family: "unix",
        }
    }

    /// Windows host fixture helper for deterministic cross-platform tests.
    #[must_use]
    pub const fn windows() -> Self {
        Self {
            os: "windows",
            family: "windows",
        }
    }

    /// macOS/Unix host fixture helper for deterministic cross-platform tests.
    #[must_use]
    pub const fn macos() -> Self {
        Self {
            os: "macos",
            family: "unix",
        }
    }
}

/// Evaluation outcome of a Rust `cfg(...)` predicate against a host target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CfgActivity {
    /// Platform predicate is active on `host`.
    ActiveOnHost,
    /// Platform predicate is skipped on `host`; requires `required_platform`.
    InactiveOnHost { required_platform: String },
    /// Predicate contains no OS/family constraint (e.g. `test`, `feature = "..."`).
    NonPlatform,
}

/// One detected platform-gated source span in a file (1-based inclusive lines).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformSpan {
    pub start_line: usize,
    pub end_line: usize,
    pub target_platform: String,
    pub gate: String,
    pub active_on_host: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EvalNode {
    Active(String),
    Inactive(String),
    NonPlatform,
}

/// Evaluates a Rust `cfg(...)` inner expression against `host`.
#[must_use]
pub fn eval_cfg_expr(expr: &str, host: HostTarget) -> CfgActivity {
    match eval_node(expr.trim(), host, 0) {
        EvalNode::Active(_) => CfgActivity::ActiveOnHost,
        EvalNode::Inactive(required_platform) => CfgActivity::InactiveOnHost { required_platform },
        EvalNode::NonPlatform => CfgActivity::NonPlatform,
    }
}

fn eval_node(expr: &str, host: HostTarget, depth: usize) -> EvalNode {
    if depth >= MAX_CFG_DEPTH || expr.is_empty() {
        return EvalNode::NonPlatform;
    }
    if let Some(inner) = strip_call(expr, "not") {
        return match eval_node(inner, host, depth + 1) {
            EvalNode::Active(p) => EvalNode::Inactive(negate_platform(&p)),
            EvalNode::Inactive(p) => EvalNode::Active(negate_platform(&p)),
            EvalNode::NonPlatform => EvalNode::NonPlatform,
        };
    }
    if let Some(inner) = strip_call(expr, "all") {
        let mut saw_active: Option<String> = None;
        for part in split_top_level_commas(inner) {
            match eval_node(part, host, depth + 1) {
                EvalNode::Inactive(p) => return EvalNode::Inactive(p),
                EvalNode::Active(p) if saw_active.is_none() => saw_active = Some(p),
                _ => {}
            }
        }
        return saw_active.map_or(EvalNode::NonPlatform, EvalNode::Active);
    }
    if let Some(inner) = strip_call(expr, "any") {
        return eval_any(inner, host, depth);
    }
    eval_atom(expr, host)
}

fn eval_any(inner: &str, host: HostTarget, depth: usize) -> EvalNode {
    let mut inactives: Vec<String> = Vec::new();
    let mut saw_non_platform = false;
    for part in split_top_level_commas(inner) {
        match eval_node(part, host, depth + 1) {
            EvalNode::Active(p) => return EvalNode::Active(p),
            EvalNode::Inactive(p) if !inactives.contains(&p) => inactives.push(p),
            EvalNode::Inactive(_) => {}
            EvalNode::NonPlatform => saw_non_platform = true,
        }
    }
    if saw_non_platform || inactives.is_empty() {
        EvalNode::NonPlatform
    } else {
        EvalNode::Inactive(inactives.join("|"))
    }
}

fn eval_atom(atom: &str, host: HostTarget) -> EvalNode {
    let trimmed = atom.trim();
    match trimmed {
        "windows" => bool_node(host.os == "windows" || host.family == "windows", "windows"),
        "unix" => bool_node(host.family == "unix", "unix"),
        _ => {
            let Some((lhs, rhs)) = trimmed.split_once('=') else {
                return EvalNode::NonPlatform;
            };
            let Some(val) = rhs
                .trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
            else {
                return EvalNode::NonPlatform;
            };
            match lhs.trim() {
                "target_os" => bool_node(host.os == val, val),
                "target_family" => bool_node(host.family == val, val),
                _ => EvalNode::NonPlatform,
            }
        }
    }
}

fn bool_node(active: bool, platform: &str) -> EvalNode {
    if active {
        EvalNode::Active(platform.to_owned())
    } else {
        EvalNode::Inactive(platform.to_owned())
    }
}

fn negate_platform(p: &str) -> String {
    p.strip_prefix("non-")
        .map_or_else(|| format!("non-{p}"), str::to_owned)
}

fn strip_call<'a>(expr: &'a str, name: &str) -> Option<&'a str> {
    let inner = expr
        .strip_prefix(name)?
        .trim_start()
        .strip_prefix('(')?
        .strip_suffix(')')?;
    parens_balanced(inner).then_some(inner.trim())
}

fn parens_balanced(inner: &str) -> bool {
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for b in inner.bytes() {
        if in_str {
            (in_str, esc) = step_quote_byte(b, esc);
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut in_str, mut esc, mut start) = (0usize, false, false, 0usize);
    for (idx, b) in s.bytes().enumerate() {
        if in_str {
            (in_str, esc) = step_quote_byte(b, esc);
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                push_non_empty(&mut parts, &s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    push_non_empty(&mut parts, &s[start..]);
    parts
}

fn step_quote_byte(b: u8, esc: bool) -> (bool, bool) {
    if esc {
        (true, false)
    } else if b == b'\\' {
        (true, true)
    } else {
        (b != b'"', false)
    }
}

fn push_non_empty<'a>(out: &mut Vec<&'a str>, seg: &'a str) {
    let trimmed = seg.trim();
    if !trimmed.is_empty() {
        out.push(trimmed);
    }
}

/// Returns whether a platform label (e.g. `"windows"`, `"macos"`, `"unix"`) matches `host`.
#[must_use]
pub fn is_platform_active(platform: &str, host: HostTarget) -> bool {
    if let Some(neg) = platform.strip_prefix("non-") {
        return !is_platform_active(neg, host);
    }
    platform
        .split('|')
        .any(|p| p == host.os || p == host.family)
}

/// Infers target OS/family from repo-agnostic path segments and file stems.
#[must_use]
pub fn infer_path_platform(path: &str) -> Option<&'static str> {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    if norm.ends_with(".ps1") || norm.ends_with(".bat") || norm.ends_with(".cmd") {
        return Some("windows");
    }
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let (&file, dirs) = segs.split_last()?;
    for &dir in dirs {
        if let Some(p) = platform_dir_segment(dir) {
            return Some(p);
        }
    }
    let stem = file.rsplit_once('.').map_or(file, |(s, _)| s);
    platform_file_stem(stem)
}

fn platform_dir_segment(seg: &str) -> Option<&'static str> {
    match seg {
        "win" | "windows" | "win32" => Some("windows"),
        "macos" | "darwin" | "osx" => Some("macos"),
        "linux" => Some("linux"),
        "unix" | "posix" => Some("unix"),
        _ => None,
    }
}

fn platform_file_stem(stem: &str) -> Option<&'static str> {
    if matches!(stem, "win" | "windows" | "win32" | "wincheck" | "winvm")
        || stem.starts_with("win_")
        || stem.starts_with("windows_")
        || stem.ends_with("_win")
        || stem.ends_with("_windows")
        || stem.ends_with("_win32")
    {
        return Some("windows");
    }
    if matches!(stem, "macos" | "darwin" | "maccheck")
        || stem.starts_with("macos_")
        || stem.starts_with("darwin_")
        || stem.ends_with("_macos")
        || stem.ends_with("_darwin")
    {
        return Some("macos");
    }
    if stem == "linux" || stem.starts_with("linux_") || stem.ends_with("_linux") {
        return Some("linux");
    }
    if matches!(stem, "unix" | "posix") || stem.starts_with("unix_") || stem.ends_with("_unix") {
        return Some("unix");
    }
    None
}

/// Detects explicit platform-only FFI/OS crate imports on a comment-stripped Rust code line.
#[must_use]
pub fn detect_platform_ffi_import(code_line: &str) -> Option<(&'static str, &'static str)> {
    const WINDOWS: &[&str] = &[
        "windows::",
        "windows_sys::",
        "winapi::",
        "std::os::windows::",
    ];
    if WINDOWS.iter().any(|n| code_line.contains(n)) {
        return Some(("windows", "windows FFI import"));
    }
    const MACOS: &[&str] = &[
        "objc2::",
        "core_foundation::",
        "cocoa::",
        "std::os::macos::",
    ];
    if MACOS.iter().any(|n| code_line.contains(n)) {
        return Some(("macos", "macos FFI import"));
    }
    if code_line.contains("std::os::linux::") {
        return Some(("linux", "linux OS import"));
    }
    if code_line.contains("std::os::unix::") {
        return Some(("unix", "unix OS import"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_boolean_cfg_predicates_accurately() {
        let linux = HostTarget::linux();
        assert_eq!(
            eval_cfg_expr("windows", linux),
            CfgActivity::InactiveOnHost {
                required_platform: "windows".to_owned()
            }
        );
        assert_eq!(
            eval_cfg_expr(r#"target_os = "windows""#, linux),
            CfgActivity::InactiveOnHost {
                required_platform: "windows".to_owned()
            }
        );
        assert_eq!(
            eval_cfg_expr("not(windows)", linux),
            CfgActivity::ActiveOnHost
        );
        assert_eq!(
            eval_cfg_expr("not(unix)", linux),
            CfgActivity::InactiveOnHost {
                required_platform: "non-unix".to_owned()
            }
        );
        assert_eq!(
            eval_cfg_expr("any(unix, windows)", linux),
            CfgActivity::ActiveOnHost
        );
        assert_eq!(
            eval_cfg_expr(r#"all(windows, feature = "tray")"#, linux),
            CfgActivity::InactiveOnHost {
                required_platform: "windows".to_owned()
            }
        );
        assert_eq!(
            eval_cfg_expr("all(windows, test)", linux),
            CfgActivity::InactiveOnHost {
                required_platform: "windows".to_owned()
            }
        );
        assert_eq!(eval_cfg_expr("test", linux), CfgActivity::NonPlatform);
        assert_eq!(
            eval_cfg_expr("windows", HostTarget::windows()),
            CfgActivity::ActiveOnHost
        );
    }

    #[test]
    fn infers_platform_from_paths_and_ignores_comments_or_raw_strings() {
        assert_eq!(
            infer_path_platform("crates/navo-shell/src/shell_menu/win/mod.rs"),
            Some("windows")
        );
        assert_eq!(infer_path_platform("src/win.rs"), Some("windows"));
        assert_eq!(infer_path_platform("src/menu_macos.rs"), Some("macos"));
        assert_eq!(infer_path_platform("src/core.rs"), None);

        let src = concat!(
            "/*\n",
            "#[cfg(windows)]\n",
            "fn fake_comment() {}\n",
            "*/\n",
            "const DOC: &str = r#\"\n",
            "#[cfg(windows)]\n",
            "fn fake_raw() {}\n",
            "\"#;\n",
            "const SINGLE: &str = \"#[cfg(windows)] fn fake_single() {}\";\n",
            "#[cfg(windows)]\n",
            "mod imp {\n",
            "    pub fn run() {\n",
            "        let s = \"}\";\n",
            "        let _ = s;\n",
            "    }\n",
            "}\n",
            "pub fn portable() {}\n",
        );
        let spans = scan_rust_platform_spans("src/shared.rs", src, HostTarget::linux());
        assert_eq!(spans.len(), 1, "spans={spans:?}");
        assert_eq!(spans[0].start_line, 10);
        assert_eq!(spans[0].end_line, 16);
        assert!(!spans[0].active_on_host);
        assert_eq!(spans[0].target_platform, "windows");
    }

    #[test]
    fn detects_inner_cfg_and_parent_submodule_cfg() {
        let inner = "#![cfg(target_os = \"windows\")]\npub fn a() {}\n";
        let spans = scan_rust_platform_spans("src/helper.rs", inner, HostTarget::linux());
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].start_line, 1);
        assert_eq!(spans[0].end_line, 2);
        assert!(!spans[0].active_on_host);

        let parent = "#[cfg(windows)]\npub mod imp;\n#[cfg(unix)]\npub mod posix;\n";
        let found = find_submodule_cfg_in_parent(parent, "imp", HostTarget::linux());
        assert!(found.is_some());
        assert!(find_submodule_cfg_in_parent(parent, "posix", HostTarget::linux()).is_none());
    }
}
