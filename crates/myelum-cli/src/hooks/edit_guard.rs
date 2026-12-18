//! In-process antibody screening for edit/write tools and `git commit` invocations.
//! Exact behavioral parity with `adapters/antigravity/hooks/guard.py`.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use myelum_core::FindingSeverity;
use serde_json::Value;

use crate::guard::normalize_mnemonic_diff_headers;
use crate::guard_antibodies::{parse_unified_diff, scan_units};
use crate::guard_lexer::RustLexState;
use crate::guard_severity::{ScanMode, ScoredAntibodyHit, evaluate_hits};
use crate::hooks::common::{diag, plain_str};
use crate::hooks::edit_diff::{build_pre_tool_diff, extract_write_content, validate_edit_args};
use crate::hooks::edit_git::read_regular_bounded;
use crate::hooks::edit_git_commits::GitCommitTarget;
use crate::hooks::edit_git_stream::screen_commit_targets;
use crate::hooks::edit_stream::{WriteDiffVisit, visit_write_file_diffs};

pub(crate) const UNIVERSAL_SECURITY_RULES: &[&str] = &[
    "hardcoded_secret",
    "curl_pipe_shell",
    "no_egress_bypass",
    "gha_unpinned_action",
    "removed_cli_adapter",
    "frozen_migration_edit",
    "tls_verify_disabled",
    "sql_format_injection",
    "symlink_follow_escape",
    "wildcard_bind",
    "sqlite_attach_database",
    "sqlite_unsafe_pragma",
    "shell_command_injection",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuardVerdict {
    pub decision: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EditScreenResult {
    Allow,
    Verdict(GuardVerdict),
    Malformed {
        reason: &'static str,
        ws_root: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GitCommitScreenResult {
    Allow,
    Verdict(GuardVerdict),
    Error {
        reason: &'static str,
        repo_root: PathBuf,
    },
}

pub(crate) fn is_edit_tool(name: &str) -> bool {
    matches!(
        name,
        "edit_file"
            | "write_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
    )
}

pub(crate) fn is_read_or_edit_tool(name: &str) -> bool {
    matches!(name, "view_file" | "read_file") || is_edit_tool(name)
}

pub(crate) fn normalized_workspaces(payload: &Value) -> (Vec<PathBuf>, PathBuf) {
    let cwd = plain_str(payload.get("cwd")).unwrap_or("");
    let mut cands: Vec<&str> = Vec::new();
    if let Some(arr) = payload.get("workspacePaths").and_then(Value::as_array) {
        for item in arr.iter().take(16) {
            if let Some(s) = plain_str(Some(item)) {
                cands.push(s);
            }
        }
    }
    if !cwd.is_empty() {
        cands.push(cwd);
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    for item in cands {
        let p = Path::new(item);
        if p.is_absolute()
            && let Ok(real) = fs::canonicalize(p)
            && real.is_dir()
            && !roots.contains(&real)
        {
            roots.push(real);
        }
    }
    let base_cwd = if !cwd.is_empty() && Path::new(cwd).is_absolute() {
        fs::canonicalize(cwd).unwrap_or_else(|_| PathBuf::from(cwd))
    } else {
        roots.first().cloned().unwrap_or_default()
    };
    (roots, base_cwd)
}

pub(crate) fn resolve_tool_target(
    tool_name: &str,
    args: &Value,
    workspaces: &[PathBuf],
    base_cwd: &Path,
) -> (String, PathBuf, Option<PathBuf>) {
    let include_target = tool_name != "edit_file"
        || (args.get("Replacement").is_none() && args.get("Edits").is_none());
    let keys: &[&str] = if include_target {
        &["Path", "TargetFile", "AbsolutePath", "Target"]
    } else {
        &["Path", "TargetFile", "AbsolutePath"]
    };
    let Some(raw_path) = keys.iter().find_map(|k| plain_str(args.get(*k))) else {
        return (String::new(), PathBuf::new(), None);
    };
    let abs_path = if Path::new(raw_path).is_absolute() {
        PathBuf::from(raw_path)
    } else if !base_cwd.as_os_str().is_empty() {
        base_cwd.join(raw_path)
    } else {
        return (String::new(), PathBuf::new(), None);
    };
    let parent = abs_path.parent().unwrap_or_else(|| Path::new("/"));
    let fname = abs_path.file_name().unwrap_or_default();
    let real_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let joined = real_parent.join(fname);
    let real_target = if fs::symlink_metadata(&joined).is_ok_and(|m| m.file_type().is_symlink()) {
        fs::canonicalize(&joined).unwrap_or(joined)
    } else {
        joined
    };
    let best = workspaces
        .iter()
        .filter(|ws| real_target.starts_with(ws))
        .max_by_key(|ws| ws.components().count())
        .cloned();
    if let Some(ws) = best {
        let rel = real_target
            .strip_prefix(&ws)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        (rel, real_target, Some(ws))
    } else {
        let base = real_target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        (base, real_target, None)
    }
}

pub(crate) fn has_strict_sentinel_dir(ws: &Path) -> bool {
    ws.join(".myelum").join("guard-strict").exists()
        || ws.join(".engram").join("guard-strict").exists()
}

pub(crate) fn has_strict_sentinel(ws: &Path) -> bool {
    if has_strict_sentinel_dir(ws) {
        return true;
    }
    for ancestor in ws.ancestors().skip(1) {
        if ancestor.join(".git").exists() {
            return has_strict_sentinel_dir(ancestor);
        }
    }
    false
}

pub(crate) fn cwd_has_strict_sentinel() -> bool {
    env::current_dir().is_ok_and(|dir| has_strict_sentinel(&dir))
}

pub(crate) fn payload_has_strict_sentinel(payload: &Value) -> bool {
    let (workspaces, _) = normalized_workspaces(payload);
    workspaces.iter().any(|ws| has_strict_sentinel(ws))
}

fn check_strict_dir(ws: &Path) -> bool {
    if has_strict_sentinel_dir(ws) || ws.join("crates/myelum-cli/Cargo.toml").is_file() {
        return true;
    }
    let Some(raw) = read_regular_bounded(&ws.join("Cargo.toml"), 65_536) else {
        return false;
    };
    let text = String::from_utf8_lossy(&raw);
    let mut in_pkg = true;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_pkg = line == "[package]";
        } else if in_pkg && is_strict_cargo_package_name(line) {
            return true;
        }
    }
    false
}

fn is_strict_cargo_package_name(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("name") else {
        return false;
    };
    let Some(val) = rest.trim_start().strip_prefix('=') else {
        return false;
    };
    matches!(
        val.trim(),
        "\"engram\"" | "'engram'" | "\"myelum\"" | "'myelum'"
    )
}

pub(crate) fn is_strict_workspace(ws: &Path) -> bool {
    if check_strict_dir(ws) {
        return true;
    }
    for ancestor in ws.ancestors().skip(1) {
        if ancestor.join(".git").exists() {
            return check_strict_dir(ancestor);
        }
    }
    false
}

/// Screen a single Antigravity edit/write tool call against built-in antibodies in-process.
pub(crate) fn screen_edit_tool(
    tool_name: &str,
    args: &Value,
    workspaces: &[PathBuf],
    base_cwd: &Path,
) -> EditScreenResult {
    let (rel, real_t, ws_root) = resolve_tool_target(tool_name, args, workspaces, base_cwd);
    if rel.is_empty() {
        return EditScreenResult::Malformed {
            reason: "malformed edit tool: missing or unresolvable target path",
            ws_root,
        };
    }
    if matches!(tool_name, "write_file" | "write_to_file") {
        return screen_write_tool(tool_name, args, &rel, &real_t, ws_root, workspaces);
    }
    let is_noop = match validate_edit_args(tool_name, args) {
        Ok(noop) => noop,
        Err(reason) => return EditScreenResult::Malformed { reason, ws_root },
    };
    if is_noop {
        return EditScreenResult::Allow;
    }
    let diff = build_pre_tool_diff(tool_name, args, &rel, &real_t);
    if diff.is_empty() {
        return EditScreenResult::Malformed {
            reason: "malformed edit tool: empty synthesized diff",
            ws_root,
        };
    }
    screen_synthesized_diff(&diff, ws_root.as_deref(), workspaces)
}

fn screen_write_tool(
    tool_name: &str,
    args: &Value,
    rel: &str,
    real_t: &Path,
    ws_root: Option<PathBuf>,
    workspaces: &[PathBuf],
) -> EditScreenResult {
    let new_content = match extract_write_content(args) {
        Ok(c) => c,
        Err(reason) => return EditScreenResult::Malformed { reason, ws_root },
    };
    let is_append =
        tool_name == "write_file" && args.get("Append").and_then(Value::as_bool) == Some(true);
    let strict = match ws_root.as_deref() {
        Some(ws) => is_strict_workspace(ws),
        None => workspaces.iter().any(|w| is_strict_workspace(w)),
    };
    let ctx_root = ws_root
        .as_deref()
        .or_else(|| workspaces.first().map(PathBuf::as_path));
    let mut check = |diff: &str, rst: Option<RustLexState>| {
        screen_diff_with_rust_state(diff, strict, ctx_root, rst)
    };

    match visit_write_file_diffs(is_append, rel, real_t, new_content, &mut check) {
        WriteDiffVisit::Done(Some(v)) => EditScreenResult::Verdict(v),
        WriteDiffVisit::Done(None) => EditScreenResult::Allow,
        WriteDiffVisit::Malformed(reason) => EditScreenResult::Malformed { reason, ws_root },
    }
}

fn screen_synthesized_diff(
    diff: &str,
    ws_root: Option<&Path>,
    workspaces: &[PathBuf],
) -> EditScreenResult {
    let strict = match ws_root {
        Some(ws) => is_strict_workspace(ws),
        None => workspaces.iter().any(|w| is_strict_workspace(w)),
    };
    let ctx_root = ws_root.or_else(|| workspaces.first().map(PathBuf::as_path));
    match screen_diff_in_process(diff, strict, ctx_root) {
        Some(v) => EditScreenResult::Verdict(v),
        None => EditScreenResult::Allow,
    }
}

/// Screen one or more `git commit` targets against antibodies in-process.
pub(crate) fn screen_git_commits(commits: &[GitCommitTarget]) -> GitCommitScreenResult {
    screen_commit_targets(commits, is_strict_workspace, screen_diff_with_rust_state)
}

/// Screen a unified diff directly in-process via `guard_antibodies::scan_units` + `evaluate_hits`.
pub(crate) fn screen_diff_in_process(
    diff: &str,
    strict: bool,
    ctx_root: Option<&Path>,
) -> Option<GuardVerdict> {
    screen_diff_with_rust_state(diff, strict, ctx_root, None)
}

pub(crate) fn screen_diff_with_rust_state(
    diff: &str,
    strict: bool,
    ctx_root: Option<&Path>,
    initial_rust_state: Option<RustLexState>,
) -> Option<GuardVerdict> {
    let normalized = normalize_mnemonic_diff_headers(diff);
    let mut units = parse_unified_diff(&normalized);
    if let Some(rst) = initial_rust_state {
        for unit in &mut units {
            unit.initial_rust_state = Some(rst);
        }
    }
    let raw_hits = scan_units(&units, ctx_root);
    let eval = evaluate_hits(&raw_hits, ScanMode::Diff, strict);

    let mut blocking: Vec<&ScoredAntibodyHit> = Vec::new();
    let mut warnings: Vec<&ScoredAntibodyHit> = Vec::new();
    for hit in &eval.hits {
        let is_univ = UNIVERSAL_SECURITY_RULES.contains(&hit.rule);
        if is_univ
            || matches!(
                hit.severity,
                FindingSeverity::Blocker | FindingSeverity::Error
            )
            || (strict && hit.severity == FindingSeverity::Warning)
        {
            blocking.push(hit);
        } else if hit.severity == FindingSeverity::Warning {
            warnings.push(hit);
        }
    }
    if !blocking.is_empty() {
        return verdict_from_hits(&blocking, strict);
    }
    if !warnings.is_empty() {
        let summary = format_hits(&warnings);
        if !summary.is_empty() {
            diag(&format!("advisory warning(s): {summary}"));
        }
    }
    None
}

fn verdict_from_hits(hits: &[&ScoredAntibodyHit], strict: bool) -> Option<GuardVerdict> {
    let mode = env::var("MYELUM_GUARD_MODE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "auto".to_owned());
    let mode = match mode.as_str() {
        "deny" | "ask" | "warn" => mode.as_str(),
        _ => "auto",
    };
    let summary = format_hits(hits);
    if summary.is_empty() {
        return None;
    }
    if mode == "warn" {
        diag(&format!("warn mode bypassed antibodies: {summary}"));
        return None;
    }
    let is_deny = strict
        || hits.iter().any(|h| {
            UNIVERSAL_SECURITY_RULES.contains(&h.rule) || h.severity == FindingSeverity::Blocker
        });
    let decision = match mode {
        "deny" => "deny",
        "ask" => "ask",
        _ if is_deny => "deny",
        _ => "ask",
    };
    Some(GuardVerdict {
        decision,
        reason: format!("myelum guard antibodies: {summary}"),
    })
}

fn format_hits(hits: &[&ScoredAntibodyHit]) -> String {
    let parts: Vec<String> = hits
        .iter()
        .take(3)
        .map(|h| {
            if h.detail.is_empty() {
                format!("{} at {}:{}", h.rule, h.path, h.line)
            } else {
                format!("{} at {}:{} ({})", h.rule, h.path, h.line, h.detail)
            }
        })
        .collect();
    if parts.is_empty() {
        return String::new();
    }
    let suffix = if hits.len() > 3 {
        format!(" (+{} more)", hits.len() - 3)
    } else {
        String::new()
    };
    format!("{}{suffix}", parts.join("; "))
}
