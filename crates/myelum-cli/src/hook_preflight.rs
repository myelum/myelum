//! Target-repo config loading, fail-closed zero-egress, secret screening, and reflex dispatch
//! for `myelum hook preflight`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use engram::contract::{BootArgs, OperationV1, RequestBudget};
use myelum_core::{MyelumConfig, check_cwd_and_pwd_sentinel, check_no_egress_sentinel};
use serde_json::Value;

use crate::context::{derive_boot_focus, dispatch_on, open_gated_ro_dispatcher};
use crate::dispatch::RuntimeContext;
use crate::hook::HookInput;
use crate::hook_match::clean_text;
use crate::hook_state::env_non_empty;
#[cfg(feature = "reflex")]
use crate::preflight_reflex::{
    DEFAULT_PREFLIGHT_MIN_SCORE, DEFAULT_PREFLIGHT_TOP_K, derive_preflight_task,
};
#[cfg(feature = "reflex")]
use crate::reflex_bridge::build_reflex_client;

const PREFLIGHT_CONTEXT_CAP: usize = 4096;

pub(super) fn run_hook_preflight(input: &HookInput, ctx: &RuntimeContext) -> Option<String> {
    let root_raw = env_non_empty("ENGRAM_ROOT")
        .or_else(|| (!input.cwd.is_empty()).then(|| input.cwd.clone()))?;
    let root_raw_path = PathBuf::from(&root_raw);
    let root = root_raw_path.canonicalize().ok()?;
    let resolved_target = resolve_preflight_target(input, &root_raw_path, &root);
    let (target_ctx, config_forced_offline) = resolve_hook_preflight_context(
        input,
        ctx,
        &root_raw_path,
        &root,
        resolved_target.as_deref(),
    );
    let effective_offline = config_forced_offline
        || is_preflight_offline(
            &target_ctx,
            input,
            &root_raw_path,
            &root,
            resolved_target.as_deref(),
        );

    let focus_paths: Vec<String> = if let Some(target) = resolved_target.as_deref() {
        let rel = target
            .strip_prefix(&root)
            .or_else(|_| target.strip_prefix(&root_raw_path))
            .unwrap_or(target);
        vec![rel.to_string_lossy().into_owned()]
    } else if !input.file_path.is_empty() {
        vec![input.file_path.clone()]
    } else {
        Vec::new()
    };
    let focus = derive_boot_focus(&input.prompt, &focus_paths);
    let mut dispatcher = open_gated_ro_dispatcher(Some(&root)).ok()?;
    let budget = target_ctx.loaded.config.default_budget_tokens;
    let boot = dispatch_on(
        &mut dispatcher,
        OperationV1::Boot(BootArgs {
            focus,
            ..BootArgs::default()
        }),
        RequestBudget {
            tokens: Some(budget),
            bytes: None,
        },
    );
    if boot.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }

    let (effective_boot, sockets_dialed, offline_flag) = maybe_run_hook_reflex(
        &boot,
        input,
        resolved_target.as_deref(),
        &target_ctx,
        effective_offline,
    );

    Some(format_preflight_summary(
        &effective_boot,
        sockets_dialed,
        offline_flag,
    ))
}

fn format_preflight_summary(boot: &Value, sockets_dialed: u64, offline_flag: bool) -> String {
    let mut out =
        format!("myelum preflight (offline={offline_flag} sockets_dialed={sockets_dialed}):\n");
    let hot = boot.pointer("/data/hot").and_then(Value::as_array);
    let mut seen = std::collections::BTreeSet::new();
    let mut push = |label: &str, value: &str| {
        let cleaned = clean_text(value);
        let text = first_line(&cleaned);
        if text.is_empty() || seen.contains(text) {
            return;
        }
        let line = format!("  {label} {text}");
        if out.len() + line.len() < PREFLIGHT_CONTEXT_CAP {
            seen.insert(text.to_owned());
            let _ = writeln!(out, "{line}");
        }
    };
    // A long list of ordinary memories must not crowd out the resumption point.
    for pinned in [true, false] {
        for item in hot
            .into_iter()
            .flatten()
            .take(12)
            .filter(|v| (v["pinned"] == true) == pinned)
        {
            let id = item.get("id").and_then(Value::as_str).unwrap_or("?");
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("note");
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                push(&format!("[{kind}] {id}:"), text);
            }
        }
        if pinned {
            let handoff = &boot["data"]["latestHandoff"];
            if let Some(summary) = handoff["summary"].as_str() {
                push("[handoff]", summary);
            }
            if let Some(step) = handoff["nextSteps"][0].as_str() {
                push("[next]", step);
            }
        }
    }
    out.trim_end().to_owned()
}

/// Load `myelum.toml` anchored to the target repository (and monotonically check nested payload
/// `cwd` / `file_path` anchors) so external-CWD hook invocations enforce target `offline = true`,
/// `reflex.enabled = false`, and project trust pinning fail-closed.
fn resolve_hook_preflight_context(
    input: &HookInput,
    ctx: &RuntimeContext,
    root_raw: &Path,
    canon_root: &Path,
    resolved_target: Option<&Path>,
) -> (RuntimeContext, bool) {
    if ctx.explicit_config.is_some() {
        return (ctx.clone(), false);
    }
    let process_cwd = std::env::current_dir().unwrap_or_else(|_| canon_root.to_path_buf());
    let Ok(target_loaded) = MyelumConfig::load_for_root(None, &process_cwd, Some(root_raw)) else {
        return (ctx.clone(), true);
    };
    let mut effective = RuntimeContext {
        loaded: target_loaded,
        explicit_config: None,
        cli_offline: ctx.cli_offline || ctx.loaded.config.offline,
        cli_no_reflex: ctx.cli_no_reflex || !ctx.loaded.config.reflex_enabled,
        cli_reflex_mode: ctx.cli_reflex_mode,
    };

    let mut forced_offline = false;
    let mut secondary_anchors = Vec::new();
    if !input.cwd.is_empty() {
        let cwd_path = Path::new(&input.cwd);
        let resolved_cwd = if cwd_path.is_absolute() {
            cwd_path.to_path_buf()
        } else {
            canon_root.join(cwd_path)
        };
        if resolved_cwd != root_raw && resolved_cwd.exists() {
            secondary_anchors.push(resolved_cwd);
        }
    }
    if let Some(target) = resolved_target
        && let Some(existing_anchor) = target.ancestors().find(|p| p.exists())
        && existing_anchor != root_raw
        && existing_anchor != canon_root
    {
        secondary_anchors.push(existing_anchor.to_path_buf());
    }

    for anchor in &secondary_anchors {
        match MyelumConfig::load_for_root(None, &process_cwd, Some(anchor)) {
            Ok(extra) => {
                if extra.config.offline {
                    effective.cli_offline = true;
                }
                if !extra.config.reflex_enabled {
                    effective.cli_no_reflex = true;
                }
            }
            Err(_) => {
                forced_offline = true;
            }
        }
    }

    (effective, forced_offline)
}

fn resolve_preflight_target(
    input: &HookInput,
    root_raw: &Path,
    canon_root: &Path,
) -> Option<PathBuf> {
    if input.file_path.is_empty() {
        return None;
    }
    let raw_target = Path::new(&input.file_path);
    if raw_target.is_absolute() {
        return Some(raw_target.to_path_buf());
    }
    let base = if input.cwd.is_empty() {
        root_raw.to_path_buf()
    } else {
        let cwd_path = PathBuf::from(&input.cwd);
        if cwd_path.is_absolute() {
            cwd_path
        } else {
            canon_root.join(cwd_path)
        }
    };
    Some(base.join(raw_target))
}

fn is_preflight_offline(
    ctx: &RuntimeContext,
    input: &HookInput,
    root_raw: &Path,
    canon_root: &Path,
    resolved_target: Option<&Path>,
) -> bool {
    if ctx.effective_offline()
        || check_no_egress_sentinel(root_raw).is_blocked()
        || check_no_egress_sentinel(canon_root).is_blocked()
        || check_cwd_and_pwd_sentinel(canon_root).is_blocked()
    {
        return true;
    }
    if !input.cwd.is_empty() {
        let cwd_path = Path::new(&input.cwd);
        let resolved_cwd = if cwd_path.is_absolute() {
            cwd_path.to_path_buf()
        } else {
            canon_root.join(cwd_path)
        };
        if check_no_egress_sentinel(&resolved_cwd).is_blocked() {
            return true;
        }
    }
    if let Some(target) = resolved_target {
        if check_no_egress_sentinel(target).is_blocked() {
            return true;
        }
        if let Ok(canon_target) = target.canonicalize()
            && check_no_egress_sentinel(&canon_target).is_blocked()
        {
            return true;
        }
        let raw_fp = Path::new(&input.file_path);
        if !raw_fp.is_absolute() && check_no_egress_sentinel(&canon_root.join(raw_fp)).is_blocked()
        {
            return true;
        }
    }
    false
}

#[cfg(feature = "reflex")]
fn hook_input_has_secret(input: &HookInput, resolved_target: Option<&Path>) -> bool {
    if input.prompt_has_secret
        || myelum_core::detect_secret(&input.prompt).is_some()
        || myelum_core::detect_secret(&input.file_path).is_some()
    {
        return true;
    }
    if let Some(path) = resolved_target {
        if myelum_core::detect_secret(&path.to_string_lossy()).is_some() {
            return true;
        }
        if let Ok(canon) = path.canonicalize()
            && myelum_core::detect_secret(&canon.to_string_lossy()).is_some()
        {
            return true;
        }
    }
    false
}

#[cfg(feature = "reflex")]
fn maybe_run_hook_reflex(
    boot: &Value,
    input: &HookInput,
    resolved_target: Option<&Path>,
    ctx: &RuntimeContext,
    effective_offline: bool,
) -> (Value, u64, bool) {
    let resolved = ctx.resolve_egress(false, effective_offline, effective_offline);
    if effective_offline
        || !ctx.effective_reflex_enabled()
        || !resolved.permit.is_allowed()
        || hook_input_has_secret(input, resolved_target)
    {
        return (boot.clone(), 0, true);
    }
    let Ok(client) = build_reflex_client(&ctx.loaded.config.reflex, resolved.permit, false) else {
        return (boot.clone(), 0, true);
    };
    let timeout_ms = ctx
        .loaded
        .config
        .reflex
        .timeout_ms
        .unwrap_or(ctx.loaded.config.preflight_timeout_ms);
    let opts = engram_reflex::WorkflowOptions {
        provider: None,
        model: None,
        timeout_ms: Some(timeout_ms),
        dry_run: false,
        offline: false,
        ..Default::default()
    };
    let paths = if input.file_path.is_empty() {
        Vec::new()
    } else {
        vec![input.file_path.clone()]
    };
    let brief = derive_preflight_task(&input.prompt, &paths, boot);
    if myelum_core::detect_secret(&brief).is_some() {
        return (boot.clone(), 0, true);
    }
    match engram_reflex::rerank_engram(
        &client,
        boot,
        &brief,
        DEFAULT_PREFLIGHT_TOP_K,
        DEFAULT_PREFLIGHT_MIN_SCORE,
        &opts,
    ) {
        Ok(res) => {
            let dialed = client.sockets_dialed();
            let offline = match &res {
                engram_reflex::RerankResult::Filtered { stats, .. } => stats.offline,
                engram_reflex::RerankResult::DryRun { .. } => false,
            };
            let chosen = res
                .packet()
                .filter(|v| v.is_object())
                .cloned()
                .unwrap_or_else(|| boot.clone());
            (chosen, dialed, offline)
        }
        Err(_) => (boot.clone(), client.sockets_dialed(), true),
    }
}

#[cfg(not(feature = "reflex"))]
fn maybe_run_hook_reflex(
    boot: &Value,
    _input: &HookInput,
    _resolved_target: Option<&Path>,
    _ctx: &RuntimeContext,
    _effective_offline: bool,
) -> (Value, u64, bool) {
    (boot.clone(), 0, true)
}

fn first_line(text: &str) -> &str {
    text.lines().find(|l| !l.trim().is_empty()).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preflight_preserves_pin_then_handoff_and_one_new_action_under_pressure() {
        let boot = json!({"data":{
            "hot":[
                {"id":"P","pinned":true,"text":"preserve priority"},
                {"id":"M","text":"old context".repeat(400)},
                {"id":"D","text":"check parser"}
            ],
            "latestHandoff":{"summary":"restore parser","nextSteps":["check parser","not requested"]}
        }});
        let s = format_preflight_summary(&boot, 0, true);
        assert!(s.contains("preserve priority\n  [handoff] restore parser\n  [next] check parser"));
        assert_eq!(s.matches("check parser").count(), 1);
        assert!(!s.contains("not requested") && s.len() <= PREFLIGHT_CONTEXT_CAP);
    }
}
