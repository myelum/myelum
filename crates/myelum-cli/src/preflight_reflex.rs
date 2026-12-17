//! Reflex memory-rerank stage and secret-safe input screening for `myelum preflight`.

use std::path::Path;
#[cfg(feature = "reflex")]
use std::str::FromStr as _;

#[cfg(feature = "reflex")]
use engram_lens::TargetSpec;
#[cfg(feature = "reflex")]
use myelum_core::scrub_home_paths;
use serde_json::{Value, json};

use crate::dispatch::RuntimeContext;
#[cfg(feature = "reflex")]
use crate::reflex_bridge::build_reflex_client;

#[cfg(feature = "reflex")]
pub(crate) const DEFAULT_PREFLIGHT_TOP_K: usize = 12;
#[cfg(feature = "reflex")]
pub(crate) const DEFAULT_PREFLIGHT_MIN_SCORE: f64 = 1.0;

pub(crate) struct ReflexStageOutput {
    pub route: Value,
    pub filtered_boot: Option<Value>,
    pub sockets_dialed: u64,
    pub offline: bool,
}

#[cfg_attr(not(feature = "reflex"), allow(dead_code))]
pub(crate) struct ReflexStageRequest<'a> {
    pub boot_value: &'a Value,
    pub brief: &'a str,
    pub paths: &'a [String],
    pub target_root: &'a Path,
    pub ctx: &'a RuntimeContext,
    pub effective_offline: bool,
    pub timeout_ms: u64,
}

#[cfg(feature = "reflex")]
pub(crate) fn run_reflex_stage(req: &ReflexStageRequest<'_>) -> ReflexStageOutput {
    if !req.ctx.effective_reflex_enabled() {
        return local_fallback_route(
            req.effective_offline,
            "reflex disabled by config or --no-reflex",
        );
    }
    let resolved = req
        .ctx
        .resolve_egress(false, req.effective_offline, req.effective_offline);
    if !resolved.permit.is_allowed() {
        let note = resolved
            .denial_reason
            .as_deref()
            .unwrap_or("explicit reflex consent is off");
        return local_fallback_route(true, note);
    }
    if req.boot_value.get("ok").and_then(Value::as_bool) != Some(true) {
        return local_fallback_route(
            req.effective_offline,
            "boot packet unavailable; skipped reflex rerank",
        );
    }
    if has_secret_input(req) {
        return reflex_error_output(
            true,
            "reflex blocked: preflight input failed secret screening",
            0,
        );
    }

    let client = match build_reflex_client(
        &req.ctx.loaded.config.reflex,
        resolved.permit,
        req.effective_offline,
    ) {
        Ok(c) => c,
        Err(err) => return reflex_error_output(req.effective_offline, &err, 0),
    };

    let task = derive_preflight_task(req.brief, req.paths, req.boot_value);
    if !req.effective_offline && myelum_core::detect_secret(&task).is_some() {
        return reflex_error_output(
            true,
            "reflex blocked: derived preflight task failed secret screening",
            0,
        );
    }
    let opts = engram_reflex::WorkflowOptions {
        provider: None,
        model: None,
        timeout_ms: Some(req.timeout_ms),
        dry_run: false,
        offline: req.effective_offline,
        ..Default::default()
    };
    let result = engram_reflex::rerank_engram(
        &client,
        req.boot_value,
        &task,
        DEFAULT_PREFLIGHT_TOP_K,
        DEFAULT_PREFLIGHT_MIN_SCORE,
        &opts,
    );
    let dialed = client.sockets_dialed();
    match result {
        Ok(res) => reflex_stage_from_rerank(res, req.effective_offline, dialed),
        Err(err) => reflex_error_output(req.effective_offline, &err, dialed),
    }
}

#[cfg(feature = "reflex")]
pub(crate) fn reflex_stage_from_rerank(
    res: engram_reflex::RerankResult,
    effective_offline: bool,
    client_sockets_dialed: u64,
) -> ReflexStageOutput {
    let filtered_boot = res.packet().filter(|v| v.is_object()).cloned();
    let offline = match &res {
        engram_reflex::RerankResult::Filtered { stats, .. } => effective_offline || stats.offline,
        engram_reflex::RerankResult::DryRun { .. } => effective_offline,
    };
    let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({ "ok": false }));
    ReflexStageOutput {
        route: val,
        filtered_boot,
        sockets_dialed: client_sockets_dialed,
        offline,
    }
}

#[cfg(feature = "reflex")]
fn has_secret_input(req: &ReflexStageRequest<'_>) -> bool {
    if myelum_core::detect_secret(req.brief).is_some() {
        return true;
    }
    let canon_root = req.target_root.canonicalize().ok();
    req.paths
        .iter()
        .any(|raw| path_triggers_secret(req.target_root, canon_root.as_deref(), raw))
}

#[cfg(feature = "reflex")]
fn path_triggers_secret(target_root: &Path, canon_root: Option<&Path>, raw: &str) -> bool {
    if myelum_core::detect_secret(raw).is_some() {
        return true;
    }
    let resolved_has_secret = |candidate: &Path| {
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            target_root.join(candidate)
        };
        joined
            .canonicalize()
            .ok()
            .is_some_and(|p| myelum_core::detect_secret(&p.to_string_lossy()).is_some())
    };
    if resolved_has_secret(Path::new(raw)) {
        return true;
    }
    if let Ok(spec) = TargetSpec::from_str(raw) {
        let spec = match canon_root {
            Some(root) => spec.with_literal_precedence(root),
            None => spec,
        };
        if resolved_has_secret(&spec.path) {
            return true;
        }
    }
    false
}

#[cfg(feature = "reflex")]
pub(crate) fn derive_preflight_task(brief: &str, paths: &[String], boot_value: &Value) -> String {
    const MAX_TASK_CHARS: usize = 800;
    let mut parts: Vec<String> = Vec::new();
    let trimmed_brief = scrub_home_paths(brief.trim());
    if !trimmed_brief.is_empty() {
        parts.push(trimmed_brief.chars().take(400).collect());
    }
    if !paths.is_empty() {
        let joined: String = paths
            .iter()
            .take(8)
            .map(|p| scrub_home_paths(p.trim()))
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        if !joined.is_empty() {
            parts.push(format!("Paths: {joined}"));
        }
    }
    if let Some(handoff) = boot_value.pointer("/data/latestHandoff") {
        if let Some(story) = handoff.get("story").and_then(Value::as_str)
            && !story.trim().is_empty()
        {
            parts.push(format!("Story: {}", scrub_home_paths(story.trim())));
        }
        if let Some(branch) = handoff.get("branch").and_then(Value::as_str) {
            let b = branch.trim();
            if !b.is_empty() && !matches!(b, "main" | "master" | "HEAD" | "dev" | "develop") {
                parts.push(format!("Branch: {}", scrub_home_paths(b)));
            }
        }
        if let Some(summary) = handoff.get("summary").and_then(Value::as_str)
            && !summary.trim().is_empty()
        {
            let scrubbed = scrub_home_paths(summary.trim());
            let s: String = scrubbed.chars().take(240).collect();
            parts.push(format!("Handoff: {s}"));
        }
        if let Some(steps) = handoff.get("nextSteps").and_then(Value::as_array) {
            let joined: String = steps
                .iter()
                .filter_map(Value::as_str)
                .map(|s| scrub_home_paths(s.trim()))
                .filter(|s| !s.is_empty())
                .take(3)
                .collect::<Vec<_>>()
                .join("; ");
            if !joined.is_empty() {
                let s: String = joined.chars().take(240).collect();
                parts.push(format!("Next steps: {s}"));
            }
        }
    }
    let combined = scrub_home_paths(&parts.join(" | "));
    if combined.trim().is_empty() {
        "session preflight".to_owned()
    } else {
        combined.chars().take(MAX_TASK_CHARS).collect()
    }
}

#[cfg(feature = "reflex")]
pub(crate) fn reflex_error_output(
    effective_offline: bool,
    err: &str,
    sockets_dialed: u64,
) -> ReflexStageOutput {
    ReflexStageOutput {
        route: json!({
            "ok": false,
            "offline": effective_offline,
            "sockets_dialed": sockets_dialed,
            "error": scrub_home_paths(err),
        }),
        filtered_boot: None,
        sockets_dialed,
        offline: effective_offline,
    }
}

#[cfg(not(feature = "reflex"))]
pub(crate) fn run_reflex_stage(_req: &ReflexStageRequest<'_>) -> ReflexStageOutput {
    local_fallback_route(
        true,
        "air-gapped build without reflex feature; using deterministic local fallback",
    )
}

pub(crate) fn local_fallback_route(offline: bool, reason: &str) -> ReflexStageOutput {
    ReflexStageOutput {
        route: json!({
            "ok": true,
            "offline": offline,
            "backend": "local_fallback",
            "sockets_dialed": 0,
            "note": reason,
        }),
        filtered_boot: None,
        sockets_dialed: 0,
        offline,
    }
}

#[cfg(all(test, feature = "reflex"))]
mod tests {
    use serde_json::json;

    use super::derive_preflight_task;

    #[test]
    fn derive_preflight_task_uses_latest_handoff_when_brief_is_empty() {
        let boot = json!({
            "v": 1,
            "ok": true,
            "data": {
                "hot": [],
                "latestHandoff": {
                    "id": "215",
                    "story": "VALENCE-M2",
                    "branch": "feat/valence-m2",
                    "summary": "Evaluate VALENCE M2/M3 Gemma-4 calibration on Colab",
                    "nextSteps": ["Run Colab sweep", "Compare thresholds"]
                }
            }
        });
        let task = derive_preflight_task("", &[], &boot);
        assert!(task.contains("VALENCE-M2"), "{task}");
        assert!(task.contains("feat/valence-m2"), "{task}");
        assert!(task.contains("Gemma-4 calibration on Colab"), "{task}");
        assert!(task.contains("Run Colab sweep"), "{task}");

        let empty_boot = json!({"v": 1, "ok": true, "data": {"hot": []}});
        assert_eq!(
            derive_preflight_task("   ", &[], &empty_boot),
            "session preflight"
        );
    }

    #[test]
    fn derive_preflight_task_scrubs_home_paths_from_handoff_and_inputs() {
        let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
        else {
            return;
        };
        let home_str = home.to_string_lossy();
        if home_str.is_empty() || home_str == "/" {
            return;
        }
        let boot = json!({
            "v": 1,
            "ok": true,
            "data": {
                "hot": [],
                "latestHandoff": {
                    "id": "216",
                    "summary": format!("Inspect artifacts under {home_str}/scratch/run.json"),
                    "nextSteps": [format!("Open {home_str}/notes.md")]
                }
            }
        });
        let task = derive_preflight_task(
            &format!("Check {home_str}/repo/src/lib.rs"),
            &[format!("{home_str}/repo/Cargo.toml")],
            &boot,
        );
        assert!(
            !task.contains(home_str.as_ref()),
            "home path leaked into preflight reflex task: {task}"
        );
        assert!(task.contains("~/scratch/run.json"), "{task}");
        assert!(task.contains("~/notes.md"), "{task}");
    }
}
