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
const DEFAULT_PREFLIGHT_TOP_K: usize = 12;
#[cfg(feature = "reflex")]
const DEFAULT_PREFLIGHT_MIN_SCORE: f64 = 1.5;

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
    pub role: Option<&'a str>,
    pub context: Option<&'a str>,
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

    let client = match build_reflex_client(&req.ctx.loaded.config.reflex, req.effective_offline) {
        Ok(c) => c,
        Err(err) => return reflex_error_output(req.effective_offline, &err, 0),
    };

    let task = if req.brief.trim().is_empty() {
        "session preflight"
    } else {
        req.brief
    };
    let opts = engram_reflex::WorkflowOptions {
        provider: None,
        model: None,
        timeout_ms: Some(req.timeout_ms),
        dry_run: false,
        offline: req.effective_offline,
    };
    let result = engram_reflex::rerank_engram(
        &client,
        req.boot_value,
        task,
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
    if myelum_core::detect_secret(req.brief).is_some()
        || req
            .role
            .is_some_and(|r| myelum_core::detect_secret(r).is_some())
        || req
            .context
            .is_some_and(|c| myelum_core::detect_secret(c).is_some())
    {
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
pub(crate) fn run_reflex_stage(req: &ReflexStageRequest<'_>) -> ReflexStageOutput {
    local_fallback_route(
        req.effective_offline,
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
