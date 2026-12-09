//! Reflex batch-preflight stage and secret-safe path screening for `myelum preflight`.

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
    pub tier: Option<&'a str>,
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
            "boot packet unavailable; skipped reflex batch-preflight",
        );
    }
    if has_secret_input(req) {
        return reflex_error_output(
            true,
            "reflex blocked: preflight input failed secret screening",
            0,
        );
    }

    let opts = match build_batch_opts(req) {
        Ok(o) => o,
        Err(err) => return reflex_error_output(req.effective_offline, &err, 0),
    };
    let client = match build_reflex_client(&req.ctx.loaded.config.reflex, req.effective_offline) {
        Ok(c) => c,
        Err(err) => return reflex_error_output(req.effective_offline, &err, 0),
    };

    let brief_text = if req.brief.trim().is_empty() {
        "session preflight"
    } else {
        req.brief
    };
    let result = engram_reflex::batch_preflight(&client, req.boot_value, brief_text, &opts);
    let dialed = client.sockets_dialed();
    match result {
        Ok(res) => reflex_stage_from_batch(res, req.effective_offline, dialed),
        Err(err) => reflex_error_output(req.effective_offline, &err, dialed),
    }
}

#[cfg(feature = "reflex")]
pub(crate) fn reflex_stage_from_batch(
    res: engram_reflex::BatchPreflightResult,
    effective_offline: bool,
    client_sockets_dialed: u64,
) -> ReflexStageOutput {
    let filtered_boot = res.rerank.boot.is_object().then(|| res.rerank.boot.clone());
    let sockets_dialed = u64::from(res.http_requests).max(client_sockets_dialed);
    let offline = effective_offline || res.offline;
    let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({ "ok": false }));
    ReflexStageOutput {
        route: val,
        filtered_boot,
        sockets_dialed,
        offline,
    }
}

#[cfg(feature = "reflex")]
fn build_batch_opts(
    req: &ReflexStageRequest<'_>,
) -> Result<engram_reflex::BatchPreflightOptions, String> {
    let requested_tier = match req.tier {
        Some(raw) => Some(engram_reflex::Tier::from_str(raw)?),
        None => None,
    };
    Ok(engram_reflex::BatchPreflightOptions {
        role: req.role.map(str::to_owned),
        context: req.context.map(str::to_owned),
        paths: screen_reflex_paths(req.target_root, req.paths),
        requested_tier,
        manifest_path: None,
        playbooks_dir: None,
        roles_path: None,
        max_playbooks: None,
        min_score: None,
        min_hot: None,
        top_k: None,
        model: None,
        timeout_ms: Some(req.timeout_ms),
        offline: req.effective_offline,
    })
}

#[cfg(feature = "reflex")]
fn has_secret_input(req: &ReflexStageRequest<'_>) -> bool {
    myelum_core::detect_secret(req.brief).is_some()
        || req
            .role
            .is_some_and(|r| myelum_core::detect_secret(r).is_some())
        || req
            .context
            .is_some_and(|c| myelum_core::detect_secret(c).is_some())
}

#[cfg(feature = "reflex")]
fn screen_reflex_paths(target_root: &Path, raw_paths: &[String]) -> Vec<String> {
    let canon_root = target_root.canonicalize().ok();
    raw_paths
        .iter()
        .filter(|raw| !path_triggers_secret(target_root, canon_root.as_deref(), raw))
        .cloned()
        .collect()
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
