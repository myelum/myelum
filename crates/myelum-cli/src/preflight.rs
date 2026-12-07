//! In-process concurrent `myelum preflight`.
//!
//! Executes `myelum-memory` `boot` + `impact --blast` in strict read-only mode
//! concurrently with `myelum-reflex` `batch-preflight` (or instant zero-socket
//! deterministic local fallback when offline, `--no-reflex`, `.engram/no-egress`,
//! or air-gapped `--no-default-features`).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;
use engram::contract::{BootArgs, OperationV1, RequestBudget};
use myelum_core::{check_cwd_and_pwd_sentinel, check_no_egress_sentinel, scrub_home_paths};
use serde_json::{Value, json};

use crate::context::{
    ContextBuildParams, dispatch_impact_batched, dispatch_on, impact_paths_for,
    open_gated_ro_dispatcher,
};
use crate::context_build::build_context_from_memory;
use crate::dispatch::{RuntimeContext, emit_cli_error};
#[cfg(feature = "reflex")]
use crate::reflex_bridge::build_reflex_client;

#[derive(Debug, Parser)]
#[command(
    name = "myelum preflight",
    about = "Concurrent in-process boot + impact --blast + batch-preflight"
)]
struct PreflightArgs {
    /// Explicit registered project root (defaults to current working directory)
    #[arg(long)]
    root: Option<PathBuf>,

    /// Task or atom brief text for routing and memory reranking
    #[arg(long, default_value = "")]
    brief: String,

    /// Target file or crate paths for impact --blast and route risk detection (repeatable)
    #[arg(long = "path")]
    paths: Vec<String>,

    /// Optional role name or alias (e.g. api-builder, reviewer, scout)
    #[arg(long)]
    role: Option<String>,

    /// Optional requested starting tier (`low`, `medium`, `high`, `xhigh`)
    #[arg(long)]
    tier: Option<String>,

    /// Optional explicit context label (e.g. `cross`, `plan`)
    #[arg(long)]
    context: Option<String>,

    /// Token budget for `boot` (defaults to config.default_budget_tokens)
    #[arg(long)]
    budget: Option<usize>,

    /// Timeout override in milliseconds for reflex call (defaults to config.preflight_timeout_ms)
    #[arg(long)]
    timeout_ms: Option<u64>,

    /// Force zero-egress offline mode for this preflight call
    #[arg(long)]
    offline: bool,

    /// Emit compact single-line JSON
    #[arg(long)]
    compact: bool,

    /// Also build a unified AST-packed context section from boot + impact --blast
    #[arg(long)]
    pack: bool,

    /// Optional Git revision for `--pack` change-aware folding
    #[arg(long, value_name = "REV")]
    since: Option<String>,
}

/// Run `myelum preflight` in-process with zero subprocess forks.
pub fn run(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let started = Instant::now();
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("myelum preflight"));
    argv.extend(subargs.iter().cloned());

    let args = match PreflightArgs::try_parse_from(argv) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };

    let target_root = match resolve_target_root(args.root.as_deref()) {
        Ok(dir) => dir,
        Err(err) => return emit_cli_error(&err),
    };
    let effective_offline = compute_effective_offline(&args, &target_root, ctx);
    let budget_tokens = args
        .budget
        .unwrap_or(ctx.loaded.config.default_budget_tokens);

    let (boot_value, impact_value, reflex_output) =
        run_memory_and_reflex(&args, &target_root, ctx, effective_offline, budget_tokens);

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut payload = build_preflight_envelope(
        boot_value,
        impact_value,
        reflex_output,
        effective_offline,
        ctx.effective_reflex_enabled(),
        elapsed_ms,
    );
    if args.pack {
        attach_packed_section(&mut payload, &args, &target_root, budget_tokens, elapsed_ms);
    }

    let ok = payload.get("ok").and_then(Value::as_bool) == Some(true);
    let rendered = if args.compact {
        serde_json::to_string(&payload)
    } else {
        serde_json::to_string_pretty(&payload)
    };
    match rendered {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => emit_cli_error(&format!("failed to serialize preflight output: {err}")),
    }
}

fn run_memory_and_reflex(
    args: &PreflightArgs,
    target_root: &Path,
    ctx: &RuntimeContext,
    effective_offline: bool,
    budget_tokens: usize,
) -> (Value, Option<Value>, ReflexStageOutput) {
    // Share ONE gated strict read-only ledger open across boot + impact --blast.
    let mut shared_dispatcher = open_gated_ro_dispatcher(args.root.as_deref());
    let boot_value = match shared_dispatcher.as_mut() {
        Ok(dispatcher) => dispatch_on(
            dispatcher,
            OperationV1::Boot(BootArgs::default()),
            RequestBudget {
                tokens: Some(budget_tokens),
                bytes: None,
            },
        ),
        Err(err_val) => err_val.clone(),
    };
    let timeout_ms = args
        .timeout_ms
        .or(ctx.loaded.config.reflex.timeout_ms)
        .unwrap_or(ctx.loaded.config.preflight_timeout_ms);
    // `--pack` accepts `path:symbol` targets, which `impact` rejects unless stripped.
    let impact_paths = if args.pack {
        impact_paths_for(target_root, &args.paths)
    } else {
        args.paths.clone()
    };
    let (impact_value, reflex_output) = std::thread::scope(|scope| {
        let impact_handle = if impact_paths.is_empty() {
            None
        } else {
            let paths_ref = &impact_paths;
            let disp_res = shared_dispatcher;
            Some(scope.spawn(move || match disp_res {
                Ok(mut dispatcher) => dispatch_impact_batched(&mut dispatcher, paths_ref),
                Err(err_val) => err_val,
            }))
        };
        let reflex_res = run_reflex_stage(&boot_value, args, ctx, effective_offline, timeout_ms);
        let impact = impact_handle.map(|h| match h.join() {
            Ok(val) => val,
            Err(_) => json!({ "ok": false, "error": "impact worker panicked" }),
        });
        (impact, reflex_res)
    });
    (boot_value, impact_value, reflex_output)
}

fn attach_packed_section(
    payload: &mut Value,
    args: &PreflightArgs,
    target_root: &Path,
    budget_tokens: usize,
    elapsed_ms: u64,
) {
    let packed = if args.paths.is_empty() {
        json!({ "ok": false, "error": "--pack requires at least one --path" })
    } else {
        let params = ContextBuildParams {
            root: target_root,
            explicit_root: args.root.as_deref(),
            paths: &args.paths,
            skeletons: &[],
            budget_tokens,
            since: args.since.as_deref(),
            boot: &payload["boot"],
            impact: payload.get("impact").filter(|v| !v.is_null()),
            elapsed_ms,
        };
        match build_context_from_memory(&params) {
            Ok(val) => val,
            Err(err) => json!({ "ok": false, "error": scrub_home_paths(&err) }),
        }
    };
    let has_omitted = packed
        .get("impact_omitted_paths")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    if has_omitted && let Some(imp) = payload.get_mut("impact").and_then(Value::as_object_mut) {
        imp.insert("truncated".to_owned(), json!(true));
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("packed".to_owned(), packed);
    }
}

fn resolve_target_root(explicit: Option<&Path>) -> Result<PathBuf, String> {
    match explicit {
        Some(path) => Ok(path.to_path_buf()),
        None => std::env::current_dir()
            .map_err(|err| format!("failed to read current working directory: {err}")),
    }
}

fn compute_effective_offline(
    args: &PreflightArgs,
    target_root: &Path,
    ctx: &RuntimeContext,
) -> bool {
    if ctx.effective_offline() || args.offline {
        return true;
    }
    let root_sentinel = if args.root.is_none() {
        check_cwd_and_pwd_sentinel(target_root)
    } else {
        check_no_egress_sentinel(target_root)
    };
    if root_sentinel.is_blocked() {
        return true;
    }
    for raw_path in &args.paths {
        let candidate = target_root.join(raw_path);
        if check_no_egress_sentinel(&candidate).is_blocked() {
            return true;
        }
    }
    false
}

struct ReflexStageOutput {
    route: Value,
    filtered_boot: Option<Value>,
    sockets_dialed: u64,
    offline: bool,
}

#[cfg(feature = "reflex")]
fn run_reflex_stage(
    boot_value: &Value,
    args: &PreflightArgs,
    ctx: &RuntimeContext,
    effective_offline: bool,
    timeout_ms: u64,
) -> ReflexStageOutput {
    if !ctx.effective_reflex_enabled() {
        return local_fallback_route(
            effective_offline,
            "reflex disabled by config or --no-reflex",
        );
    }
    if boot_value.get("ok").and_then(Value::as_bool) != Some(true) {
        return local_fallback_route(
            effective_offline,
            "boot packet unavailable; skipped reflex batch-preflight",
        );
    }

    let opts = match build_batch_opts(args, effective_offline, timeout_ms) {
        Ok(o) => o,
        Err(err) => return reflex_error_output(effective_offline, &err, 0),
    };
    let client = match build_reflex_client(&ctx.loaded.config.reflex, effective_offline) {
        Ok(c) => c,
        Err(err) => return reflex_error_output(effective_offline, &err, 0),
    };

    let brief_text = if args.brief.trim().is_empty() {
        "session preflight"
    } else {
        args.brief.as_str()
    };
    let result = engram_reflex::batch_preflight(&client, boot_value, brief_text, &opts);
    let dialed = client.sockets_dialed();
    match result {
        Ok(res) => reflex_stage_from_batch(res, effective_offline, dialed),
        Err(err) => reflex_error_output(effective_offline, &err, dialed),
    }
}

#[cfg(feature = "reflex")]
fn reflex_stage_from_batch(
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
    args: &PreflightArgs,
    effective_offline: bool,
    timeout_ms: u64,
) -> Result<engram_reflex::BatchPreflightOptions, String> {
    use std::str::FromStr as _;

    let requested_tier = match args.tier.as_deref() {
        Some(raw) => Some(engram_reflex::Tier::from_str(raw)?),
        None => None,
    };
    Ok(engram_reflex::BatchPreflightOptions {
        role: args.role.clone(),
        context: args.context.clone(),
        paths: args.paths.clone(),
        requested_tier,
        manifest_path: None,
        playbooks_dir: None,
        roles_path: None,
        max_playbooks: None,
        min_score: None,
        min_hot: None,
        top_k: None,
        model: None,
        timeout_ms: Some(timeout_ms),
        offline: effective_offline,
    })
}

#[cfg(feature = "reflex")]
fn reflex_error_output(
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
fn run_reflex_stage(
    _boot_value: &Value,
    _args: &PreflightArgs,
    _ctx: &RuntimeContext,
    effective_offline: bool,
    _timeout_ms: u64,
) -> ReflexStageOutput {
    local_fallback_route(
        effective_offline,
        "air-gapped build without reflex feature; using deterministic local fallback",
    )
}

fn local_fallback_route(offline: bool, reason: &str) -> ReflexStageOutput {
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

fn build_preflight_envelope(
    raw_boot: Value,
    impact: Option<Value>,
    reflex: ReflexStageOutput,
    offline: bool,
    reflex_enabled: bool,
    elapsed_ms: u64,
) -> Value {
    let effective_offline = offline || reflex.offline;
    let boot = reflex.filtered_boot.unwrap_or(raw_boot);
    let boot_ok = boot.get("ok").and_then(Value::as_bool) == Some(true);
    json!({
        "ok": boot_ok,
        "schema": "myelum.preflight.v1",
        "offline": effective_offline,
        "reflex_enabled": reflex_enabled,
        "reflex_compiled": cfg!(feature = "reflex"),
        "sockets_dialed": reflex.sockets_dialed,
        "elapsed_ms": elapsed_ms,
        "boot": boot,
        "impact": impact,
        "route": reflex.route,
    })
}

#[cfg(all(test, feature = "reflex"))]
mod tests {
    use super::*;
    use engram_reflex::{
        BATCH_PREFLIGHT_SCHEMA, BatchPreflightResult, BatchRerankSection, BatchRerankStats,
        BatchRouteSection, RouteBackend, Tier,
    };

    #[test]
    fn envelope_propagates_rerank_boot_http_requests_and_offline() {
        let raw_boot = json!({
            "v": 1,
            "ok": true,
            "data": { "hot": [{ "id": "A" }, { "id": "B" }] }
        });
        let filtered = json!({
            "v": 1,
            "ok": true,
            "data": { "hot": [{ "id": "A" }] }
        });

        let sample = BatchPreflightResult {
            ok: true,
            schema: BATCH_PREFLIGHT_SCHEMA.to_owned(),
            backend: RouteBackend::OpenrouterDecisions,
            model: Some("perplexity/pplx-decider-v1.3:free".to_owned()),
            fallback_used: false,
            offline: false,
            latency_ms: 42,
            http_requests: 0,
            rerank: BatchRerankSection {
                boot: filtered.clone(),
                stats: BatchRerankStats {
                    total_hot: 2,
                    pinned: 1,
                    candidates: 1,
                    kept: 1,
                    kept_candidates: 0,
                    dropped: 1,
                    bytes_before: 100,
                    bytes_after: 50,
                    est_tokens_saved: 12,
                    fallback_used: false,
                    kept_scores: None,
                    dropped_scores: None,
                },
            },
            route: BatchRouteSection {
                top_playbooks: Vec::new(),
                playbook_scores: Vec::new(),
                min_tier: Tier::Medium,
                floor_applied: false,
                mcp_profile: "none".to_owned(),
                risk_flags: Vec::new(),
            },
            error: None,
        };

        // Case 1: `!res.offline` with `http_requests == 0` must report `sockets_dialed == 0`,
        // and top-level `boot` must be `res.rerank.boot` (filtered).
        let stage0 = reflex_stage_from_batch(sample.clone(), false, 0);
        let env0 = build_preflight_envelope(raw_boot.clone(), None, stage0, false, true, 10);
        assert_eq!(env0["ok"], true);
        assert_eq!(env0["boot"], filtered);
        assert_eq!(env0["sockets_dialed"], 0);
        assert_eq!(env0["offline"], false);

        // Case 2: `http_requests == 1` reports `sockets_dialed == 1`, and `res.offline == true`
        // propagates into top-level `offline == true`.
        let mut sample1 = sample;
        sample1.http_requests = 1;
        sample1.offline = true;
        let stage1 = reflex_stage_from_batch(sample1, false, 1);
        let env1 = build_preflight_envelope(raw_boot.clone(), None, stage1, false, true, 10);
        assert_eq!(env1["sockets_dialed"], 1);
        assert_eq!(env1["offline"], true);

        // Case 3: reflex error path preserves actual sockets dialed on both top-level and route.
        let err_stage = reflex_error_output(false, "provider returned HTTP 500", 2);
        let env_err = build_preflight_envelope(raw_boot, None, err_stage, false, true, 15);
        assert_eq!(env_err["sockets_dialed"], 2);
        assert_eq!(env_err["route"]["sockets_dialed"], 2);
        assert_eq!(env_err["route"]["ok"], false);
    }

    #[test]
    fn envelope_marks_ok_false_when_boot_failed() {
        let failed_boot = json!({
            "v": 1,
            "ok": false,
            "error": { "code": "unregistered_root", "message": "not registered" }
        });
        let stage = local_fallback_route(true, "boot unavailable");
        let env = build_preflight_envelope(failed_boot, None, stage, true, true, 5);
        assert_eq!(
            env["ok"], false,
            "top-level ok must be false when boot fails"
        );
    }
}
