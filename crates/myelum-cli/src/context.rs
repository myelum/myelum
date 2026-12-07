//! Unified `myelum context` command and shared context builder for `preflight --pack`.
//!
//! Reads `myelum-memory` (`boot` + `impact --blast`) over ONE shared strict read-only
//! ledger open, then feeds discovered callers and call-site lines into `engram-lens pack`
//! under a single unified token budget with a byte-stable session prelude.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use engram::app::{AppDispatcher, SystemClock};
use engram::contract::{
    BootArgs, ImpactArgs, OperationV1, RequestBudget, RequestV1, WIRE_VERSION, validate_request,
};
use engram::transport::cli_ops::resolve_bound_paths;
use engram_lens::{TargetSpec, estimate_tokens};
use myelum_core::scrub_home_paths;
use serde_json::{Value, json};

use crate::context_format::{
    BlastCallers, assemble_dynamic, build_stable_prelude, confine_existing_file,
    extract_blast_callers, format_blast_summary, format_hot_memories, join_prelude_and_dynamic,
    pack_code_section, trim_to_token_budget,
};
use crate::dispatch::{RuntimeContext, emit_cli_error};

#[derive(Debug, Parser)]
#[command(
    name = "myelum context",
    about = "Unified in-process memory + blast callers + AST-packed context under one token budget"
)]
struct ContextArgs {
    /// Explicit registered project root (defaults to current working directory)
    #[arg(long)]
    root: Option<PathBuf>,
    /// Target file (`path`) or symbol (`path:symbol`); repeatable
    #[arg(long = "path", required = true)]
    paths: Vec<String>,
    /// Unified token budget across prelude, packed code, memories, and blast radius
    #[arg(long)]
    budget: Option<usize>,
    /// Keep modified functions full relative to this Git revision while folding unchanged ones
    #[arg(long, value_name = "REV")]
    since: Option<String>,
    /// Emit structured JSON (`myelum.context.v1`) instead of plain prompt text
    #[arg(long)]
    json: bool,
    /// Emit compact single-line JSON (implies `--json`)
    #[arg(long)]
    compact: bool,
}

/// Inputs for building a unified context packet from already-fetched memory JSON.
pub struct ContextBuildParams<'a> {
    pub root: &'a Path,
    pub paths: &'a [String],
    pub budget_tokens: usize,
    pub since: Option<&'a str>,
    pub boot: &'a Value,
    pub impact: Option<&'a Value>,
    pub elapsed_ms: u64,
}

/// Run `myelum context` in-process using one shared strict read-only ledger open.
pub fn run(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let started = Instant::now();
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("myelum context"));
    argv.extend(subargs.iter().cloned());

    let args = match ContextArgs::try_parse_from(argv) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };
    let target_root = match resolve_root_dir(args.root.as_deref()) {
        Ok(dir) => dir,
        Err(err) => return emit_cli_error(&err),
    };
    let budget_tokens = args
        .budget
        .unwrap_or(ctx.loaded.config.default_budget_tokens)
        .max(1);
    let impact_paths: Vec<String> = args
        .paths
        .iter()
        .map(|raw| {
            TargetSpec::from_str(raw)
                .map(|spec| spec.path.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| raw.clone())
        })
        .collect();

    let (boot_value, impact_value) =
        run_boot_and_impact_single_open(args.root.as_deref(), &impact_paths, budget_tokens);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let params = ContextBuildParams {
        root: &target_root,
        paths: &args.paths,
        budget_tokens,
        since: args.since.as_deref(),
        boot: &boot_value,
        impact: Some(&impact_value),
        elapsed_ms,
    };
    let payload = match build_context_from_memory(&params) {
        Ok(v) => v,
        Err(err) => return emit_cli_error(&err),
    };
    emit_context_output(&payload, args.json || args.compact, args.compact)
}

fn emit_context_output(payload: &Value, as_json: bool, compact: bool) -> ExitCode {
    if !as_json {
        let text = payload["text"].as_str().unwrap_or("");
        let _ = io::stdout().write_all(text.as_bytes());
        return ExitCode::SUCCESS;
    }
    let rendered = if compact {
        serde_json::to_string(payload)
    } else {
        serde_json::to_string_pretty(payload)
    };
    match rendered {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            ExitCode::SUCCESS
        }
        Err(err) => emit_cli_error(&format!("failed to serialize context JSON: {err}")),
    }
}

/// Open ONE gated strict read-only `AppDispatcher` (skips `quick_check` when change stamp matches).
pub fn open_gated_ro_dispatcher(root: Option<&Path>) -> Result<AppDispatcher, Value> {
    let paths = resolve_bound_paths(root).map_err(|err| memory_error_json(&err))?;
    AppDispatcher::open_strict_read_only_gated(paths, Arc::new(SystemClock))
        .map_err(|err| memory_error_json(&err))
}

/// Dispatch one read-only memory operation against an already-open dispatcher.
pub fn dispatch_on(
    dispatcher: &mut AppDispatcher,
    op: OperationV1,
    budget: RequestBudget,
) -> Value {
    let req = match validate_request(RequestV1 {
        v: WIRE_VERSION,
        op,
        budget,
    }) {
        Ok(r) => r,
        Err(err) => return memory_error_json(&err),
    };
    let resp = dispatcher.dispatch(req);
    serde_json::from_str(&resp.json_with_lf).unwrap_or_else(|err| {
        json!({
            "v": WIRE_VERSION,
            "ok": false,
            "error": { "code": "internal_error", "message": format!("decode failed: {err}") }
        })
    })
}

/// Run `boot` and `impact --blast` over ONE shared strict read-only ledger open.
pub fn run_boot_and_impact_single_open(
    root: Option<&Path>,
    impact_paths: &[String],
    boot_budget: usize,
) -> (Value, Value) {
    let mut dispatcher = match open_gated_ro_dispatcher(root) {
        Ok(d) => d,
        Err(err_val) => return (err_val.clone(), err_val),
    };
    let boot = dispatch_on(
        &mut dispatcher,
        OperationV1::Boot(BootArgs::default()),
        RequestBudget {
            tokens: Some(boot_budget),
            bytes: None,
        },
    );
    let impact = dispatch_on(
        &mut dispatcher,
        OperationV1::Impact(ImpactArgs {
            paths: impact_paths.to_vec(),
            blast: true,
        }),
        RequestBudget::default(),
    );
    (boot, impact)
}

/// Assemble a byte-stable prelude + dynamic context packet strictly within `budget_tokens`.
pub fn build_context_from_memory(params: &ContextBuildParams<'_>) -> Result<Value, String> {
    let canon_root = params
        .root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize root {}: {e}", params.root.display()))?;
    let total_budget = params.budget_tokens.max(1);
    let target_specs = parse_target_specs(params.paths)?;
    let target_files = resolve_confined_targets(&target_specs, &canon_root)?;
    let blast = extract_blast_callers(params.impact, &canon_root, &target_files);

    let (prelude, pinned_ids) =
        build_stable_prelude(&canon_root, params.boot, &target_files, total_budget)?;
    let prelude_tokens = estimate_tokens(&prelude);
    let remaining = total_budget
        .saturating_sub(prelude_tokens)
        .saturating_sub(2);
    let mut dynamic = build_dynamic_tail(
        &canon_root,
        &target_specs,
        &blast,
        &pinned_ids,
        params,
        remaining,
    )?;
    let mut full_text = join_prelude_and_dynamic(&prelude, &dynamic);
    if estimate_tokens(&full_text) > total_budget {
        dynamic = trim_to_token_budget(&dynamic, remaining);
        full_text = join_prelude_and_dynamic(&prelude, &dynamic);
    }

    let call_sites_json: Vec<Value> = blast
        .call_sites
        .iter()
        .map(|cs| {
            json!({
                "path": cs.path.to_string_lossy().replace('\\', "/"),
                "lines": cs.lines,
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "schema": "myelum.context.v1",
        "budget_tokens": total_budget,
        "emitted_tokens": estimate_tokens(&full_text),
        "prelude_tokens": prelude_tokens,
        "dynamic_tokens": estimate_tokens(&dynamic),
        "targets": target_files.into_iter().collect::<Vec<_>>(),
        "callers": blast.callers,
        "call_sites": call_sites_json,
        "prelude": prelude,
        "dynamic": dynamic,
        "text": full_text,
        "boot_ok": params.boot.get("ok").and_then(Value::as_bool) == Some(true),
        "impact_ok": params.impact.and_then(|v| v.get("ok")).and_then(Value::as_bool) == Some(true),
        "elapsed_ms": params.elapsed_ms,
    }))
}

fn build_dynamic_tail(
    canon_root: &Path,
    target_specs: &[TargetSpec],
    blast: &BlastCallers,
    pinned_ids: &BTreeSet<String>,
    params: &ContextBuildParams<'_>,
    remaining: usize,
) -> Result<String, String> {
    let tail_cap = remaining.saturating_mul(30) / 100;
    let volatile_hot = format_hot_memories(params.boot, params.impact, pinned_ids, tail_cap / 2);
    let blast_summary = format_blast_summary(
        params.impact,
        tail_cap.saturating_sub(estimate_tokens(&volatile_hot)),
    );
    let tail_overhead = estimate_tokens(&volatile_hot)
        .saturating_add(estimate_tokens(&blast_summary))
        .saturating_add(16);
    let code_budget = remaining.saturating_sub(tail_overhead).max(16);
    let packed_code =
        pack_code_section(canon_root, target_specs, blast, params.since, code_budget)?;
    Ok(assemble_dynamic(
        &packed_code,
        &volatile_hot,
        &blast_summary,
    ))
}

fn parse_target_specs(raw_paths: &[String]) -> Result<Vec<TargetSpec>, String> {
    raw_paths
        .iter()
        .map(|raw| TargetSpec::from_str(raw))
        .collect()
}

fn resolve_confined_targets(
    specs: &[TargetSpec],
    canon_root: &Path,
) -> Result<BTreeSet<String>, String> {
    let mut files = BTreeSet::new();
    for spec in specs {
        let rel = confine_existing_file(&spec.path, canon_root).ok_or_else(|| {
            format!(
                "target path '{}' does not exist inside root",
                spec.raw.to_string_lossy()
            )
        })?;
        files.insert(rel);
    }
    Ok(files)
}

fn resolve_root_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    match explicit {
        Some(path) => Ok(path.to_path_buf()),
        None => std::env::current_dir()
            .map_err(|err| format!("failed to read current working directory: {err}")),
    }
}

fn memory_error_json(err: &engram::contract::DomainError) -> Value {
    json!({
        "v": WIRE_VERSION,
        "ok": false,
        "error": { "code": err.code, "message": scrub_home_paths(&err.message) }
    })
}
