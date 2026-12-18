#![forbid(unsafe_code)]
//! Thin multi-call binary entrypoint for `myelum`.
//!
//! Inspects `argv[0]` to support transparent compatibility symlinks, routing all
//! entrypoints through unified `MyelumConfig` loading and trust enforcement:
//! - `engram` -> `myelum-memory`
//! - `engram-lens` -> `myelum-lens`
//! - `decide` -> `myelum-reflex` (fails closed in air-gapped `--no-default-features` builds)
//! - anything else -> unified `myelum` CLI router

mod accelerator;
mod activity;
mod cli_args;
mod compute;
mod commands {
    pub mod ensure;
    pub mod ensure_detect;
    pub mod init;
}
mod brief;
mod brief_policy;
mod brief_rank;
mod consent;
mod context;
mod context_build;
mod context_diag;
mod context_format;
mod context_hints;
mod context_impact;
mod context_ledger;
mod context_pack;
mod dispatch;
mod dispatch_canonical;
mod doctor;
mod engine;
mod engine_memory;
mod eval_bridge;
mod focus;
mod gather;
mod gather_cache;
mod gather_guard;
mod gather_outline_pack;
mod gather_seg;
mod guard;
mod guard_antibodies;
mod guard_diff_header;
mod guard_diff_parse;
mod guard_lexer;
mod guard_loop;
mod guard_loop_lex;
mod guard_platform;
mod guard_postimage;
mod guard_risk;
mod guard_risk_explain;
mod guard_risk_facts;
mod guard_rules;
mod guard_severity;
mod help_text;
mod hook;
mod hook_match;
mod hook_preflight;
mod hook_state;
mod hooks;
mod map;
mod map_diagnostics;
mod map_html;
mod map_imports;
mod map_layout;
mod map_lbvh;
mod map_scan;
mod map_scan_git;
mod map_topo;
mod map_webgl_js;
mod mcp_tools;
mod meter;
mod predict;
mod preflight;
mod preflight_reflex;
mod reflex_bridge;
mod resume;
mod token_worker;
mod tokens_compile;
mod trust;
mod verify;
mod verify_git;
mod verify_plan;

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    engram::transport::mcp::set_host_version(env!("CARGO_PKG_VERSION"));
    let invoked_as = args
        .first()
        .and_then(|raw| Path::new(raw).file_name())
        .and_then(|name| name.to_str())
        .map(strip_exe_suffix)
        .unwrap_or("myelum");
    if invoked_as != "engram" {
        mcp_tools::register_cli_mcp_tools();
    }
    run_multicall(args)
}

fn run_multicall(args: Vec<OsString>) -> ExitCode {
    let invoked_as = args
        .first()
        .and_then(|raw| Path::new(raw).file_name())
        .and_then(|name| name.to_str())
        .map(strip_exe_suffix)
        .unwrap_or("myelum");

    let op = activity::operation(invoked_as, args.get(1..).unwrap_or_default()).map(str::to_owned);
    let result = match invoked_as {
        "engram" => dispatch::run_engram_compat(args),
        "engram-lens" => dispatch::run_lens_compat(args),
        "decide" => dispatch::run_decide_compat(args),
        "myelum-ensure" => commands::ensure::run(args.get(1..).unwrap_or_default(), false),
        _ => dispatch::run(args),
    };
    if result == ExitCode::SUCCESS
        && let Some(name) = op
    {
        let _ = activity::record(&name);
    }
    result
}

fn strip_exe_suffix(name: &str) -> &str {
    name.strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"))
        .unwrap_or(name)
}
