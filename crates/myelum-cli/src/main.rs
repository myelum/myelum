#![forbid(unsafe_code)]
//! Thin multi-call binary entrypoint for `myelum`.
//!
//! Inspects `argv[0]` to support transparent compatibility symlinks:
//! - `engram` -> `myelum-memory`
//! - `engram-lens` -> `myelum-lens`
//! - `decide` -> `myelum-reflex` (fails closed in air-gapped `--no-default-features` builds)
//! - anything else -> unified `myelum` CLI router

mod dispatch;
mod doctor;
mod preflight;
mod reflex_bridge;

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    run_multicall(args)
}

fn run_multicall(args: Vec<OsString>) -> ExitCode {
    let invoked_as = args
        .first()
        .and_then(|raw| Path::new(raw).file_name())
        .and_then(|name| name.to_str())
        .map(strip_exe_suffix)
        .unwrap_or("myelum");

    match invoked_as {
        "engram" => engram::transport::cli::run_cli_from_args(args),
        "engram-lens" => engram_lens::run_cli_from_args(args),
        "decide" => run_decide_compat(args),
        _ => dispatch::run(args),
    }
}

fn strip_exe_suffix(name: &str) -> &str {
    name.strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"))
        .unwrap_or(name)
}

#[cfg(feature = "reflex")]
fn run_decide_compat(args: Vec<OsString>) -> ExitCode {
    engram_reflex::run_cli_from_args(args)
}

#[cfg(not(feature = "reflex"))]
fn run_decide_compat(_args: Vec<OsString>) -> ExitCode {
    dispatch::emit_cli_error(
        "reflex feature is disabled in this air-gapped myelum build; rebuild with --features reflex",
    )
}
