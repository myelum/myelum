//! Multi-path and single-path dispatch for `myelum gather --outline`.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use crate::dispatch::{emit_cli_error, run_memory_direct};
use crate::dispatch_canonical::flag_in;
use crate::gather_guard::{ag_cap_active, check_ag_outline_cap, has_explicit_budget_flag};

const OUTLINE_VAL_FLAGS: &str =
    "--root --budget --max-tokens --budget-bytes --max-bytes --limit --cursor";
const OUTLINE_BUDGET_FLAGS: &[&str] =
    &["--budget", "--max-tokens", "--budget-bytes", "--max-bytes"];
const OUTLINE_NON_BUDGET_VALS: &[&str] = &["--root", "--path", "--file", "--limit", "--cursor"];

fn run_outline_captured(subargs: &[OsString]) -> (ExitCode, Option<String>) {
    let mut argv = Vec::with_capacity(subargs.len() + 2);
    argv.push(OsString::from("engram"));
    argv.push(OsString::from("outline"));
    argv.extend(subargs.iter().cloned());
    engram::transport::cli::run_outline_cli_captured(argv)
}

/// Dispatch `myelum gather --outline` to `engram outline` (single-path parity + multi-path NDJSON).
pub(super) fn run_gather_outline(args: &[OsString]) -> ExitCode {
    let (mut shared, mut cleaned, mut targets) = (Vec::new(), Vec::new(), Vec::new());
    let (mut has_cursor, mut after_dd, mut i) = (false, false, 0usize);

    while i < args.len() {
        let arg = &args[i];
        let tok = (!after_dd).then(|| arg.to_str()).flatten();
        match tok {
            Some("--") => {
                after_dd = true;
                cleaned.push(arg.clone());
                i += 1;
            }
            Some("--json") => {
                i += 1;
            }
            Some("--path" | "--file") => {
                cleaned.push(arg.clone());
                if let Some(val) = args.get(i + 1) {
                    cleaned.push(val.clone());
                    targets.push(val.clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Some(t) if t.starts_with("--path=") || t.starts_with("--file=") => {
                let val = t.split_once('=').map_or("", |(_, v)| v);
                cleaned.push(arg.clone());
                targets.push(OsString::from(val));
                i += 1;
            }
            Some(t) if flag_in(OUTLINE_VAL_FLAGS, t) => {
                has_cursor |= t == "--cursor";
                cleaned.push(arg.clone());
                shared.push(arg.clone());
                if let Some(val) = args.get(i + 1) {
                    cleaned.push(val.clone());
                    shared.push(val.clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Some(t) if t.starts_with('-') => {
                has_cursor |= t.starts_with("--cursor=");
                cleaned.push(arg.clone());
                shared.push(arg.clone());
                i += 1;
            }
            _ => {
                cleaned.push(arg.clone());
                targets.push(arg.clone());
                i += 1;
            }
        }
    }

    let explicit_budget =
        has_explicit_budget_flag(args, OUTLINE_BUDGET_FLAGS, OUTLINE_NON_BUDGET_VALS);
    if targets.len() > 1 && has_cursor {
        return emit_cli_error(
            "--cursor cannot be combined with multiple paths in `myelum gather --outline`",
        );
    }
    let invocations = build_invocations(shared, cleaned, targets);
    if !ag_cap_active(explicit_budget) {
        return run_outline_uncapped(&invocations);
    }
    run_outline_capped(&invocations, explicit_budget)
}

fn build_invocations(
    shared: Vec<OsString>,
    cleaned: Vec<OsString>,
    targets: Vec<OsString>,
) -> Vec<Vec<OsString>> {
    if targets.len() <= 1 {
        return vec![cleaned];
    }
    targets
        .into_iter()
        .map(|target| {
            let mut per_file = shared.clone();
            per_file.push(OsString::from("--"));
            per_file.push(target);
            per_file
        })
        .collect()
}

fn run_outline_uncapped(invocations: &[Vec<OsString>]) -> ExitCode {
    for inv in invocations {
        let code = run_memory_direct("outline", inv);
        if code != ExitCode::SUCCESS {
            return code;
        }
    }
    ExitCode::SUCCESS
}

fn run_outline_capped(invocations: &[Vec<OsString>], explicit_budget: bool) -> ExitCode {
    let mut buf = String::new();
    for inv in invocations {
        let (code, captured) = run_outline_captured(inv);
        if code != ExitCode::SUCCESS {
            return code;
        }
        if let Some(chunk) = captured {
            buf.push_str(&chunk);
        }
    }
    if let Err(msg) = check_ag_outline_cap(&buf, explicit_budget) {
        return emit_cli_error(&msg);
    }
    let mut stdout = io::stdout().lock();
    if stdout
        .write_all(buf.as_bytes())
        .and_then(|_| stdout.flush())
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
