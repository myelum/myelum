//! Multi-path and single-path dispatch for `myelum gather --outline`.

use std::ffi::OsString;
use std::process::ExitCode;

use crate::dispatch::{emit_cli_error, run_memory_direct};
use crate::dispatch_canonical::flag_in;

const OUTLINE_VAL_FLAGS: &str =
    "--root --budget --max-tokens --budget-bytes --max-bytes --limit --cursor";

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

    if targets.len() <= 1 {
        return run_memory_direct("outline", &cleaned);
    }
    if has_cursor {
        return emit_cli_error(
            "--cursor cannot be combined with multiple paths in `myelum gather --outline`",
        );
    }
    for target in targets {
        let mut per_file = shared.clone();
        per_file.push(OsString::from("--"));
        per_file.push(target);
        let code = run_memory_direct("outline", &per_file);
        if code != ExitCode::SUCCESS {
            return code;
        }
    }
    ExitCode::SUCCESS
}
