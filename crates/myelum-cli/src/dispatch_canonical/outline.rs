//! Multi-path and single-path dispatch for `myelum gather --outline`.

#[path = "outline_format.rs"]
mod outline_format;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use myelum_core::detect_secret;

use self::outline_format::{
    OutlineMode, OutlineRootCtx, format_compact_outline, format_unchanged_marker,
    outline_receipt_key, parse_outline_envelope,
};
use crate::dispatch::{emit_cli_error, run_memory_direct};
use crate::dispatch_canonical::flag_in;
use crate::gather_cache::{Ledger, environment_scope};
use crate::gather_guard::{AG_RUN_COMMAND_MAX_BYTES, ag_cap_active, has_explicit_budget_flag};
use crate::gather_outline_pack::pack_ag_outline_tracked;

const OUTLINE_VAL_FLAGS: &str =
    "--root --budget --max-tokens --budget-bytes --max-bytes --limit --cursor";
const OUTLINE_BUDGET_FLAGS: &[&str] =
    &["--budget", "--max-tokens", "--budget-bytes", "--max-bytes"];
const OUTLINE_NON_BUDGET_VALS: &[&str] = &[
    "--root",
    "--path",
    "--file",
    "--limit",
    "--cursor",
    "--session",
];
const SECRET_BLOCK_MSG: &str = "selection blocked by secret screening";

#[derive(Default)]
struct ParsedOutlineCli {
    shared: Vec<OsString>,
    cleaned: Vec<OsString>,
    targets: Vec<OsString>,
    explicit_json: bool,
    explicit_compact: bool,
    explicit_root: Option<PathBuf>,
    session: Option<String>,
    fresh: bool,
    no_cache: bool,
    include_calls: bool,
    limit: Option<String>,
    has_cursor: bool,
}

struct PreparedOutline {
    label: String,
    chunk: String,
    pending_receipt: Option<(String, String)>,
}

fn run_outline_captured(subargs: &[OsString]) -> (ExitCode, Option<String>) {
    let mut argv = Vec::with_capacity(subargs.len() + 2);
    argv.push(OsString::from("engram"));
    argv.push(OsString::from("outline"));
    argv.extend(subargs.iter().cloned());
    engram::transport::cli::run_outline_cli_captured(argv)
}

fn push_shared_val_flag(
    out: &mut ParsedOutlineCli,
    arg: &OsString,
    t: &str,
    val: Option<&OsString>,
) {
    out.has_cursor |= t == "--cursor";
    out.cleaned.push(arg.clone());
    out.shared.push(arg.clone());
    if let Some(v) = val {
        match t {
            "--root" => out.explicit_root = Some(PathBuf::from(v)),
            "--limit" => out.limit = Some(v.to_string_lossy().into_owned()),
            _ => {}
        }
        out.cleaned.push(v.clone());
        out.shared.push(v.clone());
    }
}

fn push_shared_flag(out: &mut ParsedOutlineCli, arg: &OsString, t: &str) {
    out.has_cursor |= t.starts_with("--cursor=");
    out.include_calls |= t == "--include-calls";
    if let Some(val) = t.strip_prefix("--root=") {
        out.explicit_root = Some(PathBuf::from(val));
    } else if let Some(val) = t.strip_prefix("--limit=") {
        out.limit = Some(val.to_owned());
    }
    out.cleaned.push(arg.clone());
    out.shared.push(arg.clone());
}

fn parse_outline_args(args: &[OsString]) -> Result<ParsedOutlineCli, String> {
    let mut out = ParsedOutlineCli::default();
    let (mut after_dd, mut i) = (false, 0usize);

    while i < args.len() {
        let arg = &args[i];
        let tok = (!after_dd).then(|| arg.to_str()).flatten();
        match tok {
            Some("--") => {
                after_dd = true;
                out.cleaned.push(arg.clone());
                i += 1;
            }
            Some("--json") => {
                out.explicit_json = true;
                i += 1;
            }
            Some("--compact") => {
                out.explicit_compact = true;
                i += 1;
            }
            Some("--fresh") => {
                out.fresh = true;
                i += 1;
            }
            Some("--no-cache") => {
                out.no_cache = true;
                i += 1;
            }
            Some("--session") => {
                let Some(val) = args.get(i + 1) else {
                    return Err("--session requires a value".into());
                };
                out.session = Some(val.to_string_lossy().into_owned());
                i += 2;
            }
            Some(t) if t.starts_with("--session=") => {
                let val = t.split_once('=').map_or("", |(_, v)| v);
                out.session = Some(val.to_owned());
                i += 1;
            }
            Some("--path" | "--file") => {
                out.cleaned.push(arg.clone());
                if let Some(val) = args.get(i + 1) {
                    out.cleaned.push(val.clone());
                    out.targets.push(val.clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Some(t) if t.starts_with("--path=") || t.starts_with("--file=") => {
                let val = t.split_once('=').map_or("", |(_, v)| v);
                out.cleaned.push(arg.clone());
                out.targets.push(OsString::from(val));
                i += 1;
            }
            Some(t) if flag_in(OUTLINE_VAL_FLAGS, t) => {
                let val = args.get(i + 1);
                push_shared_val_flag(&mut out, arg, t, val);
                i += if val.is_some() { 2 } else { 1 };
            }
            Some(t) if t.starts_with('-') => {
                push_shared_flag(&mut out, arg, t);
                i += 1;
            }
            _ => {
                out.cleaned.push(arg.clone());
                out.targets.push(arg.clone());
                i += 1;
            }
        }
    }
    Ok(out)
}

/// Dispatch `myelum gather --outline` to `engram outline` with compact AG formatting,
/// session delta caching, dual `detect_secret` screening, and `<=9,200B` AG auto-packing.
pub(super) fn run_gather_outline(args: &[OsString]) -> ExitCode {
    let parsed = match parse_outline_args(args) {
        Ok(p) => p,
        Err(msg) => return emit_cli_error(&msg),
    };
    if parsed.explicit_json && parsed.explicit_compact {
        return emit_cli_error("--compact cannot be used with --json");
    }
    if parsed.session.is_some() && parsed.no_cache {
        return emit_cli_error("--session cannot be used with --no-cache");
    }
    if parsed.targets.len() > 1 && parsed.has_cursor {
        return emit_cli_error(
            "--cursor cannot be combined with multiple paths in `myelum gather --outline`",
        );
    }

    let explicit_budget =
        has_explicit_budget_flag(args, OUTLINE_BUDGET_FLAGS, OUTLINE_NON_BUDGET_VALS);
    let ag_cap = ag_cap_active(explicit_budget);
    let mode = if parsed.explicit_compact || (ag_cap && !parsed.explicit_json) {
        OutlineMode::Compact
    } else {
        OutlineMode::Json
    };
    let scope = if parsed.no_cache {
        None
    } else {
        parsed.session.clone().or_else(environment_scope)
    };
    let can_cache = !parsed.has_cursor && scope.is_some();
    let invocations = build_invocations(parsed.shared, parsed.cleaned, &parsed.targets);

    if !ag_cap && mode == OutlineMode::Json && !can_cache {
        return run_outline_uncapped(&invocations);
    }
    run_outline_managed(
        &invocations,
        mode,
        ag_cap,
        can_cache,
        scope.as_deref(),
        parsed.fresh,
        parsed.include_calls,
        parsed.limit.as_deref(),
        parsed.explicit_root.as_deref(),
    )
}

fn build_invocations(
    shared: Vec<OsString>,
    cleaned: Vec<OsString>,
    targets: &[OsString],
) -> Vec<(String, Vec<OsString>)> {
    if targets.len() <= 1 {
        let lbl = targets
            .first()
            .map(|t| t.to_string_lossy().into_owned())
            .unwrap_or_else(|| "outline".into());
        return vec![(lbl, cleaned)];
    }
    targets
        .iter()
        .map(|target| {
            let mut per_file = shared.clone();
            per_file.push(OsString::from("--"));
            per_file.push(target.clone());
            (target.to_string_lossy().into_owned(), per_file)
        })
        .collect()
}

fn run_outline_uncapped(invocations: &[(String, Vec<OsString>)]) -> ExitCode {
    for (_, inv) in invocations {
        let code = run_memory_direct("outline", inv);
        if code != ExitCode::SUCCESS {
            return code;
        }
    }
    ExitCode::SUCCESS
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit outline dispatch options avoid hidden state"
)]
fn run_outline_managed(
    invocations: &[(String, Vec<OsString>)],
    mode: OutlineMode,
    ag_cap: bool,
    can_cache: bool,
    scope: Option<&str>,
    fresh: bool,
    include_calls: bool,
    limit: Option<&str>,
    explicit_root: Option<&std::path::Path>,
) -> ExitCode {
    let mut ledger = if can_cache {
        Ledger::open(scope)
    } else {
        Ledger::open(None)
    };
    let root_ctx = OutlineRootCtx::open(explicit_root);
    let mut entries = Vec::with_capacity(invocations.len());

    for (lbl, inv) in invocations {
        let (code, captured) = run_outline_captured(inv);
        if code != ExitCode::SUCCESS {
            return code;
        }
        let Some(raw) = captured else {
            continue;
        };
        if detect_secret(&raw).is_some() {
            return emit_cli_error(SECRET_BLOCK_MSG);
        }
        let prepared = match prepare_outline_entry(
            lbl,
            raw,
            mode,
            &root_ctx,
            can_cache,
            &ledger,
            fresh,
            include_calls,
            limit,
        ) {
            Ok(p) => p,
            Err(msg) => return emit_cli_error(&msg),
        };
        if detect_secret(&prepared.chunk).is_some() {
            return emit_cli_error(SECRET_BLOCK_MSG);
        }
        entries.push(prepared);
    }

    let (output, complete_indices) = if ag_cap {
        let refs: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e.label.as_str(), e.chunk.as_str()))
            .collect();
        match pack_ag_outline_tracked(&refs, AG_RUN_COMMAND_MAX_BYTES) {
            Ok(p) => (p.text, p.complete_indices),
            Err(msg) => return emit_cli_error(&msg),
        }
    } else {
        let total: usize = entries.iter().map(|e| e.chunk.len()).sum();
        let mut all = String::with_capacity(total);
        for e in &entries {
            all.push_str(&e.chunk);
        }
        let indices = (0..entries.len()).collect();
        (all, indices)
    };

    if detect_secret(&output).is_some() {
        return emit_cli_error(SECRET_BLOCK_MSG);
    }

    let mut stdout = io::stdout().lock();
    if stdout
        .write_all(output.as_bytes())
        .and_then(|_| stdout.flush())
        .is_err()
    {
        return ExitCode::FAILURE;
    }

    if can_cache && ledger.enabled() {
        let mut dirty = false;
        for idx in complete_indices {
            if let Some((key, blob)) = entries[idx].pending_receipt.as_ref() {
                ledger.remember_metadata(key, blob);
                dirty = true;
            }
        }
        if dirty {
            let _ = ledger.save();
        }
    }
    ExitCode::SUCCESS
}

#[expect(
    clippy::too_many_arguments,
    reason = "single-entry outline preparation combines envelope parsing and cache lookup"
)]
fn prepare_outline_entry(
    label: &str,
    raw: String,
    mode: OutlineMode,
    root_ctx: &OutlineRootCtx,
    can_cache: bool,
    ledger: &Ledger,
    fresh: bool,
    include_calls: bool,
    limit: Option<&str>,
) -> Result<PreparedOutline, String> {
    let env = parse_outline_envelope(&raw, label)?;
    let receipt = if can_cache && env.is_complete_verified {
        env.blob.as_ref().map(|blob| {
            let key =
                outline_receipt_key(&root_ctx.root_key, mode, include_calls, limit, &env.path);
            (key, blob.clone())
        })
    } else {
        None
    };
    let is_hit = !fresh
        && receipt
            .as_ref()
            .is_some_and(|(key, blob)| ledger.matches_metadata(key, blob));
    let chunk = if is_hit {
        format_unchanged_marker(mode, &env.path)
    } else if mode == OutlineMode::Compact {
        let line_count = root_ctx.line_count(&env.path);
        format_compact_outline(&env, line_count)
    } else if raw.ends_with('\n') {
        raw
    } else {
        format!("{raw}\n")
    };
    Ok(PreparedOutline {
        label: env.path,
        chunk,
        pending_receipt: (!is_hit).then_some(receipt).flatten(),
    })
}
