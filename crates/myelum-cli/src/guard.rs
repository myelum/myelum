//! Offline deterministic safety guard subcommands (`myelum guard antibodies`, `loop-check`, `risk`).
//!
//! Strictly read-only, zero-egress, zero-unsafe, bounded input reads.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use myelum_core::HostTarget;
use serde_json::json;

use crate::guard_antibodies::{
    AntibodyHit, parse_unified_diff, scan_repo_root_report, scan_unified_diff,
};
use crate::guard_loop::{LoopVerdict, evaluate_trajectory, parse_trajectory};
use crate::guard_platform::{PlatformAdvisory, scan_diff_platform_advisories};

/// Maximum stdin payload accepted by `myelum guard` subcommands (2 MiB).
pub(crate) const MAX_GUARD_STDIN_BYTES: u64 = 2 * 1024 * 1024;

const GUARD_HELP: &str = "\
myelum guard - Offline deterministic safety invariants and commit defect risk scoring (zero-egress)

USAGE:
  myelum guard antibodies --stdin [--root <PATH>] [--json]
  myelum guard antibodies --root <PATH> [--json]
  myelum guard loop-check --stdin [--json]
  myelum guard risk --stdin [--root <PATH>] [--json] [--model small|nano] [--warn-threshold 0.65] [--fail-on-high]

SUBCOMMANDS:
  antibodies   Screen unified diffs or repository source trees for safety-invariant regressions
  loop-check   Detect edit doom loops via alpha-renamed patch IoR and integer CBF barriers
  risk         Score unified diff defect risk offline with integer-only VALENCE v1.0
";

const ANTIBODIES_HELP: &str = "\
myelum guard antibodies - Screen diffs or repo trees for safety-invariant violations

USAGE:
  myelum guard antibodies --stdin [--root <PATH>] [--json]
  myelum guard antibodies --root <PATH> [--json]
";

const LOOP_CHECK_HELP: &str = "\
myelum guard loop-check - Detect agent edit doom loops from a JSON trajectory on stdin

USAGE:
  myelum guard loop-check --stdin [--json]
";

/// Entrypoint for `myelum guard <subcmd> ...`.
pub fn run(args: &[OsString]) -> ExitCode {
    let Some(first) = args.first().and_then(|s| s.to_str()) else {
        let _ = io::stdout().write_all(GUARD_HELP.as_bytes());
        return ExitCode::SUCCESS;
    };
    match first {
        "-h" | "--help" | "help" => {
            let _ = io::stdout().write_all(GUARD_HELP.as_bytes());
            ExitCode::SUCCESS
        }
        "antibodies" => run_antibodies(&args[1..]),
        "loop-check" => run_loop_check(&args[1..]),
        "risk" => crate::guard_risk::run(&args[1..]),
        other => emit_error(&format!(
            "unknown guard subcommand '{other}'; run `myelum guard --help`"
        )),
    }
}

fn run_antibodies(args: &[OsString]) -> ExitCode {
    let mut use_stdin = false;
    let mut root: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(tok) = args[i].to_str() else {
            return emit_error("non-UTF-8 argument passed to `myelum guard antibodies`");
        };
        match tok {
            "-h" | "--help" => {
                let _ = io::stdout().write_all(ANTIBODIES_HELP.as_bytes());
                return ExitCode::SUCCESS;
            }
            "--stdin" => use_stdin = true,
            "--json" => {}
            "--root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return emit_error("--root requires a directory path");
                };
                root = Some(PathBuf::from(val));
            }
            other => {
                return emit_error(&format!(
                    "unknown flag '{other}' for `myelum guard antibodies`"
                ));
            }
        }
        i += 1;
    }

    let (hits, incomplete, advisories) = match (use_stdin, root) {
        (true, opt_root) => {
            if let Some(ref p) = opt_root
                && !p.is_dir()
            {
                return emit_error("guard --root target must be a directory");
            }
            match read_bounded_stdin(MAX_GUARD_STDIN_BYTES) {
                Ok(text) => {
                    let hits = scan_unified_diff(&text);
                    let units = parse_unified_diff(&text);
                    let ctx_root = opt_root.or_else(default_git_cwd);
                    let advisories = scan_diff_platform_advisories(
                        &units,
                        ctx_root.as_deref(),
                        HostTarget::current(),
                    );
                    (hits, false, advisories)
                }
                Err(msg) => return emit_error(&msg),
            }
        }
        (false, Some(path)) => match scan_repo_root_report(&path) {
            Ok(rep) => (rep.hits, rep.incomplete, Vec::new()),
            Err(msg) => return emit_error(&msg),
        },
        (false, None) => return emit_error("must specify either --stdin or --root <PATH>"),
    };

    emit_antibodies_json(&hits, incomplete, &advisories)
}

pub(crate) fn default_git_cwd() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    let has_git = cwd.ancestors().any(|dir| dir.join(".git").exists());
    has_git.then_some(cwd)
}

fn run_loop_check(args: &[OsString]) -> ExitCode {
    let mut use_stdin = false;
    for arg in args {
        let Some(tok) = arg.to_str() else {
            return emit_error("non-UTF-8 argument passed to `myelum guard loop-check`");
        };
        match tok {
            "-h" | "--help" => {
                let _ = io::stdout().write_all(LOOP_CHECK_HELP.as_bytes());
                return ExitCode::SUCCESS;
            }
            "--stdin" => use_stdin = true,
            "--json" => {}
            other => {
                return emit_error(&format!(
                    "unknown flag '{other}' for `myelum guard loop-check`"
                ));
            }
        }
    }
    if !use_stdin {
        return emit_error("`myelum guard loop-check` requires --stdin");
    }
    let raw = match read_bounded_stdin(MAX_GUARD_STDIN_BYTES) {
        Ok(text) => text,
        Err(msg) => return emit_error(&msg),
    };
    let traj = match parse_trajectory(&raw) {
        Ok(t) => t,
        Err(msg) => return emit_error(&msg),
    };
    let verdict = evaluate_trajectory(&traj);
    emit_loop_json(&verdict)
}

fn emit_loop_json(verdict: &LoopVerdict) -> ExitCode {
    let payload = json!({
        "v": 1,
        "ok": true,
        "data": verdict,
    });
    let _ = writeln!(io::stdout(), "{payload}");
    ExitCode::SUCCESS
}

pub(crate) fn read_bounded_stdin(limit: u64) -> Result<String, String> {
    let mut buf = Vec::new();
    io::stdin()
        .lock()
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed reading stdin: {err}"))?;
    if (buf.len() as u64) > limit {
        return Err(format!("stdin exceeds {limit} byte guard limit"));
    }
    String::from_utf8(buf).map_err(|_| "stdin must be valid UTF-8".to_owned())
}

fn emit_antibodies_json(
    hits: &[AntibodyHit],
    incomplete: bool,
    advisories: &[PlatformAdvisory],
) -> ExitCode {
    let payload = json!({
        "v": 1,
        "ok": true,
        "data": {
            "blocked": !hits.is_empty(),
            "incomplete": incomplete,
            "hits": hits,
            "advisories": advisories,
        }
    });
    let _ = writeln!(io::stdout(), "{payload}");
    ExitCode::SUCCESS
}

pub(crate) fn emit_error(message: &str) -> ExitCode {
    let payload = json!({
        "v": 1,
        "ok": false,
        "error": {
            "code": "INVALID_INPUT",
            "message": message,
        }
    });
    let _ = writeln!(io::stderr(), "{payload}");
    ExitCode::from(2)
}
