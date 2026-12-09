//! Unified `myelum` top-level flag parsing, compat symlink policy routing, and subcommand dispatch.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use myelum_core::{LoadedConfig, MyelumConfig, sanitize_urls_in_text, scrub_home_paths};
use serde_json::json;

#[cfg(feature = "reflex")]
use crate::cli_args::has_offline_flag;
use crate::cli_args::{
    extract_anchor_root, has_enable_visual_flag, is_help_or_version_only, parse_top_flags,
    requests_visual_command, resolve_lens_subcommand,
};
use crate::{context, doctor, hook, preflight, telemetry_report, trust};

/// Effective runtime options after merging `myelum.toml`, environment, sentinel, and CLI flags.
#[derive(Debug, Clone)]
pub struct RuntimeContext {
    pub loaded: LoadedConfig,
    pub explicit_config: Option<PathBuf>,
    pub cli_offline: bool,
    pub cli_no_reflex: bool,
    pub cli_enable_visual: bool,
}

impl RuntimeContext {
    /// True when zero-egress offline mode is active from any source.
    #[must_use]
    pub fn effective_offline(&self) -> bool {
        self.loaded.config.offline || self.cli_offline
    }

    /// True when reflex is both compiled in and enabled at runtime.
    #[must_use]
    pub fn effective_reflex_enabled(&self) -> bool {
        cfg!(feature = "reflex") && self.loaded.config.reflex_enabled && !self.cli_no_reflex
    }

    /// True when closed-world multimodal `visual-check` / `--media` is explicitly enabled.
    #[must_use]
    pub fn effective_visual_enabled(&self) -> bool {
        self.loaded.config.visual_enabled || self.cli_enable_visual
    }

    /// Scrubbed list of active zero-egress offline reasons (including `--offline`).
    #[must_use]
    pub fn offline_reasons(&self) -> Vec<String> {
        let mut reasons: Vec<String> = self
            .loaded
            .offline_reasons
            .iter()
            .map(|r| scrub_home_paths(r))
            .collect();
        if self.cli_offline {
            let cli_reason = "offline mode enabled via --offline";
            if !reasons.iter().any(|r| r == cli_reason) {
                reasons.push(cli_reason.to_owned());
            }
        }
        reasons
    }
}

/// Entrypoint for unified `myelum` invocation (after `argv[0]` multi-call check).
pub fn run(args: Vec<OsString>) -> ExitCode {
    let (flags, rest) = match parse_top_flags(args.get(1..).unwrap_or(&[])) {
        Ok(parsed) => parsed,
        Err(msg) => return emit_cli_error(&msg),
    };

    if flags.version {
        let _ = writeln!(io::stdout(), "myelum {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if flags.help || rest.is_empty() {
        let _ = io::stdout().write_all(HELP_TEXT.as_bytes());
        return ExitCode::SUCCESS;
    }

    let Some(subcmd) = rest[0].to_str() else {
        return emit_cli_error("subcommand must be valid UTF-8");
    };
    let subargs = &rest[1..];

    // `myelum trust` must operate even when the target project myelum.toml is untrusted.
    if subcmd == "trust" {
        return trust::run(subargs);
    }

    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            return emit_cli_error(&format!("failed to read current working directory: {err}"));
        }
    };
    let allow_repo = matches!(subcmd, "decide" | "review-risk");
    let anchor_root = extract_anchor_root(subargs, allow_repo);

    let loaded = if subcmd == "doctor" {
        MyelumConfig::load_diagnostic_for_root(
            flags.config.as_deref(),
            &cwd,
            anchor_root.as_deref(),
        )
    } else {
        MyelumConfig::load_for_root(flags.config.as_deref(), &cwd, anchor_root.as_deref())
    };
    let loaded = match loaded {
        Ok(cfg) => cfg,
        Err(err) => return emit_cli_error(&err),
    };
    let ctx = RuntimeContext {
        loaded,
        explicit_config: flags.config,
        cli_offline: flags.offline,
        cli_no_reflex: flags.no_reflex,
        cli_enable_visual: flags.enable_visual,
    };

    dispatch_subcommand(subcmd, subargs, &ctx)
}

/// Compat entrypoint for `argv[0] = engram` routed through `MyelumConfig` validation.
pub fn run_engram_compat(args: Vec<OsString>) -> ExitCode {
    let subargs = args.get(1..).unwrap_or(&[]);
    if is_help_or_version_only(subargs) {
        return engram::transport::cli::run_cli_from_args(args);
    }
    let anchor = extract_anchor_root(subargs, false);
    if let Err(err) = load_compat_context(anchor.as_deref()) {
        return emit_cli_error(&err);
    }
    engram::transport::cli::run_cli_from_args(args)
}

/// Compat entrypoint for `argv[0] = engram-lens` enforcing `MyelumConfig` offline + trust policy.
pub fn run_lens_compat(args: Vec<OsString>) -> ExitCode {
    let subargs = args.get(1..).unwrap_or(&[]);
    if is_help_or_version_only(subargs) {
        return engram_lens::run_cli_from_args(args);
    }
    let ctx = match load_compat_context(None) {
        Ok(c) => c,
        Err(err) => return emit_cli_error(&err),
    };
    let resolved = resolve_lens_subcommand(subargs);
    if let Some(code) = check_lens_http_policy(resolved, &ctx) {
        return code;
    }
    engram_lens::run_cli_from_args(args)
}

/// Compat entrypoint for `argv[0] = decide` enforcing identical `MyelumConfig` policy.
pub fn run_decide_compat(args: Vec<OsString>) -> ExitCode {
    let subargs = args.get(1..).unwrap_or(&[]);
    if !cfg!(feature = "reflex") {
        return emit_cli_error(
            "reflex feature is disabled in this air-gapped myelum build; rebuild with --features reflex",
        );
    }
    if is_help_or_version_only(subargs) {
        #[cfg(feature = "reflex")]
        return engram_reflex::run_cli_from_args(args);
    }
    let anchor = extract_anchor_root(subargs, true);
    let ctx = match load_compat_context(anchor.as_deref()) {
        Ok(c) => c,
        Err(err) => return emit_cli_error(&err),
    };
    run_reflex_subcommand(subargs, &ctx)
}

fn load_compat_context(anchor_root: Option<&Path>) -> Result<RuntimeContext, String> {
    let cwd = std::env::current_dir()
        .map_err(|err| format!("failed to read current working directory: {err}"))?;
    let loaded = MyelumConfig::load_for_root(None, &cwd, anchor_root)?;
    Ok(RuntimeContext {
        loaded,
        explicit_config: None,
        cli_offline: false,
        cli_no_reflex: false,
        cli_enable_visual: false,
    })
}

fn dispatch_subcommand(subcmd: &str, subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    match subcmd {
        "context" => context::run(subargs, ctx),
        "hook" => hook::run(subargs, ctx),
        "preflight" => preflight::run(subargs, ctx),
        "telemetry" if subargs.first().and_then(|s| s.to_str()) == Some("report") => {
            telemetry_report::run(&subargs[1..])
        }
        "config" => doctor::run_config(subargs, ctx),
        "doctor" => doctor::run_doctor(subargs, ctx),

        "memory" => run_memory_subcommand(subargs),
        "boot" | "brief" | "remember" | "recall" | "outline" | "impact" | "handoff"
        | "handoff-save" | "ticket" | "activity" | "preflight-diff" | "telemetry" | "admin"
        | "mcp" => run_memory_direct(subcmd, subargs),

        "lens" => run_lens_subcommand(subargs, ctx),
        "pack" | "ci-slice" => run_lens_direct(subcmd, subargs),

        "decide" => run_reflex_subcommand(subargs, ctx),
        "route" | "rerank" | "rerank-engram" | "extract" | "batch-preflight" | "visual-check" => {
            run_reflex_direct(subcmd, subargs, ctx)
        }

        other => emit_cli_error(&format!(
            "unknown myelum subcommand '{other}'; run `myelum --help` for usage"
        )),
    }
}

fn run_memory_subcommand(subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("engram"));
    argv.extend(subargs.iter().cloned());
    engram::transport::cli::run_cli_from_args(argv)
}

fn run_memory_direct(subcmd: &str, subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 2);
    argv.push(OsString::from("engram"));
    argv.push(OsString::from(subcmd));
    argv.extend(subargs.iter().cloned());
    engram::transport::cli::run_cli_from_args(argv)
}

fn emit_lens_offline_error(ctx: &RuntimeContext) -> ExitCode {
    let reasons = ctx.offline_reasons();
    let detail = if reasons.is_empty() {
        "offline mode active".to_owned()
    } else {
        reasons.join("; ")
    };
    emit_cli_error(&format!(
        "lens http-probe blocked by zero-egress offline mode ({detail})"
    ))
}

fn check_lens_http_policy(
    resolved: Option<(usize, &str)>,
    ctx: &RuntimeContext,
) -> Option<ExitCode> {
    if !matches!(resolved.map(|(_, cmd)| cmd), Some("http" | "http-probe")) {
        return None;
    }
    if ctx.effective_offline() {
        return Some(emit_lens_offline_error(ctx));
    }
    if !cfg!(feature = "reflex") {
        return Some(emit_cli_error(
            "lens http-probe is disabled in this air-gapped myelum build; rebuild with --features reflex",
        ));
    }
    None
}

fn run_lens_subcommand(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let resolved = resolve_lens_subcommand(subargs);
    if let Some(code) = check_lens_http_policy(resolved, ctx) {
        return code;
    }

    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("engram-lens"));
    for (idx, arg) in subargs.iter().enumerate() {
        if let Some((subcmd_idx, subcmd)) = resolved
            && idx == subcmd_idx
        {
            let mapped = match subcmd {
                "log" => "ci-slice",
                "http" => "http-probe",
                "pdf" => "pdf-text",
                "cargo" => "run-check",
                "fs" => "files",
                _ => "",
            };
            argv.push(if mapped.is_empty() {
                arg.clone()
            } else {
                OsString::from(mapped)
            });
        } else {
            argv.push(arg.clone());
        }
    }
    engram_lens::run_cli_from_args(argv)
}

fn run_lens_direct(subcmd: &str, subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 2);
    argv.push(OsString::from("engram-lens"));
    argv.push(OsString::from(subcmd));
    argv.extend(subargs.iter().cloned());
    engram_lens::run_cli_from_args(argv)
}

fn run_reflex_direct(subcmd: &str, subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    let mapped = if subcmd == "rerank" {
        "rerank-engram"
    } else {
        subcmd
    };
    let mut combined = Vec::with_capacity(subargs.len() + 1);
    combined.push(OsString::from(mapped));
    combined.extend(subargs.iter().cloned());
    run_reflex_subcommand(&combined, ctx)
}

fn run_reflex_subcommand(subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    if !cfg!(feature = "reflex") {
        return emit_cli_error(
            "reflex feature is disabled in this air-gapped myelum build; rebuild with --features reflex",
        );
    }
    if !ctx.effective_reflex_enabled() {
        return emit_cli_error(
            "reflex is disabled (--no-reflex, MYELUM_NO_REFLEX, or reflex.enabled = false in myelum.toml)",
        );
    }
    let effective_visual = ctx.effective_visual_enabled() || has_enable_visual_flag(subargs);
    if requests_visual_command(subargs) && !effective_visual {
        return emit_cli_error(
            "visual-check / multimodal media is strictly opt-in; pass --enable-visual or set [visual] enabled = true in myelum.toml",
        );
    }

    #[cfg(feature = "reflex")]
    {
        let mut argv = Vec::with_capacity(subargs.len() + 2);
        argv.push(OsString::from("decide"));
        if ctx.effective_offline() && !has_offline_flag(subargs) {
            argv.push(OsString::from("--offline"));
        }
        argv.extend(subargs.iter().cloned());
        engram_reflex::run_cli_from_args_with_policy(
            argv,
            Some(&ctx.loaded.config.reflex),
            effective_visual,
        )
    }

    #[cfg(not(feature = "reflex"))]
    {
        let _ = (subargs, effective_visual);
        emit_cli_error("reflex feature is disabled in this air-gapped myelum build")
    }
}

/// Emit a scrubbed structured JSON error on stderr and return exit code 2.
pub fn emit_cli_error(message: &str) -> ExitCode {
    let scrubbed = scrub_home_paths(&sanitize_urls_in_text(&myelum_core::safe_text_label(
        message,
    )));
    let payload = json!({ "ok": false, "error": scrubbed });
    let _ = writeln!(io::stderr(), "{payload}");
    ExitCode::from(2)
}

const HELP_TEXT: &str = "\
myelum - Unified local project memory, AST context packer, and optional System-1 reflex CLI

USAGE:
  myelum [TOP-LEVEL FLAGS] <COMMAND> [ARGS...]

TOP-LEVEL FLAGS:
  --config <PATH>     Load configuration from explicit myelum.toml path
  --offline           Enforce zero-egress offline mode (no outbound HTTP)
  --no-reflex         Disable System-1 reflex commands (fail closed)
  --enable-visual     Explicitly opt into closed-world visual-check / --media
  -V, --version       Print version
  -h, --help          Print this help message

UNIFIED COMMANDS:
  context             Byte-stable prelude + blast callers + AST-packed target context
  hook <event>        Native in-process Claude Code / Antigravity hook handler
  preflight           Concurrent in-process boot + impact --blast + batch-preflight [--pack]
  telemetry report    Measured token savings, hit rates, and median latencies from telemetry.db
  config <show|init>  Inspect effective config or write starter myelum.toml
  trust               Pin, inspect (--status), or revoke (--revoke) project myelum.toml trust
  doctor              Verify features, config, .engram/no-egress (--explain-egress), and SQLite

MEMORY COMMANDS (myelum-memory / engram):
  boot, brief, remember, recall, outline, impact, handoff, handoff-save,
  ticket, activity, preflight-diff, telemetry, admin, mcp, memory <...>

LENS COMMANDS (myelum-lens / engram-lens):
  pack, ci-slice, lens <read|log|http|pdf|cargo|fs|pack|ci-slice|...>

REFLEX COMMANDS (myelum-reflex / decide; optional 'reflex' feature):
  route, rerank, extract, batch-preflight, visual-check, decide <...>

MULTI-CALL COMPATIBILITY:
  Symlinking `engram`, `engram-lens`, or `decide` to `myelum` enforces identical myelum.toml policy.
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_argv_does_not_panic() {
        assert_eq!(run(Vec::new()), ExitCode::SUCCESS);
    }
}
