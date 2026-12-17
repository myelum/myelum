//! Unified `myelum` top-level flag parsing, compat symlink policy routing, and subcommand dispatch.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use myelum_core::{
    EgressResolveInput, LoadedConfig, MyelumConfig, ReflexMode, ResolvedEgress,
    resolve_egress_policy, sanitize_urls_in_text, scrub_home_paths,
};
use serde_json::json;

use crate::cli_args::{
    extract_anchor_root, is_help_or_version_only, parse_top_flags, resolve_lens_subcommand,
};
#[cfg(feature = "reflex")]
use crate::cli_args::{has_offline_flag, has_require_stored_consent_flag};
use crate::{commands, consent, context, doctor, guard, guard_risk, hook, map, preflight, trust};

/// Effective runtime options after merging `myelum.toml`, environment, sentinel, and CLI flags.
#[derive(Debug, Clone)]
pub struct RuntimeContext {
    pub loaded: LoadedConfig,
    pub explicit_config: Option<PathBuf>,
    pub cli_offline: bool,
    pub cli_no_reflex: bool,
    pub cli_reflex_mode: Option<ReflexMode>,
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

    /// Resolve the effective `EgressPermit` using the canonical precedence ladder.
    #[must_use]
    pub fn resolve_egress(
        &self,
        explicit_command_consent: bool,
        extra_offline: bool,
        extra_sentinel_blocked: bool,
    ) -> ResolvedEgress {
        resolve_egress_policy(&EgressResolveInput {
            compiled: cfg!(feature = "reflex"),
            enabled: self.loaded.config.reflex_enabled && !self.cli_no_reflex,
            offline: self.effective_offline() || extra_offline,
            sentinel_blocked: self.loaded.sentinel_blocked || extra_sentinel_blocked,
            cli_mode: self.cli_reflex_mode,
            explicit_command_consent,
            saved: &self.loaded.saved_consent,
        })
    }

    /// True when legacy `[visual] enabled = true` is configured in `myelum.toml`.
    #[must_use]
    pub fn effective_visual_enabled(&self) -> bool {
        self.loaded.config.visual_enabled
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

fn read_command(
    subcmd: &str,
    subargs: &[OsString],
    tokenizer: Option<myelum_core::tokens::Tokenizer>,
    offline: bool,
) -> Option<ExitCode> {
    if subcmd == "compute-worker" && offline && subargs.is_empty() {
        return Some(crate::accelerator::serve());
    }
    if matches!(
        subcmd,
        "brief" | "gather" | "focus" | "tokens" | "verify" | "resume"
    ) {
        crate::compute::enable(offline);
    }
    match subcmd {
        "resume" => return Some(crate::resume::run(subargs, tokenizer)),
        "brief" => return Some(crate::brief::run(subargs, tokenizer)),
        "gather" => return Some(crate::gather::run(subargs, tokenizer)),
        "verify" if tokenizer.is_none() => return Some(crate::verify::run(subargs)),
        "tokens" | "focus" => return Some(crate::focus::run(subcmd, subargs, tokenizer)),
        _ => {}
    }
    None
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
    if let Some(code) = read_command(subcmd, subargs, flags.tokenizer, flags.offline) {
        return code;
    }
    if flags.tokenizer.is_some()
        && !matches!(
            subcmd,
            "pack" | "context" | "sync" | "boot" | "outline" | "impact" | "handoff" | "mcp"
        )
    {
        return emit_cli_error(
            "--tokenizer applies to tokens, focus, gather, brief, pack, context, sync, boot, outline, impact, handoff or mcp",
        );
    }
    let tokenizer = flags.tokenizer.unwrap_or_default();

    if let Some(exit) = local_command(subcmd, subargs) {
        return exit;
    }
    if subcmd == "init" && is_help_or_version_only(subargs) {
        return commands::init::run(subargs);
    }
    if subcmd == "consent"
        && matches!(
            subargs.first().and_then(|s| s.to_str()),
            Some("set" | "revoke" | "-h" | "--help")
        )
    {
        return consent::run(subargs, None);
    }

    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            return emit_cli_error(&format!("failed to read current working directory: {err}"));
        }
    };
    let allow_repo = matches!(
        subcmd,
        "decide" | "reflex" | "rerank" | "rerank-engram" | "review-risk"
    );
    let anchor_root = extract_anchor_root(subargs, allow_repo);

    let loaded = if matches!(subcmd, "doctor" | "consent") {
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
        cli_reflex_mode: flags.reflex_mode,
    };

    tokenizer.scope(|| dispatch_subcommand(subcmd, subargs, &ctx))
}

fn local_command(subcmd: &str, subargs: &[OsString]) -> Option<ExitCode> {
    Some(match subcmd {
        "meter" => crate::meter::run(subargs),
        "trust" => trust::run(subargs),
        "guard" => guard::run(subargs),
        "noci" => guard_risk::run_noci(subargs),
        "map" => map::run(subargs),
        _ => return None,
    })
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

/// Compat entrypoint for `argv[0] = engram-lens` enforcing `MyelumConfig` trust policy.
pub fn run_lens_compat(args: Vec<OsString>) -> ExitCode {
    let subargs = args.get(1..).unwrap_or(&[]);
    if is_help_or_version_only(subargs) {
        return engram_lens::run_cli_from_args(args);
    }
    if let Err(err) = load_compat_context(None) {
        return emit_cli_error(&err);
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
        cli_reflex_mode: None,
    })
}

fn dispatch_subcommand(subcmd: &str, subargs: &[OsString], ctx: &RuntimeContext) -> ExitCode {
    match subcmd {
        "init" => commands::init::run(subargs),
        "context" => context::run(subargs, ctx),
        "hook" => hook::run(subargs, ctx),
        "preflight" => preflight::run(subargs, ctx),
        "config" => doctor::run_config(subargs, ctx),
        "consent" => consent::run(subargs, Some(ctx)),
        "doctor" => doctor::run_doctor(subargs, ctx),

        "memory" => run_memory_subcommand(subargs),
        "sync" | "boot" | "remember" | "outline" | "impact" | "handoff" | "handoff-save"
        | "admin" | "mcp" => run_memory_direct(subcmd, subargs),

        "lens" => run_lens_subcommand(subargs),
        "pack" | "ci-slice" | "read" => run_lens_direct(subcmd, subargs),

        "decide" | "reflex" => run_reflex_subcommand(subargs, ctx),
        "rerank" | "rerank-engram" => run_reflex_direct(subcmd, subargs, ctx),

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

fn run_lens_subcommand(subargs: &[OsString]) -> ExitCode {
    let resolved = resolve_lens_subcommand(subargs);

    let mut argv = Vec::with_capacity(subargs.len() + 1);
    argv.push(OsString::from("engram-lens"));
    for (idx, arg) in subargs.iter().enumerate() {
        if let Some((subcmd_idx, subcmd)) = resolved
            && idx == subcmd_idx
            && subcmd == "log"
        {
            argv.push(OsString::from("ci-slice"));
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
    #[cfg(feature = "reflex")]
    {
        let require_stored =
            has_require_stored_consent_flag(subargs) || myelum_core::is_hook_context_env();
        let resolved = ctx.resolve_egress(!require_stored, false, false);
        let mut argv = Vec::with_capacity(subargs.len() + 2);
        argv.push(OsString::from("decide"));
        if ctx.effective_offline() && !has_offline_flag(subargs) {
            argv.push(OsString::from("--offline"));
        }
        argv.extend(subargs.iter().cloned());
        engram_reflex::run_cli_from_args_with_policy(
            argv,
            Some(&ctx.loaded.config.reflex),
            Some(resolved.permit),
        )
    }

    #[cfg(not(feature = "reflex"))]
    {
        let _ = subargs;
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
  --tokenizer <NAME>  Read budgets in o200k_base or cl100k_base (before command)
  --offline           Enforce zero-egress offline mode (no outbound HTTP)
  --no-reflex         Disable System-1 reflex commands (fail closed)
  --reflex=<MODE>     Per-invocation reflex consent: off, local (127.0.0.1), or remote
  -V, --version       Print version
  -h, --help          Print this help message

UNIFIED COMMANDS:
  init                Initialize project ledger and build the initial L2 code index
  tokens [PATH|-]     Count literal UTF-8 tokens offline (default o200k_base)
  focus PATH          Select a symbol, line range or literal with an exact token budget
  resume [--risk]     Recall the latest handoff, pins and live file status in one packet
  brief [SYMBOL…]     Select definitions, adjacent dependencies and usage within a token cap
  brief --engine      Join live memory, handoff, source, NOCI and Lens test hints
  gather PATH:QUERY…  Merge selections across files, optionally reuse verified source spans
  verify [--run]      Assess the tracked diff with NOCI and select affected local tests
  context             Byte-stable prelude + blast callers + AST-packed target context
  hook <event>        Native in-process Claude Code / Antigravity hook handler
  preflight           Concurrent in-process boot + impact --blast + reflex rerank [--pack]
  config <show|init>  Inspect effective config or write starter myelum.toml
  consent [set|revoke] Inspect or set explicit reflex consent (separate from config.toml)
  meter               Account for measured tokens, cached input and priced A/B comparisons
  guard               Offline safety antibodies and edit doom-loop governor
  verify             NOCI plus impacted test plan. Use --run to execute offline.
  noci                Offline pure-integer diff defect risk & exact BnB triage (--triage)
  map                 Offline Poincare D^2 x altitude 3D repository map (--html)
  trust               Pin, inspect (--status), or revoke (--revoke) project myelum.toml trust
  doctor              Verify features, config, consent, no-egress sentinels, and SQLite

MEMORY COMMANDS (myelum memory <...>):
  sync [--session ID]  Get only changed project decisions
  boot, remember, outline, impact, handoff, handoff-save,
  admin, mcp, memory <...>

LENS COMMANDS (myelum lens <...>):
  pack, ci-slice, read, lens <read|log|pack|ci-slice>

REFLEX COMMANDS (myelum decide <...>; optional 'reflex' feature):
  rerank, rerank-engram, decide <rerank-engram>
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_argv_does_not_panic() {
        assert_eq!(run(Vec::new()), ExitCode::SUCCESS);
    }
}
