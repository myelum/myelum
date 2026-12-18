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
    TopFlags, extract_anchor_root, is_help_or_version_only, parse_top_flags,
    resolve_lens_subcommand, supports_top_tokenizer,
};
#[cfg(feature = "reflex")]
use crate::cli_args::{has_offline_flag, has_require_stored_consent_flag};
use crate::dispatch_canonical;
use crate::help_text::{HELP_ALL_TEXT, HELP_TEXT, run_help_subcommand, write_help};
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
    let scope = tokenizer.unwrap_or_default();
    match subcmd {
        "resume" => Some(scope.scope(|| crate::resume::run(subargs, tokenizer))),
        "brief" => Some(scope.scope(|| crate::brief::run(subargs, tokenizer))),
        "gather" => Some(scope.scope(|| crate::gather::run(subargs, tokenizer))),
        "verify" if tokenizer.is_none() => Some(crate::verify::run(subargs)),
        "tokens" | "focus" => Some(scope.scope(|| crate::focus::run(subcmd, subargs, tokenizer))),
        _ => None,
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
    if flags.help_all {
        return write_help(HELP_ALL_TEXT);
    }
    if flags.help || rest.is_empty() {
        return write_help(HELP_TEXT);
    }

    let Some(subcmd) = rest[0].to_str() else {
        return emit_cli_error("subcommand must be valid UTF-8");
    };
    let subargs = &rest[1..];
    if subcmd == "help" {
        return run_help_subcommand(subargs);
    }
    if let Some(tok) = flags.tokenizer
        && let Err(err) = tok.ensure_available()
    {
        return emit_cli_error(&err.to_string());
    }
    match dispatch_canonical::resolve(subcmd, subargs) {
        Ok(Some(route)) => return dispatch_canonical::execute(route, flags),
        Ok(None) => {}
        Err(msg) => return emit_cli_error(&msg),
    }
    if let Some(code) = fast_path_command(subcmd, subargs, flags.tokenizer, flags.offline) {
        return code;
    }
    if flags.tokenizer.is_some() && !supports_top_tokenizer(subcmd) {
        return emit_cli_error(
            "--tokenizer applies to tokens, focus, gather, brief, resume, pack, lens, context, memory, sync, boot, outline, impact, handoff or mcp",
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

    let allow_repo = matches!(
        subcmd,
        "decide" | "reflex" | "rerank" | "rerank-engram" | "review-risk"
    );
    let anchor_root = extract_anchor_root(subargs, allow_repo);
    let diagnostic = matches!(subcmd, "doctor" | "consent");
    let ctx = match load_runtime_context(flags, anchor_root.as_deref(), diagnostic) {
        Ok(c) => c,
        Err(err) => return emit_cli_error(&err),
    };

    tokenizer.scope(|| dispatch_subcommand(subcmd, subargs, &ctx))
}

pub(crate) fn load_runtime_context(
    flags: TopFlags,
    anchor_root: Option<&Path>,
    diagnostic: bool,
) -> Result<RuntimeContext, String> {
    let cwd = std::env::current_dir()
        .map_err(|err| format!("failed to read current working directory: {err}"))?;
    let loaded = if diagnostic {
        MyelumConfig::load_diagnostic_for_root(flags.config.as_deref(), &cwd, anchor_root)?
    } else {
        MyelumConfig::load_for_root(flags.config.as_deref(), &cwd, anchor_root)?
    };
    Ok(RuntimeContext {
        loaded,
        explicit_config: flags.config,
        cli_offline: flags.offline,
        cli_no_reflex: flags.no_reflex,
        cli_reflex_mode: flags.reflex_mode,
    })
}

fn fast_path_command(
    subcmd: &str,
    subargs: &[OsString],
    tokenizer: Option<myelum_core::tokens::Tokenizer>,
    offline: bool,
) -> Option<ExitCode> {
    if let Some(code) = read_command(subcmd, subargs, tokenizer, offline) {
        return Some(code);
    }
    if subcmd == "ensure" && tokenizer.is_none() {
        return Some(commands::ensure::run(subargs, true));
    }
    if subcmd == "hook"
        && matches!(
            subargs.first().and_then(|s| s.to_str()),
            Some("antigravity" | "codex")
        )
    {
        return Some(crate::hooks::run(subargs));
    }
    None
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

pub(crate) fn run_memory_direct(subcmd: &str, subargs: &[OsString]) -> ExitCode {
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

pub(crate) fn run_lens_direct(subcmd: &str, subargs: &[OsString]) -> ExitCode {
    let mut argv = Vec::with_capacity(subargs.len() + 2);
    argv.push(OsString::from("engram-lens"));
    argv.push(OsString::from(subcmd));
    argv.extend(subargs.iter().cloned());
    engram_lens::run_cli_from_args(argv)
}

pub(crate) fn run_reflex_direct(
    subcmd: &str,
    subargs: &[OsString],
    ctx: &RuntimeContext,
) -> ExitCode {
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
        engram_reflex::run_cli_from_args_with_policy_and_loader(
            argv,
            Some(&ctx.loaded.config.reflex),
            Some(resolved.permit),
            Some(&crate::reflex_bridge::load_memory_boot_in_process),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_argv_does_not_panic() {
        assert_eq!(run(Vec::new()), ExitCode::SUCCESS);
    }
}
