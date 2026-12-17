//! Clap CLI definition and `rerank-engram` subcommand dispatch.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::Value;

use crate::cli_io::load_boot_packet;
use crate::egress::check_cwd_and_pwd_sentinel;
use crate::secret::expand_tilde;
use crate::{
    Client, Config, DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, EgressPermit, Provider, SentinelCheck,
    WorkflowOptions, check_no_egress_sentinel, is_truthy_flag, rerank_engram,
};

/// Lean System-1 calibrated Engram boot reranker CLI (OpenRouter, Gemini, OpenAI-compatible).
#[derive(Debug, Parser)]
#[command(
    name = "decide",
    about = "Lean System-1 calibrated Engram boot reranker CLI."
)]
pub struct Cli {
    /// Path to config.json override
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Emit single-line compact JSON
    #[arg(long, global = true)]
    pub compact: bool,

    /// Disable all outbound HTTP requests (zero-egress mode)
    #[arg(long, global = true)]
    pub offline: bool,

    /// Disable reflex execution (fail closed, zero dials)
    #[arg(long, global = true)]
    pub no_reflex: bool,

    /// Explicit per-invocation reflex egress mode (off, local, remote)
    #[arg(long, global = true, value_enum)]
    pub reflex: Option<ReflexModeArg>,

    /// Require explicit saved user consent (no implicit per-command remote consent; used by automated hooks)
    #[arg(long, global = true, alias = "from-hook")]
    pub require_stored_consent: bool,

    /// Explicitly opt into a custom DECIDE_BASE_URL gateway (uses DECIDE_CUSTOM_API_KEY)
    #[arg(long, global = true)]
    pub allow_custom_base_url: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReflexModeArg {
    Off,
    Local,
    Remote,
}

impl From<ReflexModeArg> for EgressPermit {
    fn from(value: ReflexModeArg) -> Self {
        match value {
            ReflexModeArg::Off => Self::Denied,
            ReflexModeArg::Local => Self::Loopback,
            ReflexModeArg::Remote => Self::Remote,
        }
    }
}

impl From<ReflexModeArg> for myelum_core::ReflexMode {
    fn from(value: ReflexModeArg) -> Self {
        match value {
            ReflexModeArg::Off => Self::Off,
            ReflexModeArg::Local => Self::Local,
            ReflexModeArg::Remote => Self::Remote,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProviderArg {
    Openrouter,
    Gemini,
    #[value(
        name = "openai-compatible",
        alias = "openai",
        alias = "openai_compatible",
        alias = "openai-compat"
    )]
    OpenaiCompatible,
}

impl From<ProviderArg> for Provider {
    fn from(value: ProviderArg) -> Self {
        match value {
            ProviderArg::Openrouter => Self::OpenRouter,
            ProviderArg::Gemini => Self::Gemini,
            ProviderArg::OpenaiCompatible => Self::OpenAiCompatible,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct RouteArgs {
    /// Explicit Decisions API provider override
    #[arg(long, value_enum)]
    pub provider: Option<ProviderArg>,

    /// Explicit model ID override
    #[arg(long)]
    pub model: Option<String>,

    /// Request timeout override in milliseconds
    #[arg(long)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Rerank non-pinned Engram boot memories in one call
    RerankEngram {
        /// Project root for 'engram --read-only boot'
        #[arg(
            long,
            conflicts_with = "boot_json",
            required_unless_present = "boot_json"
        )]
        root: Option<String>,

        /// Path to boot JSON file or '-' for stdin
        #[arg(long, conflicts_with = "root", required_unless_present = "root")]
        boot_json: Option<String>,

        /// Task description to rank memories against
        #[arg(long)]
        task: String,

        /// Max tokens for engram boot
        #[arg(long, default_value_t = 8192)]
        max_tokens: usize,

        /// Max non-pinned memories to keep
        #[arg(long, default_value_t = 10)]
        top_k: usize,

        /// Minimum score (0..3, remote rubric scoring only; default 1.0, conflicts with --local)
        #[arg(long, conflicts_with = "local")]
        min_score: Option<f64>,

        /// Preview batch stats without API call
        #[arg(long)]
        dry_run: bool,

        /// Emit only filtered boot JSON
        #[arg(long)]
        packet_only: bool,

        /// Run deterministic local BM25+struct ranker directly (zero network dials)
        #[arg(long)]
        local: bool,

        /// Bypass persistent snapshot-keyed rerank cache
        #[arg(long)]
        no_cache: bool,

        /// Skip reranking when non-protected candidate count is below this threshold
        #[arg(long)]
        min_candidates: Option<usize>,

        #[command(flatten)]
        route: RouteArgs,
    },
}

/// Run the parsed CLI against an optional pre-constructed `Client`.
///
/// Returns `Ok((payload, exit_code))` when a command produces a structured stdout payload, or
/// `Err(message)` when execution fails closed (callers must emit zero stdout and write the error
/// diagnostic to stderr).
pub fn execute_cli(cli: &Cli, injected_client: Option<&Client>) -> Result<(Value, i32), String> {
    execute_cli_with_overrides(cli, injected_client, None)
}

/// Run the parsed CLI with optional `myelum.toml` `[reflex]` overrides (no env mutation).
pub fn execute_cli_with_overrides(
    cli: &Cli,
    injected_client: Option<&Client>,
    reflex_overrides: Option<&myelum_core::ReflexConfig>,
) -> Result<(Value, i32), String> {
    execute_cli_with_policy(cli, injected_client, reflex_overrides, None)
}

/// Run the parsed CLI with optional `myelum.toml` `[reflex]` overrides and parent `EgressPermit`.
///
/// Explicit `decide` invocation counts as per-invocation consent (`EgressPermit::Remote`) for
/// that call only unless narrowed by `--reflex=local|off` or `parent_permit`, while all hard
/// blocks (`--offline`, `--no-reflex`, `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, `MYELUM_NO_REFLEX`,
/// `.engram/no-egress`, `.myelum/no-egress`, and `offline = true`) unconditionally win.
pub fn execute_cli_with_policy(
    cli: &Cli,
    injected_client: Option<&Client>,
    reflex_overrides: Option<&myelum_core::ReflexConfig>,
    parent_permit: Option<EgressPermit>,
) -> Result<(Value, i32), String> {
    if let Some(reason) = no_reflex_reason(cli) {
        return Err(reason);
    }

    let owned_client;
    let client = match injected_client {
        Some(c) => {
            let cli_permit = cli.reflex.map_or(EgressPermit::Remote, EgressPermit::from);
            let effective_permit = parent_permit.map_or(cli_permit, |p| p.intersect(cli_permit));
            owned_client = match resolve_offline_reason(cli, false) {
                Some(reason) => c
                    .clone()
                    .with_egress_permit(EgressPermit::Denied)
                    .with_offline_reason(reason),
                None => c
                    .clone()
                    .with_egress_permit(c.egress_permit().intersect(effective_permit)),
            };
            &owned_client
        }
        None => {
            owned_client = build_cli_client(cli, reflex_overrides, parent_permit)?;
            &owned_client
        }
    };

    let value = dispatch(&cli.command, client)?;
    let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(true);
    Ok((value, if ok { 0 } else { 1 }))
}

struct StandalonePolicy {
    reflex_cfg: myelum_core::ReflexConfig,
    permit: EgressPermit,
    offline_reason: Option<String>,
}

fn build_cli_client(
    cli: &Cli,
    reflex_overrides: Option<&myelum_core::ReflexConfig>,
    parent_permit: Option<EgressPermit>,
) -> Result<Client, String> {
    let standalone = if parent_permit.is_none() {
        Some(resolve_standalone_policy(cli)?)
    } else {
        None
    };
    let effective_overrides =
        reflex_overrides.or_else(|| standalone.as_ref().map(|s| &s.reflex_cfg));
    let allow_custom = cli.allow_custom_base_url;
    let cfg = Config::load_with_os_env_and_overrides(
        cli.config.as_deref(),
        effective_overrides,
        |name| {
            if allow_custom && name == DECIDE_ALLOW_CUSTOM_BASE_URL_ENV {
                return Some(std::ffi::OsString::from("1"));
            }
            std::env::var_os(name)
        },
    )?;
    let cfg_offline = cfg.offline;
    let mut created = Client::new(cfg)?;

    let effective_permit = match (parent_permit, standalone.as_ref()) {
        (Some(p), _) => {
            let cli_permit = cli.reflex.map_or(EgressPermit::Remote, EgressPermit::from);
            p.intersect(cli_permit)
        }
        (None, Some(s)) => s.permit,
        (None, None) => EgressPermit::Denied,
    };
    let standalone_offline = standalone.and_then(|s| s.offline_reason);
    if let Some(reason) = resolve_offline_reason(cli, cfg_offline).or(standalone_offline) {
        created = created
            .with_egress_permit(EgressPermit::Denied)
            .with_offline_reason(reason);
    } else {
        created = created.with_egress_permit(effective_permit);
    }
    Ok(created)
}

fn resolve_standalone_policy(cli: &Cli) -> Result<StandalonePolicy, String> {
    let cwd =
        std::env::current_dir().map_err(|err| format!("failed to read current_dir: {err}"))?;
    let anchor = resolve_command_anchor(&cli.command, &cwd);
    let loaded = myelum_core::MyelumConfig::load_for_root(None, &cwd, anchor.as_deref())?;
    if cli.no_reflex || !loaded.config.reflex_enabled {
        return Err(
            "reflex is disabled (--no-reflex, MYELUM_NO_REFLEX, or reflex.enabled = false in myelum.toml)"
                .to_owned(),
        );
    }
    let cmd_sentinel = check_command_no_egress(&cli.command);
    let sentinel_blocked = loaded.sentinel_blocked || cmd_sentinel.is_blocked();
    let offline = cli.offline || loaded.config.offline || sentinel_blocked;
    let require_stored = cli.require_stored_consent || myelum_core::is_hook_context_env();
    let resolved = myelum_core::resolve_egress_policy(&myelum_core::EgressResolveInput {
        compiled: true,
        enabled: loaded.config.reflex_enabled && !cli.no_reflex,
        offline,
        sentinel_blocked,
        cli_mode: cli.reflex.map(myelum_core::ReflexMode::from),
        explicit_command_consent: !require_stored,
        saved: &loaded.saved_consent,
    });
    let offline_reason = if loaded.config.offline {
        Some(
            loaded
                .offline_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "offline mode enabled via myelum.toml".to_owned()),
        )
    } else if !resolved.permit.is_allowed() {
        resolved.denial_reason
    } else {
        None
    };
    Ok(StandalonePolicy {
        reflex_cfg: loaded.config.reflex,
        permit: resolved.permit,
        offline_reason,
    })
}

fn resolve_command_anchor(command: &Commands, cwd: &std::path::Path) -> Option<PathBuf> {
    let Commands::RerankEngram {
        root, boot_json, ..
    } = command;
    let raw = collect_rerank_paths(root.as_deref(), boot_json.as_deref())
        .into_iter()
        .next()?;
    let abs = if raw.is_absolute() {
        raw
    } else {
        cwd.join(raw)
    };
    abs.ancestors().find(|p| p.exists()).map(PathBuf::from)
}

fn no_reflex_reason(cli: &Cli) -> Option<String> {
    if cli.no_reflex {
        return Some("reflex is disabled via --no-reflex".to_owned());
    }
    if let Some(raw_os) = std::env::var_os("MYELUM_NO_REFLEX") {
        let Some(raw) = raw_os.to_str() else {
            return Some(
                "reflex disabled (fail-closed): MYELUM_NO_REFLEX is not valid UTF-8".to_owned(),
            );
        };
        if is_truthy_flag(raw) {
            return Some("reflex is disabled via MYELUM_NO_REFLEX=1".to_owned());
        }
    }
    None
}

fn resolve_offline_reason(cli: &Cli, config_offline: bool) -> Option<String> {
    if cli.offline {
        return Some("offline mode enabled via --offline".to_owned());
    }
    if let Some(reason) = myelum_core::offline_env_reason_with_env(|name| std::env::var_os(name)) {
        return Some(reason);
    }
    if let Some(reason) = check_command_no_egress(&cli.command).offline_reason() {
        return Some(reason);
    }
    if config_offline {
        return Some("offline mode enabled via config".to_owned());
    }
    None
}

/// Inspect `--root`, `--boot-json` (when a file path), and the working directory for
/// `.engram/no-egress` (lexical + canonical ancestry, fail-closed on FS errors).
fn check_command_no_egress(command: &Commands) -> SentinelCheck {
    let Commands::RerankEngram {
        root, boot_json, ..
    } = command;
    for path in collect_rerank_paths(root.as_deref(), boot_json.as_deref()) {
        let res = check_no_egress_sentinel(&path);
        if res != SentinelCheck::Clear {
            return res;
        }
    }
    match std::env::current_dir() {
        Ok(cwd) => check_cwd_and_pwd_sentinel(&cwd),
        Err(err) => SentinelCheck::Indeterminate {
            path: PathBuf::from("."),
            reason: format!("failed to read current_dir: {err}"),
        },
    }
}

fn collect_rerank_paths(root: Option<&str>, boot_json: Option<&str>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(r) = root {
        paths.push(expand_tilde(r));
    }
    if let Some(b) = boot_json
        && b != "-"
    {
        paths.push(expand_tilde(b));
    }
    paths
}

fn dispatch(command: &Commands, client: &Client) -> Result<Value, String> {
    let Commands::RerankEngram {
        root,
        boot_json,
        task,
        max_tokens,
        top_k,
        min_score,
        dry_run,
        packet_only,
        local,
        no_cache,
        min_candidates,
        route,
    } = command;
    let packet = load_boot_packet(root.as_deref(), boot_json.as_deref(), *max_tokens)?;
    let opts = WorkflowOptions {
        provider: route.provider.map(Provider::from),
        model: route.model.clone(),
        timeout_ms: route.timeout_ms,
        dry_run: *dry_run,
        local_only: *local,
        no_cache: *no_cache,
        min_candidates: *min_candidates,
        ..WorkflowOptions::default()
    };
    let min_score = min_score.unwrap_or(1.0);
    let result = rerank_engram(client, &packet, task, *top_k, min_score, &opts)?;
    if *packet_only && let Some(filtered) = result.packet() {
        return Ok(filtered.clone());
    }
    serde_json::to_value(result).map_err(|err| format!("failed to serialize result JSON: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_rerank_engram_and_all_flags() {
        let rr = Cli::try_parse_from([
            "decide",
            "--compact",
            "--offline",
            "--allow-custom-base-url",
            "rerank-engram",
            "--root",
            "/tmp/repo",
            "--task",
            "Fix bug",
            "--max-tokens",
            "4096",
            "--top-k",
            "5",
            "--min-score",
            "1.5",
            "--dry-run",
            "--packet-only",
            "--no-cache",
            "--min-candidates",
            "4",
            "--provider",
            "openai-compatible",
            "--model",
            "local-qwen",
            "--timeout-ms",
            "2500",
        ])
        .expect("parse rerank-engram");
        assert!(rr.compact && rr.offline && rr.allow_custom_base_url);
        let Commands::RerankEngram {
            root,
            max_tokens,
            top_k,
            min_score,
            dry_run,
            packet_only,
            local,
            no_cache,
            min_candidates,
            route,
            ..
        } = rr.command;
        assert_eq!(root.as_deref(), Some("/tmp/repo"));
        assert_eq!(max_tokens, 4096);
        assert_eq!(top_k, 5);
        assert!((min_score.expect("min_score") - 1.5).abs() < 1e-9);
        assert!(dry_run && packet_only && !local && no_cache);
        assert_eq!(min_candidates, Some(4));
        assert_eq!(route.model.as_deref(), Some("local-qwen"));
        assert_eq!(route.timeout_ms, Some(2500));

        let local_rr = Cli::try_parse_from([
            "decide",
            "rerank-engram",
            "--boot-json",
            "-",
            "--task",
            "Fix bug",
            "--local",
            "--top-k",
            "4",
        ])
        .expect("parse local rerank");
        assert!(!local_rr.offline);
        let Commands::RerankEngram {
            local: local_flag,
            min_score: local_min_score,
            top_k: local_top_k,
            ..
        } = local_rr.command;
        assert!(local_flag);
        assert_eq!(local_min_score, None);
        assert_eq!(local_top_k, 4);
    }

    #[test]
    fn cli_rejects_min_score_combined_with_local() {
        let err = Cli::try_parse_from([
            "decide",
            "rerank-engram",
            "--boot-json",
            "-",
            "--task",
            "Fix bug",
            "--local",
            "--min-score",
            "1.5",
        ])
        .expect_err("--min-score must conflict with --local");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn detects_no_egress_sentinel_from_root_and_boot_json_flags() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(".git")).expect("git");
        std::fs::create_dir_all(tmp.path().join(".engram")).expect("engram dir");
        std::fs::write(tmp.path().join(".engram/no-egress"), "").expect("sentinel");
        let nested = tmp.path().join("crates/core");
        std::fs::create_dir_all(&nested).expect("nested");

        let by_root = Cli::try_parse_from([
            "decide",
            "rerank-engram",
            "--root",
            nested.to_str().expect("utf8"),
            "--task",
            "Check",
        ])
        .expect("parse root");
        let found_root = check_command_no_egress(&by_root.command)
            .triggered_path()
            .expect("sentinel via --root");
        assert!(found_root.ends_with(".engram/no-egress"));

        let by_boot = Cli::try_parse_from([
            "decide",
            "rerank-engram",
            "--boot-json",
            nested.join("boot.json").to_str().expect("utf8"),
            "--task",
            "Check",
        ])
        .expect("parse boot_json");
        let found_boot = check_command_no_egress(&by_boot.command)
            .triggered_path()
            .expect("sentinel via --boot-json");
        assert!(found_boot.ends_with(".engram/no-egress"));
    }
}
