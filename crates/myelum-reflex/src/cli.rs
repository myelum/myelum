//! Clap CLI definition, question flag parsing, and subcommand dispatch.

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::Value;

use crate::{
    Client, Config, DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DecisionRequest, Provider, WorkflowOptions,
    check_ui, rerank_engram, review_risk, triage_memory,
};

use crate::cli_io::{build_ask_questions, load_boot_packet, load_diff_input, read_text_arg};
pub use crate::cli_io::{parse_kv_flag, parse_list_question};
use crate::cli_v2::{
    ExtractCmdArgs, RouteCmdArgs, check_command_no_egress, run_extract, run_route,
};
use crate::cli_v21::{
    BatchPreflightCmdArgs, VisualCheckCmdArgs, run_batch_preflight, run_visual_check,
};

/// Lean System-1 calibrated decision CLI (OpenRouter + Gemini Decisions API).
#[derive(Debug, Parser)]
#[command(
    name = "decide",
    about = "Lean System-1 calibrated decision CLI (OpenRouter + Gemini Decisions API)."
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

    /// Explicitly opt into a custom DECIDE_BASE_URL gateway (uses DECIDE_CUSTOM_API_KEY)
    #[arg(long, global = true)]
    pub allow_custom_base_url: bool,

    /// Explicitly opt into multimodal visual-check, check-ui, and ask --media
    #[arg(long, global = true)]
    pub enable_visual: bool,

    #[command(subcommand)]
    pub command: Commands,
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

impl RouteArgs {
    fn to_workflow_options(&self, dry_run: bool) -> WorkflowOptions {
        WorkflowOptions {
            provider: self.provider.map(Provider::from),
            model: self.model.clone(),
            timeout_ms: self.timeout_ms,
            dry_run,
            offline: false,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Evaluate arbitrary noul/choice/score questions
    Ask {
        /// Inline text, @file, or '-' for stdin
        #[arg(long)]
        input: Option<String>,

        /// Local image/PDF/audio/video path
        #[arg(long)]
        media: Vec<PathBuf>,

        /// Binary question: id=question
        #[arg(long)]
        noul: Vec<String>,

        /// Choice question: id=opt1,opt2:question
        #[arg(long)]
        choice: Vec<String>,

        /// Score question: id=l1,l2:question
        #[arg(long)]
        score: Vec<String>,

        /// JSON object, @file, or '-' for stdin
        #[arg(long)]
        questions_json: Option<String>,

        #[command(flatten)]
        route: RouteArgs,
    },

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

        /// Minimum score (0..3)
        #[arg(long, default_value_t = 1.0)]
        min_score: f64,

        /// Preview batch stats without API call
        #[arg(long)]
        dry_run: bool,

        /// Emit only filtered boot JSON
        #[arg(long)]
        packet_only: bool,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Classify worth_remembering, kind, and secret_risk
    TriageMemory {
        /// Inline text, @file, or '-' for stdin
        #[arg(long)]
        input: String,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Score diff risk level, safety touch, and review tier
    ReviewRisk {
        /// Diff/summary text, @file, or '-' for stdin
        #[arg(long)]
        input: Option<String>,

        /// Git repository path (use with --base)
        #[arg(long)]
        repo: Option<String>,

        /// Git base ref for --repo diff
        #[arg(long, default_value = "HEAD")]
        base: String,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Evaluate a UI screenshot with Gemini multimodal checks
    CheckUi {
        /// Path to UI screenshot image
        #[arg(long)]
        image: PathBuf,

        /// Custom binary check: id=question
        #[arg(long)]
        check: Vec<String>,

        #[command(flatten)]
        route: RouteArgs,
    },

    /// Extract strict JSON (failure.v1 or pr.v1) via OpenRouter ZDR or offline Rust fallback
    Extract(ExtractCmdArgs),

    /// Spawn-time playbook (0..2), MCP profile, and tier router clamped by roles.json
    Route(RouteCmdArgs),

    /// Single-call batched boot rerank + spawn-time playbook/tier preflight
    BatchPreflight(BatchPreflightCmdArgs),

    /// Opt-in closed-world Gemini UI screenshot defect check (strict zero-egress block)
    VisualCheck(VisualCheckCmdArgs),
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
    execute_cli_with_policy(cli, injected_client, reflex_overrides, false)
}

/// Run the parsed CLI with optional `myelum.toml` `[reflex]` overrides and `[visual]` opt-in state.
pub fn execute_cli_with_policy(
    cli: &Cli,
    injected_client: Option<&Client>,
    reflex_overrides: Option<&myelum_core::ReflexConfig>,
    visual_enabled_override: bool,
) -> Result<(Value, i32), String> {
    let owned_client;
    let client = match injected_client {
        Some(c) => {
            if let Some(reason) = resolve_offline_reason(cli, false) {
                owned_client = c.clone().with_offline_reason(reason);
                &owned_client
            } else {
                c
            }
        }
        None => {
            let allow_custom = cli.allow_custom_base_url;
            let cfg = Config::load_with_os_env_and_overrides(
                cli.config.as_deref(),
                reflex_overrides,
                |name| {
                    if allow_custom && name == DECIDE_ALLOW_CUSTOM_BASE_URL_ENV {
                        return Some(std::ffi::OsString::from("1"));
                    }
                    std::env::var_os(name)
                },
            )?;
            let cfg_offline = cfg.offline;
            let mut created = Client::new(cfg)?;
            if let Some(reason) = resolve_offline_reason(cli, cfg_offline) {
                created = created.with_offline_reason(reason);
            }
            owned_client = created;
            &owned_client
        }
    };

    let visual_allowed =
        cli.enable_visual || visual_enabled_override || client.config().visual_enabled;
    enforce_visual_opt_in_gate(&cli.command, client, visual_allowed)?;

    let value = dispatch(&cli.command, client)?;
    let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(true);
    Ok((value, if ok { 0 } else { 1 }))
}

fn enforce_visual_opt_in_gate(
    command: &Commands,
    client: &Client,
    visual_allowed: bool,
) -> Result<(), String> {
    if visual_allowed {
        return Ok(());
    }
    match command {
        Commands::VisualCheck(args) => {
            // Preserve zero-egress offline_blocked response as the outermost boundary.
            let img = crate::secret::expand_tilde_path(&args.image);
            if client.is_offline() || crate::check_no_egress_sentinel(&img).is_blocked() {
                return Ok(());
            }
            Err(
                "visual-check is strictly opt-in; pass --enable-visual or set [visual] enabled = true in myelum.toml"
                    .to_owned(),
            )
        }
        Commands::CheckUi { .. } => Err(
            "check-ui is strictly opt-in; pass --enable-visual or set [visual] enabled = true in myelum.toml"
                .to_owned(),
        ),
        Commands::Ask { media, .. } if !media.is_empty() => Err(
            "multimodal --media is strictly opt-in; pass --enable-visual or set [visual] enabled = true in myelum.toml"
                .to_owned(),
        ),
        _ => Ok(()),
    }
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

#[cfg(test)]
fn detect_command_no_egress_sentinel(command: &Commands) -> Option<PathBuf> {
    check_command_no_egress(command).triggered_path()
}

fn dispatch(command: &Commands, client: &Client) -> Result<Value, String> {
    match command {
        Commands::Ask {
            input,
            media,
            noul,
            choice,
            score,
            questions_json,
            route,
        } => {
            let questions = build_ask_questions(questions_json.as_deref(), noul, choice, score)?;
            let text = read_text_arg(input.as_deref())?;
            let req = DecisionRequest {
                text,
                media_paths: media.clone(),
                questions,
                provider: route.provider.map(Provider::from),
                model: route.model.clone(),
                timeout_ms: route.timeout_ms,
            };
            to_json_value(client.decide(&req))
        }
        Commands::RerankEngram {
            root,
            boot_json,
            task,
            max_tokens,
            top_k,
            min_score,
            dry_run,
            packet_only,
            route,
        } => {
            let packet = load_boot_packet(root.as_deref(), boot_json.as_deref(), *max_tokens)?;
            let opts = route.to_workflow_options(*dry_run);
            let result = rerank_engram(client, &packet, task, *top_k, *min_score, &opts)?;
            if *packet_only && let Some(filtered) = result.packet() {
                return Ok(filtered.clone());
            }
            to_json_value(result)
        }
        Commands::TriageMemory { input, route } => {
            let text = read_text_arg(Some(input.as_str()))?;
            to_json_value(triage_memory(
                client,
                &text,
                &route.to_workflow_options(false),
            )?)
        }
        Commands::ReviewRisk {
            input,
            repo,
            base,
            route,
        } => {
            let diff = load_diff_input(input.as_deref(), repo.as_deref(), base)?;
            to_json_value(review_risk(
                client,
                &diff,
                &route.to_workflow_options(false),
            )?)
        }
        Commands::CheckUi {
            image,
            check,
            route,
        } => {
            let mut custom = BTreeMap::new();
            for spec in check {
                let (qid, prompt) = parse_kv_flag(spec, "--check")?;
                custom.insert(qid, prompt);
            }
            let checks_ref = (!custom.is_empty()).then_some(&custom);
            to_json_value(check_ui(
                client,
                image,
                checks_ref,
                &route.to_workflow_options(false),
            )?)
        }
        Commands::Extract(args) => run_extract(args, client),
        Commands::Route(args) => run_route(args, client),
        Commands::BatchPreflight(args) => run_batch_preflight(args, client),
        Commands::VisualCheck(args) => run_visual_check(args, client),
    }
}

fn to_json_value<T: serde::Serialize>(value: T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|err| format!("failed to serialize result JSON: {err}"))
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
