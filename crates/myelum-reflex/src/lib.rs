#![forbid(unsafe_code)]
//! `engram_reflex`: Fast, zero-unsafe System-1 Decisions API client and workflows.
//!
//! Exposes a clean library surface (`Config`, `Client`, `Question`, `DecisionRequest`,
//! `DecisionResponse`, `Answer`, and workflows `rerank_engram`, `triage_memory`,
//! `review_risk`, `check_ui`) so host binaries like `engram` or `agent-hooks` can
//! embed calibrated System-1 routing directly without subprocess overhead.

pub mod batch_preflight;
pub mod batch_preflight_types;
mod cargo_ffi_rules;
mod cargo_ffi_scan;
pub mod cli;
mod cli_io;
mod cli_v2;
mod cli_v21;
pub mod client;
mod client_http;
pub mod config;
pub mod egress;
pub mod envelope;
pub mod extract;
pub mod extract_offline;
mod extract_pr_offline;
pub mod extract_schema;
pub mod media;
pub mod openai_compat;
pub mod param_profiles;
pub mod rerank;
pub mod route;
mod route_builtins;
pub mod route_catalog;
pub mod route_offline;
pub mod route_types;
mod rust_diff_lexer;
mod rust_diff_string;
mod rust_diff_tokens;
mod rust_foreign_block;
mod rust_foreign_items;
mod rust_foreign_macro;
pub mod secret;
mod toml_scan;
pub mod types;
mod unicode_xid;
pub mod visual_check;
mod wire;
pub mod workflows;

pub use batch_preflight::{
    BATCH_PREFLIGHT_SCHEMA, BatchPreflightOptions, BatchPreflightResult, BatchRerankSection,
    BatchRerankStats, BatchRouteSection, DEFAULT_BATCH_RERANK_MIN_SCORE, DEFAULT_BATCH_TIMEOUT_MS,
    DEFAULT_BATCH_TOP_K, batch_preflight, batch_preflight_with_catalogs,
};
pub use client::{Client, FailoverDecision, GEMINI_URL, OPENROUTER_URL};
pub use config::{
    Config, DECIDE_BASE_URL_ENV, DECIDE_OFFLINE_ENV, DEFAULT_CONFIG_PATH, DEFAULT_SECRETS_FILE,
    ENGRAM_RERANK_OFFLINE_ENV, NO_EGRESS_SENTINEL, OPENAI_COMPAT_DEFAULT_BASE_URL, Provider,
    SentinelCheck, apply_myelum_reflex_overrides, check_no_egress_sentinel,
    effective_api_key_env_for_config, effective_base_url_for_config, find_no_egress_sentinel,
    has_api_key_configured, is_offline_env, is_truthy_flag, offline_env_reason_with_env,
    validate_base_url,
};
pub use egress::{
    DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DECIDE_CUSTOM_API_KEY_ENV, ParsedUrl, is_custom_gateway_url,
    is_loopback_host, is_trusted_openai_compat_host, is_trusted_openai_host,
    is_trusted_openrouter_host, parse_http_url, validate_base_url_with_policy,
    validate_openai_compat_base_url,
};
pub use envelope::{
    ENGRAM_ENVELOPE_VERSION, is_protected_memory, is_protected_tag, validate_engram_envelope,
};
pub use extract::{
    DEFAULT_EXTRACT_TIMEOUT_MS, ExtractBackend, ExtractOptions, ExtractResult, ExtractSchema,
    ExtractedData, FailureV1, MAX_EXTRACT_INPUT_CHARS, MAX_EXTRACT_RAW_BYTES, PrV1, extract,
    json_schema_for, parse_strict_data,
};
pub use extract_offline::{extract_failure_v1_offline, extract_pr_v1_offline, strip_ansi};
pub use media::{ContentBlock, MAX_MEDIA_BYTES, MAX_PDF_BYTES, build_media_block};
pub use openai_compat::{derive_openai_compat_chat_url, is_no_temperature_model};
pub use param_profiles::{
    DECIDE_EXTRACT_MODEL_ENV, DECIDE_RERANK_MODEL_ENV, DECIDE_ROUTE_MODEL_ENV,
    DEFAULT_EXTRACT_FALLBACK_MODEL, DEFAULT_EXTRACT_MODEL, DEFAULT_RERANK_FALLBACK_MODEL,
    DEFAULT_RERANK_MODEL, DEFAULT_ROUTE_FALLBACK_MODEL, DEFAULT_ROUTE_MODEL, ModelParamProfile,
    OPENROUTER_CHAT_URL, ProviderRouting, ReasoningConfig, ReasoningPolicy, ZdrChatPayload,
    build_zdr_chat_payload, derive_chat_completions_url, resolve_env_model_with,
};
pub use rerank::{
    MAX_MEMORY_SNIPPET_CHARS, MemoryScore, RerankDryRunStats, RerankResult, RerankStats,
    rerank_engram,
};
pub use route::{
    DEFAULT_ROUTE_MIN_SCORE, DEFAULT_ROUTE_TIMEOUT_MS, MAX_ROUTE_BRIEF_BYTES,
    MAX_SELECTED_PLAYBOOKS, NOUL_RISK_THRESHOLD, PlaybookScore, PlaybookSpec, RouteBackend,
    RouteOptions, RouteResult, Tier, route_atom, route_with_catalogs,
};
pub use route_offline::{
    ClampContext, DEFAULT_PLAYBOOKS_DIR, DEFAULT_ROLES_PATH, RoleEntry, RolePoolEntry,
    RolesCatalog, builtin_playbooks, clamp_tier_upward, detect_deterministic_risk_flags,
    load_playbooks, load_roles_catalog, score_playbooks_offline, select_mcp_profile,
};
pub use secret::{
    SecretString, expand_tilde, expand_tilde_with_env, has_named_api_key, load_api_key,
    load_named_api_key, load_named_api_key_with_env, redact_secrets, scrub_home_paths,
    scrub_home_paths_with_env,
};
pub use types::{
    Answer, AnswerValue, DecisionRequest, DecisionResponse, Question, normalize_questions,
};
pub use visual_check::{
    DEFAULT_VISUAL_CHECK_THRESHOLD, DEFAULT_VISUAL_CHECK_TIMEOUT_MS, DEFAULT_VISUAL_CHECKS,
    VISUAL_CHECK_MODEL, VISUAL_CHECK_SCHEMA, VisualCheckDetail, VisualCheckError,
    VisualCheckOptions, VisualCheckResult, visual_check,
};
pub use workflows::{
    CheckUiResponse, MAX_DIFF_CHARS, ReviewRiskResponse, WorkflowOptions, check_ui, review_risk,
    triage_memory,
};

/// Run the `decide` CLI directly in-process from an explicit argument iterator (including `argv[0]`).
pub fn run_cli_from_args<I, T>(args: I) -> std::process::ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    run_cli_from_args_with_overrides(args, None)
}

/// Run the `decide` CLI in-process with optional `myelum.toml` `[reflex]` overrides.
pub fn run_cli_from_args_with_overrides<I, T>(
    args: I,
    reflex_overrides: Option<&myelum_core::ReflexConfig>,
) -> std::process::ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    run_cli_from_args_with_policy(args, reflex_overrides, false)
}

/// Run the `decide` CLI in-process with full `MyelumConfig` `[reflex]` + `[visual]` policy.
pub fn run_cli_from_args_with_policy<I, T>(
    args: I,
    reflex_overrides: Option<&myelum_core::ReflexConfig>,
    visual_enabled: bool,
) -> std::process::ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    use clap::Parser as _;
    use serde_json::json;
    use std::process::ExitCode;

    let parsed = match cli::Cli::try_parse_from(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };
    let fail_closed_stderr_only = matches!(
        parsed.command,
        cli::Commands::RerankEngram { .. } | cli::Commands::Extract(_)
    );
    match cli::execute_cli_with_policy(&parsed, None, reflex_overrides, visual_enabled) {
        Ok((payload, code)) => {
            println!("{}", cli_io::format_json(&payload, parsed.compact));
            if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            let payload = json!({ "ok": false, "error": err });
            let formatted = cli_io::format_json(&payload, parsed.compact);
            if fail_closed_stderr_only {
                eprintln!("{formatted}");
            } else {
                println!("{formatted}");
            }
            ExitCode::FAILURE
        }
    }
}
