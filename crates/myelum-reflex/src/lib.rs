#![forbid(unsafe_code)]
//! `engram_reflex`: Fast, zero-unsafe System-1 Decisions API client and `rerank_engram` workflow.
//!
//! Exposes a clean library surface (`Config`, `Client`, `Question`, `DecisionRequest`,
//! `DecisionResponse`, `Answer`, and `rerank_engram`) so host binaries like `myelum` or
//! `decide` can run calibrated System-1 boot reranking in-process without subprocess overhead.

pub mod cli;
mod cli_io;
pub mod client;
mod client_http;
pub mod config;
pub mod egress;
pub mod envelope;
mod offline_extract;
mod offline_query;
pub mod offline_rank;
pub mod openai_compat;
pub mod param_profiles;
pub mod rerank;
pub mod rerank_cache;
mod rerank_cache_fs;
mod rerank_pack;
pub mod secret;
pub mod types;
mod wire;

pub use cli_io::BootLoader;
pub use client::{Client, FailoverDecision, GEMINI_URL, OPENROUTER_URL};
pub use client_http::DecisionTransport;
pub use config::{
    Config, DECIDE_BASE_URL_ENV, DECIDE_NO_PAID_FALLBACK_ENV, DECIDE_OFFLINE_ENV,
    DEFAULT_CONFIG_PATH, DEFAULT_SECRETS_FILE, ENGRAM_RERANK_OFFLINE_ENV, EgressPermit,
    MYELUM_NO_EGRESS_SENTINEL, NO_EGRESS_PATHS, NO_EGRESS_SENTINEL, OPENAI_COMPAT_DEFAULT_BASE_URL,
    Provider, ReflexMode, SentinelCheck, apply_myelum_reflex_overrides, check_no_egress_sentinel,
    effective_api_key_env_for_config, effective_base_url_for_config, find_no_egress_sentinel,
    has_api_key_configured, is_offline_env, is_truthy_flag, offline_env_reason_with_env,
    validate_base_url,
};
pub use egress::{
    DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DECIDE_CUSTOM_API_KEY_ENV, EgressPolicy, ParsedUrl,
    is_custom_gateway_url, is_literal_ipv4_loopback_http_url, is_loopback_host,
    is_trusted_gemini_host, is_trusted_openai_compat_host, is_trusted_openai_host,
    is_trusted_openrouter_host, parse_http_url, validate_base_url_with_policy,
    validate_gemini_base_url, validate_openai_compat_base_url,
};
pub use envelope::{
    ENGRAM_ENVELOPE_VERSION, is_protected_memory, is_protected_tag, validate_engram_envelope,
};
pub use offline_rank::{OFFLINE_RANKER_MODEL, OfflineCandidateScore, rank_candidates};
pub use openai_compat::{derive_openai_compat_chat_url, is_no_temperature_model};
pub use param_profiles::{
    DECIDE_RERANK_MODEL_ENV, DEFAULT_RERANK_FALLBACK_MODEL, DEFAULT_RERANK_MODEL,
    ModelParamProfile, OPENROUTER_CHAT_URL, ProviderRouting, ReasoningConfig, ReasoningPolicy,
    ZdrChatPayload, build_zdr_chat_payload, derive_chat_completions_url, resolve_env_model_with,
};
pub use rerank::{
    MAX_MEMORY_SNIPPET_CHARS, MemoryScore, RerankDryRunStats, RerankResult, RerankStats,
    WorkflowOptions, rerank_engram,
};
pub use rerank_cache::{MAX_CACHE_ENTRIES, MYELUM_RERANK_NO_CACHE_ENV};
pub use secret::{
    SecretString, expand_tilde, expand_tilde_with_env, has_api_key_configured_for_permit,
    has_api_key_configured_with_env_and_permit, has_named_api_key, load_api_key,
    load_named_api_key, load_named_api_key_with_env, redact_secrets, scrub_home_paths,
    scrub_home_paths_with_env,
};
pub use types::{
    Answer, AnswerValue, DecisionRequest, DecisionResponse, Question, normalize_questions,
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
    run_cli_from_args_with_policy(args, reflex_overrides, None)
}

/// Run the `decide` CLI in-process with optional `myelum.toml` `[reflex]` overrides and
/// an optional parent `EgressPermit` from `myelum`.
pub fn run_cli_from_args_with_policy<I, T>(
    args: I,
    reflex_overrides: Option<&myelum_core::ReflexConfig>,
    parent_permit: Option<EgressPermit>,
) -> std::process::ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    run_cli_from_args_with_policy_and_loader(args, reflex_overrides, parent_permit, None)
}

/// Run the `decide` CLI in-process with optional `[reflex]` overrides, parent `EgressPermit`,
/// and an in-process `BootLoader` (eliminating `Command::new(current_exe)` self-forks).
pub fn run_cli_from_args_with_policy_and_loader<I, T>(
    args: I,
    reflex_overrides: Option<&myelum_core::ReflexConfig>,
    parent_permit: Option<EgressPermit>,
    boot_loader: Option<&BootLoader<'_>>,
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
    match cli::execute_cli_with_policy_and_loader(
        &parsed,
        None,
        reflex_overrides,
        parent_permit,
        boot_loader,
    ) {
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
            eprintln!("{}", cli_io::format_json(&payload, parsed.compact));
            ExitCode::FAILURE
        }
    }
}
