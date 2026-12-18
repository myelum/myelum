#![forbid(unsafe_code)]
//! `myelum-core`: pure shared configuration, zero-egress sentinel guards, and path redaction.
//!
//! Zero SQL, zero HTTP, zero `unsafe`.

pub mod bpe_build;
mod bpe_engine;
mod bpe_engine_mode1;
pub mod bpe_loader;
mod bpe_pretok;
pub mod bpe_table;
mod bpe_validate;
mod bpe_validate_mode1;
pub mod cfg_platform;
mod cfg_platform_scan;
pub mod config;
mod config_discover;
mod config_load;
mod config_toml;
mod config_url;
pub mod egress;
mod egress_consent;
mod egress_fs;
mod egress_git;
mod egress_git_config;
pub mod egress_policy;
pub mod language;
pub mod memory_tags;
pub mod private_fs;
pub mod redact;
pub mod rule_types;
pub mod secrets;
pub mod sha256;
pub mod state_prune;
#[cfg(unix)]
mod state_prune_fd;
#[cfg(unix)]
mod state_prune_marker;
#[cfg(unix)]
mod state_prune_scan;
pub mod tokens;
pub mod trust;
mod trust_json;
pub mod unix_ancestor;

pub use cfg_platform::{
    CfgActivity, HostTarget, PlatformSpan, detect_platform_ffi_import, eval_cfg_expr,
    find_submodule_cfg_in_parent, infer_path_platform, is_platform_active,
    scan_rust_platform_spans,
};
pub use config::{
    DEFAULT_BUDGET_TOKENS, DEFAULT_PREFLIGHT_TIMEOUT_MS, DENIED_API_KEY_ENVS, LoadedConfig,
    MyelumConfig, ParsedHttpUrl, ProjectTrustReport, ReflexConfig, find_project_config_for_anchor,
    is_literal_ipv4_loopback_http_url, is_loopback_http_url, normalize_provider_name,
    parse_config_toml, parse_http_url, render_default_config_toml, validate_api_key_env_name,
    validate_model_slug, validate_reflex_base_url,
};
pub use egress::{
    DECIDE_OFFLINE_ENV, ENGRAM_RERANK_OFFLINE_ENV, MYELUM_NO_EGRESS_SENTINEL, MYELUM_OFFLINE_ENV,
    NO_EGRESS_PATHS, NO_EGRESS_SENTINEL, SentinelCheck, SentinelTrace, SentinelTraceStep,
    check_cwd_and_pwd_sentinel, check_cwd_and_pwd_sentinel_with, check_egress_allowed,
    check_egress_allowed_with, check_no_egress_sentinel, is_offline_env, is_truthy_flag,
    offline_env_reason_with_env, trace_cwd_and_pwd_sentinel_with, trace_no_egress_sentinel,
};
pub use egress_policy::{
    ConsentSource, DEFAULT_CONSENT_PATH, EgressPermit, EgressPolicy, EgressResolveInput,
    MYELUM_HOOK_CONTEXT_ENV, ReflexMode, ResolvedEgress, SavedReflexConsent, is_hook_context_env,
    is_hook_context_env_with, load_reflex_consent, load_reflex_consent_from_path,
    load_reflex_consent_with_env, parse_reflex_consent_toml, resolve_consent_path,
    resolve_consent_path_with_env, resolve_egress_policy, revoke_reflex_consent,
    save_reflex_consent,
};
pub use language::{
    LanguageCapabilities, PathLanguage, SUPPORTED_EXTENSIONS, SUPPORTED_LANGUAGE_IDS,
    SUPPORTED_LANGUAGES, ScanDiagnostics, SourceLanguage, classify_extension, classify_path,
    format_unsupported_counts, supported_language_for_path, unsupported_language_for_path,
};
pub use redact::{
    expand_tilde, expand_tilde_path, expand_tilde_with_env, sanitize_url_for_display,
    sanitize_urls_in_text, scrub_home_paths, scrub_home_paths_with_env,
};
pub use rule_types::{Finding, FindingSeverity, RuleOrigin, Severity};
pub use secrets::{
    HintRoot, REDACTED_SECRET_LABEL, SecretMatch, detect_secret, resolve_hint_root,
    safe_path_label, safe_text_label,
};
pub use sha256::{Sha256, sha256_bytes, sha256_hex};
pub use trust::{
    DEFAULT_TRUST_STORE_PATH, SENSITIVE_PROJECT_KEYS, TrustCheckResult, TrustPinResult, TrustState,
    inspect_trusted_config, pin_trusted_config, resolve_trust_store_path,
    resolve_trust_store_path_with_env, revoke_trusted_config, verify_config_bytes,
};
