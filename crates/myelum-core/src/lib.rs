#![forbid(unsafe_code)]
//! `myelum-core`: pure shared configuration, zero-egress sentinel guards, and path redaction.
//!
//! Zero SQL, zero HTTP, zero `unsafe`.

pub mod cfg_platform;
mod cfg_platform_scan;
pub mod config;
mod config_load;
mod config_toml;
pub mod egress;
mod egress_fs;
mod egress_git;
pub mod language;
pub mod memory_tags;
pub mod redact;
pub mod rule_types;
pub mod secrets;
pub mod sha256;
pub mod trust;
mod trust_json;

pub use cfg_platform::{
    CfgActivity, HostTarget, PlatformSpan, detect_platform_ffi_import, eval_cfg_expr,
    find_submodule_cfg_in_parent, infer_path_platform, is_platform_active,
    scan_rust_platform_spans,
};
pub use config::{
    DEFAULT_BUDGET_TOKENS, DEFAULT_PREFLIGHT_TIMEOUT_MS, DENIED_API_KEY_ENVS, LoadedConfig,
    MyelumConfig, ParsedHttpUrl, ProjectTrustReport, ReflexConfig, find_project_config_for_anchor,
    is_loopback_http_url, normalize_provider_name, parse_config_toml, parse_http_url,
    render_default_config_toml, validate_api_key_env_name, validate_model_slug,
    validate_reflex_base_url,
};
pub use egress::{
    DECIDE_OFFLINE_ENV, ENGRAM_RERANK_OFFLINE_ENV, MYELUM_OFFLINE_ENV, NO_EGRESS_SENTINEL,
    SentinelCheck, SentinelTrace, SentinelTraceStep, check_cwd_and_pwd_sentinel,
    check_cwd_and_pwd_sentinel_with, check_egress_allowed, check_egress_allowed_with,
    check_no_egress_sentinel, is_offline_env, is_truthy_flag, offline_env_reason_with_env,
    trace_cwd_and_pwd_sentinel_with, trace_no_egress_sentinel,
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
