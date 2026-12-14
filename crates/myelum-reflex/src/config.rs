//! Runtime configuration loading and validation for the Decisions API client.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::client::{GEMINI_URL, OPENROUTER_URL};
use crate::egress::{
    DECIDE_ALLOW_CUSTOM_BASE_URL_ENV, DECIDE_CUSTOM_API_KEY_ENV, is_custom_gateway_url,
    is_trusted_openai_host, is_trusted_openrouter_host, parse_http_url,
    validate_base_url_with_policy, validate_openai_compat_base_url,
};
pub use crate::egress::{
    EgressPermit, MYELUM_NO_EGRESS_SENTINEL, NO_EGRESS_PATHS, ReflexMode, SentinelCheck,
    check_no_egress_sentinel, find_no_egress_sentinel, validate_base_url,
};
use crate::secret::{
    expand_tilde, expand_tilde_with_env, has_api_key_configured_for_permit,
    is_forbidden_secrets_path,
};

/// Default configuration file location.
pub const DEFAULT_CONFIG_PATH: &str = "~/.config/decide/config.json";

/// Default secrets file location.
pub const DEFAULT_SECRETS_FILE: &str = "~/.config/secrets/ai-keys.env";

/// Default OpenAI-compatible base URL when `provider = "openai-compatible"` and `base_url` is unset.
pub const OPENAI_COMPAT_DEFAULT_BASE_URL: &str = "https://api.openai.com/v1";

/// Environment variable overriding the OpenRouter/OpenAI-compatible Decisions API endpoint URL.
pub const DECIDE_BASE_URL_ENV: &str = "DECIDE_BASE_URL";

/// Environment variable forcing zero-egress offline mode for all `decide` commands.
pub const DECIDE_OFFLINE_ENV: &str = "DECIDE_OFFLINE";

/// Environment variable forcing zero-egress offline mode (alias used by Engram hooks).
pub const ENGRAM_RERANK_OFFLINE_ENV: &str = "ENGRAM_RERANK_OFFLINE";

/// Environment variable disabling automatic OpenRouter paid failover (`liquid/d1.3-ultra`).
pub const DECIDE_NO_PAID_FALLBACK_ENV: &str = "DECIDE_NO_PAID_FALLBACK";

fn default_allow_paid_fallback() -> bool {
    true
}

/// Relative per-repo sentinel path that automatically enforces zero-egress offline mode.
pub const NO_EGRESS_SENTINEL: &str = ".engram/no-egress";

/// Supported Decisions API providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    OpenRouter,
    Gemini,
    #[serde(
        rename = "openai-compatible",
        alias = "openai",
        alias = "openai_compatible",
        alias = "openai-compat"
    )]
    OpenAiCompatible,
}

impl Provider {
    /// Wire name of the provider (`"openrouter"`, `"gemini"`, or `"openai-compatible"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenRouter => "openrouter",
            Self::Gemini => "gemini",
            Self::OpenAiCompatible => "openai-compatible",
        }
    }

    /// Default environment variable name for this provider's API key.
    pub const fn env_var_name(self) -> &'static str {
        match self {
            Self::OpenRouter => "OPENROUTER_API_KEY",
            Self::Gemini => "GEMINI_API_KEY",
            Self::OpenAiCompatible => "OPENAI_API_KEY",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Provider {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openrouter" => Ok(Self::OpenRouter),
            "gemini" => Ok(Self::Gemini),
            "openai-compatible" | "openai_compatible" | "openai-compat" | "openai" => {
                Ok(Self::OpenAiCompatible)
            }
            other => Err(format!("unsupported provider: {other:?}")),
        }
    }
}

/// Validated runtime configuration for the Decisions client and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub default_text_provider: Provider,
    pub default_text_model: String,
    /// Config-only paid slug; never dispatched automatically without explicit caller selection.
    pub paid_text_model: String,
    /// Config-only long-context slug; never dispatched automatically without explicit selection.
    pub long_context_model: String,
    /// Permit OpenRouter `rerank-engram` 429/5xx failover to `DEFAULT_RERANK_FALLBACK_MODEL`.
    /// Set to `false` (or `DECIDE_NO_PAID_FALLBACK=1`) to forbid paid fallback completely.
    #[serde(default = "default_allow_paid_fallback")]
    pub allow_paid_fallback: bool,
    pub default_multimodal_provider: Provider,
    pub default_multimodal_model: String,
    pub timeout_ms: u64,
    pub secrets_file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default)]
    pub allow_custom_base_url: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extract_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub visual_enabled: bool,
    pub offline: bool,
    #[serde(skip)]
    pub explicit_decision_model: bool,
    #[serde(skip)]
    pub explicit_timeout_ms: bool,
    #[serde(skip)]
    pub egress_permit: EgressPermit,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_text_provider: Provider::OpenRouter,
            default_text_model: "perplexity/pplx-decider-v1.3:free".to_owned(),
            paid_text_model: "liquid/d1.3-ultra".to_owned(),
            long_context_model: "baseten/bison-1".to_owned(),
            allow_paid_fallback: true,
            default_multimodal_provider: Provider::Gemini,
            default_multimodal_model: "gemini-decision-1".to_owned(),
            timeout_ms: 5000,
            secrets_file: DEFAULT_SECRETS_FILE.to_owned(),
            base_url: None,
            allow_custom_base_url: false,
            extract_model: None,
            api_key_env: None,
            visual_enabled: false,
            offline: false,
            explicit_decision_model: false,
            explicit_timeout_ms: false,
            egress_permit: EgressPermit::Denied,
        }
    }
}

impl Config {
    /// Validate all configuration invariants at startup.
    pub fn validate(&self) -> Result<(), String> {
        myelum_core::validate_model_slug("default_text_model", &self.default_text_model)?;
        myelum_core::validate_model_slug("paid_text_model", &self.paid_text_model)?;
        myelum_core::validate_model_slug("long_context_model", &self.long_context_model)?;
        myelum_core::validate_model_slug(
            "default_multimodal_model",
            &self.default_multimodal_model,
        )?;
        if let Some(ref model) = self.extract_model {
            myelum_core::validate_model_slug("extract_model", model)?;
        }
        if self.timeout_ms == 0 {
            return Err("timeout_ms must be a positive integer".to_owned());
        }
        if let Some(ref env_name) = self.api_key_env
            && !env_name.is_empty()
        {
            myelum_core::validate_api_key_env_name(env_name)?;
        }
        if let Some(url) = &self.base_url {
            match self.default_text_provider {
                Provider::OpenAiCompatible => {
                    validate_openai_compat_base_url(url, self.allow_custom_base_url)?;
                }
                Provider::OpenRouter | Provider::Gemini => {
                    validate_base_url_with_policy(url, self.allow_custom_base_url)?;
                }
            }
        }
        let secrets_path = expand_tilde(&self.secrets_file);
        if is_forbidden_secrets_path(&secrets_path) {
            return Err(
                "config secrets_file must not point at anthropic.env (ANTHROPIC_API_KEY is forbidden)"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Load and validate configuration from an explicit path, `DECIDE_CONFIG`,
    /// or `~/.config/decide/config.json`, applying environment overrides (`DECIDE_BASE_URL`,
    /// `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, `ENGRAM_RERANK_OFFLINE`).
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        Self::load_with_os_env(path, |name| std::env::var_os(name))
    }

    /// Load and validate configuration using an injectable string environment lookup (for tests).
    pub fn load_with_env<F>(path: Option<&Path>, env_lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::load_with_os_env(path, |name| env_lookup(name).map(OsString::from))
    }

    /// Load and validate configuration using an injectable OS-string environment lookup so
    /// non-UTF-8 offline environment flags fail closed into offline mode.
    pub fn load_with_os_env<F>(path: Option<&Path>, env_lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        Self::load_with_os_env_and_overrides(path, None, env_lookup)
    }

    /// Load and validate configuration with optional `myelum.toml` `[reflex]` overrides.
    ///
    /// Precedence: explicit `path` (`decide --config <json>`) or `DECIDE_*` env >
    /// `myelum.toml` `[reflex]` > `~/.config/decide/config.json` > defaults.
    pub fn load_with_os_env_and_overrides<F>(
        path: Option<&Path>,
        reflex_overrides: Option<&myelum_core::ReflexConfig>,
        env_lookup: F,
    ) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let str_env = |name: &str| env_lookup(name).and_then(|v| v.to_str().map(str::to_owned));
        let resolved = resolve_config_path_with_env(path, str_env);
        let mut cfg = if !resolved.is_file() {
            Self::default()
        } else {
            let raw = fs::read_to_string(&resolved)
                .map_err(|err| format!("failed to load config {}: {err}", resolved.display()))?;
            let val: serde_json::Value = serde_json::from_str(&raw)
                .map_err(|err| format!("failed to load config {}: {err}", resolved.display()))?;
            if !val.is_object() {
                return Err(format!(
                    "config {} must be a JSON object",
                    resolved.display()
                ));
            }
            serde_json::from_value(val)
                .map_err(|err| format!("invalid config {}: {err}", resolved.display()))?
        };

        if path.is_none()
            && let Some(reflex) = reflex_overrides
        {
            apply_myelum_reflex_overrides(&mut cfg, reflex)?;
        }

        if let Some(raw_url) = str_env(DECIDE_BASE_URL_ENV) {
            let trimmed = raw_url.trim();
            if !trimmed.is_empty() {
                cfg.base_url = Some(trimmed.to_owned());
            }
        }
        if let Some(raw_allow) = str_env(DECIDE_ALLOW_CUSTOM_BASE_URL_ENV)
            && is_truthy_flag(&raw_allow)
        {
            cfg.allow_custom_base_url = true;
        }
        if is_no_paid_fallback_os_env(&env_lookup) {
            cfg.allow_paid_fallback = false;
        }
        if myelum_core::offline_env_reason_with_env(&env_lookup).is_some() {
            cfg.offline = true;
        }

        cfg.validate()?;
        Ok(cfg)
    }
}

/// Apply validated `[reflex]` settings from `myelum.toml` onto a base `engram_reflex::Config`.
pub fn apply_myelum_reflex_overrides(
    base: &mut Config,
    reflex: &myelum_core::ReflexConfig,
) -> Result<(), String> {
    reflex.validate()?;
    if let Some(ref provider) = reflex.provider {
        let trimmed = provider.trim();
        if !trimmed.is_empty() {
            base.default_text_provider = trimmed.parse::<Provider>()?;
        }
    }
    if let Some(ref url) = reflex.base_url {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            base.base_url = Some(trimmed.to_owned());
        }
    }
    if reflex.allow_custom_base_url {
        base.allow_custom_base_url = true;
    }
    if let Some(ref model) = reflex.decision_model {
        let trimmed = model.trim();
        if !trimmed.is_empty() {
            base.default_text_model = trimmed.to_owned();
            base.explicit_decision_model = true;
        }
    }
    if let Some(ref model) = reflex.extract_model {
        let trimmed = model.trim();
        if !trimmed.is_empty() {
            base.extract_model = Some(trimmed.to_owned());
        }
    }
    if let Some(ref env_name) = reflex.api_key_env {
        base.api_key_env = Some(env_name.clone());
    }
    if let Some(ms) = reflex.timeout_ms {
        base.timeout_ms = ms;
        base.explicit_timeout_ms = true;
    }
    Ok(())
}

/// Return the effective base URL for `cfg` without leaking any credentials.
pub fn effective_base_url_for_config(cfg: &Config) -> String {
    if let Some(ref url) = cfg.base_url {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    match cfg.default_text_provider {
        Provider::OpenRouter => OPENROUTER_URL.to_owned(),
        Provider::Gemini => GEMINI_URL.to_owned(),
        Provider::OpenAiCompatible => OPENAI_COMPAT_DEFAULT_BASE_URL.to_owned(),
    }
}

/// Return the effective API key environment variable name for `cfg` (`None` when keyless loopback).
pub fn effective_api_key_env_for_config(cfg: &Config) -> Option<String> {
    let url = effective_base_url_for_config(cfg);
    effective_api_key_env_for_url(cfg, cfg.default_text_provider, &url)
}

/// Resolve the effective API key environment variable name for a specific `(provider, url)`.
pub(crate) fn effective_api_key_env_for_url(
    cfg: &Config,
    provider: Provider,
    url: &str,
) -> Option<String> {
    if let Some(ref explicit) = cfg.api_key_env {
        let trimmed = explicit.trim();
        if trimmed.is_empty() {
            return None;
        }
        return Some(trimmed.to_owned());
    }
    match provider {
        Provider::OpenAiCompatible => {
            if myelum_core::is_loopback_http_url(url) {
                return None;
            }
            if let Ok(parsed) = parse_http_url(url) {
                if is_trusted_openai_host(&parsed.host) {
                    return Some("OPENAI_API_KEY".to_owned());
                }
                if is_trusted_openrouter_host(&parsed.host) {
                    return Some("OPENROUTER_API_KEY".to_owned());
                }
            }
            Some(DECIDE_CUSTOM_API_KEY_ENV.to_owned())
        }
        Provider::OpenRouter => {
            if is_custom_gateway_url(url) {
                Some(DECIDE_CUSTOM_API_KEY_ENV.to_owned())
            } else {
                Some(provider.env_var_name().to_owned())
            }
        }
        Provider::Gemini => Some(provider.env_var_name().to_owned()),
    }
}

/// Return `true` when `cfg` permits egress to its resolved endpoint and its API key is configured.
pub fn has_api_key_configured(cfg: &Config) -> bool {
    has_api_key_configured_for_permit(cfg, cfg.egress_permit).unwrap_or(false)
}

/// Return `true` when an environment flag value represents an enabled boolean (`1`, `true`, `yes`, `on`).
pub fn is_truthy_flag(raw: &str) -> bool {
    myelum_core::is_truthy_flag(raw)
}

/// Return `true` when `DECIDE_NO_PAID_FALLBACK` is enabled (or non-UTF-8, failing closed).
pub(crate) fn is_no_paid_fallback_os_env<F: Fn(&str) -> Option<OsString>>(env_lookup: F) -> bool {
    env_lookup(DECIDE_NO_PAID_FALLBACK_ENV)
        .is_some_and(|raw| raw.to_str().is_none_or(is_truthy_flag))
}

/// Return a human-readable reason if an offline environment variable is enabled.
pub fn offline_env_reason_with_env<F: Fn(&str) -> Option<String>>(env_lookup: F) -> Option<String> {
    myelum_core::offline_env_reason_with_env(|name| env_lookup(name).map(OsString::from))
}

/// Return `true` if `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, or `ENGRAM_RERANK_OFFLINE` is enabled
/// (or non-UTF-8, failing closed).
pub fn is_offline_env() -> bool {
    myelum_core::is_offline_env()
}

fn resolve_config_path_with_env<F: Fn(&str) -> Option<String>>(
    explicit: Option<&Path>,
    env_lookup: F,
) -> PathBuf {
    if let Some(path) = explicit {
        return match path.to_str() {
            Some(s) if s == "~" || s.starts_with("~/") || s.starts_with("~\\") => {
                expand_tilde_with_env(s, &env_lookup)
            }
            _ => path.to_path_buf(),
        };
    }
    if let Some(from_env) = env_lookup("DECIDE_CONFIG") {
        let trimmed = from_env.trim();
        if !trimmed.is_empty() {
            return expand_tilde_with_env(trimmed, &env_lookup);
        }
    }
    expand_tilde_with_env(DEFAULT_CONFIG_PATH, &env_lookup)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use tempfile::TempDir;

    #[test]
    fn non_utf8_offline_env_var_fails_closed() {
        let tmp = TempDir::new().expect("tempdir");
        let missing_cfg = tmp.path().join("missing.json");
        let bad_val = OsStr::from_bytes(b"\xff").to_os_string();

        for var in [
            myelum_core::MYELUM_OFFLINE_ENV,
            DECIDE_OFFLINE_ENV,
            ENGRAM_RERANK_OFFLINE_ENV,
        ] {
            let loaded = Config::load_with_os_env(Some(&missing_cfg), |name| {
                (name == var).then(|| bad_val.clone())
            })
            .expect("load config with non-utf8 offline env");
            assert!(
                loaded.offline,
                "expected non-UTF-8 {var} to fail closed into offline mode"
            );
        }

        let no_paid = Config::load_with_os_env(Some(&missing_cfg), |name| {
            (name == DECIDE_NO_PAID_FALLBACK_ENV).then(|| bad_val.clone())
        })
        .expect("load config with non-utf8 DECIDE_NO_PAID_FALLBACK");
        assert!(
            !no_paid.allow_paid_fallback,
            "expected non-UTF-8 DECIDE_NO_PAID_FALLBACK to fail closed"
        );
    }
}
