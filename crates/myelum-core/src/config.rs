//! Unified `myelum.toml` configuration model, validation, and environment / sentinel
//! override resolution.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use crate::config_toml::{is_loopback_http_url, parse_config_toml, validate_reflex_base_url};
use crate::egress::{check_cwd_and_pwd_sentinel_with, is_truthy_flag, offline_env_reason_with_env};
use crate::redact::{expand_tilde_with_env, scrub_home_paths};

/// Default response token budget (`cl100k_base`).
pub const DEFAULT_BUDGET_TOKENS: usize = 2500;

/// Default unified `myelum preflight` deadline in milliseconds.
pub const DEFAULT_PREFLIGHT_TIMEOUT_MS: u64 = 1500;

/// Default user-level configuration file path.
pub const DEFAULT_USER_CONFIG_PATH: &str = "~/.config/myelum/config.toml";

/// Default project-local configuration file name.
pub const PROJECT_CONFIG_FILENAME: &str = "myelum.toml";

/// Maximum configuration file size read from disk (256 KiB).
const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// Maximum length permitted for an environment variable name in `reflex.api_key_env`.
const MAX_ENV_VAR_NAME_LEN: usize = 64;

/// Secret-like prefixes rejected in `reflex.api_key_env` even if they use underscores.
const FORBIDDEN_SECRET_PREFIXES: [&str; 11] = [
    "sk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AIza",
    "AKIA",
    "hf_",
    "npm_",
];

/// Provider-agnostic `[reflex]` configuration in `myelum.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflexConfig {
    /// Provider name: `"openrouter"`, `"gemini"`, or `"openai-compatible"`.
    pub provider: Option<String>,
    /// Endpoint base URL (e.g. `"https://api.openai.com/v1"` or `"http://127.0.0.1:11434/v1"`).
    pub base_url: Option<String>,
    /// Explicit opt-in for custom remote HTTPS gateways.
    pub allow_custom_base_url: bool,
    /// Model ID for `route`, `rerank`, and `batch-preflight`.
    pub decision_model: Option<String>,
    /// Model ID for `extract`.
    pub extract_model: Option<String>,
    /// BYOK environment variable name (e.g. `"OPENAI_API_KEY"`); empty/None = provider default or keyless loopback.
    pub api_key_env: Option<String>,
    /// Optional request timeout override in milliseconds (`100..=120000`).
    pub timeout_ms: Option<u64>,
}

/// Effective runtime configuration for `myelum`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyelumConfig {
    /// Disable all outbound HTTP requests (zero-egress mode).
    pub offline: bool,
    /// Enable System-1 reflex workflows (`route`, `rerank`, `extract`, `batch-preflight`).
    pub reflex_enabled: bool,
    /// Strict opt-in gate for multimodal `visual-check` (default: `false`).
    pub visual_enabled: bool,
    /// Default token budget for memory operations.
    pub default_budget_tokens: usize,
    /// Default deadline in milliseconds for unified `myelum preflight`.
    pub preflight_timeout_ms: u64,
    /// Provider-agnostic `[reflex]` settings.
    #[serde(default)]
    pub reflex: ReflexConfig,
}

impl Default for MyelumConfig {
    fn default() -> Self {
        Self {
            offline: false,
            reflex_enabled: true,
            visual_enabled: false,
            default_budget_tokens: DEFAULT_BUDGET_TOKENS,
            preflight_timeout_ms: DEFAULT_PREFLIGHT_TIMEOUT_MS,
            reflex: ReflexConfig::default(),
        }
    }
}

/// Configuration loaded together with its provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadedConfig {
    pub config: MyelumConfig,
    pub source_path: Option<PathBuf>,
    pub offline_reasons: Vec<String>,
}

/// Normalize a reflex provider string to its canonical wire name.
pub fn normalize_provider_name(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "openrouter" => Ok("openrouter"),
        "gemini" => Ok("gemini"),
        "openai-compatible" | "openai_compatible" | "openai-compat" | "openai" => {
            Ok("openai-compatible")
        }
        other => Err(format!(
            "invalid config: unsupported reflex.provider {other:?}; expected 'openrouter', 'gemini', or 'openai-compatible'"
        )),
    }
}

/// Strictly validate that `reflex.api_key_env` is an environment variable name, never a raw secret.
pub fn validate_api_key_env_name(raw: &str) -> Result<(), String> {
    let err = || {
        "invalid config: reflex.api_key_env must be an environment variable name (e.g. OPENAI_API_KEY), never a raw secret".to_owned()
    };
    if raw.is_empty() || raw.len() > MAX_ENV_VAR_NAME_LEN {
        return Err(err());
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(err());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(err());
    }
    if FORBIDDEN_SECRET_PREFIXES
        .iter()
        .any(|prefix| raw.starts_with(prefix))
    {
        return Err(err());
    }
    if raw.eq_ignore_ascii_case("ANTHROPIC_API_KEY") {
        return Err(
            "invalid config: reflex.api_key_env cannot be ANTHROPIC_API_KEY (forbidden)".to_owned(),
        );
    }
    Ok(())
}

/// Validate that a model slug is non-empty and contains no whitespace or control characters.
pub fn validate_model_slug(field: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "invalid config: {field} must be non-empty and contain no whitespace or control characters"
        ));
    }
    Ok(())
}

impl ReflexConfig {
    /// Validate all `[reflex]` invariants.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref provider) = self.provider {
            let _ = normalize_provider_name(provider)?;
        }
        if let Some(ref env_name) = self.api_key_env
            && !env_name.is_empty()
        {
            validate_api_key_env_name(env_name)?;
        }
        if let Some(ref url) = self.base_url
            && !url.is_empty()
        {
            validate_reflex_base_url(url)?;
        }
        if let Some(ref model) = self.decision_model {
            validate_model_slug("reflex.decision_model", model)?;
        }
        if let Some(ref model) = self.extract_model {
            validate_model_slug("reflex.extract_model", model)?;
        }
        if let Some(ms) = self.timeout_ms
            && !(100..=120_000).contains(&ms)
        {
            return Err(format!(
                "invalid config: reflex.timeout_ms must be in 100..=120000, got {ms}"
            ));
        }
        Ok(())
    }
}

impl MyelumConfig {
    /// Validate invariants on parsed configuration values.
    pub fn validate(&self) -> Result<(), String> {
        if self.default_budget_tokens < 128 || self.default_budget_tokens > 100_000 {
            return Err(format!(
                "invalid config: default_budget_tokens must be in 128..=100000, got {}",
                self.default_budget_tokens
            ));
        }
        if self.preflight_timeout_ms == 0 || self.preflight_timeout_ms > 120_000 {
            return Err(format!(
                "invalid config: preflight_timeout_ms must be in 1..=120000, got {}",
                self.preflight_timeout_ms
            ));
        }
        self.reflex.validate()?;
        Ok(())
    }

    /// Load configuration from `--config <path>`, `./myelum.toml`, or
    /// `~/.config/myelum/config.toml`, then apply environment and `.engram/no-egress` guards.
    pub fn load(explicit_path: Option<&Path>, cwd: &Path) -> Result<LoadedConfig, String> {
        Self::load_with_env(explicit_path, cwd, |name| std::env::var_os(name))
    }

    /// Injectable variant of `load` for deterministic unit testing.
    pub fn load_with_env<F>(
        explicit_path: Option<&Path>,
        cwd: &Path,
        env_lookup: F,
    ) -> Result<LoadedConfig, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let str_env = |name: &str| env_lookup(name).and_then(|v| v.to_str().map(str::to_owned));
        let (source_path, mut cfg) = match resolve_config_file(explicit_path, cwd, &str_env)? {
            Some(path) => {
                let raw = read_bounded_config(&path)?;
                let parsed = parse_config_toml(&raw).map_err(|err| {
                    scrub_home_paths(&format!("failed to parse {}: {err}", path.display()))
                })?;
                (Some(path), parsed)
            }
            None => (None, Self::default()),
        };

        let mut offline_reasons = Vec::new();
        if cfg.offline {
            offline_reasons.push("offline mode enabled via config".to_owned());
        }
        if let Some(reason) = offline_env_reason_with_env(&env_lookup) {
            cfg.offline = true;
            offline_reasons.push(reason);
        }
        if let Some(reason) = check_cwd_and_pwd_sentinel_with(cwd, &env_lookup).offline_reason() {
            cfg.offline = true;
            offline_reasons.push(scrub_home_paths(&reason));
        }
        if let Some(raw_no_reflex) = env_lookup("MYELUM_NO_REFLEX") {
            let Some(s) = raw_no_reflex.to_str() else {
                return Err("MYELUM_NO_REFLEX is not valid UTF-8".to_owned());
            };
            if is_truthy_flag(s) {
                cfg.reflex_enabled = false;
            }
        }

        cfg.validate()?;
        Ok(LoadedConfig {
            config: cfg,
            source_path,
            offline_reasons,
        })
    }
}

/// Render a clean starter `myelum.toml` template with commented provider-agnostic recipes.
#[must_use]
pub fn render_default_config_toml() -> String {
    format!(
        "# myelum workspace configuration\n\
         # Place in ./myelum.toml (project) or ~/.config/myelum/config.toml (user).\n\
         offline = false\n\
         default_budget_tokens = {DEFAULT_BUDGET_TOKENS}\n\
         preflight_timeout_ms = {DEFAULT_PREFLIGHT_TIMEOUT_MS}\n\
         \n\
         [reflex]\n\
         enabled = true\n\
         # --- Option 1: Default OpenRouter ZDR (uses OPENROUTER_API_KEY) ---\n\
         # provider = \"openrouter\"\n\
         # decision_model = \"liquid/d1.3-ultra\"\n\
         # extract_model = \"openai/gpt-6-luna\"\n\
         #\n\
         # --- Option 2: BYOK OpenAI / OpenRouter Chat / Work HTTPS Gateway ---\n\
         # provider = \"openai-compatible\"\n\
         # base_url = \"https://api.openai.com/v1\"          # or \"https://openrouter.ai/api/v1\"\n\
         # decision_model = \"gpt-4o-mini\"                  # or \"openai/gpt-6-luna\" for both\n\
         # extract_model = \"gpt-4o-mini\"\n\
         # api_key_env = \"OPENAI_API_KEY\"                  # env var name only, NEVER a raw secret\n\
         # For a corporate / LiteLLM / Copilot-compatible HTTPS gateway, also set:\n\
         # base_url = \"https://llm-gateway.corp.example/v1\"\n\
         # allow_custom_base_url = true\n\
         # api_key_env = \"WORK_AI_KEY\"\n\
         #\n\
         # --- Option 3: Local Hosted (Ollama / llama-server / vLLM, keyless loopback) ---\n\
         # provider = \"openai-compatible\"\n\
         # base_url = \"http://127.0.0.1:11434/v1\"\n\
         # decision_model = \"qwen2.5:7b\"\n\
         # extract_model = \"qwen2.5:7b\"\n\
         # api_key_env = \"\"\n\
         # timeout_ms = 5000\n\
         #\n\
         # --- Option 4: Air-Gapped / Strictly Offline ---\n\
         # Set top-level `offline = true` or `enabled = false` above (or touch .engram/no-egress).\n\
         \n\
         [visual]\n\
         enabled = false\n"
    )
}

fn resolve_config_file<F>(
    explicit_path: Option<&Path>,
    cwd: &Path,
    env_lookup: &F,
) -> Result<Option<PathBuf>, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(path) = explicit_path {
        let expanded = match path.to_str() {
            Some(s) if s == "~" || s.starts_with("~/") || s.starts_with("~\\") => {
                expand_tilde_with_env(s, env_lookup)
            }
            _ => path.to_path_buf(),
        };
        if !expanded.is_file() {
            return Err(scrub_home_paths(&format!(
                "config file not found: {}",
                expanded.display()
            )));
        }
        return Ok(Some(expanded));
    }
    let local = cwd.join(PROJECT_CONFIG_FILENAME);
    if local.is_file() {
        return Ok(Some(local));
    }
    let user = expand_tilde_with_env(DEFAULT_USER_CONFIG_PATH, env_lookup);
    if user.is_file() {
        return Ok(Some(user));
    }
    Ok(None)
}

fn read_bounded_config(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|err| {
        scrub_home_paths(&format!("failed to stat config {}: {err}", path.display()))
    })?;
    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(scrub_home_paths(&format!(
            "config {} exceeds max size of {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    fs::read_to_string(path).map_err(|err| {
        scrub_home_paths(&format!("failed to read config {}: {err}", path.display()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_table_and_dotted_myelum_toml_including_reflex_section() {
        let cfg = parse_config_toml(
            r#"
            # Workspace config
            offline = true
            default_budget_tokens = 4_000
            preflight_timeout_ms = 900

            [reflex]
            enabled = false
            provider = "openai"
            base_url = "https://gateway.corp.example/v1"
            allow_custom_base_url = true
            decision_model = "gpt-6-luna"
            extract_model = "gpt-6-luna"
            api_key_env = "WORK_AI_KEY"
            timeout_ms = 4500

            [visual]
            enabled = true
            "#,
        )
        .expect("valid toml");
        assert!(cfg.offline);
        assert!(!cfg.reflex_enabled);
        assert!(cfg.visual_enabled);
        assert_eq!(cfg.default_budget_tokens, 4000);
        assert_eq!(cfg.preflight_timeout_ms, 900);
        assert_eq!(cfg.reflex.provider.as_deref(), Some("openai-compatible"));
        assert_eq!(
            cfg.reflex.base_url.as_deref(),
            Some("https://gateway.corp.example/v1")
        );
        assert!(cfg.reflex.allow_custom_base_url);
        assert_eq!(cfg.reflex.decision_model.as_deref(), Some("gpt-6-luna"));
        assert_eq!(cfg.reflex.extract_model.as_deref(), Some("gpt-6-luna"));
        assert_eq!(cfg.reflex.api_key_env.as_deref(), Some("WORK_AI_KEY"));
        assert_eq!(cfg.reflex.timeout_ms, Some(4500));

        let dotted = parse_config_toml(
            "reflex.enabled = false\nreflex.provider = 'openai_compatible'\nreflex.base_url = 'http://127.0.0.1:11434/v1'\nreflex.api_key_env = ''\nvisual.enabled = true\nbudget.default_tokens = 3000\n",
        )
        .expect("dotted valid");
        assert!(!dotted.reflex_enabled);
        assert_eq!(dotted.reflex.provider.as_deref(), Some("openai-compatible"));
        assert_eq!(
            dotted.reflex.base_url.as_deref(),
            Some("http://127.0.0.1:11434/v1")
        );
        assert_eq!(dotted.reflex.api_key_env.as_deref(), Some(""));
        assert!(dotted.visual_enabled);
        assert_eq!(dotted.default_budget_tokens, 3000);
    }

    #[test]
    fn rejects_pasted_secrets_bad_urls_and_invalid_reflex_settings() {
        for bad_env in [
            "sk-proj-1234567890",
            "sk_live_abcdef",
            "ghp_123456",
            "gho_123456",
            "ghu_123456",
            "ghs_123456",
            "ghr_123456",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyTest123",
            "MY-KEY-WITH-DASH",
            "MY KEY",
            "123_STARTS_WITH_DIGIT",
            &"A".repeat(65),
        ] {
            let err =
                parse_config_toml(&format!("[reflex]\napi_key_env = \"{bad_env}\"\n")).unwrap_err();
            assert!(
                err.contains("environment variable name") && err.contains("never a raw secret"),
                "expected secret rejection for {bad_env:?}, got: {err}"
            );
        }

        for good_env in ["MY_API_KEY", "OPENAI_API_KEY", "HF_TOKEN", "WORK_AI_KEY"] {
            assert!(
                parse_config_toml(&format!("[reflex]\napi_key_env = \"{good_env}\"\n")).is_ok(),
                "expected {good_env:?} to be accepted"
            );
        }

        for bad_model in ["gpt 4o", "model\nline", "model\tname", ""] {
            assert!(
                ReflexConfig {
                    decision_model: Some(bad_model.to_owned()),
                    ..ReflexConfig::default()
                }
                .validate()
                .is_err(),
                "expected decision_model rejection for {bad_model:?}"
            );
            assert!(
                ReflexConfig {
                    extract_model: Some(bad_model.to_owned()),
                    ..ReflexConfig::default()
                }
                .validate()
                .is_err(),
                "expected extract_model rejection for {bad_model:?}"
            );
        }

        let anthropic_err =
            parse_config_toml("[reflex]\napi_key_env = \"ANTHROPIC_API_KEY\"\n").unwrap_err();
        assert!(anthropic_err.contains("forbidden"), "{anthropic_err}");
        assert!(parse_config_toml("[reflex]\nprovider = \"unknown\"\n").is_err());
        assert!(parse_config_toml("[reflex]\ntimeout_ms = 50\n").is_err());
        assert!(parse_config_toml("[reflex]\ntimeout_ms = 200000\n").is_err());
    }

    #[test]
    fn rejects_bad_urls_queries_and_invalid_ipv6() {
        for bad_url in [
            "http://api.openai.com/v1",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.1:8080/v1",
            "http://127.0.0.1.evil.com/v1",
            "http://localhost.evil.com/v1",
            "https://user:pass@api.openai.com/v1",
            "http://user:pass@127.0.0.1:11434/v1",
            "ftp://127.0.0.1:11434/v1",
            "http://127.0.0.1:0/v1",
            "https://api.openai.com/v1?api_key=abc",
            "http://127.0.0.1:11434/v1?foo=bar",
            "http://[not-ipv6]:8080/v1",
            "http://[::1%eth0]:8080/v1",
            "http://[127.0.0.1]:8080/v1",
            "http://[]:8080/v1",
        ] {
            assert!(
                parse_config_toml(&format!("[reflex]\nbase_url = \"{bad_url}\"\n")).is_err(),
                "expected base_url rejection for {bad_url:?}"
            );
        }

        assert!(is_loopback_http_url("http://127.0.0.1:11434/v1"));
        assert!(is_loopback_http_url("http://localhost:8080/v1"));
        assert!(is_loopback_http_url("http://[::1]:8000/v1"));
        assert!(is_loopback_http_url("https://127.0.0.1:8443/v1"));
        assert!(!is_loopback_http_url("http://169.254.169.254/v1"));
        assert!(!is_loopback_http_url("http://127.0.0.1.evil.com/v1"));
        assert!(!is_loopback_http_url("http://user:pass@127.0.0.1:11434/v1"));
        assert!(!is_loopback_http_url("https://api.openai.com/v1"));
    }

    #[test]
    fn rejects_duplicate_keys_sections_and_unknown_keys() {
        let dup_key = parse_config_toml("offline = true\noffline = false\n").unwrap_err();
        assert!(dup_key.contains("duplicate"), "{dup_key}");

        let dup_alias =
            parse_config_toml("reflex.enabled = true\n[reflex]\nenabled = false\n").unwrap_err();
        assert!(dup_alias.contains("duplicate"), "{dup_alias}");

        let dup_reflex_key = parse_config_toml(
            "reflex.provider = \"openrouter\"\n[reflex]\nprovider = \"gemini\"\n",
        )
        .unwrap_err();
        assert!(dup_reflex_key.contains("duplicate"), "{dup_reflex_key}");

        let dup_sec = parse_config_toml("[reflex]\nenabled = true\n[reflex]\n").unwrap_err();
        assert!(dup_sec.contains("duplicate section"), "{dup_sec}");

        let unknown = parse_config_toml("mystery_key = true\n").unwrap_err();
        assert!(unknown.contains("unknown config key"), "{unknown}");

        let bad_type = parse_config_toml("offline = \"yes\"\n").unwrap_err();
        assert!(bad_type.contains("expected boolean"), "{bad_type}");
    }

    #[test]
    fn loads_local_toml_and_applies_env_and_sentinel_overrides() {
        let tmp = TempDir::new().expect("tempdir");
        fs::create_dir_all(tmp.path().join(".git")).expect(".git");
        fs::write(
            tmp.path().join("myelum.toml"),
            "offline = false\nreflex.enabled = true\nvisual.enabled = true\n",
        )
        .expect("write config");

        let loaded = MyelumConfig::load_with_env(None, tmp.path(), |_| None).expect("load");
        assert!(!loaded.config.offline);
        assert!(loaded.config.reflex_enabled);
        assert!(loaded.config.visual_enabled);
        assert_eq!(loaded.source_path, Some(tmp.path().join("myelum.toml")));

        let env_offline = MyelumConfig::load_with_env(None, tmp.path(), |name| {
            (name == "MYELUM_OFFLINE").then(|| OsString::from("1"))
        })
        .expect("load offline env");
        assert!(env_offline.config.offline);

        fs::create_dir_all(tmp.path().join(".engram")).expect(".engram");
        fs::write(tmp.path().join(".engram/no-egress"), "").expect("sentinel");
        let sentinel = MyelumConfig::load_with_env(None, tmp.path(), |_| None).expect("sentinel");
        assert!(sentinel.config.offline);
        assert!(
            sentinel
                .offline_reasons
                .iter()
                .any(|r| r.contains("no-egress"))
        );
    }

    #[test]
    fn default_template_round_trips() {
        let parsed = parse_config_toml(&render_default_config_toml()).expect("round trip");
        assert_eq!(parsed, MyelumConfig::default());
    }

    #[cfg(unix)]
    #[test]
    fn load_detects_pwd_symlink_out_of_no_egress_repo() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let open = tmp.path().join("open");
        let protected = tmp.path().join("protected");
        fs::create_dir_all(open.join(".git")).expect("open .git");
        fs::create_dir_all(protected.join(".git")).expect("protected .git");
        fs::create_dir_all(protected.join(".engram")).expect("protected .engram");
        fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");

        let link_out = protected.join("link-out");
        symlink(&open, &link_out).expect("symlink out");

        let loaded = MyelumConfig::load_with_env(None, &open, |name| {
            (name == "PWD").then(|| link_out.as_os_str().to_os_string())
        })
        .expect("load with symlink-out PWD");
        assert!(loaded.config.offline);
        assert!(
            loaded
                .offline_reasons
                .iter()
                .any(|r| r.contains("no-egress")),
            "expected no-egress reason, got {:?}",
            loaded.offline_reasons
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_preserves_non_utf8_explicit_config_path() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = TempDir::new().expect("tempdir");
        fs::create_dir_all(tmp.path().join(".git")).expect(".git");
        let raw_name = OsStr::from_bytes(b"cfg-\xff.toml");
        let non_utf8_path = tmp.path().join(raw_name);
        fs::write(
            &non_utf8_path,
            "offline = true\ndefault_budget_tokens = 1800\n",
        )
        .expect("write non-utf8 config");

        let loaded =
            MyelumConfig::load_with_env(Some(&non_utf8_path), tmp.path(), |_| None).expect("load");
        assert!(loaded.config.offline);
        assert_eq!(loaded.config.default_budget_tokens, 1800);
        assert_eq!(loaded.source_path, Some(non_utf8_path));
    }
}
