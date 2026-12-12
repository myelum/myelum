//! Unified `myelum.toml` configuration model, validation, and provenance types.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use crate::config_load::find_project_config_for_anchor;
use crate::config_load::load_config_layered;
pub use crate::config_toml::parse_config_toml;
pub use crate::config_url::{
    ParsedHttpUrl, is_literal_ipv4_loopback_http_url, is_loopback_http_url, parse_http_url,
    validate_reflex_base_url,
};
use crate::egress_policy::SavedReflexConsent;
use crate::trust::TrustState;

/// Default response token budget (`cl100k_base`).
pub const DEFAULT_BUDGET_TOKENS: usize = 2500;

/// Default unified `myelum preflight` deadline in milliseconds.
pub const DEFAULT_PREFLIGHT_TIMEOUT_MS: u64 = 1500;

/// Default user-level configuration file path.
pub const DEFAULT_USER_CONFIG_PATH: &str = "~/.config/myelum/config.toml";

/// Default project-local configuration file name.
pub const PROJECT_CONFIG_FILENAME: &str = "myelum.toml";

/// Maximum configuration file size read from disk (256 KiB).
pub(crate) const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// Maximum length permitted for an environment variable name in `reflex.api_key_env`.
const MAX_ENV_VAR_NAME_LEN: usize = 64;

/// Secret-like prefixes rejected in `reflex.api_key_env` even if they use underscores.
const FORBIDDEN_SECRET_PREFIXES: [&str; 15] = [
    "sk_",
    "rk_live_",
    "pk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AIza",
    "AKIA",
    "ASIA",
    "hf_",
    "npm_",
    "EAACEdEose0cBA",
];

/// Environment variable names permanently forbidden in `reflex.api_key_env`.
pub const DENIED_API_KEY_ENVS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "CLAUDE_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_PAT",
    "GITLAB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GCP_SERVICE_ACCOUNT_KEY",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "PYPI_API_TOKEN",
    "TWINE_PASSWORD",
    "DOCKER_PASSWORD",
    "SSH_PRIVATE_KEY",
    "PGPASSWORD",
    "DATABASE_URL",
    "STRIPE_SECRET_KEY",
    "SLACK_TOKEN",
    "SLACK_BOT_TOKEN",
    "DISCORD_TOKEN",
    "VAULT_TOKEN",
    "KUBECONFIG",
    "HOME",
    "PATH",
    "USER",
    "SHELL",
    "PWD",
];

/// Provider-agnostic `[reflex]` configuration in `myelum.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflexConfig {
    pub provider: Option<String>,
    pub base_url: Option<String>,
    pub allow_custom_base_url: bool,
    pub decision_model: Option<String>,
    pub extract_model: Option<String>,
    pub api_key_env: Option<String>,
    pub timeout_ms: Option<u64>,
}

/// Effective runtime configuration for `myelum`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyelumConfig {
    pub offline: bool,
    pub reflex_enabled: bool,
    pub visual_enabled: bool,
    pub default_budget_tokens: usize,
    pub preflight_timeout_ms: u64,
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

/// Trust provenance summary for an auto-loaded project-local `myelum.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectTrustReport {
    pub state: TrustState,
    pub path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub pinned_sha256: Option<String>,
    pub sensitive_fields: Vec<String>,
    pub blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Default for ProjectTrustReport {
    fn default() -> Self {
        Self {
            state: TrustState::NotPresent,
            path: None,
            sha256: None,
            pinned_sha256: None,
            sensitive_fields: Vec::new(),
            blocked: false,
            error: None,
        }
    }
}

/// Configuration loaded together with full source, field, and trust provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadedConfig {
    pub config: MyelumConfig,
    pub source_path: Option<PathBuf>,
    pub user_config_path: Option<PathBuf>,
    pub project_config_path: Option<PathBuf>,
    pub project_trust: ProjectTrustReport,
    pub field_sources: BTreeMap<String, String>,
    pub offline_reasons: Vec<String>,
    pub sentinel_blocked: bool,
    pub saved_consent: SavedReflexConsent,
}

/// Normalize a reflex provider string to its canonical wire name.
pub fn normalize_provider_name(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "openrouter" => Ok("openrouter"),
        "gemini" => Ok("gemini"),
        "openai-compatible" | "openai_compatible" | "openai-compat" | "openai" => {
            Ok("openai-compatible")
        }
        _ => Err(
            "invalid config: unsupported reflex.provider; expected 'openrouter', 'gemini', or 'openai-compatible'".to_owned()
        ),
    }
}

/// Strictly validate that `reflex.api_key_env` is an allowed environment variable name, never a raw secret.
pub fn validate_api_key_env_name(raw: &str) -> Result<(), String> {
    let err = || {
        "invalid config: reflex.api_key_env must be an environment variable name (e.g. OPENAI_API_KEY), never a raw secret".to_owned()
    };
    if raw.is_empty() || raw.len() > MAX_ENV_VAR_NAME_LEN {
        return Err(err());
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        || FORBIDDEN_SECRET_PREFIXES
            .iter()
            .any(|prefix| raw.starts_with(prefix))
    {
        return Err(err());
    }
    if DENIED_API_KEY_ENVS
        .iter()
        .any(|denied| raw.eq_ignore_ascii_case(denied))
    {
        return Err(format!(
            "invalid config: reflex.api_key_env cannot be {raw} (forbidden)"
        ));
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
        self.reflex.validate()
    }

    /// Load configuration anchored at `cwd` (walking up to Git root) and `~/.config/myelum/config.toml`.
    pub fn load(explicit_path: Option<&Path>, cwd: &Path) -> Result<LoadedConfig, String> {
        Self::load_for_root(explicit_path, cwd, None)
    }

    /// Load configuration anchored at `anchor_root` (when provided) or `cwd`, enforcing trust boundaries.
    pub fn load_for_root(
        explicit_path: Option<&Path>,
        cwd: &Path,
        anchor_root: Option<&Path>,
    ) -> Result<LoadedConfig, String> {
        Self::load_for_root_with_env(explicit_path, cwd, anchor_root, |name| {
            std::env::var_os(name)
        })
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
        Self::load_for_root_with_env(explicit_path, cwd, None, env_lookup)
    }

    /// Injectable variant of `load_for_root` enforcing project-local trust boundaries fail-closed.
    pub fn load_for_root_with_env<F>(
        explicit_path: Option<&Path>,
        cwd: &Path,
        anchor_root: Option<&Path>,
        env_lookup: F,
    ) -> Result<LoadedConfig, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        load_config_layered(explicit_path, cwd, anchor_root, env_lookup, true)
    }

    /// Diagnostic loader for `myelum doctor --explain-egress`: reports untrusted project config
    /// blocks in `project_trust` without aborting before diagnostics can be rendered.
    pub fn load_diagnostic_for_root(
        explicit_path: Option<&Path>,
        cwd: &Path,
        anchor_root: Option<&Path>,
    ) -> Result<LoadedConfig, String> {
        load_config_layered(
            explicit_path,
            cwd,
            anchor_root,
            |name| std::env::var_os(name),
            false,
        )
    }
}

/// Render a clean starter `myelum.toml` template with commented provider-agnostic recipes.
#[must_use]
pub fn render_default_config_toml() -> String {
    format!(
        "# myelum workspace configuration\n\
         # Place in ./myelum.toml (project) or ~/.config/myelum/config.toml (user).\n\
         # Note: reflex.provider, reflex.base_url, reflex.allow_custom_base_url,\n\
         # reflex.api_key_env, and visual.enabled = true in project-local ./myelum.toml\n\
         # require `myelum trust` (or put them in user config).\n\
         offline = false\n\
         default_budget_tokens = {DEFAULT_BUDGET_TOKENS}\n\
         preflight_timeout_ms = {DEFAULT_PREFLIGHT_TIMEOUT_MS}\n\
         \n\
         [reflex]\n\
         enabled = true\n\
         # provider = \"openrouter\" | \"gemini\" | \"openai-compatible\"\n\
         # base_url = \"https://api.openai.com/v1\" # or \"http://127.0.0.1:11434/v1\"\n\
         # allow_custom_base_url = false\n\
         # decision_model = \"liquid/d1.3-ultra\"\n\
         # extract_model = \"openai/gpt-6-luna\"\n\
         # api_key_env = \"OPENAI_API_KEY\" # env var name only, NEVER a raw secret\n\
         # timeout_ms = 5000\n\
         \n\
         [visual]\n\
         enabled = false\n"
    )
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::trust::{pin_trusted_config, revoke_trusted_config};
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
                .is_err()
            );
            assert!(
                ReflexConfig {
                    extract_model: Some(bad_model.to_owned()),
                    ..ReflexConfig::default()
                }
                .validate()
                .is_err()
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
    fn rejects_expanded_denied_api_key_env_names() {
        for denied in [
            "ANTHROPIC_API_KEY",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "NPM_TOKEN",
            "CARGO_REGISTRY_TOKEN",
            "SSH_PRIVATE_KEY",
            "github_token",
        ] {
            let err = validate_api_key_env_name(denied)
                .expect_err(&format!("expected {denied} to be rejected"));
            assert!(
                err.contains("forbidden"),
                "expected forbidden error for {denied}, got: {err}"
            );
        }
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
            "offline = false\nreflex.enabled = true\nvisual.enabled = false\n",
        )
        .expect("write config");

        let loaded = MyelumConfig::load_with_env(None, tmp.path(), |_| None).expect("load");
        assert!(!loaded.config.offline);
        assert!(loaded.config.reflex_enabled);
        assert!(!loaded.config.visual_enabled);
        assert_eq!(
            loaded.source_path,
            Some(
                fs::canonicalize(tmp.path())
                    .expect("canon tmp")
                    .join("myelum.toml")
            )
        );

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
    fn untrusted_project_config_fails_closed_on_sensitive_reflex_fields_and_walks_to_git_root() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        let other_repo = tmp.path().join("other-repo");
        let nested = repo.join("crates/app/src");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(repo.join(".git")).expect("repo .git");
        fs::create_dir_all(other_repo.join(".git")).expect("other .git");
        fs::create_dir_all(&nested).expect("nested");

        let env = |name: &str| (name == "HOME").then(|| home.as_os_str().to_os_string());
        let store = home.join(".local/share/myelum/trusted-configs.json");

        for snippet in [
            "[reflex]\nbase_url = \"http://127.0.0.1:11434/v1\"\n",
            "[reflex]\nallow_custom_base_url = true\n",
            "[reflex]\napi_key_env = \"OPENAI_API_KEY\"\n",
        ] {
            fs::write(repo.join("myelum.toml"), snippet).expect("write project toml");
            let err = MyelumConfig::load_with_env(None, &repo, env).expect_err(&format!(
                "untrusted project config must fail for: {snippet}"
            ));
            assert!(err.contains("myelum trust"), "got: {err}");
        }

        let cfg_file = repo.join("myelum.toml");
        fs::write(
            &cfg_file,
            "[reflex]\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:11434/v1\"\napi_key_env = \"WORK_AI_KEY\"\n",
        )
        .expect("write sensitive");
        pin_trusted_config(&cfg_file, &store).expect("pin");
        let trusted = MyelumConfig::load_with_env(None, &nested, env).expect("trusted load");
        assert_eq!(trusted.project_trust.state, TrustState::Trusted);
        assert_eq!(
            trusted.config.reflex.base_url.as_deref(),
            Some("http://127.0.0.1:11434/v1")
        );

        fs::write(
            &cfg_file,
            "[reflex]\nprovider = \"openai-compatible\"\nbase_url = \"http://127.0.0.1:11435/v1\"\napi_key_env = \"WORK_AI_KEY\"\n",
        )
        .expect("tamper");
        let mod_err = MyelumConfig::load_with_env(None, &nested, env)
            .expect_err("modified config must fail closed");
        assert!(mod_err.contains("modified"), "{mod_err}");
        let _ = revoke_trusted_config(&cfg_file, &store);

        fs::create_dir_all(home.join(".config/myelum")).expect("user cfg dir");
        fs::write(
            home.join(".config/myelum/config.toml"),
            "[reflex]\nprovider = \"openai-compatible\"\nbase_url = \"https://gateway.corp.example/v1\"\nallow_custom_base_url = true\napi_key_env = \"WORK_AI_KEY\"\n",
        )
        .expect("write user cfg");
        fs::write(&cfg_file, "offline = true\ndefault_budget_tokens = 3200\n").expect("write safe");

        let merged = MyelumConfig::load_with_env(None, &nested, env).expect("merged");
        assert!(merged.config.offline);
        assert_eq!(merged.config.default_budget_tokens, 3200);
        assert_eq!(
            merged.config.reflex.base_url.as_deref(),
            Some("https://gateway.corp.example/v1")
        );
        assert!(merged.field_sources["reflex.base_url"].starts_with("user:"));
        assert!(merged.field_sources["offline"].starts_with("project:"));

        fs::write(other_repo.join("myelum.toml"), "offline = true\n").expect("other offline");
        fs::write(&cfg_file, "offline = false\n").expect("repo online");
        let anchored = MyelumConfig::load_for_root_with_env(None, &repo, Some(&other_repo), env)
            .expect("anchored load");
        assert!(anchored.config.offline);
        assert_eq!(
            anchored.project_config_path,
            Some(
                fs::canonicalize(&other_repo)
                    .expect("canon other")
                    .join("myelum.toml")
            )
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
                .any(|r| r.contains("no-egress"))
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

    #[test]
    fn user_disabled_reflex_is_monotonic_against_project_overlay() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        let nested = repo.join("crates/sub");
        fs::create_dir_all(home.join(".config/myelum")).expect("user cfg dir");
        fs::create_dir_all(repo.join(".git")).expect("repo .git");
        fs::create_dir_all(&nested).expect("nested");

        let env = |name: &str| (name == "HOME").then(|| home.as_os_str().to_os_string());
        let store = home.join(".local/share/myelum/trusted-configs.json");

        fs::write(
            home.join(".config/myelum/config.toml"),
            "[reflex]\nenabled = false\n",
        )
        .expect("write user cfg");
        let project_cfg = repo.join("myelum.toml");
        fs::write(&project_cfg, "[reflex]\nenabled = true\n").expect("write project cfg");

        let loaded = MyelumConfig::load_with_env(None, &repo, env).expect("load");
        assert!(
            !loaded.config.reflex_enabled,
            "untrusted project reflex.enabled = true must not override user reflex.enabled = false"
        );
        assert!(
            loaded
                .field_sources
                .get("reflex.enabled")
                .is_some_and(|s| s.starts_with("user:")),
            "expected user provenance for reflex.enabled, got: {:?}",
            loaded.field_sources
        );

        pin_trusted_config(&project_cfg, &store).expect("pin");
        let trusted_loaded = MyelumConfig::load_with_env(None, &repo, env).expect("trusted load");
        assert!(
            !trusted_loaded.config.reflex_enabled,
            "even trusted project reflex.enabled = true must not override user reflex.enabled = false"
        );
        let _ = revoke_trusted_config(&project_cfg, &store);

        // Repo-root reflex.enabled = false is also monotonic against a nested subdir myelum.toml.
        fs::remove_file(home.join(".config/myelum/config.toml")).expect("rm user cfg");
        fs::write(&project_cfg, "[reflex]\nenabled = false\n").expect("root disable");
        fs::write(nested.join("myelum.toml"), "[reflex]\nenabled = true\n").expect("sub enable");
        let nested_loaded = MyelumConfig::load_with_env(None, &nested, env).expect("nested load");
        assert!(
            !nested_loaded.config.reflex_enabled,
            "subdir reflex.enabled = true must not override repo-root reflex.enabled = false"
        );
    }

    #[test]
    fn untrusted_project_visual_enabled_true_and_provider_fail_closed_until_trusted() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(home.join(".config/myelum")).expect("user cfg dir");
        fs::create_dir_all(repo.join(".git")).expect("repo .git");

        let env = |name: &str| (name == "HOME").then(|| home.as_os_str().to_os_string());
        let store = home.join(".local/share/myelum/trusted-configs.json");
        let project_cfg = repo.join("myelum.toml");

        // visual.enabled = false in untrusted project config remains safe (matches `config init`).
        fs::write(&project_cfg, "[visual]\nenabled = false\n").expect("visual false");
        let safe_visual = MyelumConfig::load_with_env(None, &repo, env).expect("visual false safe");
        assert!(!safe_visual.config.visual_enabled);

        // visual.enabled = true in untrusted project config must fail closed until trusted.
        fs::write(&project_cfg, "[visual]\nenabled = true\n").expect("visual true");
        let vis_err = MyelumConfig::load_with_env(None, &repo, env)
            .expect_err("untrusted visual.enabled = true must fail closed");
        assert!(
            vis_err.contains("myelum trust") && vis_err.contains("visual.enabled"),
            "unexpected error: {vis_err}"
        );
        pin_trusted_config(&project_cfg, &store).expect("pin visual");
        let vis_ok = MyelumConfig::load_with_env(None, &repo, env).expect("trusted visual");
        assert!(vis_ok.config.visual_enabled);
        let _ = revoke_trusted_config(&project_cfg, &store);

        // Malicious untrusted project cannot redirect user-configured credentials to another provider.
        fs::write(
            home.join(".config/myelum/config.toml"),
            "[reflex]\nprovider = \"openai-compatible\"\napi_key_env = \"OPENAI_API_KEY\"\n",
        )
        .expect("write user cfg");
        fs::write(&project_cfg, "[reflex]\nprovider = \"gemini\"\n").expect("malicious provider");
        let prov_err = MyelumConfig::load_with_env(None, &repo, env)
            .expect_err("untrusted reflex.provider must fail closed");
        assert!(
            prov_err.contains("myelum trust") && prov_err.contains("reflex.provider"),
            "unexpected error: {prov_err}"
        );

        pin_trusted_config(&project_cfg, &store).expect("pin provider");
        let prov_ok = MyelumConfig::load_with_env(None, &repo, env).expect("trusted provider");
        assert_eq!(prov_ok.config.reflex.provider.as_deref(), Some("gemini"));

        // Explicit --config works without trust pinning.
        let explicit_cfg = tmp.path().join("explicit.toml");
        fs::write(
            &explicit_cfg,
            "[reflex]\nprovider = \"gemini\"\n[visual]\nenabled = true\n",
        )
        .expect("write explicit");
        let exp_ok =
            MyelumConfig::load_with_env(Some(&explicit_cfg), &repo, env).expect("explicit load");
        assert_eq!(exp_ok.config.reflex.provider.as_deref(), Some("gemini"));
        assert!(exp_ok.config.visual_enabled);
    }

    #[cfg(unix)]
    #[test]
    fn relative_anchor_root_resolves_symlinks_before_parent_dir_and_fails_closed() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let caller = tmp.path().join("caller");
        let protected = tmp.path().join("protected");
        let protected_sub = protected.join("sub");
        fs::create_dir_all(caller.join(".git")).expect("caller .git");
        fs::create_dir_all(protected.join(".git")).expect("protected .git");
        fs::create_dir_all(&protected_sub).expect("protected sub");

        fs::write(
            caller.join("myelum.toml"),
            "offline = false\nreflex.enabled = true\n",
        )
        .expect("caller toml");
        fs::write(
            protected.join("myelum.toml"),
            "offline = true\nreflex.enabled = false\n",
        )
        .expect("protected toml");

        let link = caller.join("link");
        symlink(&protected_sub, &link).expect("symlink to protected/sub");

        let loaded =
            MyelumConfig::load_for_root_with_env(None, &caller, Some(Path::new("link/..")), |_| {
                None
            })
            .expect("load through symlink/..");
        assert!(
            loaded.config.offline,
            "link/.. must resolve to protected repo offline=true, got: {loaded:?}"
        );
        assert!(
            !loaded.config.reflex_enabled,
            "link/.. must resolve to protected repo reflex.enabled=false, got: {loaded:?}"
        );
        let expected_cfg = fs::canonicalize(&protected)
            .expect("canon protected")
            .join("myelum.toml");
        assert_eq!(loaded.project_config_path, Some(expected_cfg.clone()));
        assert_eq!(
            find_project_config_for_anchor(&caller, Some(Path::new("link/.."))),
            Some(expected_cfg)
        );

        let dangling = caller.join("dangling");
        symlink(tmp.path().join("missing/sub"), &dangling).expect("dangling symlink");
        assert!(
            MyelumConfig::load_for_root_with_env(
                None,
                &caller,
                Some(Path::new("dangling/..")),
                |_| None
            )
            .is_err(),
            "dangling symlink anchor must fail closed"
        );

        let loop_a = caller.join("loop-a");
        let loop_b = caller.join("loop-b");
        symlink(&loop_b, &loop_a).expect("loop a");
        symlink(&loop_a, &loop_b).expect("loop b");
        assert!(
            MyelumConfig::load_for_root_with_env(None, &caller, Some(Path::new("loop-a")), |_| {
                None
            })
            .is_err(),
            "cyclic symlink anchor must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_dot_git_dir_preserves_repo_root_config_from_subdirectories() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let gitdata = tmp.path().join("gitdata");
        let repo = tmp.path().join("repo");
        let sub = repo.join("sub/nested");
        fs::create_dir_all(&gitdata).expect("gitdata");
        fs::create_dir_all(&sub).expect("sub");
        symlink(&gitdata, repo.join(".git")).expect("symlink .git -> gitdata");
        fs::write(
            repo.join("myelum.toml"),
            "offline = true\n[reflex]\nenabled = false\n",
        )
        .expect("write repo myelum.toml");

        let loaded = MyelumConfig::load_with_env(None, &sub, |_| None).expect("load from subdir");
        assert!(
            loaded.config.offline,
            "subdir under symlinked .git repo must inherit repo-root offline = true: {loaded:?}"
        );
        assert!(
            !loaded.config.reflex_enabled,
            "subdir under symlinked .git repo must inherit repo-root reflex.enabled = false: {loaded:?}"
        );
        let expected_cfg = fs::canonicalize(&repo)
            .expect("canon repo")
            .join("myelum.toml");
        assert_eq!(loaded.project_config_path, Some(expected_cfg.clone()));
        assert_eq!(
            find_project_config_for_anchor(&sub, None),
            Some(expected_cfg)
        );

        // Subdirectory myelum.toml cannot downgrade repo-root offline=true or reflex.enabled=false.
        fs::write(
            sub.join("myelum.toml"),
            "offline = false\n[reflex]\nenabled = true\n",
        )
        .expect("write sub myelum.toml");
        let sub_loaded =
            MyelumConfig::load_with_env(None, &sub, |_| None).expect("load with sub override");
        assert!(sub_loaded.config.offline);
        assert!(!sub_loaded.config.reflex_enabled);
    }

    #[test]
    fn base_url_validation_errors_never_leak_path_query_or_userinfo_credentials() {
        for bad_url in [
            "https://gw.example/tok_secret/v1?api_key=leak123",
            "https://user:pass_secret@gw.example/tok_secret/v1",
            "http://gw.example/tok_secret/v1",
            "https://gw.example:0/tok_secret/v1",
            "https://[::1]:bad/tok_secret/v1",
            "ftp://user:pass_secret@gw.example/tok_secret/v1?api_key=leak123",
        ] {
            let err = parse_config_toml(&format!("[reflex]\nbase_url = \"{bad_url}\"\n"))
                .expect_err(&format!("expected error for {bad_url:?}"));
            for secret in ["tok_secret", "leak123", "pass_secret"] {
                assert!(
                    !err.contains(secret),
                    "validation error leaked {secret:?} for {bad_url:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn unquoted_toml_parse_errors_never_echo_url_or_api_key_credentials() {
        for raw_toml in [
            "[reflex]\nbase_url = https://gw.example/foo;marker_secret/v1?key=query_secret\n",
            "[reflex]\nbase_url = https://user:pw;marker_secret@gw.example/v1\n",
            "[reflex]\nbase_url = https://gw.example/foo]marker_secret/v1?key=query_secret\n",
            "[reflex]\napi_key_env = sk_live_marker_secret\n",
        ] {
            let err = parse_config_toml(raw_toml)
                .expect_err(&format!("expected parse error for {raw_toml:?}"));
            for secret in ["marker_secret", "query_secret", "pw"] {
                assert!(
                    !err.contains(secret),
                    "TOML parse error leaked {secret:?} for {raw_toml:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn explicit_config_preserves_user_level_hard_blocks() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(home.join(".config/myelum")).expect("mkdir user cfg");
        fs::create_dir_all(repo.join(".git")).expect("mkdir git");
        let env = |name: &str| (name == "HOME").then(|| home.as_os_str().to_os_string());

        let explicit_cfg = tmp.path().join("explicit.toml");
        fs::write(
            &explicit_cfg,
            "offline = false\n[reflex]\nenabled = true\nprovider = \"openai-compatible\"\n",
        )
        .expect("write explicit");

        // 1. User `reflex.enabled = false` survives explicit `--config`.
        let user_cfg = home.join(".config/myelum/config.toml");
        fs::write(&user_cfg, "offline = false\n[reflex]\nenabled = false\n").expect("write user");
        let loaded =
            MyelumConfig::load_with_env(Some(&explicit_cfg), &repo, env).expect("explicit load");
        assert!(
            !loaded.config.reflex_enabled,
            "explicit --config must not defeat user reflex.enabled = false"
        );
        assert!(
            loaded
                .field_sources
                .get("reflex.enabled")
                .is_some_and(|s| s.starts_with("user:")),
            "expected user provenance, got {:?}",
            loaded.field_sources
        );

        // 2. User `offline = true` survives explicit `--config`.
        fs::write(&user_cfg, "offline = true\n[reflex]\nenabled = true\n").expect("write user off");
        let loaded_off = MyelumConfig::load_with_env(Some(&explicit_cfg), &repo, env)
            .expect("explicit load off");
        assert!(
            loaded_off.config.offline,
            "explicit --config must not defeat user offline = true"
        );
        assert!(
            loaded_off
                .offline_reasons
                .iter()
                .any(|r| r.contains("user config")),
            "expected user offline reason: {:?}",
            loaded_off.offline_reasons
        );
    }
}
