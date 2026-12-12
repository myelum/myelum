//! Secret handling, redaction, and safe API key resolution.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;

pub use myelum_core::redact::{
    expand_tilde, expand_tilde_path, expand_tilde_with_env, scrub_home_paths,
    scrub_home_paths_with_env,
};

use crate::config::{
    Config, EgressPermit, Provider, effective_api_key_env_for_url, effective_base_url_for_config,
};

/// Allowed secret key names when reading an env file via `parse_env_file`.
const ALLOWED_SECRET_KEYS: [&str; 3] = ["OPENROUTER_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY"];

/// Opaque wrapper around a secret string whose `Debug` and `Display`
/// implementations always emit `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a raw secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the raw secret string strictly at API authorization boundaries.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns true if the underlying secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Returns true if the given path points at a forbidden `anthropic.env` file.
pub fn is_forbidden_secrets_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("anthropic.env"))
}

/// Scrub any loaded non-empty secret values from an error or diagnostic message.
pub fn redact_secrets(text: &str, secrets: &[&SecretString]) -> String {
    let mut cleaned = text.to_owned();
    for secret in secrets {
        let raw = secret.expose();
        if !raw.is_empty() {
            cleaned = cleaned.replace(raw, "[REDACTED]");
        }
    }
    cleaned
}

/// Read ONLY allowed API key entries (`OPENROUTER_API_KEY`, `GEMINI_API_KEY`)
/// from the configured env file. Explicitly refuses `anthropic.env`.
pub fn parse_env_file(path: &Path) -> Result<HashMap<String, SecretString>, String> {
    if is_forbidden_secrets_path(path) {
        return Err(
            "refusing to read anthropic.env: ANTHROPIC_API_KEY and anthropic.env are forbidden"
                .to_owned(),
        );
    }
    if !path.is_file() {
        return Ok(HashMap::new());
    }
    let content = fs::read_to_string(path).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to read secrets file {}: {err}",
            path.display()
        ))
    })?;
    let mut found = HashMap::new();
    for raw_line in content.lines() {
        let Some((key, val)) = parse_env_line(raw_line) else {
            continue;
        };
        if ALLOWED_SECRET_KEYS.contains(&key) && !val.is_empty() {
            found.insert(key.to_owned(), SecretString::new(val));
        }
    }
    Ok(found)
}

fn parse_env_line(raw_line: &str) -> Option<(&str, &str)> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let line = trimmed
        .strip_prefix("export ")
        .map(str::trim)
        .unwrap_or(trimmed);
    let (raw_key, raw_val) = line.split_once('=')?;
    let key = raw_key.trim();
    let val = strip_matching_quotes(raw_val.trim());
    Some((key, val))
}

fn strip_matching_quotes(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

/// Resolve a specific validated API key env var from the environment first, then `secrets_file`.
/// Refuses `anthropic.env` and `ANTHROPIC_API_KEY`.
pub fn load_named_api_key(env_var: &str, secrets_file: &str) -> Result<SecretString, String> {
    load_named_api_key_with_env(env_var, secrets_file, |name| std::env::var(name).ok())
}

/// Injectable variant of `load_named_api_key` for deterministic testing.
pub fn load_named_api_key_with_env<F>(
    env_var: &str,
    secrets_file: &str,
    env_lookup: F,
) -> Result<SecretString, String>
where
    F: Fn(&str) -> Option<String>,
{
    myelum_core::validate_api_key_env_name(env_var)?;
    let path = expand_tilde_with_env(secrets_file, &env_lookup);
    if is_forbidden_secrets_path(&path) {
        return Err(
            "refusing to read anthropic.env: ANTHROPIC_API_KEY and anthropic.env are forbidden"
                .to_owned(),
        );
    }
    if let Some(raw) = env_lookup(env_var) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(SecretString::new(trimmed));
        }
    }
    if let Some(secret) = read_named_key_from_env_file(&path, env_var)? {
        return Ok(secret);
    }
    Err(format!("missing API key ({env_var})"))
}

/// Return `true` when `env_var` resolves to a non-empty key without exposing its value.
pub fn has_named_api_key(env_var: &str, secrets_file: &str) -> bool {
    load_named_api_key(env_var, secrets_file).is_ok()
}

/// Inspect whether the effective API key for `cfg` is configured ONLY when `!cfg.offline`
/// and `permit` authorizes the resolved endpoint. Returns `None` (without reading env vars
/// or `secrets_file`) when denied, offline, or the endpoint is not authorized by `permit`.
pub fn has_api_key_configured_for_permit(cfg: &Config, permit: EgressPermit) -> Option<bool> {
    has_api_key_configured_with_env_and_permit(cfg, permit, |name| std::env::var(name).ok())
}

/// Injectable variant of `has_api_key_configured_for_permit` for zero-read proof testing.
pub fn has_api_key_configured_with_env_and_permit<F>(
    cfg: &Config,
    permit: EgressPermit,
    env_lookup: F,
) -> Option<bool>
where
    F: Fn(&str) -> Option<String>,
{
    if cfg.offline || !permit.is_allowed() {
        return None;
    }
    let url = effective_base_url_for_config(cfg);
    if permit.allows_url(&url).is_err() {
        return None;
    }
    let Some(env_var) = effective_api_key_env_for_url(cfg, cfg.default_text_provider, &url) else {
        return Some(false);
    };
    Some(load_named_api_key_with_env(&env_var, &cfg.secrets_file, env_lookup).is_ok())
}

fn read_named_key_from_env_file(
    path: &Path,
    target_key: &str,
) -> Result<Option<SecretString>, String> {
    if is_forbidden_secrets_path(path) {
        return Err(
            "refusing to read anthropic.env: ANTHROPIC_API_KEY and anthropic.env are forbidden"
                .to_owned(),
        );
    }
    if !ALLOWED_SECRET_KEYS.contains(&target_key) {
        return Ok(None);
    }
    if !path.is_file() {
        return Ok(None);
    }
    let content = fs::read_to_string(path).map_err(|err| {
        scrub_home_paths(&format!(
            "failed to read secrets file {}: {err}",
            path.display()
        ))
    })?;
    let mut found = None;
    for raw_line in content.lines() {
        let Some((key, val)) = parse_env_line(raw_line) else {
            continue;
        };
        if key == target_key && !val.is_empty() {
            found = Some(SecretString::new(val));
        }
    }
    Ok(found)
}

/// Resolve the API key for `provider` from the environment first, then `secrets_file`.
pub fn load_api_key(provider: Provider, secrets_file: &str) -> Result<SecretString, String> {
    load_api_key_with_env(provider, secrets_file, |name| std::env::var(name).ok())
}

/// Resolve the API key using an injectable environment lookup (for deterministic testing).
pub fn load_api_key_with_env<F>(
    provider: Provider,
    secrets_file: &str,
    env_lookup: F,
) -> Result<SecretString, String>
where
    F: Fn(&str) -> Option<String>,
{
    let path = expand_tilde_with_env(secrets_file, &env_lookup);
    if is_forbidden_secrets_path(&path) {
        return Err(
            "refusing to read anthropic.env: ANTHROPIC_API_KEY and anthropic.env are forbidden"
                .to_owned(),
        );
    }
    let env_var = provider.env_var_name();
    if let Some(raw) = env_lookup(env_var) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(SecretString::new(trimmed));
        }
    }
    let parsed = parse_env_file(&path)?;
    if let Some(secret) = parsed.get(env_var)
        && !secret.is_empty()
    {
        return Ok(secret.clone());
    }
    Err(format!("missing API key for {provider} ({env_var})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_home_and_userprofile_without_mangling_siblings() {
        let env = |name: &str| match name {
            "HOME" => Some("/var/tmp/sandbox-user/".to_owned()),
            "USERPROFILE" => Some(r"D:\profiles\sandbox-user\".to_owned()),
            _ => None,
        };
        assert_eq!(
            scrub_home_paths_with_env("file not found: /var/tmp/sandbox-user/shots/ui.png", env),
            "file not found: ~/shots/ui.png"
        );
        assert_eq!(
            scrub_home_paths_with_env(
                r"failed to read D:\profiles\sandbox-user\secrets.env: denied",
                env
            ),
            r"failed to read ~\secrets.env: denied"
        );
        assert_eq!(
            scrub_home_paths_with_env("other user: /var/tmp/sandbox-user2/shots/ui.png", env),
            "other user: /var/tmp/sandbox-user2/shots/ui.png"
        );
        assert_eq!(
            scrub_home_paths_with_env("root path /tmp/x", |_| Some("/".to_owned())),
            "root path /tmp/x"
        );
    }

    #[test]
    fn env_file_fallback_enforces_allowed_secret_keys_only() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let env_file = tmp.path().join("keys.env");
        fs::write(
            &env_file,
            "OPENROUTER_API_KEY=or-allowed-1\n\
             OPENAI_API_KEY=oa-allowed-2\n\
             GEMINI_API_KEY=gm-allowed-3\n\
             WORK_AI_KEY=must-not-read-from-env-file\n\
             GITHUB_TOKEN=ghp_must_never_read\n\
             AWS_SECRET_ACCESS_KEY=aws_must_never_read\n",
        )
        .expect("write keys.env");
        let path_str = env_file.to_string_lossy().into_owned();

        // Allowlisted keys can be read from secrets file fallback.
        for (k, expected) in [
            ("OPENROUTER_API_KEY", "or-allowed-1"),
            ("OPENAI_API_KEY", "oa-allowed-2"),
            ("GEMINI_API_KEY", "gm-allowed-3"),
        ] {
            let loaded = load_named_api_key_with_env(k, &path_str, |_| None)
                .expect("allowlisted key must load from secrets file");
            assert_eq!(loaded.expose(), expected);
        }

        // Arbitrary non-allowlisted keys MUST NOT be read from `.env` files!
        assert!(
            load_named_api_key_with_env("WORK_AI_KEY", &path_str, |_| None).is_err(),
            "non-allowlisted WORK_AI_KEY must not be read from .env file"
        );
        // Denied keys are rejected even if present in process env or .env file.
        assert!(
            load_named_api_key_with_env("GITHUB_TOKEN", &path_str, |name| {
                (name == "GITHUB_TOKEN").then(|| "tok".to_owned())
            })
            .is_err()
        );
        assert!(
            load_named_api_key_with_env("AWS_SECRET_ACCESS_KEY", &path_str, |name| {
                (name == "AWS_SECRET_ACCESS_KEY").then(|| "aws".to_owned())
            })
            .is_err()
        );

        // Custom non-denied BYOK env vars STILL work when supplied via process environment.
        let from_env = load_named_api_key_with_env("WORK_AI_KEY", &path_str, |name| {
            (name == "WORK_AI_KEY").then(|| "from-process-env".to_owned())
        })
        .expect("WORK_AI_KEY from process env must work");
        assert_eq!(from_env.expose(), "from-process-env");
    }

    #[test]
    fn has_api_key_configured_for_permit_performs_zero_reads_when_denied_or_unauthorized() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let env_file = tmp.path().join("ai-keys.env");
        fs::write(
            &env_file,
            "OPENROUTER_API_KEY=sk-or-secret\nOPENAI_API_KEY=sk-oa-secret\n",
        )
        .expect("write keys");
        let secrets_file = env_file.to_string_lossy().into_owned();

        let remote_cfg = Config {
            default_text_provider: Provider::OpenAiCompatible,
            base_url: Some("https://api.openai.com/v1".to_owned()),
            secrets_file: secrets_file.clone(),
            ..Config::default()
        };
        let env_reads = AtomicUsize::new(0);
        let counting_env = |name: &str| {
            env_reads.fetch_add(1, Ordering::SeqCst);
            (name == "OPENAI_API_KEY").then(|| "sk-env-secret".to_owned())
        };

        // 1. Denied permit -> None, 0 env reads.
        assert_eq!(
            has_api_key_configured_with_env_and_permit(
                &remote_cfg,
                EgressPermit::Denied,
                counting_env
            ),
            None
        );
        assert_eq!(env_reads.load(Ordering::SeqCst), 0);

        // 2. Loopback permit with remote endpoint -> None, 0 env reads.
        assert_eq!(
            has_api_key_configured_with_env_and_permit(
                &remote_cfg,
                EgressPermit::Loopback,
                counting_env
            ),
            None
        );
        assert_eq!(env_reads.load(Ordering::SeqCst), 0);

        // 3. Offline config even with Remote permit -> None, 0 env reads.
        let offline_cfg = Config {
            offline: true,
            ..remote_cfg.clone()
        };
        assert_eq!(
            has_api_key_configured_with_env_and_permit(
                &offline_cfg,
                EgressPermit::Remote,
                counting_env
            ),
            None
        );
        assert_eq!(env_reads.load(Ordering::SeqCst), 0);

        // 4. Permitted Remote endpoint -> Some(true).
        assert_eq!(
            has_api_key_configured_with_env_and_permit(
                &remote_cfg,
                EgressPermit::Remote,
                counting_env
            ),
            Some(true)
        );
        assert!(env_reads.load(Ordering::SeqCst) > 0);

        // 5. Loopback permit with literal 127.0.0.1 + explicit api_key_env -> Some(true).
        let local_cfg = Config {
            default_text_provider: Provider::OpenAiCompatible,
            base_url: Some("http://127.0.0.1:11434/v1".to_owned()),
            api_key_env: Some("OPENAI_API_KEY".to_owned()),
            secrets_file,
            ..Config::default()
        };
        assert_eq!(
            has_api_key_configured_with_env_and_permit(
                &local_cfg,
                EgressPermit::Loopback,
                counting_env
            ),
            Some(true)
        );
    }
}
