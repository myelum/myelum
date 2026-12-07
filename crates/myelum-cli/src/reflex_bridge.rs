//! Bridge between `myelum.toml` `[reflex]` configuration and `myelum-reflex`,
//! plus secret-safe status summaries for `myelum doctor` and `myelum config show`.

use myelum_core::scrub_home_paths;
use serde_json::{Value, json};

use crate::dispatch::RuntimeContext;

#[cfg(feature = "reflex")]
pub fn build_reflex_client(
    reflex: &myelum_core::ReflexConfig,
    effective_offline: bool,
) -> Result<engram_reflex::Client, String> {
    let mut cfg =
        engram_reflex::Config::load_with_os_env_and_overrides(None, Some(reflex), |name| {
            std::env::var_os(name)
        })?;
    if effective_offline {
        cfg.offline = true;
    }
    let client = engram_reflex::Client::new(cfg)?;
    Ok(if effective_offline {
        client.with_offline_reason("offline mode active in myelum preflight")
    } else {
        client
    })
}

/// Build a secret-safe JSON summary of effective `[reflex]` settings for `doctor` / `config show`.
///
/// Only reports `api_key_env` (variable name) and `api_key_present` (boolean); NEVER reads or
/// emits any secret value.
#[cfg(feature = "reflex")]
pub fn reflex_status_json(ctx: &RuntimeContext) -> Value {
    let loaded = engram_reflex::Config::load_with_os_env_and_overrides(
        None,
        Some(&ctx.loaded.config.reflex),
        |name| std::env::var_os(name),
    );
    match loaded {
        Ok(cfg) => {
            let provider = cfg.default_text_provider.as_str();
            let extract_model = cfg
                .extract_model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(
                    if cfg.default_text_provider == engram_reflex::Provider::OpenAiCompatible {
                        cfg.default_text_model.as_str()
                    } else {
                        engram_reflex::DEFAULT_EXTRACT_MODEL
                    },
                );
            let base_url = engram_reflex::effective_base_url_for_config(&cfg);
            let api_key_env = engram_reflex::effective_api_key_env_for_config(&cfg);
            let api_key_present = engram_reflex::has_api_key_configured(&cfg);
            json!({
                "provider": provider,
                "decision_model": cfg.default_text_model,
                "extract_model": extract_model,
                "base_url": base_url,
                "allow_custom_base_url": cfg.allow_custom_base_url,
                "timeout_ms": cfg.timeout_ms,
                "api_key_env": api_key_env,
                "api_key_present": api_key_present,
            })
        }
        Err(err) => {
            let r = &ctx.loaded.config.reflex;
            json!({
                "provider": r.provider,
                "decision_model": r.decision_model,
                "extract_model": r.extract_model,
                "base_url": r.base_url,
                "allow_custom_base_url": r.allow_custom_base_url,
                "timeout_ms": r.timeout_ms,
                "api_key_env": r.api_key_env,
                "api_key_present": false,
                "config_error": scrub_home_paths(&err),
            })
        }
    }
}

/// Air-gapped (`--no-default-features`) fallback summary built purely from `myelum.toml`.
#[cfg(not(feature = "reflex"))]
pub fn reflex_status_json(ctx: &RuntimeContext) -> Value {
    let _ = scrub_home_paths;
    let r = &ctx.loaded.config.reflex;
    let api_key_env = r
        .api_key_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let api_key_present = api_key_env
        .and_then(|name| std::env::var(name).ok())
        .is_some_and(|val| !val.trim().is_empty());
    json!({
        "provider": r.provider.as_deref().unwrap_or("disabled"),
        "decision_model": r.decision_model,
        "extract_model": r.extract_model,
        "base_url": r.base_url,
        "allow_custom_base_url": r.allow_custom_base_url,
        "timeout_ms": r.timeout_ms,
        "api_key_env": api_key_env,
        "api_key_present": api_key_present,
    })
}
