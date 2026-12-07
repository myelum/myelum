//! Bridge between `myelum.toml` `[reflex]` configuration and `myelum-reflex`,
//! plus secret-safe status and `--explain-egress` summaries for `myelum doctor` / `config show`.

use std::collections::BTreeMap;
use std::io::Write;

#[cfg(feature = "reflex")]
use myelum_core::sanitize_urls_in_text;
use myelum_core::{SentinelTrace, is_truthy_flag, sanitize_url_for_display, scrub_home_paths};
use serde_json::{Value, json};

use crate::dispatch::RuntimeContext;

/// Explicit proxy policy enforced across both `myelum-reflex` (ureq) and `myelum-lens` (curl).
pub const PROXY_POLICY_SUMMARY: &str =
    "disabled (env HTTP_PROXY/HTTPS_PROXY/ALL_PROXY ignored; ureq proxy=None, curl --noproxy *)";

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
            let base_url =
                sanitize_url_for_display(&engram_reflex::effective_base_url_for_config(&cfg));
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
            let safe_base_url = r.base_url.as_deref().map(sanitize_url_for_display);
            let safe_err = sanitize_urls_in_text(&scrub_home_paths(&err));
            json!({
                "provider": r.provider,
                "decision_model": r.decision_model,
                "extract_model": r.extract_model,
                "base_url": safe_base_url,
                "allow_custom_base_url": r.allow_custom_base_url,
                "timeout_ms": r.timeout_ms,
                "api_key_env": r.api_key_env,
                "api_key_present": false,
                "config_error": safe_err,
            })
        }
    }
}

/// Air-gapped (`--no-default-features`) fallback summary built purely from `myelum.toml`.
#[cfg(not(feature = "reflex"))]
pub fn reflex_status_json(ctx: &RuntimeContext) -> Value {
    let r = &ctx.loaded.config.reflex;
    let api_key_env = r
        .api_key_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let api_key_present = api_key_env
        .and_then(|name| std::env::var(name).ok())
        .is_some_and(|val| !val.trim().is_empty());
    let safe_base_url = r.base_url.as_deref().map(sanitize_url_for_display);
    json!({
        "provider": r.provider.as_deref().unwrap_or("disabled"),
        "decision_model": r.decision_model,
        "extract_model": r.extract_model,
        "base_url": safe_base_url,
        "allow_custom_base_url": r.allow_custom_base_url,
        "timeout_ms": r.timeout_ms,
        "api_key_env": api_key_env,
        "api_key_present": api_key_present,
    })
}

/// Build the full secret-safe `--explain-egress` provenance object for `myelum doctor`.
pub fn build_egress_explain_json(
    ctx: &RuntimeContext,
    reflex: &Value,
    sentinel_json: &Value,
    sentinel_trace: &SentinelTrace,
    env_offline: Option<&str>,
) -> Value {
    let field_sources = build_field_sources(ctx);
    let trust = &ctx.loaded.project_trust;
    let trust_path = trust
        .path
        .as_ref()
        .map(|p| scrub_home_paths(&p.display().to_string()));
    let user_cfg = ctx
        .loaded
        .user_config_path
        .as_ref()
        .map(|p| scrub_home_paths(&p.display().to_string()));
    let project_cfg = ctx
        .loaded
        .project_config_path
        .as_ref()
        .map(|p| scrub_home_paths(&p.display().to_string()));

    json!({
        "effective_offline": ctx.effective_offline() || sentinel_trace.check.is_blocked(),
        "offline_reasons": ctx.offline_reasons(),
        "env_offline_reason": env_offline,
        "resolved_provider": reflex["provider"],
        "resolved_endpoint": reflex["base_url"],
        "allow_custom_base_url": reflex["allow_custom_base_url"],
        "api_key_env": reflex["api_key_env"],
        "api_key_present": reflex["api_key_present"],
        "user_config_path": user_cfg,
        "project_config_path": project_cfg,
        "field_sources": field_sources,
        "project_config_trust": {
            "state": trust.state,
            "path": trust_path,
            "sha256": trust.sha256,
            "pinned_sha256": trust.pinned_sha256,
            "sensitive_fields": trust.sensitive_fields,
            "blocked": trust.blocked,
            "error": trust.error.as_deref().map(scrub_home_paths),
        },
        "proxy_policy": PROXY_POLICY_SUMMARY,
        "sentinel": sentinel_json,
        "sentinel_walk_trace": sentinel_trace.steps,
    })
}

/// Render human-readable `--explain-egress` section (never prints secret values).
pub fn print_egress_explain_human<W: Write>(out: &mut W, explain: &Value) {
    let _ = writeln!(out, "  egress_explain:");
    let _ = writeln!(
        out,
        "    provider:     {} (source: {})",
        explain["resolved_provider"].as_str().unwrap_or("none"),
        explain["field_sources"]["reflex.provider"]
            .as_str()
            .unwrap_or("default")
    );
    let _ = writeln!(
        out,
        "    endpoint:     {} (source: {})",
        explain["resolved_endpoint"].as_str().unwrap_or("none"),
        explain["field_sources"]["reflex.base_url"]
            .as_str()
            .unwrap_or("default")
    );
    let _ = writeln!(
        out,
        "    api_key_env:  {} (present={}, source: {})",
        explain["api_key_env"].as_str().unwrap_or("none"),
        explain["api_key_present"].as_bool().unwrap_or(false),
        explain["field_sources"]["reflex.api_key_env"]
            .as_str()
            .unwrap_or("default")
    );
    let trust = &explain["project_config_trust"];
    let _ = writeln!(
        out,
        "    project_trust: state={} blocked={} path={}",
        trust["state"].as_str().unwrap_or("not_present"),
        trust["blocked"].as_bool().unwrap_or(false),
        trust["path"].as_str().unwrap_or("none")
    );
    if let Some(err) = trust["error"].as_str() {
        let _ = writeln!(out, "    trust_error:  {err}");
    }
    let _ = writeln!(
        out,
        "    proxy_policy: {}",
        explain["proxy_policy"]
            .as_str()
            .unwrap_or(PROXY_POLICY_SUMMARY)
    );
    if let Some(steps) = explain["sentinel_walk_trace"].as_array() {
        let _ = writeln!(out, "    sentinel_walk_trace ({} steps):", steps.len());
        for step in steps {
            let event = step["event"].as_str().unwrap_or("unknown");
            let path = step["path"].as_str().unwrap_or("");
            if let Some(detail) = step["detail"].as_str() {
                let _ = writeln!(out, "      - {event}: {path} ({detail})");
            } else {
                let _ = writeln!(out, "      - {event}: {path}");
            }
        }
    }
}

fn build_field_sources(ctx: &RuntimeContext) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for key in [
        "offline",
        "reflex.enabled",
        "reflex.provider",
        "reflex.base_url",
        "reflex.allow_custom_base_url",
        "reflex.decision_model",
        "reflex.extract_model",
        "reflex.api_key_env",
        "reflex.timeout_ms",
        "visual.enabled",
    ] {
        let src = ctx
            .loaded
            .field_sources
            .get(key)
            .cloned()
            .unwrap_or_else(|| "default".to_owned());
        out.insert(key.to_owned(), src);
    }
    if ctx.cli_offline {
        out.insert("offline".to_owned(), "cli:--offline".to_owned());
    }
    if ctx.cli_no_reflex {
        out.insert("reflex.enabled".to_owned(), "cli:--no-reflex".to_owned());
    }
    if ctx.cli_enable_visual {
        out.insert(
            "visual.enabled".to_owned(),
            "cli:--enable-visual".to_owned(),
        );
    }
    if std::env::var("DECIDE_BASE_URL")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
    {
        out.insert(
            "reflex.base_url".to_owned(),
            "env:DECIDE_BASE_URL".to_owned(),
        );
    }
    if std::env::var("DECIDE_ALLOW_CUSTOM_BASE_URL")
        .ok()
        .is_some_and(|v| is_truthy_flag(&v))
    {
        out.insert(
            "reflex.allow_custom_base_url".to_owned(),
            "env:DECIDE_ALLOW_CUSTOM_BASE_URL".to_owned(),
        );
    }
    out
}
