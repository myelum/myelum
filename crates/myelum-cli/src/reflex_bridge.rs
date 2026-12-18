//! Bridge between `myelum.toml` `[reflex]` configuration and `myelum-reflex`,
//! plus secret-safe status and `--explain-egress` summaries for `myelum doctor` / `config show`.

use std::collections::BTreeMap;
use std::io::Write;

#[cfg(feature = "reflex")]
use myelum_core::EgressPermit;
#[cfg(feature = "reflex")]
use myelum_core::sanitize_urls_in_text;
use myelum_core::{
    NO_EGRESS_PATHS, SentinelTrace, is_truthy_flag, sanitize_url_for_display, scrub_home_paths,
};
use serde_json::{Value, json};

use crate::consent::CONSENT_MANAGE_HINT;
use crate::dispatch::RuntimeContext;

/// Explicit proxy policy enforced across both `myelum-reflex` (ureq) and `myelum-lens` (curl).
pub const PROXY_POLICY_SUMMARY: &str =
    "disabled (env HTTP_PROXY/HTTPS_PROXY/ALL_PROXY ignored; ureq proxy=None, curl --noproxy *)";

/// Load a strict read-only `engram boot` packet in-process for `myelum-reflex` (zero self-fork).
#[cfg(feature = "reflex")]
pub fn load_memory_boot_in_process(
    root: &std::path::Path,
    max_tokens: usize,
) -> Result<String, String> {
    use engram::contract::{BootArgs, OperationV1, RequestBudget, RequestV1, WIRE_VERSION};
    use engram::transport::cli_ops::{open_dispatcher, resolve_bound_paths};

    const MAX_ERR_CHARS: usize = 300;
    let req = engram::contract::validate_request(RequestV1 {
        v: WIRE_VERSION,
        op: OperationV1::Boot(BootArgs::default()),
        budget: RequestBudget {
            tokens: Some(max_tokens),
            bytes: None,
        },
    })
    .map_err(|err| {
        format!(
            "myelum memory boot failed (invalid request): {}",
            err.message
        )
    })?;
    let paths = resolve_bound_paths(Some(root)).map_err(|err| {
        format!(
            "myelum memory boot failed (exit {}): {}",
            err.code.exit_code(),
            err.message
        )
    })?;
    let mut dispatcher = open_dispatcher(paths, true, &req.op).map_err(|err| {
        format!(
            "myelum memory boot failed (exit {}): {}",
            err.code.exit_code(),
            err.message
        )
    })?;
    let res = dispatcher.dispatch(req);
    if !res.ok {
        let snippet: String = res
            .json_with_lf
            .trim()
            .chars()
            .take(MAX_ERR_CHARS)
            .collect();
        return Err(format!(
            "myelum memory boot failed (exit {}): {snippet}",
            res.exit_code
        ));
    }
    Ok(res.json_with_lf)
}

#[cfg(feature = "reflex")]
pub fn build_reflex_client(
    reflex: &myelum_core::ReflexConfig,
    permit: EgressPermit,
    effective_offline: bool,
) -> Result<engram_reflex::Client, String> {
    let mut cfg =
        engram_reflex::Config::load_with_os_env_and_overrides(None, Some(reflex), |name| {
            std::env::var_os(name)
        })?;
    if effective_offline || !permit.is_allowed() {
        cfg.offline = true;
    }
    let client = engram_reflex::Client::new(cfg)?;
    if effective_offline {
        Ok(client
            .with_egress_permit(EgressPermit::Denied)
            .with_offline_reason("offline mode active in myelum preflight"))
    } else if !permit.is_allowed() {
        Ok(client
            .with_egress_permit(EgressPermit::Denied)
            .with_offline_reason("explicit reflex consent is off (zero-egress)"))
    } else {
        Ok(client.with_egress_permit(permit))
    }
}

/// Build a secret-safe JSON summary of saved and effective reflex egress consent.
pub fn consent_status_json(ctx: &RuntimeContext, extra_sentinel_blocked: bool) -> Value {
    let resolved = ctx.resolve_egress(false, false, extra_sentinel_blocked);
    let saved = &ctx.loaded.saved_consent;
    json!({
        "saved_mode": saved.mode.as_str(),
        "saved_present": saved.present,
        "saved_trusted": saved.trusted,
        "consent_path": scrub_home_paths(&saved.path.display().to_string()),
        "effective_mode": resolved.mode.as_str(),
        "effective_permit": resolved.permit.as_str(),
        "source": resolved.source.as_str(),
        "denial_reason": resolved.denial_reason,
        "error": saved.error,
        "manage_hint": CONSENT_MANAGE_HINT,
    })
}

/// Format `api_key_present` (`true`, `false`, or `null` when gated/uninspected) for human output.
pub fn format_api_key_presence(val: &Value) -> &'static str {
    match val.as_bool() {
        Some(true) => "true",
        Some(false) => "false",
        None => "uninspected",
    }
}

/// Build a secret-safe JSON summary of effective `[reflex]` settings for `doctor` / `config show`.
///
/// Resolves project trust and `EgressPermit` FIRST: when project trust is blocked, consent is
/// denied, offline, or does not authorize the resolved endpoint, NEVER inspects environment
/// variables or `~/.config/secrets/ai-keys.env`, returning `api_key_present = null` and an
/// explicit `uninspected_*` status.
#[cfg(feature = "reflex")]
pub fn reflex_status_json(ctx: &RuntimeContext, extra_sentinel_blocked: bool) -> Value {
    let trust_blocked = ctx.loaded.project_trust.blocked;
    let resolved = ctx.resolve_egress(false, false, extra_sentinel_blocked);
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
                        engram_reflex::DEFAULT_RERANK_MODEL
                    },
                );
            let raw_base_url = engram_reflex::effective_base_url_for_config(&cfg);
            let base_url = sanitize_url_for_display(&raw_base_url);
            let api_key_env = engram_reflex::effective_api_key_env_for_config(&cfg);
            let (api_key_present, api_key_status) = if trust_blocked {
                (Value::Null, "uninspected_project_trust_blocked")
            } else if !ctx.effective_offline()
                && !extra_sentinel_blocked
                && resolved.permit.is_allowed()
            {
                match engram_reflex::has_api_key_configured_for_permit(&cfg, resolved.permit) {
                    Some(true) => (Value::Bool(true), "present"),
                    Some(false) => (Value::Bool(false), "missing"),
                    None => (Value::Null, "uninspected_egress_denied"),
                }
            } else {
                (Value::Null, "uninspected_egress_denied")
            };
            json!({
                "provider": provider,
                "decision_model": cfg.default_text_model,
                "extract_model": extract_model,
                "base_url": base_url,
                "allow_custom_base_url": cfg.allow_custom_base_url,
                "timeout_ms": cfg.timeout_ms,
                "api_key_env": api_key_env,
                "api_key_present": api_key_present,
                "api_key_status": api_key_status,
            })
        }
        Err(err) => {
            let r = &ctx.loaded.config.reflex;
            let safe_base_url = r.base_url.as_deref().map(sanitize_url_for_display);
            let safe_err = sanitize_urls_in_text(&scrub_home_paths(&err));
            let api_key_status = if trust_blocked {
                "uninspected_project_trust_blocked"
            } else if resolved.permit.is_allowed() {
                "uninspected_config_error"
            } else {
                "uninspected_egress_denied"
            };
            json!({
                "provider": r.provider,
                "decision_model": r.decision_model,
                "extract_model": r.extract_model,
                "base_url": safe_base_url,
                "allow_custom_base_url": r.allow_custom_base_url,
                "timeout_ms": r.timeout_ms,
                "api_key_env": r.api_key_env,
                "api_key_present": Value::Null,
                "api_key_status": api_key_status,
                "config_error": safe_err,
            })
        }
    }
}

/// Air-gapped (`--no-default-features`) fallback summary built purely from `myelum.toml`.
/// Never reads credential environment variables or secret files.
#[cfg(not(feature = "reflex"))]
pub fn reflex_status_json(ctx: &RuntimeContext, _extra_sentinel_blocked: bool) -> Value {
    let r = &ctx.loaded.config.reflex;
    let api_key_env = r
        .api_key_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let safe_base_url = r.base_url.as_deref().map(sanitize_url_for_display);
    let api_key_status = if ctx.loaded.project_trust.blocked {
        "uninspected_project_trust_blocked"
    } else {
        "uninspected_egress_denied"
    };
    json!({
        "provider": r.provider.as_deref().unwrap_or("disabled"),
        "decision_model": r.decision_model,
        "extract_model": r.extract_model,
        "base_url": safe_base_url,
        "allow_custom_base_url": r.allow_custom_base_url,
        "timeout_ms": r.timeout_ms,
        "api_key_env": api_key_env,
        "api_key_present": Value::Null,
        "api_key_status": api_key_status,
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

    let consent = consent_status_json(ctx, sentinel_trace.check.is_blocked());
    json!({
        "effective_offline": ctx.effective_offline() || sentinel_trace.check.is_blocked(),
        "effective_permit": consent["effective_permit"],
        "consent": consent,
        "offline_reasons": ctx.offline_reasons(),
        "env_offline_reason": env_offline,
        "resolved_provider": reflex["provider"],
        "resolved_endpoint": reflex["base_url"],
        "allow_custom_base_url": reflex["allow_custom_base_url"],
        "api_key_env": reflex["api_key_env"],
        "api_key_present": reflex["api_key_present"],
        "api_key_status": reflex["api_key_status"],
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
        "sentinel_paths": NO_EGRESS_PATHS,
        "sentinel": sentinel_json,
        "sentinel_walk_trace": sentinel_trace.steps,
    })
}

/// Render human-readable `--explain-egress` section (never prints secret values).
pub fn print_egress_explain_human<W: Write>(out: &mut W, explain: &Value) {
    let _ = writeln!(out, "  egress_explain:");
    let consent = &explain["consent"];
    let _ = writeln!(
        out,
        "    consent:      permit={} mode={} source={} path={}",
        consent["effective_permit"].as_str().unwrap_or("denied"),
        consent["effective_mode"].as_str().unwrap_or("off"),
        consent["source"].as_str().unwrap_or("default_off"),
        consent["consent_path"].as_str().unwrap_or("unknown"),
    );
    if let Some(reason) = consent["denial_reason"].as_str() {
        let _ = writeln!(out, "    deny_reason:  {reason}");
    }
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
        "    api_key_env:  {} (present={}, status={}, source: {})",
        explain["api_key_env"].as_str().unwrap_or("none"),
        format_api_key_presence(&explain["api_key_present"]),
        explain["api_key_status"].as_str().unwrap_or("uninspected"),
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
