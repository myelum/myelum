//! Capability-aware OpenRouter parameter profiles and strict ZDR payload construction.
//!
//! Guards against the four live-verified OpenRouter parameter traps (D917):
//! 1. Never emit `temperature` on strict ZDR extractors (`openai/gpt-6-luna`,
//!    `anthropic/claude-haiku-5.5`, etc.) because `require_parameters: true` causes HTTP 404.
//! 2. Omit `reasoning` on native non-reasoning models (`openai/gpt-4.1-nano`, etc.)
//!    to avoid HTTP 404 under `require_parameters: true`.
//! 3. Omit `reasoning` on mandatory-reasoning endpoints (`google/gemini-3.5-flash-lite`,
//!    `openai/gpt-oss-20b`) where `reasoning: {"enabled": false}` triggers HTTP 400.
//! 4. Enforce `provider.zdr: true` alongside `data_collection: "deny"`, relaxing `zdr`
//!    only when the caller explicitly selects a known non-ZDR-tagged slug such as
//!    `google/gemini-3.5-flash-lite`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Provider;
use crate::egress::parse_http_url;

/// Default OpenRouter Chat Completions endpoint for strict ZDR structured chat requests.
pub const OPENROUTER_CHAT_URL: &str = "https://openrouter.ai/api/v1/chat/completions";

/// Environment variable overriding the primary `decide rerank-engram` model.
pub const DECIDE_RERANK_MODEL_ENV: &str = "DECIDE_RERANK_MODEL";

/// Empirically locked primary model for `decide rerank-engram` (D917).
pub const DEFAULT_RERANK_MODEL: &str = "perplexity/pplx-decider-v1.3:free";

/// Empirically locked OpenRouter failover model for `decide rerank-engram` (D917).
/// Paid model; only invoked on OpenRouter 429/5xx when `Config::allow_paid_fallback` is true
/// (disable via `"allow_paid_fallback": false` or `DECIDE_NO_PAID_FALLBACK=1`). Never sent to
/// `Provider::Gemini` or `Provider::OpenAiCompatible` (including local loopback endpoints).
pub const DEFAULT_RERANK_FALLBACK_MODEL: &str = "liquid/d1.3-ultra";

/// How `reasoning` should be serialized in OpenRouter Chat Completions payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningPolicy {
    /// Emit `"reasoning": {"enabled": false}` to suppress reasoning tokens cleanly.
    Disable,
    /// Omit the `"reasoning"` field completely (native non-reasoning or mandatory-reasoning slugs).
    Omit,
}

/// Capability-aware parameter profile for an OpenRouter structured-extraction model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelParamProfile {
    /// Strict ZDR extractors must never serialize `temperature`.
    pub send_temperature: bool,
    /// Whether to emit `reasoning: {"enabled": false}` or omit `reasoning`.
    pub reasoning: ReasoningPolicy,
    /// Whether to include `"zdr": true` in `provider` routing.
    pub strict_zdr: bool,
}

impl ModelParamProfile {
    /// Resolve the capability-aware parameter profile for an OpenRouter model slug.
    pub fn for_model(model: &str) -> Self {
        let slug = model.trim().to_ascii_lowercase();
        let base = slug.split(':').next().unwrap_or(slug.as_str());

        if matches_slug(base, "google/gemini-3.5-flash-lite") {
            return Self {
                send_temperature: false,
                reasoning: ReasoningPolicy::Omit,
                strict_zdr: false,
            };
        }

        if matches_slug(base, "openai/gpt-4.1-nano")
            || matches_slug(base, "meta-llama/llama-4-scout")
            || matches_slug(base, "mistralai/ministral-8b-2512")
            || matches_slug(base, "openai/gpt-oss-20b")
        {
            return Self {
                send_temperature: false,
                reasoning: ReasoningPolicy::Omit,
                strict_zdr: true,
            };
        }

        if matches_slug(base, "openai/gpt-6-luna")
            || matches_slug(base, "anthropic/claude-haiku-5.5")
            || matches_slug(base, "google/gemini-3.1-flash-lite")
            || matches_slug(base, "qwen/qwen3.5-9b")
        {
            return Self {
                send_temperature: false,
                reasoning: ReasoningPolicy::Disable,
                strict_zdr: true,
            };
        }

        // Safe conservative default for unknown user-supplied slugs: never send temperature,
        // omit `reasoning` to avoid HTTP 400/404 under `require_parameters: true`, enforce ZDR.
        Self {
            send_temperature: false,
            reasoning: ReasoningPolicy::Omit,
            strict_zdr: true,
        }
    }
}

fn matches_slug(normalized: &str, prefix: &str) -> bool {
    normalized == prefix || normalized.starts_with(&format!("{prefix}-"))
}

/// Wire `reasoning` suppression object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReasoningConfig {
    pub enabled: bool,
}

/// Wire chat message for OpenRouter `/api/v1/chat/completions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatMessage {
    pub role: &'static str,
    pub content: String,
}

/// Strict `json_schema` specification inside `response_format`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JsonSchemaSpec {
    pub name: String,
    pub strict: bool,
    pub schema: Value,
}

/// Wire `response_format` enforcing strict JSON Schema decoding.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResponseFormat {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub json_schema: JsonSchemaSpec,
}

/// OpenRouter `provider` routing constraints for low-latency ZDR extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderRouting {
    pub sort: &'static str,
    pub require_parameters: bool,
    pub data_collection: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zdr: Option<bool>,
}

/// Capability-aware OpenRouter `/api/v1/chat/completions` payload.
///
/// Intentionally omits any `temperature` field so strict ZDR extractors can never
/// trigger Trap 1 (`HTTP 404` under `require_parameters: true`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ZdrChatPayload {
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<ReasoningConfig>,
    pub messages: Vec<ChatMessage>,
    pub response_format: ResponseFormat,
    pub provider: ProviderRouting,
}

/// Build a capability-aware ZDR `/api/v1/chat/completions` payload for `model`.
pub fn build_zdr_chat_payload(
    model: &str,
    system_prompt: &str,
    user_content: &str,
    schema_name: &str,
    json_schema: Value,
) -> ZdrChatPayload {
    let profile = ModelParamProfile::for_model(model);
    let reasoning = match profile.reasoning {
        ReasoningPolicy::Disable => Some(ReasoningConfig { enabled: false }),
        ReasoningPolicy::Omit => None,
    };
    let zdr = profile.strict_zdr.then_some(true);

    ZdrChatPayload {
        model: model.trim().to_owned(),
        reasoning,
        messages: vec![
            ChatMessage {
                role: "system",
                content: system_prompt.to_owned(),
            },
            ChatMessage {
                role: "user",
                content: user_content.to_owned(),
            },
        ],
        response_format: ResponseFormat {
            kind: "json_schema",
            json_schema: JsonSchemaSpec {
                name: schema_name.to_owned(),
                strict: true,
                schema: json_schema,
            },
        },
        provider: ProviderRouting {
            sort: "latency",
            require_parameters: true,
            data_collection: "deny",
            zdr,
        },
    }
}

/// Resolve an environment-overridable model slug with fallback to a default constant.
pub fn resolve_env_model_with<F>(
    explicit: Option<&str>,
    env_var: &str,
    default_model: &str,
    env_lookup: F,
) -> String
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(m) = explicit.map(str::trim).filter(|m| !m.is_empty()) {
        return m.to_owned();
    }
    if let Some(m) = env_lookup(env_var) {
        let trimmed = m.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    default_model.to_owned()
}

/// Derive the OpenRouter `/api/v1/chat/completions` URL from a Decisions or gateway base URL.
pub fn derive_chat_completions_url(decisions_or_base_url: &str) -> String {
    let trimmed = decisions_or_base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return OPENROUTER_CHAT_URL.to_owned();
    }
    if trimmed.ends_with("/api/v1/chat/completions") || trimmed.ends_with("/chat/completions") {
        return trimmed.to_owned();
    }
    if let Some(prefix) = trimmed.strip_suffix("/api/alpha/decisions") {
        return format!("{prefix}/api/v1/chat/completions");
    }
    if let Some(prefix) = trimmed.strip_suffix("/decisions") {
        return format!("{prefix}/chat/completions");
    }
    format!("{trimmed}/api/v1/chat/completions")
}

/// Return `true` when automatic failover to `(provider, model)` could invoke a billable endpoint.
///
/// Strictly fail-closed: only official OpenRouter (`https://openrouter.ai` / `api.openrouter.ai`)
/// or loopback OpenRouter endpoints with `:free`-suffixed slugs, and loopback OpenAI-compatible
/// endpoints (`127.0.0.1`, `localhost`, `[::1]`) are non-billable. Custom remote OpenRouter
/// gateways (even with `:free` slugs), Gemini direct, and all remote OpenAI-compatible URLs
/// fail closed as paid.
pub(crate) fn is_paid_fallback_model(provider: Provider, model: &str, endpoint_url: &str) -> bool {
    let is_openrouter_free = model.len() > 5
        && model.trim() == model
        && model.ends_with(":free")
        && !model[..model.len() - 5].trim().is_empty();
    let is_trusted_or_loopback_openrouter =
        parse_http_url(endpoint_url).is_ok_and(|u| u.is_trusted_openrouter() || u.is_loopback());
    match provider {
        Provider::OpenRouter => !(is_openrouter_free && is_trusted_or_loopback_openrouter),
        Provider::OpenAiCompatible => !myelum_core::is_loopback_http_url(endpoint_url),
        Provider::Gemini => true,
    }
}

/// Return `true` when `model` is a strict-ZDR or reasoning model that rejects `temperature`.
pub fn is_no_temperature_model(model: &str) -> bool {
    let slug = model.trim().to_ascii_lowercase();
    let without_tag = slug.split(':').next().unwrap_or(slug.as_str());
    let bare = without_tag.rsplit_once('/').map_or(without_tag, |(_, t)| t);
    const NO_TEMP: [&str; 13] = [
        "gpt-6-luna",
        "claude-haiku-5.5",
        "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
        "gpt-4.1-nano",
        "llama-4-scout",
        "ministral-8b-2512",
        "gpt-oss-20b",
        "qwen3.5-9b",
        "o1",
        "o3",
        "o4-mini",
        "gpt-5",
    ];
    NO_TEMP
        .iter()
        .any(|p| bare == *p || bare.starts_with(&format!("{p}-")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn trap_profiles_match_live_openrouter_capabilities() {
        let luna = ModelParamProfile::for_model("openai/gpt-6-luna");
        assert!(!luna.send_temperature);
        assert_eq!(luna.reasoning, ReasoningPolicy::Disable);
        assert!(luna.strict_zdr);

        let haiku = ModelParamProfile::for_model("anthropic/claude-haiku-5.5");
        assert!(!haiku.send_temperature);
        assert_eq!(haiku.reasoning, ReasoningPolicy::Disable);
        assert!(haiku.strict_zdr);

        let gemini35 = ModelParamProfile::for_model("google/gemini-3.5-flash-lite");
        assert!(!gemini35.send_temperature);
        assert_eq!(gemini35.reasoning, ReasoningPolicy::Omit);
        assert!(!gemini35.strict_zdr);

        let nano = ModelParamProfile::for_model("openai/gpt-4.1-nano");
        assert!(!nano.send_temperature);
        assert_eq!(nano.reasoning, ReasoningPolicy::Omit);
        assert!(nano.strict_zdr);

        let gemini31 = ModelParamProfile::for_model("google/gemini-3.1-flash-lite");
        assert_eq!(gemini31.reasoning, ReasoningPolicy::Disable);
        assert!(gemini31.strict_zdr);

        let qwen = ModelParamProfile::for_model("qwen/qwen3.5-9b");
        assert_eq!(qwen.reasoning, ReasoningPolicy::Disable);
        assert!(qwen.strict_zdr);
    }

    #[test]
    fn payload_omits_temperature_and_handles_reasoning_and_zdr() {
        let schema = json!({"type": "object", "properties": {}, "required": [], "additionalProperties": false});

        let luna_json = serde_json::to_value(build_zdr_chat_payload(
            "openai/gpt-6-luna",
            "sys",
            "usr",
            "failure_v1",
            schema.clone(),
        ))
        .expect("serialize luna");
        assert!(luna_json.get("temperature").is_none());
        assert_eq!(luna_json["reasoning"], json!({"enabled": false}));
        assert_eq!(
            luna_json["provider"],
            json!({
                "sort": "latency",
                "require_parameters": true,
                "data_collection": "deny",
                "zdr": true
            })
        );

        let g35_json = serde_json::to_value(build_zdr_chat_payload(
            "google/gemini-3.5-flash-lite",
            "sys",
            "usr",
            "failure_v1",
            schema.clone(),
        ))
        .expect("serialize gemini 3.5");
        assert!(g35_json.get("temperature").is_none());
        assert!(g35_json.get("reasoning").is_none());
        assert!(g35_json["provider"].get("zdr").is_none());
        assert_eq!(g35_json["provider"]["data_collection"], "deny");

        let nano_json = serde_json::to_value(build_zdr_chat_payload(
            "openai/gpt-4.1-nano",
            "sys",
            "usr",
            "failure_v1",
            schema,
        ))
        .expect("serialize nano");
        assert!(nano_json.get("temperature").is_none());
        assert!(nano_json.get("reasoning").is_none());
        assert_eq!(nano_json["provider"]["zdr"], true);
    }

    #[test]
    fn derives_chat_completions_url_cleanly() {
        assert_eq!(
            derive_chat_completions_url("https://openrouter.ai/api/alpha/decisions"),
            "https://openrouter.ai/api/v1/chat/completions"
        );
        assert_eq!(
            derive_chat_completions_url("http://127.0.0.1:9999/api/alpha/decisions"),
            "http://127.0.0.1:9999/api/v1/chat/completions"
        );
        assert_eq!(
            derive_chat_completions_url("http://127.0.0.1:9999/openrouter"),
            "http://127.0.0.1:9999/openrouter/api/v1/chat/completions"
        );
        assert_eq!(
            derive_chat_completions_url("http://127.0.0.1:9999/api/v1/chat/completions"),
            "http://127.0.0.1:9999/api/v1/chat/completions"
        );
    }

    #[test]
    fn paid_fallback_classification_fails_closed_for_gemini_and_remote_openai_compat() {
        let official_or = "https://openrouter.ai/api/alpha/decisions";
        let api_or = "https://api.openrouter.ai/api/alpha/decisions";
        let loopback_or = "http://127.0.0.1:18080/api/alpha/decisions";
        let remote = "https://api.example.com/v1/chat/completions";
        for trusted_or in [official_or, api_or, loopback_or] {
            assert!(
                !is_paid_fallback_model(
                    Provider::OpenRouter,
                    "perplexity/pplx-decider-v1.3:free",
                    trusted_or
                ),
                "trusted/loopback OpenRouter {trusted_or} with :free should be non-billable"
            );
            assert!(
                is_paid_fallback_model(Provider::OpenRouter, "liquid/d1.3-ultra", trusted_or),
                "paid slug on {trusted_or} must be blocked"
            );
        }
        // Custom remote OpenRouter gateways and plaintext/malformed URLs fail closed even for `:free`.
        for untrusted_or in [
            "https://custom-gateway.example.com/api/alpha/decisions",
            "http://openrouter.ai/api/alpha/decisions",
            "",
            "not-a-url",
        ] {
            assert!(
                is_paid_fallback_model(
                    Provider::OpenRouter,
                    "perplexity/pplx-decider-v1.3:free",
                    untrusted_or
                ),
                "untrusted OpenRouter endpoint {untrusted_or:?} must fail closed as paid"
            );
        }
        assert!(is_paid_fallback_model(
            Provider::OpenRouter,
            ":free",
            official_or
        ));
        assert!(is_paid_fallback_model(
            Provider::OpenRouter,
            "vendor/model:FREE",
            official_or
        ));
        assert!(is_paid_fallback_model(
            Provider::OpenRouter,
            " vendor/model:free ",
            official_or
        ));
        // Gemini direct is always billable / fail-closed.
        assert!(is_paid_fallback_model(
            Provider::Gemini,
            "gemini-decision-1",
            remote
        ));
        assert!(is_paid_fallback_model(
            Provider::Gemini,
            "gemini-decision-1:free",
            remote
        ));
        // Remote OpenAI-compatible URLs fail closed even with a `:free` model name.
        assert!(is_paid_fallback_model(
            Provider::OpenAiCompatible,
            "vendor/model:free",
            remote
        ));
        assert!(is_paid_fallback_model(
            Provider::OpenAiCompatible,
            "gpt-4.1-nano",
            "https://api.openai.com/v1/chat/completions"
        ));
        // Only strict loopback OpenAI-compatible URLs are exempt.
        for loopback in [
            "http://127.0.0.1:11434/v1/chat/completions",
            "http://localhost:11434/v1/chat/completions",
            "http://[::1]:11434/v1/chat/completions",
        ] {
            assert!(
                !is_paid_fallback_model(Provider::OpenAiCompatible, "local-model", loopback),
                "loopback {loopback} should be exempt"
            );
        }
    }
}
