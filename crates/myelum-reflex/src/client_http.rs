//! Low-level HTTP transport (redirects disabled), credential resolution, wire request
//! assembly, and error/offline response builders shared by `Client`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::config::{Config, Provider, effective_api_key_env_for_url};
use crate::egress::{
    DECIDE_CUSTOM_API_KEY_ENV, is_custom_gateway_url, validate_base_url_with_policy,
    validate_gemini_base_url, validate_openai_compat_base_url,
};
use crate::openai_compat::{
    build_decision_chat_payload, derive_openai_compat_chat_url, parse_decision_chat_response,
};
use crate::param_profiles::derive_chat_completions_url;
use crate::secret::{SecretString, load_api_key, load_named_api_key, redact_secrets};
use crate::types::{DecisionResponse, Question};
use crate::wire::{
    GeminiPayload, OpenRouterPayload, WireInput, format_http_error_diagnostic, parse_success,
};

const USER_AGENT: &str = "decide-cli/1.0";

/// Outcome of a single Decisions API dispatch attempt with exact transport dial tracking.
pub(crate) struct AttemptOutcome {
    pub(crate) response: DecisionResponse,
    pub(crate) http_status: Option<u16>,
    pub(crate) transport_retryable: bool,
    pub(crate) dialed: bool,
}

/// Internal error classification distinguishing pre-dial errors from post-dial HTTP/transport errors.
pub(crate) enum ExecuteErr {
    Http {
        status: u16,
        message: String,
    },
    Transport {
        retryable: bool,
        dialed: bool,
        message: String,
    },
    Other {
        dialed: bool,
        message: String,
    },
}

/// Build a zero-dial offline `AttemptOutcome`.
pub(crate) fn offline_attempt(
    provider: Provider,
    model: String,
    started: Instant,
    reason: String,
) -> AttemptOutcome {
    AttemptOutcome {
        response: build_failed_response(provider, model, elapsed_millis(started), reason, true),
        http_status: None,
        transport_retryable: false,
        dialed: false,
    }
}

/// Convert an `ExecuteErr` into a secret-redacted `AttemptOutcome` preserving dial status.
pub(crate) fn error_attempt(
    provider: Provider,
    model: String,
    started: Instant,
    err: ExecuteErr,
    loaded_secrets: &[SecretString],
) -> AttemptOutcome {
    let elapsed_ms = elapsed_millis(started);
    let refs: Vec<&SecretString> = loaded_secrets.iter().collect();
    let (http_status, transport_retryable, dialed, raw_msg) = match err {
        ExecuteErr::Http { status, message } => (Some(status), false, true, message),
        ExecuteErr::Transport {
            retryable,
            dialed,
            message,
        } => (None, retryable, dialed, message),
        ExecuteErr::Other { dialed, message } => (None, false, dialed, message),
    };
    AttemptOutcome {
        response: build_failed_response(
            provider,
            model,
            elapsed_ms,
            redact_secrets(&raw_msg, &refs),
            false,
        ),
        http_status,
        transport_retryable,
        dialed,
    }
}

/// Outcome of a `/chat/completions` HTTP call with parsed payload.
///
/// Both non-2xx error messages AND HTTP-200 parse/schema errors are scrubbed against the
/// loaded secret while it is still in scope (P1-2).
pub(crate) enum ChatHttpOutcome<T> {
    Parsed(T),
    ParseError(String),
    HttpError { status: u16, message: String },
}

pub(crate) struct ProviderCall<'a> {
    pub(crate) url: &'a str,
    pub(crate) auth_header: Option<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
}

pub(crate) struct DecisionCallMeta<'a> {
    pub(crate) provider: Provider,
    pub(crate) model: &'a str,
    pub(crate) questions: &'a BTreeMap<String, Question>,
    pub(crate) deadline: Option<Instant>,
    pub(crate) timeout_ms: u64,
    pub(crate) started: Instant,
    pub(crate) sockets_dialed: &'a AtomicU64,
}

pub(crate) struct ChatCall<'a> {
    pub(crate) url: &'a str,
    pub(crate) api_key: Option<&'a SecretString>,
    pub(crate) body: &'a [u8],
    pub(crate) deadline: Instant,
    pub(crate) sockets_dialed: &'a AtomicU64,
}

pub(crate) fn resolve_validated_target_url(
    provider: Provider,
    openrouter_url: &str,
    gemini_url: &str,
    openai_compat_base_url: &str,
    allow_custom: bool,
    chat_mode: bool,
) -> Result<String, String> {
    match provider {
        Provider::OpenAiCompatible => {
            let u = derive_openai_compat_chat_url(openai_compat_base_url);
            validate_openai_compat_base_url(&u, allow_custom)?;
            Ok(u)
        }
        Provider::OpenRouter => {
            let u = if chat_mode {
                derive_chat_completions_url(openrouter_url)
            } else {
                openrouter_url.to_owned()
            };
            validate_base_url_with_policy(&u, allow_custom)?;
            Ok(u)
        }
        Provider::Gemini => {
            if chat_mode {
                let u = derive_chat_completions_url(openrouter_url);
                validate_base_url_with_policy(&u, allow_custom)?;
                Ok(u)
            } else {
                validate_gemini_base_url(gemini_url, allow_custom)?;
                Ok(gemini_url.to_owned())
            }
        }
    }
}

pub(crate) fn resolve_optional_api_key_for_url(
    overrides: &HashMap<Provider, SecretString>,
    config: &Config,
    provider: Provider,
    url: &str,
) -> Result<Option<SecretString>, String> {
    if let Some(secret) = overrides.get(&provider)
        && !secret.is_empty()
    {
        return Ok(Some(secret.clone()));
    }
    let is_loopback = myelum_core::is_loopback_http_url(url);
    if let Some(ref env_var) = config.api_key_env {
        let trimmed = env_var.trim();
        if trimmed.is_empty() {
            if provider == Provider::OpenAiCompatible && is_loopback {
                return Ok(None);
            }
            return Err(format!(
                "missing API key for {provider} endpoint (api_key_env is empty)"
            ));
        }
        return load_named_api_key(trimmed, &config.secrets_file).map(Some);
    }
    if provider == Provider::OpenAiCompatible {
        if is_loopback {
            return Ok(None);
        }
        let env_var = effective_api_key_env_for_url(config, provider, url)
            .unwrap_or_else(|| DECIDE_CUSTOM_API_KEY_ENV.to_owned());
        return load_named_api_key(&env_var, &config.secrets_file).map(Some);
    }

    if provider == Provider::OpenRouter && is_custom_gateway_url(url) {
        if let Ok(raw) = std::env::var(DECIDE_CUSTOM_API_KEY_ENV) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(SecretString::new(trimmed)));
            }
        }
        return Err(format!(
            "missing custom gateway API key ({DECIDE_CUSTOM_API_KEY_ENV}): \
             refusing to send OPENROUTER_API_KEY to non-OpenRouter base_url"
        ));
    }
    load_api_key(provider, &config.secrets_file).map(Some)
}

pub(crate) fn build_provider_call<'a>(
    provider: Provider,
    target_url: &'a str,
    model: &str,
    api_key: Option<&SecretString>,
    content: &WireInput,
    questions: &BTreeMap<String, Question>,
) -> Result<ProviderCall<'a>, String> {
    match provider {
        Provider::OpenRouter => {
            let key = api_key.ok_or_else(|| "missing API key for openrouter".to_owned())?;
            let body = serde_json::to_vec(&OpenRouterPayload {
                model,
                state: content,
                questions,
            })
            .map_err(|err| format!("failed to serialize OpenRouter request: {err}"))?;
            Ok(ProviderCall {
                url: target_url,
                auth_header: Some(("Authorization", format!("Bearer {}", key.expose()))),
                body,
            })
        }
        Provider::Gemini => {
            let key = api_key.ok_or_else(|| "missing API key for gemini".to_owned())?;
            let body = serde_json::to_vec(&GeminiPayload {
                model,
                input: content,
                questions,
            })
            .map_err(|err| format!("failed to serialize Gemini request: {err}"))?;
            Ok(ProviderCall {
                url: target_url,
                auth_header: Some(("x-goog-api-key", key.expose().to_owned())),
                body,
            })
        }
        Provider::OpenAiCompatible => {
            let body = build_decision_chat_payload(model, content, questions, target_url)?;
            let auth_header = api_key.map(|k| ("Authorization", format!("Bearer {}", k.expose())));
            Ok(ProviderCall {
                url: target_url,
                auth_header,
                body,
            })
        }
    }
}

/// POST JSON with automatic redirects disabled (`max_redirects(0)`) so 301/302/303 responses
/// can never escape host/scheme validation or leak credentials (`Authorization`/`x-goog-api-key`).
pub(crate) fn post_json(
    agent: &ureq::Agent,
    url: &str,
    auth_header: Option<(&'static str, &str)>,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), (bool, String)> {
    let mut req = agent
        .post(url)
        .config()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .proxy(None)
        .build()
        .header("Content-Type", "application/json")
        .header("User-Agent", USER_AGENT);
    if let Some((name, val)) = auth_header {
        req = req.header(name, val);
    }

    let mut resp = req.send(body).map_err(format_transport_error)?;
    let status = resp.status().as_u16();
    let bytes = resp
        .body_mut()
        .read_to_vec()
        .map_err(format_transport_error)?;
    Ok((status, bytes))
}

/// Dispatch a prepared `ProviderCall` bounded by `deadline`, distinguishing pre-dial
/// deadline expiration (`dialed: false`) from post-dial HTTP/transport/parse outcomes.
pub(crate) fn send_decision_call(
    agent: &ureq::Agent,
    call: &ProviderCall<'_>,
    meta: &DecisionCallMeta<'_>,
) -> Result<DecisionResponse, ExecuteErr> {
    let timeout = remaining_before_deadline(meta.deadline, meta.timeout_ms).map_err(
        |(retryable, message)| ExecuteErr::Transport {
            retryable,
            dialed: false,
            message,
        },
    )?;
    let auth_ref = call
        .auth_header
        .as_ref()
        .map(|(name, val)| (*name, val.as_str()));
    meta.sockets_dialed.fetch_add(1, Ordering::Relaxed);
    let (status, raw_bytes) = post_json(agent, call.url, auth_ref, &call.body, timeout).map_err(
        |(retryable, message)| ExecuteErr::Transport {
            retryable,
            dialed: true,
            message,
        },
    )?;
    let elapsed_ms = elapsed_millis(meta.started);
    if !(200..300).contains(&status) {
        return Err(ExecuteErr::Http {
            status,
            message: format_http_error_diagnostic(status),
        });
    }
    let parsed = match meta.provider {
        Provider::OpenAiCompatible => {
            parse_decision_chat_response(meta.model, elapsed_ms, meta.questions, &raw_bytes)
        }
        Provider::OpenRouter | Provider::Gemini => {
            parse_success(meta.provider, meta.model, elapsed_ms, &raw_bytes)
        }
    };
    parsed.map_err(|message| ExecuteErr::Other {
        dialed: true,
        message,
    })
}

/// Compute remaining time before `deadline` capped by `timeout_ms`, returning a retryable
/// timeout error if the deadline is already exhausted.
pub(crate) fn remaining_before_deadline(
    deadline: Option<Instant>,
    timeout_ms: u64,
) -> Result<Duration, (bool, String)> {
    match deadline {
        Some(dl) => {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err((true, "request timed out: deadline exhausted".to_owned()));
            }
            Ok(rem.min(Duration::from_millis(timeout_ms)))
        }
        None => Ok(Duration::from_millis(timeout_ms)),
    }
}

/// Execute a `/chat/completions` POST, recomputing remaining deadline immediately before
/// transport and decoding+redacting ALL error messages while `api_key` is still in scope.
pub(crate) fn send_chat_parsed<T, F>(
    agent: &ureq::Agent,
    call: &ChatCall<'_>,
    parser: F,
) -> Result<ChatHttpOutcome<T>, (bool, String)>
where
    F: FnOnce(&[u8]) -> Result<T, String>,
{
    let remaining = call.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err((true, "request timed out: deadline exhausted".to_owned()));
    }
    let auth_val = call.api_key.map(|k| format!("Bearer {}", k.expose()));
    let auth_ref = auth_val.as_deref().map(|v| ("Authorization", v));
    let secrets: Vec<&SecretString> = call.api_key.into_iter().collect();
    call.sockets_dialed.fetch_add(1, Ordering::Relaxed);
    let (status, raw_bytes) = post_json(agent, call.url, auth_ref, call.body, remaining)
        .map_err(|(retryable, err)| (retryable, redact_secrets(&err, &secrets)))?;

    if (200..300).contains(&status) {
        return match parser(&raw_bytes) {
            Ok(parsed) => Ok(ChatHttpOutcome::Parsed(parsed)),
            Err(parse_err) => Ok(ChatHttpOutcome::ParseError(redact_secrets(
                &parse_err, &secrets,
            ))),
        };
    }
    // Never echo provider response body bytes or decoded text in error diagnostics (P1-2).
    let safe_msg = format_http_error_diagnostic(status);
    Ok(ChatHttpOutcome::HttpError {
        status,
        message: safe_msg,
    })
}

pub(crate) fn is_retryable_status(status: Option<u16>) -> bool {
    matches!(status, Some(429) | Some(500..=599))
}

pub(crate) fn format_transport_error(err: ureq::Error) -> (bool, String) {
    match err {
        ureq::Error::Timeout(_) => (true, "request timed out".to_owned()),
        ureq::Error::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            (true, "request timed out".to_owned())
        }
        ureq::Error::Io(io_err) => (true, format!("network I/O error ({:?})", io_err.kind())),
        _ => (true, "network transport error".to_owned()),
    }
}

pub(crate) fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn build_failed_response(
    provider: Provider,
    model: String,
    latency_ms: u64,
    error: String,
    offline: bool,
) -> DecisionResponse {
    DecisionResponse {
        ok: false,
        provider,
        model,
        latency_ms,
        cost_usd: None,
        input_tokens: None,
        answers: BTreeMap::new(),
        error: Some(error),
        offline,
    }
}
