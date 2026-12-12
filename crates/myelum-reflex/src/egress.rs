//! Zero-egress sentinel re-exports from `myelum-core` and structural `DECIDE_BASE_URL`
//! host/scheme validation for System-1 reflex endpoints.

use std::path::{Path, PathBuf};

pub use myelum_core::egress::{
    MYELUM_NO_EGRESS_SENTINEL, NO_EGRESS_PATHS, SentinelCheck, check_cwd_and_pwd_sentinel,
    check_cwd_and_pwd_sentinel_with, check_no_egress_sentinel,
};
pub use myelum_core::egress_policy::{EgressPermit, EgressPolicy, ReflexMode};
pub use myelum_core::is_literal_ipv4_loopback_http_url;

/// Environment variable opting into a custom Decisions/Chat gateway URL (`DECIDE_BASE_URL`).
pub const DECIDE_ALLOW_CUSTOM_BASE_URL_ENV: &str = "DECIDE_ALLOW_CUSTOM_BASE_URL";

/// Separately scoped API key env var used when routing to a custom (non-OpenRouter) gateway.
pub const DECIDE_CUSTOM_API_KEY_ENV: &str = "DECIDE_CUSTOM_API_KEY";

/// Trusted default OpenRouter hosts allowed without custom-gateway opt-in.
const TRUSTED_OPENROUTER_HOSTS: [&str; 2] = ["openrouter.ai", "api.openrouter.ai"];

/// Trusted default OpenAI-compatible hosts allowed without custom-gateway opt-in.
const TRUSTED_OPENAI_COMPAT_HOSTS: [&str; 3] =
    ["api.openai.com", "openrouter.ai", "api.openrouter.ai"];

/// Trusted default Gemini hosts allowed without custom-gateway opt-in.
const TRUSTED_GEMINI_HOSTS: [&str; 1] = ["generativelanguage.googleapis.com"];

/// Backward-compatible wrapper returning `Some(path)` when a sentinel is found OR
/// when an indeterminate filesystem error forces fail-closed zero-egress.
pub fn find_no_egress_sentinel(start_dir: &Path) -> Option<PathBuf> {
    check_no_egress_sentinel(start_dir).triggered_path()
}

/// Parsed structural components of an HTTP(S) URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub normalized: String,
}

impl ParsedUrl {
    /// Returns `true` if `host` is an official OpenRouter host (`openrouter.ai` / `api.openrouter.ai`).
    pub fn is_trusted_openrouter(&self) -> bool {
        self.scheme == "https" && is_trusted_openrouter_host(&self.host)
    }

    /// Returns `true` if `host` is a local loopback address (`127.0.0.1`, `localhost`, `[::1]`).
    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.host)
    }
}

/// Structurally parse an `http://` or `https://` URL via `myelum-core`.
pub fn parse_http_url(raw: &str) -> Result<ParsedUrl, String> {
    let parsed = myelum_core::parse_http_url(raw)?;
    Ok(ParsedUrl {
        scheme: parsed.scheme,
        host: parsed.host,
        port: parsed.port,
        normalized: parsed.normalized,
    })
}

/// Validate a base URL using the default strict policy (HTTPS + trusted OpenRouter host only).
pub fn validate_base_url(raw: &str) -> Result<String, String> {
    validate_base_url_with_policy(raw, false)
}

/// Validate a base URL against the host/scheme trust policy:
/// - Default (`allow_custom == false`): requires `https://` on `openrouter.ai` / `api.openrouter.ai`.
/// - Explicit opt-in (`allow_custom == true`): allows custom `https://` gateways, and permits
///   plaintext `http://` ONLY for local loopback (`127.0.0.1`, `localhost`, `[::1]`).
pub fn validate_base_url_with_policy(raw: &str, allow_custom: bool) -> Result<String, String> {
    let parsed = parse_http_url(raw)?;
    if !allow_custom {
        if !parsed.is_trusted_openrouter() {
            let safe = myelum_core::sanitize_url_for_display(raw);
            return Err(format!(
                "untrusted base_url {safe:?}: default policy permits only https://openrouter.ai \
                 (set {DECIDE_ALLOW_CUSTOM_BASE_URL_ENV}=1 or --allow-custom-base-url to opt into a custom gateway)"
            ));
        }
        return Ok(parsed.normalized);
    }

    if parsed.scheme == "http" && !parsed.is_loopback() {
        let safe = myelum_core::sanitize_url_for_display(raw);
        return Err(format!(
            "plaintext http:// base_url {safe:?} is permitted only for loopback hosts \
             (127.0.0.1, localhost, [::1]); use https:// for remote custom gateways"
        ));
    }
    Ok(parsed.normalized)
}

/// Return `true` when `host` is a trusted OpenRouter host.
pub fn is_trusted_openrouter_host(host: &str) -> bool {
    TRUSTED_OPENROUTER_HOSTS
        .iter()
        .any(|trusted| host.eq_ignore_ascii_case(trusted))
}

/// Return `true` when `host` is the official OpenAI API host (`api.openai.com`).
pub fn is_trusted_openai_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("api.openai.com")
}

/// Return `true` when `host` is a default trusted OpenAI-compatible host
/// (`api.openai.com`, `openrouter.ai`, or `api.openrouter.ai`).
pub fn is_trusted_openai_compat_host(host: &str) -> bool {
    TRUSTED_OPENAI_COMPAT_HOSTS
        .iter()
        .any(|trusted| host.eq_ignore_ascii_case(trusted))
}

/// Validate a base URL for `Provider::OpenAiCompatible`:
/// - Always rejects credentials (`@`), invalid schemes, and non-loopback `http://`.
/// - Without `allow_custom`: permits `https://api.openai.com/...`, `https://openrouter.ai/...`,
///   and strict loopback (`http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...`).
/// - With `allow_custom`: also permits any remote `https://` gateway.
pub fn validate_openai_compat_base_url(raw: &str, allow_custom: bool) -> Result<String, String> {
    let parsed = parse_http_url(raw)?;
    if parsed.scheme == "http" {
        if !parsed.is_loopback() {
            let safe = myelum_core::sanitize_url_for_display(raw);
            return Err(format!(
                "plaintext http:// base_url {safe:?} is permitted only for loopback hosts \
                 (127.0.0.1, localhost, [::1]); use https:// for remote custom gateways"
            ));
        }
        return Ok(parsed.normalized);
    }
    if parsed.is_loopback() || is_trusted_openai_compat_host(&parsed.host) || allow_custom {
        return Ok(parsed.normalized);
    }
    let safe = myelum_core::sanitize_url_for_display(raw);
    Err(format!(
        "untrusted base_url {safe:?}: openai-compatible default policy permits https://api.openai.com, \
         https://openrouter.ai, and strict loopback hosts (set allow_custom_base_url = true, \
         {DECIDE_ALLOW_CUSTOM_BASE_URL_ENV}=1, or --allow-custom-base-url to opt into a custom HTTPS gateway)"
    ))
}

/// Return `true` when `host` is a default trusted Gemini host.
pub fn is_trusted_gemini_host(host: &str) -> bool {
    TRUSTED_GEMINI_HOSTS
        .iter()
        .any(|trusted| host.eq_ignore_ascii_case(trusted))
}

/// Validate a base URL for `Provider::Gemini`:
/// - Always rejects credentials (`@`), invalid schemes, malformed IPv6, and non-loopback `http://`.
/// - Without `allow_custom`: permits only `https://generativelanguage.googleapis.com`.
/// - With `allow_custom`: permits custom `https://` gateways and local loopback `http://`.
pub fn validate_gemini_base_url(raw: &str, allow_custom: bool) -> Result<String, String> {
    let parsed = parse_http_url(raw)?;
    if !allow_custom {
        if parsed.scheme != "https" || !is_trusted_gemini_host(&parsed.host) {
            let safe = myelum_core::sanitize_url_for_display(raw);
            return Err(format!(
                "untrusted gemini base_url {safe:?}: default policy permits only https://generativelanguage.googleapis.com \
                 (set {DECIDE_ALLOW_CUSTOM_BASE_URL_ENV}=1 or --allow-custom-base-url to opt into a custom gateway)"
            ));
        }
        return Ok(parsed.normalized);
    }
    if parsed.scheme == "http" && !parsed.is_loopback() {
        let safe = myelum_core::sanitize_url_for_display(raw);
        return Err(format!(
            "plaintext http:// base_url {safe:?} is permitted only for loopback hosts \
             (127.0.0.1, localhost, [::1]); use https:// for remote custom gateways"
        ));
    }
    Ok(parsed.normalized)
}

/// Return `true` when `host` is a local loopback address (`127.0.0.1`, `localhost`, `[::1]`).
pub fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]"
}

/// Return `true` if `url` points to a non-OpenRouter custom gateway.
pub fn is_custom_gateway_url(url: &str) -> bool {
    parse_http_url(url)
        .map(|parsed| !parsed.is_trusted_openrouter())
        .unwrap_or(true)
}
