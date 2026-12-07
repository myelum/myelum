//! Zero-egress sentinel re-exports from `myelum-core` and structural `DECIDE_BASE_URL`
//! host/scheme validation for System-1 reflex endpoints.

use std::path::{Path, PathBuf};

pub use myelum_core::egress::{
    SentinelCheck, check_cwd_and_pwd_sentinel, check_cwd_and_pwd_sentinel_with,
    check_no_egress_sentinel,
};

/// Environment variable opting into a custom Decisions/Chat gateway URL (`DECIDE_BASE_URL`).
pub const DECIDE_ALLOW_CUSTOM_BASE_URL_ENV: &str = "DECIDE_ALLOW_CUSTOM_BASE_URL";

/// Separately scoped API key env var used when routing to a custom (non-OpenRouter) gateway.
pub const DECIDE_CUSTOM_API_KEY_ENV: &str = "DECIDE_CUSTOM_API_KEY";

/// Trusted default OpenRouter hosts allowed without custom-gateway opt-in.
const TRUSTED_OPENROUTER_HOSTS: [&str; 2] = ["openrouter.ai", "api.openrouter.ai"];

/// Trusted default OpenAI-compatible hosts allowed without custom-gateway opt-in.
const TRUSTED_OPENAI_COMPAT_HOSTS: [&str; 3] =
    ["api.openai.com", "openrouter.ai", "api.openrouter.ai"];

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

/// Structurally parse an `http://` or `https://` URL without external dependencies.
pub fn parse_http_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#' || c == '?')
    {
        return Err(format!("invalid base_url: {trimmed:?}"));
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(format!(
            "base_url must start with https:// or http://, got {trimmed:?}"
        ));
    };

    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "invalid base_url authority (empty or contains userinfo): {trimmed:?}"
        ));
    }

    let (host, port) = parse_host_port(authority, trimmed)?;
    Ok(ParsedUrl {
        scheme: scheme.to_owned(),
        host: host.to_ascii_lowercase(),
        port,
        normalized: trimmed.to_owned(),
    })
}

fn parse_host_port<'a>(
    authority: &'a str,
    full_url: &str,
) -> Result<(&'a str, Option<u16>), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("unclosed IPv6 host in base_url: {full_url:?}"));
        };
        let ipv6_inner = &after_open[..close_idx];
        if ipv6_inner.is_empty()
            || !ipv6_inner.contains(':')
            || !ipv6_inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':')
        {
            return Err(format!("invalid IPv6 host in base_url: {full_url:?}"));
        }
        let host = &authority[..=close_idx + 1];
        let tail = &after_open[close_idx + 1..];
        let port = parse_optional_port(tail, full_url)?;
        return Ok((host, port));
    }

    let (host, port_tail) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(format!("invalid host in base_url: {full_url:?}"));
    }
    let port = match port_tail {
        Some(p) => Some(parse_port_str(p, full_url)?),
        None => None,
    };
    Ok((host, port))
}

fn parse_optional_port(tail: &str, full_url: &str) -> Result<Option<u16>, String> {
    if tail.is_empty() {
        return Ok(None);
    }
    let Some(port_str) = tail.strip_prefix(':') else {
        return Err(format!(
            "unexpected characters after IPv6 host: {full_url:?}"
        ));
    };
    Ok(Some(parse_port_str(port_str, full_url)?))
}

fn parse_port_str(port_str: &str, full_url: &str) -> Result<u16, String> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in base_url: {full_url:?}"))?;
    if port == 0 {
        return Err(format!("port 0 is not valid in base_url: {full_url:?}"));
    }
    Ok(port)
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
            return Err(format!(
                "untrusted base_url {raw:?}: default policy permits only https://openrouter.ai \
                 (set {DECIDE_ALLOW_CUSTOM_BASE_URL_ENV}=1 or --allow-custom-base-url to opt into a custom gateway)"
            ));
        }
        return Ok(parsed.normalized);
    }

    if parsed.scheme == "http" && !parsed.is_loopback() {
        return Err(format!(
            "plaintext http:// base_url {raw:?} is permitted only for loopback hosts \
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
            return Err(format!(
                "plaintext http:// base_url {raw:?} is permitted only for loopback hosts \
                 (127.0.0.1, localhost, [::1]); use https:// for remote custom gateways"
            ));
        }
        return Ok(parsed.normalized);
    }
    if parsed.is_loopback() || is_trusted_openai_compat_host(&parsed.host) || allow_custom {
        return Ok(parsed.normalized);
    }
    Err(format!(
        "untrusted base_url {raw:?}: openai-compatible default policy permits https://api.openai.com, \
         https://openrouter.ai, and strict loopback hosts (set allow_custom_base_url = true, \
         {DECIDE_ALLOW_CUSTOM_BASE_URL_ENV}=1, or --allow-custom-base-url to opt into a custom HTTPS gateway)"
    ))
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
