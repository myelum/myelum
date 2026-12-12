//! Structural HTTP(S) URL parsing and loopback validation shared across `myelum-core`
//! and `myelum-reflex`.

use std::net::Ipv6Addr;

use crate::redact::sanitize_url_for_display;

/// Parsed structural components of an `http://` or `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub normalized: String,
}

impl ParsedHttpUrl {
    /// Return `true` when `host` is a strict loopback address (`127.0.0.1`, `localhost`, `[::1]`).
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        is_strict_loopback_host(&self.host)
    }

    /// Return `true` ONLY when `host` is the literal IPv4 loopback address `127.0.0.1`.
    ///
    /// Local loopback egress consent requires literal `127.0.0.1` so DNS/`/etc/hosts`
    /// resolution of `localhost` or IPv6 ambiguities cannot redirect local traffic.
    #[must_use]
    pub fn is_literal_ipv4_loopback(&self) -> bool {
        self.host == "127.0.0.1"
    }
}

/// Structurally parse an `http://` or `https://` URL, rejecting credentials, queries, fragments,
/// malformed IPv6 literals, and port 0.
pub fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    let safe = sanitize_url_for_display(trimmed);
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#' || c == '?')
    {
        return Err(format!("invalid base_url {safe:?}"));
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(format!(
            "base_url must start with https:// or http://, got {safe:?}"
        ));
    };

    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "base_url must not contain credentials or empty host: {safe:?}"
        ));
    }

    let (host, port) = parse_authority_host_port(authority, &safe)?;
    Ok(ParsedHttpUrl {
        scheme: scheme.to_owned(),
        host: host.to_ascii_lowercase(),
        port,
        normalized: trimmed.to_owned(),
    })
}

/// Return `true` when `url` is a structurally valid `http://` or `https://` URL pointing to a
/// strict loopback host (`127.0.0.1`, `localhost`, or `[::1]`) with no userinfo credentials.
#[must_use]
pub fn is_loopback_http_url(url: &str) -> bool {
    parse_http_url(url)
        .map(|parsed| parsed.is_loopback())
        .unwrap_or(false)
}

/// Return `true` ONLY when `url` is a structurally valid `http://` or `https://` URL pointing
/// to literal IPv4 `127.0.0.1` with no userinfo credentials, queries, or fragments.
#[must_use]
pub fn is_literal_ipv4_loopback_http_url(url: &str) -> bool {
    parse_http_url(url)
        .map(|parsed| parsed.is_literal_ipv4_loopback())
        .unwrap_or(false)
}

/// Validate a `[reflex]` `base_url` against scheme, authority, credential, and loopback rules.
pub fn validate_reflex_base_url(url: &str) -> Result<(), String> {
    let parsed = parse_http_url(url).map_err(|err| format!("invalid config: reflex.{err}"))?;
    if parsed.scheme == "http" && !parsed.is_loopback() {
        let safe = sanitize_url_for_display(url);
        return Err(format!(
            "invalid config: reflex.base_url {safe:?} uses plaintext http:// for non-loopback host; \
             only strict loopback (127.0.0.1, localhost, [::1]) may use http://"
        ));
    }
    Ok(())
}

fn is_strict_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]"
}

fn parse_authority_host_port<'a>(
    authority: &'a str,
    full_url: &str,
) -> Result<(&'a str, Option<u16>), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("unclosed IPv6 host in base_url {full_url:?}"));
        };
        let ipv6_inner = &after_open[..close_idx];
        if ipv6_inner.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 host in base_url {full_url:?}"));
        }
        let host = &authority[..=close_idx + 1];
        let tail = &after_open[close_idx + 1..];
        let port = if tail.is_empty() {
            None
        } else {
            let Some(port_str) = tail.strip_prefix(':') else {
                return Err(format!(
                    "unexpected characters after IPv6 host in base_url {full_url:?}"
                ));
            };
            Some(parse_nonzero_port(port_str, full_url)?)
        };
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
        return Err(format!("invalid host in base_url {full_url:?}"));
    }
    let port = match port_tail {
        Some(port_str) => Some(parse_nonzero_port(port_str, full_url)?),
        None => None,
    };
    Ok((host, port))
}

fn parse_nonzero_port(port_str: &str, full_url: &str) -> Result<u16, String> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port in base_url {full_url:?}"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in base_url {full_url:?}"))?;
    if port == 0 {
        return Err(format!("port 0 is not valid in base_url {full_url:?}"));
    }
    Ok(port)
}
