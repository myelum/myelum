//! Safe home-directory path redaction and tilde expansion.

use std::fs;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

fn resolve_home_dir<F>(env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    for var in ["HOME", "USERPROFILE"] {
        if let Some(val) = env_lookup(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Expand a leading `~`, `~/`, or `~\` using an injectable environment lookup
/// (`HOME` first, falling back to Windows `USERPROFILE`).
pub fn expand_tilde_with_env<F>(raw: &str, env_lookup: F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    if raw == "~"
        && let Some(home) = resolve_home_dir(&env_lookup)
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = resolve_home_dir(&env_lookup)
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// Expand a leading `~`, `~/`, or `~\` using `HOME` (falling back to Windows `USERPROFILE`).
pub fn expand_tilde(raw: &str) -> PathBuf {
    expand_tilde_with_env(raw, |name| std::env::var(name).ok())
}

/// Losslessly expand a leading `~`, `~/`, or `~\` on a `&Path`, preserving non-UTF-8
/// `OsStr` paths untouched without `.to_string_lossy()` mangling.
pub fn expand_tilde_path(path: &Path) -> PathBuf {
    if let Some(s) = path.to_str()
        && (s == "~" || s.starts_with("~/") || s.starts_with("~\\"))
    {
        return expand_tilde(s);
    }
    path.to_path_buf()
}

/// Replace occurrences of the current user's `$HOME` / `USERPROFILE` directory prefix
/// (and its canonicalized path, if distinct) with `~` so local user paths never leak
/// in error messages or JSON diagnostics.
pub fn scrub_home_paths(text: &str) -> String {
    let mut prefixes = collect_home_prefixes(|name| std::env::var(name).ok());
    let mut canonical = Vec::new();
    for prefix in &prefixes {
        if let Ok(resolved) = fs::canonicalize(prefix)
            && let Some(s) = resolved.to_str()
        {
            let trimmed = s.trim_end_matches(['/', '\\']);
            if trimmed.len() > 1
                && !prefixes.iter().any(|p| p == trimmed)
                && !canonical.iter().any(|p| p == trimmed)
            {
                canonical.push(trimmed.to_owned());
            }
        }
    }
    prefixes.extend(canonical);
    scrub_prefixes(text, &mut prefixes)
}

/// Injectable variant of `scrub_home_paths` for deterministic unit testing.
pub fn scrub_home_paths_with_env<F>(text: &str, env_lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut prefixes = collect_home_prefixes(env_lookup);
    scrub_prefixes(text, &mut prefixes)
}

fn collect_home_prefixes<F>(env_lookup: F) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut prefixes = Vec::new();
    for var in ["HOME", "USERPROFILE"] {
        if let Some(raw) = env_lookup(var) {
            let trimmed = raw.trim().trim_end_matches(['/', '\\']);
            if trimmed.len() > 1 && !prefixes.iter().any(|p| p == trimmed) {
                prefixes.push(trimmed.to_owned());
            }
        }
    }
    prefixes
}

fn scrub_prefixes(text: &str, prefixes: &mut [String]) -> String {
    if prefixes.is_empty() {
        return text.to_owned();
    }
    prefixes.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let mut cleaned = text.to_owned();
    for prefix in prefixes.iter() {
        cleaned = replace_path_prefix(&cleaned, prefix);
    }
    cleaned
}

fn replace_path_prefix(text: &str, prefix: &str) -> String {
    if prefix.is_empty() || !text.contains(prefix) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let before_ok = out.ends_with("://")
            || out.chars().next_back().is_none_or(|c| {
                matches!(
                    c,
                    ' ' | '\t'
                        | '\n'
                        | '\r'
                        | '"'
                        | '\''
                        | '`'
                        | ','
                        | ';'
                        | ':'
                        | '='
                        | '('
                        | '['
                        | '{'
                        | '<'
                )
            });
        let after = &rest[idx + prefix.len()..];
        let at_boundary = after.chars().next().is_none_or(|c| match c {
            '.' => after[1..]
                .chars()
                .next()
                .is_none_or(|n| !n.is_alphanumeric()),
            '/' | '\\' | ':' | ' ' | '\t' | '\n' | '\r' | '"' | '\'' | '`' | ',' | ';' | ')'
            | ']' | '}' | '>' | '?' | '!' => true,
            _ => false,
        });
        if before_ok && at_boundary {
            out.push('~');
            rest = after;
        } else {
            let step = rest[idx..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&rest[idx..idx + step]);
            rest = &rest[idx + step..];
        }
    }
    out.push_str(rest);
    out
}

/// Standard safe API path suffixes preserved by `sanitize_url_for_display` (longest first).
const SAFE_URL_SUFFIXES: [&str; 6] = [
    "/v1/chat/completions",
    "/api/v1/chat/completions",
    "/api/alpha/decisions",
    "/v1beta/decisions",
    "/api/v1",
    "/v1",
];

/// Sanitize an HTTP(S) URL for safe diagnostic display (`doctor --explain-egress`, `config show`).
///
/// Preserves scheme, host, and port (origin) plus standard API suffixes (`/v1`,
/// `/v1/chat/completions`, `/api/v1`, `/api/alpha/decisions`, `/v1beta/decisions`).
/// Strips any userinfo (`user:pass@`), query string (`?...`), and fragment (`#...`),
/// and replaces custom path segments with `/<redacted>`.
#[must_use]
pub fn sanitize_url_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    let (scheme, rest) = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        ("https", trimmed.get(8..).unwrap_or(""))
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        ("http", trimmed.get(7..).unwrap_or(""))
    } else {
        return "<redacted-url>".to_owned();
    };

    let before_qf = rest.split(['?', '#']).next().unwrap_or("");
    let (raw_authority, raw_path_tail) = match before_qf.split_once('/') {
        Some((auth, tail)) => (auth, Some(tail)),
        None => (before_qf, None),
    };
    let host_port = raw_authority
        .rsplit_once('@')
        .map_or(raw_authority, |(_, hp)| hp);
    if !is_safe_host_port(host_port) {
        return "<redacted-url>".to_owned();
    }

    let Some(tail) = raw_path_tail else {
        return format!("{scheme}://{host_port}");
    };
    let trimmed_tail = tail.trim_end_matches('/');
    if trimmed_tail.is_empty() {
        return format!("{scheme}://{host_port}");
    }
    let path = format!("/{trimmed_tail}");
    for suffix in SAFE_URL_SUFFIXES {
        if path == suffix {
            return format!("{scheme}://{host_port}{suffix}");
        }
        if path.strip_suffix(suffix).is_some() {
            return format!("{scheme}://{host_port}/<redacted>{suffix}");
        }
    }
    format!("{scheme}://{host_port}/<redacted>")
}

/// Sanitize every embedded URL or credential URI token inside a diagnostic text string.
#[must_use]
pub fn sanitize_urls_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((idx, scheme_len)) = find_next_url_scheme(rest) {
        out.push_str(rest.get(..idx).unwrap_or(""));
        let opened_quote = out.chars().next_back().filter(|c| *c == '"' || *c == '\'');
        let after_start = rest.get(idx..).unwrap_or("");
        let end = find_url_token_end(after_start, scheme_len, opened_quote);
        let token = after_start.get(..end).unwrap_or("");
        out.push_str(&sanitize_url_for_display(token));
        rest = after_start.get(end..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

fn is_safe_host_port(host_port: &str) -> bool {
    if host_port.is_empty() {
        return false;
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        return tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    let (host, port_opt) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    port_opt.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn find_url_token_end(after_start: &str, scheme_len: usize, opened_quote: Option<char>) -> usize {
    let mut raw_end = after_start.len();
    let tail = after_start.get(scheme_len..).unwrap_or("");
    for (rel_idx, ch) in tail.char_indices() {
        if ch.is_whitespace() {
            raw_end = scheme_len + rel_idx;
            break;
        }
        if ch == '"' || ch == '\'' {
            let after_quote = &tail[rel_idx + 1..];
            let next_word = after_quote.split(char::is_whitespace).next().unwrap_or("");
            let before_slash = next_word.split('/').next().unwrap_or("");
            let inside_userinfo = before_slash.contains('@');
            if !inside_userinfo && (ch == '"' || opened_quote == Some('\'')) {
                raw_end = scheme_len + rel_idx;
                break;
            }
        }
    }
    trim_trailing_delimiters(after_start, scheme_len, raw_end)
}

fn trim_trailing_delimiters(text: &str, min_end: usize, mut end: usize) -> usize {
    let bytes = text.as_bytes();
    while end > min_end {
        let last = bytes[end - 1];
        if matches!(last, b';' | b',' | b'.' | b':' | b')' | b'}' | b'`') {
            end -= 1;
            continue;
        }
        if last == b']' {
            // Keep a closing IPv6 authority bracket like `https://[::1]`, but trim outer wrappers.
            let authority = &text[min_end..end];
            if !authority.contains('/')
                && !authority.contains('?')
                && !authority.contains('#')
                && authority
                    .rsplit_once('@')
                    .map_or(authority, |(_, host)| host)
                    .starts_with('[')
                && authority.matches('[').count() == authority.matches(']').count()
            {
                break;
            }
            end -= 1;
            continue;
        }
        break;
    }
    end
}

const REDACTED_URL_SCHEMES: [&str; 13] = [
    "https://",
    "http://",
    "postgresql://",
    "postgres://",
    "mongodb+srv://",
    "mongodb://",
    "rediss://",
    "redis://",
    "mysql://",
    "amqps://",
    "amqp://",
    "ftps://",
    "ftp://",
];

fn find_next_url_scheme(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        let Some(slice) = text.get(i..) else {
            continue;
        };
        for scheme in REDACTED_URL_SCHEMES {
            if slice
                .get(..scheme.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
            {
                return Some((i, scheme.len()));
            }
        }
    }
    None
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
    fn expands_tilde_cross_platform() {
        let env = |name: &str| match name {
            "HOME" => Some("/var/tmp/sandbox-user".to_owned()),
            _ => None,
        };
        assert_eq!(
            expand_tilde_with_env("~", env),
            PathBuf::from("/var/tmp/sandbox-user")
        );
        assert_eq!(
            expand_tilde_with_env("~/.config/myelum/config.toml", env),
            PathBuf::from("/var/tmp/sandbox-user/.config/myelum/config.toml")
        );
        assert_eq!(
            expand_tilde_with_env("/etc/myelum.toml", env),
            PathBuf::from("/etc/myelum.toml")
        );
    }

    #[test]
    fn sanitizes_url_path_credentials_userinfo_query_and_preserves_safe_suffixes() {
        assert_eq!(
            sanitize_url_for_display("https://gw.example/tok_live_secret123/v1"),
            "https://gw.example/<redacted>/v1"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/a/b/secret/v1/chat/completions"),
            "https://gw.example/<redacted>/v1/chat/completions"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/secret/api/v1"),
            "https://gw.example/<redacted>/api/v1"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/secret/api/alpha/decisions"),
            "https://gw.example/<redacted>/api/alpha/decisions"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/tok_live_secret123"),
            "https://gw.example/<redacted>"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/secret-v1"),
            "https://gw.example/<redacted>"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/v1/secret-tail"),
            "https://gw.example/<redacted>"
        );
        assert_eq!(
            sanitize_url_for_display(
                "https://user:pass@gw.example:8443/tok_live_secret123/v1?key=abc#frag"
            ),
            "https://gw.example:8443/<redacted>/v1"
        );
        assert_eq!(
            sanitize_url_for_display("http://[::1]:8080/secret/v1"),
            "http://[::1]:8080/<redacted>/v1"
        );
        assert_eq!(
            sanitize_url_for_display("https://api.openai.com/v1"),
            "https://api.openai.com/v1"
        );
        assert_eq!(
            sanitize_url_for_display("https://openrouter.ai/api/alpha/decisions"),
            "https://openrouter.ai/api/alpha/decisions"
        );
        assert_eq!(
            sanitize_url_for_display("https://generativelanguage.googleapis.com/v1beta/decisions"),
            "https://generativelanguage.googleapis.com/v1beta/decisions"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/"),
            "https://gw.example"
        );
        assert_eq!(
            sanitize_url_for_display("ftp://user:secret@gw.example/v1"),
            "<redacted-url>"
        );
        assert_eq!(
            sanitize_urls_in_text(
                "untrusted base_url \"https://gw.example/tok_live_secret123/v1\": denied"
            ),
            "untrusted base_url \"https://gw.example/<redacted>/v1\": denied"
        );
    }

    #[test]
    fn sanitize_urls_in_text_preserves_ipv6_hosts_and_outer_brackets() {
        assert_eq!(
            sanitize_urls_in_text("bad url https://[::1]:8080/secret_marker/v1 here"),
            "bad url https://[::1]:8080/<redacted>/v1 here"
        );
        assert_eq!(
            sanitize_urls_in_text(
                "bad url https://user:pw_leak@[::1]:8080/secret_marker/v1?k=q_leak here"
            ),
            "bad url https://[::1]:8080/<redacted>/v1 here"
        );
        assert_eq!(
            sanitize_urls_in_text("[https://[::1]:8080/secret_marker/v1]"),
            "[https://[::1]:8080/<redacted>/v1]"
        );
        assert_eq!(
            sanitize_urls_in_text("[https://gw.example/secret_marker/v1]"),
            "[https://gw.example/<redacted>/v1]"
        );
    }

    #[test]
    fn sanitize_urls_handles_semicolons_brackets_and_userinfo_credentials() {
        let cases = [
            (
                "bad url https://gw.example/foo;marker_secret/v1?key=query_secret here",
                "bad url https://gw.example/<redacted>/v1 here",
            ),
            (
                "bad url https://user:pw;marker_secret@gw.example/v1 here",
                "bad url https://gw.example/v1 here",
            ),
            (
                "bad url https://gw.example/foo]marker_secret/v1?key=query_secret here",
                "bad url https://gw.example/<redacted>/v1 here",
            ),
            (
                "see https://gw.example/foo;marker_secret/v1?key=query_secret; next",
                "see https://gw.example/<redacted>/v1; next",
            ),
            (
                "[https://gw.example/foo]marker_secret/v1?key=query_secret]; next",
                "[https://gw.example/<redacted>/v1]; next",
            ),
            (
                "see https://gw.example/secret_path/v1.",
                "see https://gw.example/<redacted>/v1.",
            ),
            (
                "bad url https://user:pw;marker_secret@[::1]:8080/foo;bar/v1?k=query_secret here",
                "bad url https://[::1]:8080/<redacted>/v1 here",
            ),
            (
                "bad url https://gw.example/foo,marker_secret/v1?key=query_secret here",
                "bad url https://gw.example/<redacted>/v1 here",
            ),
            (
                "([https://gw.example/secret_path/v1]); next",
                "([https://gw.example/<redacted>/v1]); next",
            ),
            (
                "see https://a.example/s/v1, https://b.example/t/v1: done",
                "see https://a.example/<redacted>/v1, https://b.example/<redacted>/v1: done",
            ),
        ];
        for (input, expected) in cases {
            let out = sanitize_urls_in_text(input);
            assert_eq!(out, expected, "input: {input:?}");
            for secret in ["marker_secret", "query_secret", "pw"] {
                assert!(
                    !out.contains(secret),
                    "sanitized text leaked {secret:?} for {input:?}: {out}"
                );
            }
        }

        assert_eq!(
            sanitize_url_for_display("https://user:pw;marker_secret@gw.example/v1"),
            "https://gw.example/v1"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/foo;marker_secret/v1?key=query_secret"),
            "https://gw.example/<redacted>/v1"
        );
        assert_eq!(
            sanitize_url_for_display("https://gw.example/foo]marker_secret/v1?key=query_secret"),
            "https://gw.example/<redacted>/v1"
        );
        assert_eq!(
            sanitize_url_for_display("https://user:pw;marker_secret/v1"),
            "<redacted-url>"
        );
    }

    #[test]
    fn sanitize_urls_handles_backticks_and_adjacent_delimiters() {
        let cases = [
            (
                "bad provider https://gw.example/foo;(marker_secret/v1?key=query_secret here",
                "bad provider https://gw.example/<redacted>/v1 here",
            ),
            (
                "wrapped [https://[::1]] and https://[::1]",
                "wrapped [https://[::1]] and https://[::1]",
            ),
            (
                "bad key https://gw.example/foo`marker_secret/v1?key=query_secret here",
                "bad key https://gw.example/<redacted>/v1 here",
            ),
            (
                "markdown `https://gw.example/marker_secret/v1` done",
                "markdown `https://gw.example/<redacted>/v1` done",
            ),
        ];
        for (input, expected) in cases {
            let out = sanitize_urls_in_text(input);
            assert_eq!(out, expected, "input: {input:?}");
            assert_eq!(sanitize_urls_in_text(&out), out, "idempotent: {input:?}");
            assert!(!out.contains("marker_secret"));
            assert!(!out.contains("query_secret"));
        }
    }
}
