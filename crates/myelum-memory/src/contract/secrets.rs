//! High-precision secret screening for persisted text, paths, identifiers, and signatures.
//!
//! Uses known credential prefixes, PEM markers, and credential assignments. Bare Shannon
//! entropy is intentionally NOT used to avoid false positives on SHA-256 digests and UUIDs.

/// Reason a candidate payload or file was blocked by secret screening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMatch {
    PemPrivateKey,
    KnownPrefix,
    CredentialAssignment,
    CredentialUri,
}

const KNOWN_PREFIXES: &[&str] = &[
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk_live_",
    "rk_live_",
    "pk_live_",
    "sk-ant-",
    "sk-proj-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AIza",
    "npm_",
    "glpat-",
    "pypi-",
    "hf_",
    "SG.",
    "sq0csp-",
    "EAACEdEose0cBA",
];

const PEM_MARKERS: &[&str] = &[
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
];

const CREDENTIAL_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api_secret",
    "access_token",
    "auth_token",
    "client_secret",
    "private_key",
    "secret_key",
    "password",
    "passwd",
    "bearer_token",
    "webhook_secret",
    "signing_secret",
    "database_url",
    "db_password",
];

const PLACEHOLDER_VALUES: &[&str] = &[
    "changeme",
    "example",
    "placeholder",
    "redacted",
    "your_api_key",
    "your-api-key",
    "dummy",
    "test",
    "fake",
    "none",
    "null",
    "true",
    "false",
    "xxx",
    "xxxx",
];

/// Screens text before SQL persistence or FTS indexing. Returns `Some` if credential-like content
/// is detected. Never echoes the matched text.
#[must_use]
pub fn detect_secret(input: &str) -> Option<SecretMatch> {
    if input.len() < 12 {
        return None;
    }
    if input.contains("-----BEGIN") && PEM_MARKERS.iter().any(|m| input.contains(m)) {
        return Some(SecretMatch::PemPrivateKey);
    }
    if has_known_prefix(input)
        || (input.contains("sk-") && has_openai_legacy_key(input))
        || (input.contains("eyJ") && has_jwt(input))
    {
        return Some(SecretMatch::KnownPrefix);
    }
    if input.contains("://") && input.contains('@') && has_credential_uri(input) {
        return Some(SecretMatch::CredentialUri);
    }
    if (input.contains('=')
        || input.contains(':')
        || input.contains("earer ")
        || input.contains("EARER "))
        && has_credential_assignment(input)
    {
        return Some(SecretMatch::CredentialAssignment);
    }
    None
}

fn has_known_prefix(input: &str) -> bool {
    for prefix in KNOWN_PREFIXES {
        let min_tail = if *prefix == "AIza" { 30 } else { 16 };
        let mut start = 0;
        while let Some(pos) = input[start..].find(prefix) {
            let abs = start + pos;
            start = abs + prefix.len();
            let boundary_ok = abs == 0
                || (!input.as_bytes()[abs - 1].is_ascii_alphanumeric()
                    && input.as_bytes()[abs - 1] != b'_');
            if !boundary_ok {
                continue;
            }
            let tail = &input[start..];
            let token_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                .count();
            if token_len >= min_tail {
                return true;
            }
        }
    }
    false
}

fn has_openai_legacy_key(input: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = input[start..].find("sk-") {
        let abs = start + pos;
        let boundary_ok = abs == 0 || !input.as_bytes()[abs - 1].is_ascii_alphanumeric();
        if boundary_ok {
            let tail = &input[abs + 3..];
            let token_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if token_len >= 32 {
                return true;
            }
        }
        start = abs + 3;
    }
    false
}

fn has_jwt(input: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = input[start..].find("eyJ") {
        let abs = start + pos;
        let boundary_ok = abs == 0 || !input.as_bytes()[abs - 1].is_ascii_alphanumeric();
        if boundary_ok {
            let token: &str = input[abs..]
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
                .next()
                .unwrap_or("");
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() == 3
                && parts[0].len() >= 16
                && parts[1].starts_with("eyJ")
                && parts[1].len() >= 16
                && parts[2].len() >= 16
            {
                return true;
            }
        }
        start = abs + 3;
    }
    false
}

fn has_credential_uri(input: &str) -> bool {
    const SCHEMES: &[&str] = &[
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
        "amqp://",
        "amqps://",
        "https://",
        "http://",
    ];
    let lower = input.to_ascii_lowercase();
    for scheme in SCHEMES {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(scheme) {
            let after_scheme = start + pos + scheme.len();
            let authority = lower[after_scheme..]
                .split(['/', ' ', '\t', '\n', '\r', '"', '\''])
                .next()
                .unwrap_or("");
            if let Some((userinfo, host)) = authority.split_once('@')
                && !host.is_empty()
                && let Some((user, pass)) = userinfo.split_once(':')
                && !user.is_empty()
                && pass.len() >= 6
                && !is_placeholder(pass)
                && !pass.starts_with('$')
                && !pass.starts_with('{')
                && !pass.starts_with('<')
            {
                return true;
            }
            start = after_scheme;
        }
    }
    false
}

fn has_credential_assignment(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    for key in CREDENTIAL_KEYS {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(key) {
            let abs = start + pos;
            let before_ok = abs == 0
                || !lower.as_bytes()[abs - 1].is_ascii_alphanumeric()
                    && lower.as_bytes()[abs - 1] != b'_';
            let after_key = abs + key.len();
            let after_ok = after_key < lower.len()
                && !lower.as_bytes()[after_key].is_ascii_alphanumeric()
                && lower.as_bytes()[after_key] != b'_';
            if before_ok
                && after_ok
                && let Some((val, quoted)) = extract_assigned_value(&input[after_key..])
                && is_likely_secret_literal(val, quoted)
            {
                return true;
            }
            start = after_key;
        }
    }
    // Check explicit Authorization: Bearer <token>
    let mut start = 0;
    while let Some(pos) = lower[start..].find("bearer ") {
        let abs = start + pos;
        let before_ok = abs == 0 || !lower.as_bytes()[abs - 1].is_ascii_alphanumeric();
        if before_ok {
            let token = input[abs + 7..]
                .trim_start()
                .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}'))
                .next()
                .unwrap_or("");
            if token.len() >= 20 && is_likely_secret_literal(token, false) {
                return true;
            }
        }
        start = abs + 7;
    }
    false
}

fn extract_assigned_value(rest: &str) -> Option<(&str, bool)> {
    let trimmed = rest.trim_start_matches([' ', '\t', '"', '\'']);
    let after_sep = trimmed
        .strip_prefix('=')
        .or_else(|| trimmed.strip_prefix(':'))?;
    let val_start = after_sep.trim_start_matches([' ', '\t']);
    if let Some(q) = val_start.chars().next().filter(|c| *c == '"' || *c == '\'') {
        let inner = &val_start[1..];
        let end = inner.find(q)?;
        Some((&inner[..end], true))
    } else {
        let end = val_start
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | '}' | ']'))
            .unwrap_or(val_start.len());
        Some((&val_start[..end], false))
    }
}

fn is_likely_secret_literal(val: &str, quoted: bool) -> bool {
    if is_placeholder(val) {
        return false;
    }
    if val.starts_with('$')
        || val.starts_with('{')
        || val.starts_with('<')
        || val.starts_with("env.")
        || val.starts_with("std::")
        || val.starts_with("...")
        || val.contains("()")
    {
        return false;
    }
    if quoted {
        let trimmed = val.trim();
        return trimmed.len() >= 4;
    }
    if val.len() < 12 || val.chars().any(char::is_whitespace) {
        return false;
    }
    let has_digit = val.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = val.bytes().any(|b| b.is_ascii_alphabetic());
    has_digit && has_alpha
}

fn is_placeholder(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    PLACEHOLDER_VALUES
        .iter()
        .any(|p| lower == *p || lower.starts_with("your_"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_sha256_uuids_and_normal_code_signatures() {
        let sha = "7d1424093163d5ac5fe49ee4e6e6fea22e35db28f769a42a6db542a36d49be81";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let sig = "pub fn verify_password(hash: &str, password: &str) -> Result<bool, AuthError>";
        assert_eq!(detect_secret(sha), None);
        assert_eq!(detect_secret(uuid), None);
        assert!(detect_secret("password = \"12345678\"").is_some());
        assert_eq!(detect_secret("password = \"changeme\""), None);
        assert_eq!(detect_secret(sig), None);
        assert_eq!(detect_secret("api_key = env.API_KEY"), None);
        assert_eq!(detect_secret("password = \"placeholder\""), None);
    }

    #[test]
    fn blocks_pem_prefixes_uris_and_assignments() {
        assert_eq!(
            detect_secret("-----BEGIN OPENSSH PRIVATE KEY-----\nabc"),
            Some(SecretMatch::PemPrivateKey)
        );
        assert_eq!(
            detect_secret("token ghp_0123456789abcdef0123456789abcdef0123"),
            Some(SecretMatch::KnownPrefix)
        );
        assert_eq!(
            detect_secret("AKIAIOSFODNN7EXAMPLE1234"),
            Some(SecretMatch::KnownPrefix)
        );
        assert_eq!(
            detect_secret("postgres://admin:superS3cret99@db.internal:5432/app"),
            Some(SecretMatch::CredentialUri)
        );
        assert_eq!(
            detect_secret("api_key = \"liveSecretToken987654321\""),
            Some(SecretMatch::CredentialAssignment)
        );
    }
}
