//! High-precision secret screening for persisted text, paths, identifiers, and signatures.
//!
//! Uses known credential prefixes, PEM markers, and credential assignments. Bare Shannon
//! entropy is intentionally NOT used to avoid false positives on SHA-256 digests and UUIDs.

use std::path::Path;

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
    concat!("-----", "BEGIN PRIVATE KEY-----"),
    concat!("-----", "BEGIN RSA PRIVATE KEY-----"),
    concat!("-----", "BEGIN EC PRIVATE KEY-----"),
    concat!("-----", "BEGIN OPENSSH PRIVATE KEY-----"),
    concat!("-----", "BEGIN DSA PRIVATE KEY-----"),
    concat!("-----", "BEGIN ENCRYPTED PRIVATE KEY-----"),
    concat!("-----", "BEGIN PGP PRIVATE KEY BLOCK-----"),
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

/// Placeholder emitted when a path or error text triggers secret screening.
pub const REDACTED_SECRET_LABEL: &str = "<redacted:secret_blocked>";

/// Screens text before SQL persistence, hint rendering, or FTS indexing. Returns `Some` if
/// credential-like content is detected. Never echoes the matched text.
#[must_use]
pub fn detect_secret(input: &str) -> Option<SecretMatch> {
    if input.len() < 12 {
        return None;
    }
    if input.contains(concat!("-----", "BEGIN")) && PEM_MARKERS.iter().any(|m| input.contains(m)) {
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
    if (input.contains('=') || input.contains(':') || has_ascii_bearer_marker(input))
        && has_credential_assignment(input)
    {
        return Some(SecretMatch::CredentialAssignment);
    }
    None
}

fn has_ascii_bearer_marker(input: &str) -> bool {
    let bytes = input.as_bytes();
    bytes
        .windows(7)
        .any(|w| w[..6].eq_ignore_ascii_case(b"bearer") && (w[6] == b' ' || w[6] == b'\t'))
}

/// How recovery and expand commands should qualify `--root` (or whether they must be suppressed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HintRoot {
    /// Target root matches the current working directory (or no explicit `--root` was passed):
    /// unqualified root-relative commands execute against the intended project.
    Local,
    /// Caller passed an explicit `--root` outside cwd and a secret-free root path is available.
    Explicit(String),
    /// Caller passed an explicit `--root` outside cwd and both raw and canonical root paths
    /// trigger secret screening; root-dependent commands must be suppressed so they neither leak
    /// secrets nor target the wrong directory.
    Suppressed,
}

impl HintRoot {
    /// Returns the explicit root string when `Self::Explicit`, or `None` otherwise.
    #[must_use]
    pub fn as_explicit(&self) -> Option<&str> {
        match self {
            Self::Explicit(dir) => Some(dir.as_str()),
            Self::Local | Self::Suppressed => None,
        }
    }

    /// Returns `true` when root-dependent commands must be suppressed.
    #[must_use]
    pub const fn is_suppressed(&self) -> bool {
        matches!(self, Self::Suppressed)
    }
}

/// Returns a display label for `path`, redacting it if it triggers secret screening.
#[must_use]
pub fn safe_path_label(path: &Path) -> String {
    safe_text_label(&path.to_string_lossy())
}

/// Returns `raw` unchanged if clean, or [`REDACTED_SECRET_LABEL`] if it triggers secret screening.
#[must_use]
pub fn safe_text_label(raw: &str) -> String {
    if detect_secret(raw).is_some() {
        REDACTED_SECRET_LABEL.to_owned()
    } else {
        raw.to_owned()
    }
}

/// Resolves a secret-safe [`HintRoot`] for recovery and expand commands.
#[must_use]
pub fn resolve_hint_root(
    explicit_root: Option<&Path>,
    canon_root: &Path,
    cwd: Option<&Path>,
) -> HintRoot {
    let Some(raw) = explicit_root else {
        return HintRoot::Local;
    };
    if cwd == Some(canon_root) {
        return HintRoot::Local;
    }
    let raw_str = raw.to_string_lossy();
    if detect_secret(&raw_str).is_none() {
        return HintRoot::Explicit(raw_str.into_owned());
    }
    let canon_str = canon_root.to_string_lossy();
    if detect_secret(&canon_str).is_none() {
        return HintRoot::Explicit(canon_str.into_owned());
    }
    HintRoot::Suppressed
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
            if let Some((userinfo, host)) = authority.rsplit_once('@')
                && !host.is_empty()
                && let Some((_user, pass)) = userinfo.split_once(':')
                && pass.len() >= 6
                && !is_placeholder(pass)
                && !is_env_var_ref(pass, false)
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
            let before_ok = abs == 0 || !lower.as_bytes()[abs - 1].is_ascii_alphanumeric();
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
    // Check explicit Authorization: Bearer <token> (case-insensitive, space or tab separator)
    let mut start = 0;
    while let Some(pos) = lower[start..].find("bearer") {
        let abs = start + pos;
        let after_kw = abs + 6;
        let before_ok = abs == 0 || !lower.as_bytes()[abs - 1].is_ascii_alphanumeric();
        let sep_ok = lower
            .as_bytes()
            .get(after_kw)
            .is_some_and(|b| *b == b' ' || *b == b'\t');
        if before_ok && sep_ok {
            let token = input[after_kw + 1..]
                .trim_start_matches([' ', '\t'])
                .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}'))
                .next()
                .unwrap_or("");
            if token.len() >= 20 && is_likely_secret_literal(token, false) {
                return true;
            }
        }
        start = after_kw;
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
        let end = inner
            .find(q)
            .unwrap_or_else(|| inner.find(['\n', '\r']).unwrap_or(inner.len()));
        Some((inner[..end].trim_end(), true))
    } else {
        let end = val_start
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | '}' | ']'))
            .unwrap_or(val_start.len());
        Some((&val_start[..end], false))
    }
}

fn is_env_var_ref(val: &str, quoted: bool) -> bool {
    let Some(rest) = val.strip_prefix('$') else {
        return false;
    };
    if (rest.starts_with('{') && rest.ends_with('}'))
        || (rest.starts_with('(') && rest.ends_with(')'))
    {
        return true;
    }
    if rest.is_empty() {
        return false;
    }
    if quoted {
        rest.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            && rest.as_bytes()[0].is_ascii_uppercase()
    } else {
        let first = rest.as_bytes()[0];
        (first.is_ascii_alphabetic() || first == b'_')
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }
}

fn is_likely_secret_literal(val: &str, quoted: bool) -> bool {
    if is_placeholder(val) {
        return false;
    }
    if is_env_var_ref(val, quoted)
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
            detect_secret(concat!("-----", "BEGIN OPENSSH PRIVATE KEY-----\nabc")),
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

    #[test]
    fn resolve_hint_root_screens_raw_and_canonical_roots() {
        let secret = "ghp_0123456789abcdef0123456789abcdef0123";
        let secret_link = Path::new("/tmp").join(format!("{secret}_link"));
        let clean_repo = Path::new("/tmp/clean_repo");
        let secret_repo = Path::new("/tmp").join(secret);
        let other_cwd = Path::new("/tmp/other");

        assert_eq!(
            resolve_hint_root(Some(clean_repo), clean_repo, Some(other_cwd)),
            HintRoot::Explicit("/tmp/clean_repo".to_owned())
        );
        assert_eq!(
            resolve_hint_root(Some(&secret_link), clean_repo, Some(other_cwd)),
            HintRoot::Explicit("/tmp/clean_repo".to_owned())
        );
        assert_eq!(
            resolve_hint_root(Some(&secret_link), &secret_repo, Some(other_cwd)),
            HintRoot::Suppressed
        );
        assert_eq!(
            resolve_hint_root(Some(clean_repo), clean_repo, Some(clean_repo)),
            HintRoot::Local
        );
        assert_eq!(
            resolve_hint_root(None, clean_repo, Some(other_cwd)),
            HintRoot::Local
        );
    }
}
