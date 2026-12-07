//! Wire field validators: ids, text, digests, UUIDs, timestamps, paths, and page limits.

use jiff::Timestamp;
use uuid::Uuid;

use crate::contract::secrets::detect_secret;
use crate::contract::types::{DEFAULT_LIST_LIMIT, DomainError, ErrorCode, MAX_LIST_LIMIT, limits};

/// Validates a logical ID (1..=64 portable ASCII chars: `[A-Za-z0-9._:-]`) and screens secrets.
pub fn validate_logical_id(id: &str, field: &str) -> Result<(), DomainError> {
    if id.is_empty() || id.len() > limits::LOGICAL_ID {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be 1..={} ASCII bytes", limits::LOGICAL_ID),
        ));
    }
    if id == "." || id == ".." || id.contains("..") {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} contains invalid sequence"),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must contain only portable ASCII [A-Za-z0-9._:-]"),
        ));
    }
    if detect_secret(id).is_some() {
        return Err(DomainError::new(
            ErrorCode::SecretBlocked,
            format!("{field} rejected by secret screening"),
        ));
    }
    Ok(())
}

/// Validates a bounded UTF-8 string without NUL bytes and optionally runs secret screening.
pub fn validate_text(
    val: &str,
    field: &str,
    max_bytes: usize,
    allow_newlines: bool,
    screen_secrets: bool,
) -> Result<(), DomainError> {
    if val.trim().is_empty() || val.len() > max_bytes {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be non-empty and <= {max_bytes} UTF-8 bytes"),
        ));
    }
    for ch in val.chars() {
        if ch == '\0' {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("{field} contains NUL byte"),
            ));
        }
        if ch.is_control() && !(allow_newlines && matches!(ch, '\n' | '\r' | '\t')) {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("{field} contains forbidden control character"),
            ));
        }
    }
    if screen_secrets && detect_secret(val).is_some() {
        return Err(DomainError::new(
            ErrorCode::SecretBlocked,
            format!("{field} rejected by secret screening"),
        ));
    }
    Ok(())
}

/// Validates a 64-character lowercase SHA-256 hex digest.
pub fn validate_sha256_hex(val: &str, field: &str) -> Result<(), DomainError> {
    if val.len() != 64 || !val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be 64 lowercase hex characters"),
        ));
    }
    Ok(())
}

/// Validates a tagged blob digest (`sha1:<40 hex>` or `sha256:<64 hex>`).
pub fn validate_tagged_blob(val: &str, field: &str) -> Result<(), DomainError> {
    if let Some(hex_part) = val.strip_prefix("sha1:") {
        if hex_part.len() == 40
            && hex_part
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(());
        }
    } else if let Some(hex_part) = val.strip_prefix("sha256:")
        && validate_sha256_hex(hex_part, field).is_ok()
    {
        return Ok(());
    }
    Err(DomainError::new(
        ErrorCode::InvalidInput,
        format!("{field} must be sha1:<40 hex> or sha256:<64 hex>"),
    ))
}

/// Validates a strict canonical lowercase hyphenated UUID (`8-4-4-4-12` hex).
pub fn validate_uuid(val: &str, field: &str) -> Result<String, DomainError> {
    let b = val.as_bytes();
    let hyphen_ok = b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter().enumerate().all(|(idx, byte)| {
            matches!(idx, 8 | 13 | 18 | 23) || matches!(byte, b'0'..=b'9' | b'a'..=b'f')
        });
    if !hyphen_ok {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be a lowercase hyphenated UUID"),
        ));
    }
    let parsed = Uuid::parse_str(val).map_err(|_| {
        DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be a valid UUID"),
        )
    })?;
    Ok(parsed.hyphenated().to_string())
}

/// Validates a positive decimal integer string (`i64 >= 1`, no leading zeros).
pub fn parse_positive_decimal_id(val: &str, field: &str) -> Result<i64, DomainError> {
    if val.is_empty() || val.len() > 19 || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be a positive decimal integer string"),
        ));
    }
    if val.len() > 1 && val.starts_with('0') {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must not have leading zeros"),
        ));
    }
    let parsed: i64 = val
        .parse()
        .map_err(|_| DomainError::new(ErrorCode::InvalidInput, format!("{field} out of range")))?;
    if parsed < 1 {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be >= 1"),
        ));
    }
    Ok(parsed)
}

/// Validates a non-negative decimal integer string (`"0"` or positive integer).
pub fn parse_nonneg_decimal_id(val: &str, field: &str) -> Result<i64, DomainError> {
    if val == "0" {
        return Ok(0);
    }
    parse_positive_decimal_id(val, field)
}

/// Validates strict 20-byte RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) and returns UTC seconds.
pub fn parse_utc_timestamp(val: &str, field: &str) -> Result<i64, DomainError> {
    let b = val.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be RFC 3339 UTC YYYY-MM-DDTHH:MM:SSZ"),
        ));
    }
    let ts: Timestamp = val.parse().map_err(|_| {
        DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} is not a valid UTC time"),
        )
    })?;
    Ok(ts.as_second())
}

/// Formats UTC seconds as exact 20-byte RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_utc_timestamp(secs: i64) -> String {
    match Timestamp::from_second(secs) {
        Ok(ts) => ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        Err(_) => "1970-01-01T00:00:00Z".to_owned(),
    }
}

/// Validates a root-relative forward-slash path on the wire (`ARCHITECTURE.md:176`).
pub fn validate_relative_path(path: &str, field: &str) -> Result<(), DomainError> {
    validate_path(path, field, true)
}

/// Clean root-relative path rules; `screen_secrets` is false only for stored rows.
pub(crate) fn validate_path(
    path: &str,
    field: &str,
    screen_secrets: bool,
) -> Result<(), DomainError> {
    if path.is_empty() || path.len() > limits::PATH {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be 1..={} UTF-8 bytes", limits::PATH),
        ));
    }
    if path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(':')
    {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be a clean root-relative '/' path"),
        ));
    }
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("{field} contains invalid path component"),
            ));
        }
        if comp.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                format!("{field} contains control character"),
            ));
        }
    }
    if screen_secrets && detect_secret(path).is_some() {
        return Err(DomainError::new(
            ErrorCode::SecretBlocked,
            format!("{field} rejected by secret screening"),
        ));
    }
    Ok(())
}

/// Validates page `limit` (`1..=100`, default `20`).
pub fn validate_limit(limit: Option<usize>) -> Result<usize, DomainError> {
    validate_limit_with_default(limit, DEFAULT_LIST_LIMIT)
}

/// Validates page `limit` (`1..=100`) with a caller-specified default.
pub fn validate_limit_with_default(
    limit: Option<usize>,
    default_val: usize,
) -> Result<usize, DomainError> {
    let val = limit.unwrap_or(default_val);
    if val == 0 || val > MAX_LIST_LIMIT {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("limit must be in 1..={MAX_LIST_LIMIT}"),
        ));
    }
    Ok(val)
}

/// Maximum allowed 1-based line number in an evidence span (`v1.6`).
pub const MAX_EVIDENCE_LINE: u32 = 1_000_000;

/// Validates optional evidence line-span bounds (`1 <= first <= last <= 1_000_000`) and `spanHash`.
pub fn validate_evidence_span(
    first_line: Option<u32>,
    last_line: Option<u32>,
    span_hash: Option<&str>,
) -> Result<(), DomainError> {
    match (first_line, last_line) {
        (None, None) => {
            if span_hash.is_some() {
                return Err(DomainError::new(
                    ErrorCode::InvalidInput,
                    "evidence.spanHash requires firstLine and lastLine",
                ));
            }
        }
        (Some(first), Some(last)) => {
            if first == 0 || first > last || last > MAX_EVIDENCE_LINE {
                return Err(DomainError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "evidence line span must satisfy 1 <= firstLine <= lastLine <= {MAX_EVIDENCE_LINE}"
                    ),
                ));
            }
            if let Some(hash) = span_hash {
                validate_sha256_hex(hash, "evidence.spanHash")?;
            }
        }
        _ => {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "evidence.firstLine and evidence.lastLine must both be set or both omitted",
            ));
        }
    }
    Ok(())
}
