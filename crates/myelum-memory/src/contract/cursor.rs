//! Bounded opaque keyset cursors for paginated reads.
//!
//! Cursors bind an operation name, filter digest, snapshot/generation/incarnation state,
//! optional evaluation timestamp, and the last examined sort key.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

/// Maximum encoded cursor length in bytes.
pub const MAX_CURSOR_BYTES: usize = 512;

/// Structured payload carried inside an opaque cursor token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorPayload {
    pub v: u8,
    pub op: String,
    pub filter_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_of: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<i64>,
    pub key: String,
}

/// Encodes a cursor payload as URL-safe unpadded base64.
pub fn encode_cursor(payload: &CursorPayload) -> Result<String, &'static str> {
    let raw = serde_json::to_vec(payload).map_err(|_| "cursor serialization failed")?;
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    if encoded.len() > MAX_CURSOR_BYTES {
        return Err("encoded cursor exceeds 512 bytes");
    }
    Ok(encoded)
}

/// Decodes and structurally validates an opaque cursor string.
pub fn decode_cursor(token: &str) -> Result<CursorPayload, &'static str> {
    if token.is_empty() || token.len() > MAX_CURSOR_BYTES {
        return Err("cursor out of bounds");
    }
    let raw = URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .map_err(|_| "cursor base64 invalid")?;
    let payload: CursorPayload =
        serde_json::from_slice(&raw).map_err(|_| "cursor payload invalid")?;
    if payload.v != 1 {
        return Err("unsupported cursor version");
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip_and_tamper_rejection() {
        let payload = CursorPayload {
            v: 1,
            op: "decay".to_owned(),
            filter_hash: "abcd".to_owned(),
            snapshot: Some("0".repeat(64)),
            as_of: Some(1_795_700_000),
            incarnation: None,
            generation: None,
            epoch: None,
            key: "950:1795700000:D17".to_owned(),
        };
        let tok = encode_cursor(&payload).unwrap();
        assert_eq!(decode_cursor(&tok).unwrap(), payload);
        assert!(decode_cursor("not-valid!!!").is_err());
        assert!(decode_cursor(&"a".repeat(MAX_CURSOR_BYTES + 1)).is_err());
    }
}
