//! Strict JSON decoding (rejecting duplicate keys and deep nesting) and RFC 8785 canonical JSON.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

/// Maximum JSON nesting depth accepted on the wire.
pub const MAX_JSON_DEPTH: usize = 12;

/// Maximum raw input payload size accepted on the wire (2 MiB).
pub const MAX_INPUT_BYTES: usize = 2_097_152;

/// Largest safe integer representable exactly in IEEE-754 double (`2^53 - 1`).
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Smallest safe integer representable exactly in IEEE-754 double (`-(2^53 - 1)`).
pub const MIN_SAFE_INT: i64 = -9_007_199_254_740_991;

/// Strict JSON AST used for validation and RFC 8785 canonical serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<CanonicalValue>),
    Object(BTreeMap<String, CanonicalValue>),
}

/// Errors produced by strict JSON parsing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StrictJsonError {
    #[error("input exceeds {MAX_INPUT_BYTES} byte limit")]
    TooLarge,
    #[error("JSON nesting depth exceeds {MAX_JSON_DEPTH}")]
    DepthExceeded,
    #[error("duplicate JSON key: {0}")]
    DuplicateKey(String),
    #[error("non-integer or out-of-range JSON number")]
    InvalidNumber,
    #[error("malformed JSON: {0}")]
    Syntax(String),
}

/// Parses raw UTF-8 JSON bytes into a strict AST, rejecting oversize payloads, depth > 12,
/// duplicate keys at any nesting level, floats, out-of-range integers, and trailing bytes.
pub fn parse_strict_json(bytes: &[u8]) -> Result<CanonicalValue, StrictJsonError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(StrictJsonError::TooLarge);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| StrictJsonError::Syntax("invalid UTF-8".to_owned()))?;
    let mut de = serde_json::Deserializer::from_str(text);
    let err_slot = RefCell::new(None);
    let seed = StrictSeed {
        depth: 0,
        err: &err_slot,
    };
    let value = match seed.deserialize(&mut de) {
        Ok(v) => v,
        Err(_) => {
            return Err(err_slot
                .into_inner()
                .unwrap_or_else(|| StrictJsonError::Syntax("invalid JSON syntax".to_owned())));
        }
    };
    if de.end().is_err() {
        return Err(StrictJsonError::Syntax("invalid JSON syntax".to_owned()));
    }
    Ok(value)
}

/// Converts a validated `CanonicalValue` into `serde_json::Value` for typed deserialization.
#[must_use]
pub fn canonical_to_serde_value(val: &CanonicalValue) -> serde_json::Value {
    match val {
        CanonicalValue::Null => serde_json::Value::Null,
        CanonicalValue::Bool(b) => serde_json::Value::Bool(*b),
        CanonicalValue::Int(n) => serde_json::Value::Number(serde_json::Number::from(*n)),
        CanonicalValue::String(s) => serde_json::Value::String(s.clone()),
        CanonicalValue::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonical_to_serde_value).collect())
        }
        CanonicalValue::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), canonical_to_serde_value(v));
            }
            serde_json::Value::Object(out)
        }
    }
}

/// Serializes a `CanonicalValue` as RFC 8785 canonical JSON (UTF-16 key order, compact, safe ints).
#[must_use]
pub fn to_canonical_json(val: &CanonicalValue) -> String {
    let mut out = String::new();
    write_canonical(val, &mut out);
    out
}

fn write_canonical(val: &CanonicalValue, out: &mut String) {
    match val {
        CanonicalValue::Null => out.push_str("null"),
        CanonicalValue::Bool(true) => out.push_str("true"),
        CanonicalValue::Bool(false) => out.push_str("false"),
        CanonicalValue::Int(n) => {
            let _ = std::fmt::Write::write_fmt(out, format_args!("{n}"));
        }
        CanonicalValue::String(s) => write_canonical_string(s, out),
        CanonicalValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        CanonicalValue::Object(map) => {
            let mut entries: Vec<(&String, &CanonicalValue)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_string(k, out);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

fn write_canonical_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = std::fmt::Write::write_fmt(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct StrictSeed<'a> {
    depth: usize,
    err: &'a RefCell<Option<StrictJsonError>>,
}

impl<'de> DeserializeSeed<'de> for StrictSeed<'_> {
    type Value = CanonicalValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor {
            depth: self.depth,
            err: self.err,
        })
    }
}

struct StrictVisitor<'a> {
    depth: usize,
    err: &'a RefCell<Option<StrictJsonError>>,
}

impl StrictVisitor<'_> {
    fn fail<E: de::Error>(&self, err: StrictJsonError) -> E {
        let mut slot = self.err.borrow_mut();
        if slot.is_none() {
            *slot = Some(err);
        }
        E::custom("strict JSON validation failed")
    }
}

impl<'de> Visitor<'de> for StrictVisitor<'_> {
    type Value = CanonicalValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(CanonicalValue::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&v) {
            return Err(self.fail(StrictJsonError::InvalidNumber));
        }
        Ok(CanonicalValue::Int(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        let Ok(n) = i64::try_from(v) else {
            return Err(self.fail(StrictJsonError::InvalidNumber));
        };
        self.visit_i64(n)
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
        Err(self.fail(StrictJsonError::InvalidNumber))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(CanonicalValue::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(CanonicalValue::String(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.fail(StrictJsonError::DepthExceeded));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictSeed {
            depth: next_depth,
            err: self.err,
        })? {
            items.push(elem);
        }
        Ok(CanonicalValue::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.fail(StrictJsonError::DepthExceeded));
        }
        let mut out = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(self.fail(StrictJsonError::DuplicateKey(key)));
            }
            let val = map.next_value_seed(StrictSeed {
                depth: next_depth,
                err: self.err,
            })?;
            out.insert(key, val);
        }
        Ok(CanonicalValue::Object(out))
    }
}

/// Convenience helper for building canonical JSON objects cleanly.
#[must_use]
pub fn canonical_obj<const N: usize>(pairs: [(&str, CanonicalValue); N]) -> CanonicalValue {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_owned(), v);
    }
    CanonicalValue::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rejects_duplicate_keys_at_root_and_nested() {
        let err = parse_strict_json(br#"{"a":1,"a":2}"#).unwrap_err();
        assert_eq!(err, StrictJsonError::DuplicateKey("a".to_owned()));

        let err2 = parse_strict_json(br#"{"a":{"b":1,"c":[{"x":1,"x":2}]}}"#).unwrap_err();
        assert_eq!(err2, StrictJsonError::DuplicateKey("x".to_owned()));
    }

    #[test]
    fn inv_mem_4_duplicate_keys_with_sentinel_and_location_text_preserve_exact_key() {
        let err =
            parse_strict_json(br#"{"a__ENGRAM_DEPTH__":1,"a__ENGRAM_DEPTH__":2}"#).unwrap_err();
        assert_eq!(
            err,
            StrictJsonError::DuplicateKey("a__ENGRAM_DEPTH__".to_owned())
        );

        let err2 = parse_strict_json(br#"{"foo at line 1":1,"foo at line 1":2}"#).unwrap_err();
        assert_eq!(
            err2,
            StrictJsonError::DuplicateKey("foo at line 1".to_owned())
        );

        let err3 = parse_strict_json(br#"{"__ENGRAM_NUM__":1,"__ENGRAM_NUM__":2}"#).unwrap_err();
        assert_eq!(
            err3,
            StrictJsonError::DuplicateKey("__ENGRAM_NUM__".to_owned())
        );
    }

    #[test]
    fn enforces_depth_12_boundary() {
        let depth_12 = format!("{}{}", "[".repeat(12), "]".repeat(12));
        assert!(parse_strict_json(depth_12.as_bytes()).is_ok());

        let depth_13 = format!("{}{}", "[".repeat(13), "]".repeat(13));
        assert_eq!(
            parse_strict_json(depth_13.as_bytes()).unwrap_err(),
            StrictJsonError::DepthExceeded
        );
    }

    #[test]
    fn enforces_size_64k_boundary() {
        let ok_str = format!("\"{}\"", "a".repeat(MAX_INPUT_BYTES - 2));
        assert_eq!(ok_str.len(), MAX_INPUT_BYTES);
        assert!(parse_strict_json(ok_str.as_bytes()).is_ok());

        let too_big = format!("\"{}\"", "a".repeat(MAX_INPUT_BYTES - 1));
        assert_eq!(too_big.len(), MAX_INPUT_BYTES + 1);
        assert_eq!(
            parse_strict_json(too_big.as_bytes()).unwrap_err(),
            StrictJsonError::TooLarge
        );
    }

    #[test]
    fn rejects_floats_and_unsafe_ints() {
        assert_eq!(
            parse_strict_json(b"1.5").unwrap_err(),
            StrictJsonError::InvalidNumber
        );
        assert_eq!(
            parse_strict_json(b"9007199254740992").unwrap_err(),
            StrictJsonError::InvalidNumber
        );
        assert!(parse_strict_json(b"9007199254740991").is_ok());
    }

    #[test]
    fn canonical_json_sorts_keys_by_utf16_order() {
        // U+E000 (0xE000) sorts AFTER U+10000 (surrogate 0xD800, 0xDC00) in UTF-16,
        // even though U+10000 > U+E000 in UTF-8/Unicode scalar order.
        let mut map = BTreeMap::new();
        map.insert("\u{E000}".to_owned(), CanonicalValue::Int(1));
        map.insert("\u{10000}".to_owned(), CanonicalValue::Int(2));
        let rendered = to_canonical_json(&CanonicalValue::Object(map));
        assert_eq!(rendered, "{\"\u{10000}\":2,\"\u{E000}\":1}");
    }

    proptest! {
        #[test]
        fn canonical_roundtrips_arbitrary_strings(s in "\\PC{0,128}") {
            let val = CanonicalValue::String(s.clone());
            let encoded = to_canonical_json(&val);
            let parsed = parse_strict_json(encoded.as_bytes()).expect("canonical output must parse");
            prop_assert_eq!(parsed, val);
        }

        #[test]
        fn proptest_rt4_arbitrary_duplicate_key_never_spoofs_error(k in "[\\x20-\\x7E]{1,48}") {
            let escaped = serde_json::to_string(&k).expect("escape key");
            let raw = format!("{{{escaped}:1,{escaped}:2}}");
            let err = parse_strict_json(raw.as_bytes()).expect_err("duplicate key");
            prop_assert_eq!(err, StrictJsonError::DuplicateKey(k));
        }
    }
}
