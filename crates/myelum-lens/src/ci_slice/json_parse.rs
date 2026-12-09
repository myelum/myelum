//! Strict, depth- and node-bounded RFC-8259 JSON parser backed by `serde_json`.

use super::ansi::has_disallowed_control;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

const MAX_JSON_DEPTH: usize = 64;
const MAX_JSON_NODES: usize = 4_096;

#[derive(Debug)]
pub(crate) struct ParsedJson {
    pub value: Value,
    pub has_disallowed_control: bool,
}

struct ParseState {
    nodes: usize,
    has_disallowed_control: bool,
}

impl ParseState {
    fn bump_node<E: de::Error>(&mut self) -> Result<(), E> {
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(E::custom("json node limit exceeded"));
        }
        Ok(())
    }

    fn note_str(&mut self, s: &str) {
        if !self.has_disallowed_control && has_disallowed_control(s) {
            self.has_disallowed_control = true;
        }
    }
}

struct BoundedSeed<'a> {
    state: &'a mut ParseState,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedSeed<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.state.bump_node()?;
        deserializer.deserialize_any(BoundedVisitor {
            state: self.state,
            depth: self.depth,
        })
    }
}

struct BoundedVisitor<'a> {
    state: &'a mut ParseState,
    depth: usize,
}

impl<'de> Visitor<'de> for BoundedVisitor<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite json float"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        self.state.note_str(v);
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        self.state.note_str(&v);
        Ok(Value::String(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(de::Error::custom("json depth limit exceeded"));
        }
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(BoundedSeed {
            state: self.state,
            depth: self.depth + 1,
        })? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(de::Error::custom("json depth limit exceeded"));
        }
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom("duplicate json object key"));
            }
            self.state.note_str(&key);
            let val = map.next_value_seed(BoundedSeed {
                state: self.state,
                depth: self.depth + 1,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

pub(crate) fn parse_json(input: &str) -> Option<ParsedJson> {
    let mut de = serde_json::Deserializer::from_str(input);
    let mut state = ParseState {
        nodes: 0,
        has_disallowed_control: false,
    };
    let value = BoundedSeed {
        state: &mut state,
        depth: 0,
    }
    .deserialize(&mut de)
    .ok()?;
    de.end().ok()?;
    Some(ParsedJson {
        value,
        has_disallowed_control: state.has_disallowed_control,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_parser_handles_surrogates_rejects_deep_nesting_and_leading_zeros() {
        let parsed = parse_json(r#"{"emoji":"\uD83D\uDE80","n":42,"z":0,"f":0.5}"#).unwrap();
        assert!(!parsed.has_disallowed_control);
        let obj = parsed.value.as_object().unwrap();
        assert_eq!(obj.get("emoji").and_then(Value::as_str), Some("🚀"));
        assert_eq!(obj.get("n").and_then(Value::as_u64), Some(42));
        assert_eq!(obj.get("z").and_then(Value::as_u64), Some(0));

        for invalid in [
            r#"{"n":01}"#,
            r#"{"n":-01}"#,
            r#"{"n":00}"#,
            r#"{"n":1.}"#,
            r#"{"n":1e}"#,
            r#"{"x":"\u+061"}"#,
            r#"{"x":"\u-001"}"#,
            r#"{"x":"\u00g0"}"#,
            r#"{"x":"\u 061"}"#,
            r#"{"a":1,"a":2}"#,
            r#"{"outer":{"dup":"\u0000","dup":"ok"}}"#,
        ] {
            assert!(parse_json(invalid).is_none(), "must reject {invalid}");
        }
        assert!(
            parse_json(r#"{"k":"\u0000"}"#)
                .unwrap()
                .has_disallowed_control
        );
        assert!(
            parse_json(r#"{"k\u0085":"ok"}"#)
                .unwrap()
                .has_disallowed_control
        );
        assert!(
            !parse_json(r#"{"k":"ok\t\r\n"}"#)
                .unwrap()
                .has_disallowed_control
        );
        let deep = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        assert!(parse_json(&deep).is_none());
    }

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn prop_json_parse_enforces_depth_duplicates_and_controls(
            depth in 1usize..=80,
            key in "[a-z]{1,8}",
            ctrl in 0u8..0x20,
        ) {
            let nested = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
            let res = parse_json(&nested);
            if depth <= MAX_JSON_DEPTH {
                prop_assert!(res.is_some());
            } else {
                prop_assert!(res.is_none());
            }

            let dup = format!(r#"{{"{key}":1,"{key}":2}}"#);
            prop_assert!(parse_json(&dup).is_none());

            let escaped = format!(r#"{{"k":"\u{:04x}"}}"#, ctrl);
            let parsed = parse_json(&escaped).expect("valid escaped control");
            let allowed = matches!(ctrl, b'\t' | b'\r' | b'\n');
            prop_assert_eq!(parsed.has_disallowed_control, !allowed);
        }
    }
}
