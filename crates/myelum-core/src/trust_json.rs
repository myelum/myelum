//! Strict zero-dependency JSON codec for `~/.local/share/myelum/trusted-configs.json`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

const TRUST_STORE_VERSION: u64 = 1;

pub(crate) fn serialize_trust_store_json(entries: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{\n  \"version\": 1,\n  \"trusted\": {");
    if entries.is_empty() {
        out.push_str("}\n}\n");
        return out;
    }
    out.push('\n');
    let last = entries.len() - 1;
    for (idx, (path, hash)) in entries.iter().enumerate() {
        out.push_str("    ");
        push_json_string(&mut out, path);
        out.push_str(": ");
        push_json_string(&mut out, hash);
        out.push_str(if idx == last { "\n" } else { ",\n" });
    }
    out.push_str("  }\n}\n");
    out
}

pub(crate) fn parse_trust_store_json(input: &str) -> Result<BTreeMap<String, String>, String> {
    let mut cur = JsonCursor::new(input);
    cur.expect_byte(b'{')?;
    let mut seen_version = false;
    let mut seen_trusted = false;
    let mut trusted = BTreeMap::new();

    if cur.peek() != Some(b'}') {
        loop {
            let key = cur.parse_string()?;
            cur.expect_byte(b':')?;
            parse_root_field(
                &mut cur,
                &key,
                &mut seen_version,
                &mut seen_trusted,
                &mut trusted,
            )?;
            match cur.peek() {
                Some(b',') => cur.pos += 1,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}' in trust store object".to_owned()),
            }
        }
    }
    cur.expect_byte(b'}')?;
    cur.skip_ws();
    if cur.pos != cur.bytes.len() {
        return Err("trailing content after trust store JSON".to_owned());
    }
    if !seen_version || !seen_trusted {
        return Err("trust store JSON missing 'version' or 'trusted'".to_owned());
    }
    Ok(trusted)
}

fn parse_root_field(
    cur: &mut JsonCursor<'_>,
    key: &str,
    seen_version: &mut bool,
    seen_trusted: &mut bool,
    trusted: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    match key {
        "version" => {
            if *seen_version {
                return Err("duplicate 'version' field".to_owned());
            }
            let v = cur.parse_u64()?;
            if v != TRUST_STORE_VERSION {
                return Err(format!("unsupported trust store version {v}"));
            }
            *seen_version = true;
            Ok(())
        }
        "trusted" => {
            if *seen_trusted {
                return Err("duplicate 'trusted' field".to_owned());
            }
            *trusted = parse_trusted_map(cur)?;
            *seen_trusted = true;
            Ok(())
        }
        other => Err(format!("unknown trust store key {other:?}")),
    }
}

fn parse_trusted_map(cur: &mut JsonCursor<'_>) -> Result<BTreeMap<String, String>, String> {
    cur.expect_byte(b'{')?;
    let mut map = BTreeMap::new();
    if cur.peek() != Some(b'}') {
        loop {
            let path = cur.parse_string()?;
            cur.expect_byte(b':')?;
            let hash = cur.parse_string()?;
            if !is_valid_sha256_hex(&hash) {
                return Err("trust store hash must be 64 lowercase hex characters".to_owned());
            }
            if map.insert(path, hash).is_some() {
                return Err("duplicate path entry in trust store".to_owned());
            }
            match cur.peek() {
                Some(b',') => cur.pos += 1,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}' in trusted map".to_owned()),
            }
        }
    }
    cur.expect_byte(b'}')?;
    Ok(map)
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(format!("expected '{}'", expected as char)),
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("expected unsigned integer".to_owned());
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 integer".to_owned())?;
        s.parse::<u64>()
            .map_err(|_| "unsigned integer out of range".to_owned())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => self.parse_escape(&mut out)?,
                c if c < 0x20 => {
                    return Err("unescaped control character in JSON string".to_owned());
                }
                _ => {
                    self.pos -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unterminated JSON string".to_owned())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), String> {
        let esc = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "unterminated escape in JSON string".to_owned())?;
        self.pos += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => out.push(self.parse_unicode_escape()?),
            _ => return Err("invalid JSON escape sequence".to_owned()),
        }
        Ok(())
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let code = self.parse_hex4()?;
        if !(0xD800..=0xDBFF).contains(&code) {
            return char::from_u32(u32::from(code))
                .ok_or_else(|| "invalid Unicode escape".to_owned());
        }
        if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
            return Err("unpaired high surrogate in JSON string".to_owned());
        }
        self.pos += 2;
        let low = self.parse_hex4()?;
        if !(0xDC00..=0xDFFF).contains(&low) {
            return Err("invalid low surrogate in JSON string".to_owned());
        }
        let cp = 0x10000 + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
        char::from_u32(cp).ok_or_else(|| "invalid Unicode scalar".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "short \\u escape in JSON string".to_owned())?;
        self.pos += 4;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid hex escape".to_owned())?;
        u16::from_str_radix(s, 16).map_err(|_| "invalid hex escape".to_owned())
    }
}
