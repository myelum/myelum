//! Pure-integer zero-dependency lexical and structural feature extraction for `offline_rank`.
//!
//! Zero floats, zero external dependencies, `#![forbid(unsafe_code)]`.

use std::collections::HashSet;

use serde_json::Value;

pub(crate) const MAX_SCAN_BYTES: usize = 65_536;

const PATH_PREFIXES: &[&str] = &[
    "crates/",
    "src/",
    "adapters/",
    "benchmarks/",
    "docs/",
    "scripts/",
    "tests/",
    "skills/",
    "app/",
    "packages/",
];

/// Sorted lowercase English/code stopwords matching the Track 2 B2 evaluation baseline.
pub(crate) const STOPWORDS: &[&str] = &[
    "about", "add", "after", "all", "also", "and", "any", "are", "been", "before", "being", "both",
    "but", "can", "check", "done", "each", "false", "first", "for", "from", "get", "had", "has",
    "have", "into", "just", "keep", "last", "made", "make", "more", "most", "must", "new", "next",
    "none", "not", "now", "null", "old", "only", "onto", "out", "over", "per", "run", "see", "set",
    "should", "some", "still", "such", "than", "that", "the", "then", "this", "true", "under",
    "use", "used", "using", "via", "was", "were", "what", "when", "where", "which", "while",
    "will", "with", "yet",
];

#[derive(Default)]
pub(crate) struct StructInfo {
    pub paths: HashSet<String>,
    pub basenames: HashSet<String>,
    pub dirs: HashSet<String>,
    pub syms: HashSet<String>,
}

pub(crate) fn is_stopword(word: &str) -> bool {
    STOPWORDS.binary_search(&word).is_ok()
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')
}

fn for_each_word_token(text: &str, mut f: impl FnMut(&str)) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !is_word_byte(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_word_byte(bytes[i]) {
            i += 1;
        }
        if i > start + 1 {
            f(&text[start..i]);
        }
    }
}

pub(crate) fn tokenize_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for_each_word_token(text, |raw| {
        let trimmed = raw.trim_matches(['.', '_', '/', '-']);
        if trimmed.len() >= 2 {
            let lower = trimmed.to_ascii_lowercase();
            if !is_stopword(&lower) {
                out.push(lower);
            }
        }
    });
    out
}

pub(crate) fn tokenize_subwords(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for_each_word_token(text, |raw| {
        for part in raw.split(['_', '.', '/', '-']) {
            if part.len() >= 2 {
                push_camel_subwords(part.as_bytes(), &mut out);
            }
        }
    });
    out
}

fn push_camel_subwords(part: &[u8], out: &mut Vec<String>) {
    let mut i = 0;
    while i < part.len() {
        let end = next_camel_run(part, i);
        if end - i >= 2 {
            let lower: String = part[i..end]
                .iter()
                .map(|b| char::from(b.to_ascii_lowercase()))
                .collect();
            if !is_stopword(&lower) {
                out.push(lower);
            }
        }
        i = end;
    }
}

fn next_camel_run(part: &[u8], i: usize) -> usize {
    if part[i].is_ascii_digit() {
        let mut j = i + 1;
        while j < part.len() && part[j].is_ascii_digit() {
            j += 1;
        }
        return j;
    }
    if part[i].is_ascii_lowercase() {
        let mut j = i + 1;
        while j < part.len() && part[j].is_ascii_lowercase() {
            j += 1;
        }
        return j;
    }
    let mut u = i + 1;
    while u < part.len() && part[u].is_ascii_uppercase() {
        u += 1;
    }
    if u == i + 1 && u < part.len() && part[u].is_ascii_lowercase() {
        let mut l = u + 1;
        while l < part.len() && part[l].is_ascii_lowercase() {
            l += 1;
        }
        l
    } else if u > i + 1 && u < part.len() && part[u].is_ascii_lowercase() {
        u - 1
    } else {
        u
    }
}

pub(crate) fn extract_struct_info(text: &str, item: Option<&Value>) -> StructInfo {
    let mut info = StructInfo::default();
    for_each_word_token(text, |raw| {
        if let Some(path) = extract_known_path(raw) {
            insert_path(&mut info, path);
        }
    });
    extract_symbols(text, &mut info.syms);
    if let Some(obj) = item {
        extract_item_struct_fields(obj, &mut info);
    }
    info
}

fn extract_item_struct_fields(obj: &Value, info: &mut StructInfo) {
    for key in ["path", "evidence_path", "evidencePath"] {
        if let Some(p) = obj.get(key).and_then(Value::as_str) {
            insert_path(info, p);
        }
    }
    if let Some(p) = obj.pointer("/evidence/path").and_then(Value::as_str) {
        insert_path(info, p);
    }
    for key in ["scope_paths", "scopePaths"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            for p in arr.iter().filter_map(Value::as_str) {
                insert_path(info, p);
            }
        }
    }
    for sym in [
        obj.get("evidence_symbol").and_then(Value::as_str),
        obj.get("evidenceSymbol").and_then(Value::as_str),
        obj.pointer("/evidence/symbol").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = sym.trim();
        if trimmed.len() >= 4 {
            info.syms.insert(trimmed.to_ascii_lowercase());
        }
    }
}

fn extract_known_path(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_end_matches(['.', '/']);
    if !trimmed.contains('/') {
        return None;
    }
    let positions = std::iter::once(0usize).chain(
        trimmed
            .bytes()
            .enumerate()
            .filter_map(|(idx, b)| (b == b'/' && idx + 1 < trimmed.len()).then_some(idx + 1)),
    );
    for pos in positions {
        let candidate = &trimmed[pos..];
        for prefix in PATH_PREFIXES {
            if candidate.starts_with(prefix) && candidate.len() > prefix.len() {
                return Some(candidate);
            }
        }
    }
    None
}

fn insert_path(info: &mut StructInfo, raw: &str) {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s = s.trim_end_matches(['.', '/']);
    if s.is_empty() {
        return;
    }
    let lower = s.to_ascii_lowercase();
    if let Some((_, base)) = lower.rsplit_once('/') {
        if !base.is_empty() {
            info.basenames.insert(base.to_owned());
        }
        let mut segs = lower.split('/');
        if let (Some(a), Some(b)) = (segs.next(), segs.next())
            && !a.is_empty()
            && !b.is_empty()
        {
            info.dirs.insert(format!("{a}/{b}"));
        }
    }
    info.paths.insert(lower);
}

fn extract_symbols(text: &str, syms: &mut HashSet<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let chunk = &bytes[start..i];
        if chunk.len() >= 5 && (is_snake_symbol(chunk) || is_camel_symbol(chunk)) {
            syms.insert(text[start..i].to_ascii_lowercase());
        }
    }
}

fn is_snake_symbol(b: &[u8]) -> bool {
    if !b[0].is_ascii_lowercase() {
        return false;
    }
    let mut seen_under = false;
    let mut after_under = false;
    for &c in &b[1..] {
        if c == b'_' {
            if seen_under {
                after_under = true;
            }
            seen_under = true;
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() {
            if seen_under {
                after_under = true;
            }
        } else {
            return false;
        }
    }
    seen_under && after_under
}

fn is_camel_symbol(b: &[u8]) -> bool {
    if !b[0].is_ascii_uppercase() || !b.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    let mut j = 1;
    while j < b.len() && (b[j].is_ascii_lowercase() || b[j].is_ascii_digit()) {
        j += 1;
    }
    j > 1 && j + 1 < b.len() && b[j].is_ascii_uppercase()
}

pub(crate) fn extract_tags(item: &Value, text: &str) -> HashSet<String> {
    let mut tags = HashSet::new();
    if let Some(arr) = item.get("tags").and_then(Value::as_array) {
        for raw in arr.iter().filter_map(Value::as_str) {
            let norm = raw.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                tags.insert(norm);
            }
        }
    }
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(']') else {
            break;
        };
        let inner = &after[..close];
        if let Some((label, raw_tags)) = inner.split_once(':')
            && label.trim().eq_ignore_ascii_case("tags")
        {
            for raw in raw_tags.split(',') {
                let norm = raw.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    tags.insert(norm);
                }
            }
        }
        rest = &after[close + 1..];
    }
    tags
}

pub(crate) fn contains_exact_id(task: &str, id: &str) -> bool {
    if id.len() < 3 || !id.contains('-') {
        return false;
    }
    let bytes = task.as_bytes();
    let needle_len = id.len();
    let mut start = 0;
    while let Some(rel) = task[start..].find(id) {
        let pos = start + rel;
        let end = pos + needle_len;
        let left_ok = pos == 0 || !is_id_byte(bytes[pos - 1]);
        let right_ok = end == bytes.len() || !is_id_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
        while start < bytes.len() && !task.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

#[inline]
fn is_id_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

pub(crate) fn parse_heat_milli(item: &Value) -> i64 {
    let Some(val) = item.get("heat") else {
        return 0;
    };
    if let Some(n) = val.as_i64() {
        return n.saturating_mul(1000);
    }
    if let Some(n) = val.as_u64() {
        return i64::try_from(n)
            .unwrap_or(i64::MAX / 1000)
            .saturating_mul(1000);
    }
    val.as_number()
        .map(|n| parse_decimal_milli(&n.to_string()))
        .unwrap_or(0)
}

fn parse_decimal_milli(raw: &str) -> i64 {
    let trimmed = raw.trim();
    let (neg, body) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let body = body.split(['e', 'E']).next().unwrap_or(body);
    let (whole_s, frac_s) = body.split_once('.').unwrap_or((body, ""));
    let whole = whole_s.parse::<i64>().unwrap_or(0);
    let mut frac: i64 = 0;
    let mut scale: i64 = 100;
    for b in frac_s.bytes().take(3) {
        if !b.is_ascii_digit() {
            break;
        }
        frac += i64::from(b - b'0') * scale;
        scale /= 10;
    }
    let mag = whole.saturating_mul(1000).saturating_add(frac);
    if neg { -mag } else { mag }
}

pub(crate) fn clip_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
