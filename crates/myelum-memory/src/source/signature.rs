//! Signature slice extraction and lexical sanitization for tree-sitter outlines: strips
//! bodies, comments, string literals, and non-Rust literal default expressions, collapses
//! whitespace, and enforces `limits::SIGNATURE`.

use std::borrow::Cow;

use tree_sitter::Node;

use crate::contract::limits;
use crate::source::paths::{FileSkipReason, SourceLanguage};

pub(super) fn extract_signature_slice<'a>(
    node: Node<'_>,
    src: &'a [u8],
    is_call: bool,
    callee_end: Option<usize>,
) -> Cow<'a, str> {
    let start = node.start_byte();
    let end = if is_call {
        match callee_end {
            Some(end_byte) => end_byte.min(start + 256),
            None => node.end_byte().min(start + 128),
        }
    } else if node.kind() == "variable_declarator" {
        // Strip arrow/function initializer bodies so expression-bodied arrows never leak values.
        if let Some(val) = node.child_by_field_name("value") {
            val.child_by_field_name("body")
                .map_or(val.start_byte(), |b| b.start_byte())
                .min(start + 512)
        } else {
            node.end_byte().min(start + 256)
        }
    } else if matches!(node.kind(), "const_item" | "static_item") {
        // Strip initializer expressions from Rust const/static items.
        node.child_by_field_name("value")
            .map_or(node.end_byte(), |v| v.start_byte())
            .min(start + 512)
    } else if let Some(body) = node.child_by_field_name("body") {
        body.start_byte().min(start + 1024)
    } else {
        node.end_byte().min(start + 512)
    };
    let slice = src.get(start..end).unwrap_or(&[]);
    match std::str::from_utf8(slice) {
        Ok(s) => Cow::Borrowed(trim_signature_tail(s)),
        Err(_) => {
            let lossy = String::from_utf8_lossy(slice);
            Cow::Owned(trim_signature_tail(&lossy).to_owned())
        }
    }
}

fn trim_signature_tail(raw: &str) -> &str {
    let trimmed = raw.trim_end();
    trimmed
        .strip_suffix("=>")
        .or_else(|| {
            (!trimmed.ends_with(">=")
                && !trimmed.ends_with("<=")
                && !trimmed.ends_with("==")
                && !trimmed.ends_with("!="))
            .then(|| trimmed.strip_suffix('='))
            .flatten()
        })
        .unwrap_or(trimmed)
        .trim_end()
}

/// Strips comments, string literals, and `= <default>` literal defaults; returns `ParseError`
/// when the sanitized signature exceeds `limits::SIGNATURE` instead of silently truncating.
pub(super) fn sanitize_signature(
    raw: &str,
    lang: SourceLanguage,
    strip_defaults: bool,
) -> Result<String, FileSkipReason> {
    if is_fast_clean_signature(raw, lang, strip_defaults) {
        return Ok(raw.to_owned());
    }
    sanitize_signature_slow(raw, lang, strip_defaults)
}

/// Returns `true` only when `sanitize_signature_slow` is guaranteed to return `Ok(raw.to_owned())`
/// verbatim: printable ASCII (`0x20..0x7f`), `<= limits::SIGNATURE`, no leading/trailing/double
/// space, no quotes, no `{`, no comment starter for `lang`, and no `=` when stripping defaults.
fn is_fast_clean_signature(raw: &str, lang: SourceLanguage, strip_defaults: bool) -> bool {
    if raw.len() > limits::SIGNATURE {
        return false;
    }
    if raw.is_empty() {
        return true;
    }
    let reject_eq = strip_defaults && lang != SourceLanguage::Rust;
    let reject_hash = lang == SourceLanguage::Python;
    let reject_dash = lang == SourceLanguage::Sql;
    let mut prev_space = true;
    for &b in raw.as_bytes() {
        if !(0x20..0x7f).contains(&b) {
            return false;
        }
        if b == b' ' {
            if prev_space {
                return false;
            }
            prev_space = true;
            continue;
        }
        prev_space = false;
        if matches!(b, b'/' | b'"' | b'\'' | b'`' | b'{')
            || (reject_eq && b == b'=')
            || (reject_hash && b == b'#')
            || (reject_dash && b == b'-')
        {
            return false;
        }
    }
    !prev_space
}

fn sanitize_signature_slow(
    raw: &str,
    lang: SourceLanguage,
    strip_defaults: bool,
) -> Result<String, FileSkipReason> {
    let mut out = String::with_capacity(raw.len().min(limits::SIGNATURE));
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let mut prev_space = true;
    let mut angle_depth = 0i32;

    while i < chars.len() {
        if let Some(next_i) = skip_comment_at(&chars, i, lang) {
            i = next_i;
            continue;
        }
        let ch = chars[i];
        // Preserve Rust lifetimes/labels (`'a`, `'static`, `'_`) verbatim while redacting char literals.
        if lang == SourceLanguage::Rust && ch == '\'' && is_rust_lifetime_at(&chars, i) {
            out.push('\'');
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                out.push(chars[i]);
                i += 1;
            }
            prev_space = false;
            continue;
        }
        if ch == '"' || ch == '\'' || ch == '`' {
            out.push(ch);
            out.push_str("...");
            out.push(ch);
            i = skip_quoted_literal(&chars, i + 1, ch);
            prev_space = false;
            continue;
        }
        // Strip literal default expressions (`= 42`, `= true`, `= "x"`) in non-Rust signatures
        // (Rust const/static values are already sliced by AST field and functions lack default args).
        if strip_defaults
            && lang != SourceLanguage::Rust
            && ch == '='
            && chars.get(i + 1).copied() != Some('>')
            && chars.get(i + 1).copied() != Some('=')
            && i > 0
            && !matches!(chars[i - 1], '!' | '<' | '>' | '=')
        {
            i = skip_default_expr(&chars, i + 1, angle_depth > 0);
            continue;
        }
        if ch == '{' {
            break;
        }
        update_angle_depth(&chars, i, &mut angle_depth);
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
        i += 1;
    }

    let trimmed = out.trim();
    if trimmed.len() <= limits::SIGNATURE {
        Ok(trimmed.to_owned())
    } else {
        Err(FileSkipReason::ParseError)
    }
}

fn skip_comment_at(chars: &[char], mut i: usize, lang: SourceLanguage) -> Option<usize> {
    let ch = chars[i];
    if ch == '/' && chars.get(i + 1).copied() == Some('/') {
        while i < chars.len() && chars[i] != '\n' {
            i += 1;
        }
        return Some(i);
    }
    if ch == '/' && chars.get(i + 1).copied() == Some('*') {
        i += 2;
        while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
            i += 1;
        }
        return Some((i + 2).min(chars.len()));
    }
    if lang == SourceLanguage::Python && ch == '#' {
        while i < chars.len() && chars[i] != '\n' {
            i += 1;
        }
        return Some(i);
    }
    if lang == SourceLanguage::Sql && ch == '-' && chars.get(i + 1).copied() == Some('-') {
        while i < chars.len() && chars[i] != '\n' {
            i += 1;
        }
        return Some(i);
    }
    None
}

fn update_angle_depth(chars: &[char], i: usize, angle_depth: &mut i32) {
    let ch = chars[i];
    if ch == '<' && !matches!(chars.get(i + 1).copied(), Some('=' | '<')) {
        *angle_depth += 1;
    } else if ch == '>'
        && *angle_depth > 0
        && !(i > 0 && matches!(chars[i - 1], '-' | '='))
        && !matches!(chars.get(i + 1).copied(), Some('=' | '>'))
    {
        *angle_depth -= 1;
    }
}

fn is_rust_lifetime_at(chars: &[char], idx: usize) -> bool {
    let Some(&next) = chars.get(idx + 1) else {
        return false;
    };
    if next == '\\' {
        return false;
    }
    if chars.get(idx + 2).copied() == Some('\'') {
        return false;
    }
    next.is_ascii_alphabetic() || next == '_'
}

fn skip_default_expr(chars: &[char], mut idx: usize, stop_on_gt: bool) -> usize {
    let mut depth = 0i32;
    let mut local_angle = 0i32;
    while idx < chars.len() {
        let c = chars[idx];
        if c == '"' || c == '\'' || c == '`' {
            idx = skip_quoted_literal(chars, idx + 1, c);
            continue;
        }
        if matches!(c, '(' | '[' | '{') {
            depth += 1;
        } else if matches!(c, ')' | ']' | '}') {
            if depth == 0 {
                break;
            }
            depth -= 1;
        } else if stop_on_gt && depth == 0 && c == '<' {
            local_angle += 1;
        } else if stop_on_gt && depth == 0 && c == '>' {
            if local_angle == 0 {
                break;
            }
            local_angle -= 1;
        } else if depth == 0 && local_angle == 0 && matches!(c, ',' | ';' | '\n') {
            break;
        }
        idx += 1;
    }
    idx
}

fn skip_quoted_literal(chars: &[char], mut idx: usize, quote: char) -> usize {
    while idx < chars.len() {
        if chars[idx] == '\\' && idx + 1 < chars.len() {
            idx += 2;
            continue;
        }
        let found = chars[idx] == quote;
        idx += 1;
        if found {
            break;
        }
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_clean_signature_matches_slow_path_across_all_edge_cases() {
        let cases = [
            "",
            "compute_hash",
            "pub fn verify_blob(path: &str) -> bool",
            "pub fn iter_fn<I: Iterator<Item = u8>>(x: I) -> Option<u8>",
            " leading",
            "trailing ",
            "double  space",
            "tab\there",
            "vtab\x0bhere",
            "line1\nline2",
            "foo // comment",
            "foo /* block */",
            "def f(x=42): # py comment",
            "CREATE TABLE t -- sql comment",
            "fn f<'a>(s: &'a str)",
            "fn f() { body }",
            "call(\"secret\")",
            "call(`tmpl`)",
            "fn non_ascii_ü()",
        ];
        let langs = [
            SourceLanguage::Rust,
            SourceLanguage::TypeScript,
            SourceLanguage::Python,
            SourceLanguage::Sql,
        ];
        for raw in cases {
            for lang in langs {
                assert_eq!(
                    sanitize_signature(raw, lang, false),
                    sanitize_signature_slow(raw, lang, false),
                    "mismatch (strip_defaults=false) for raw={raw:?} lang={lang:?}"
                );
                assert_eq!(
                    sanitize_signature(raw, lang, true),
                    sanitize_signature_slow(raw, lang, true),
                    "mismatch (strip_defaults=true) for raw={raw:?} lang={lang:?}"
                );
            }
        }
        assert!(is_fast_clean_signature(
            "pub fn verify_blob(path: &str) -> bool",
            SourceLanguage::Rust,
            true
        ));
        assert!(!is_fast_clean_signature(
            "vtab\x0bhere",
            SourceLanguage::Rust,
            true
        ));
    }
}
