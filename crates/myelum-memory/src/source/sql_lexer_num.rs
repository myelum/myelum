//! Strict SQL numeric literal lexing and Unicode/SQLite identifier character classification.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};

/// Returns `true` for a valid SQL unquoted identifier start character (ASCII letter/`_`, Unicode
/// `XID_Start`, or SQLite/PostgreSQL non-ASCII symbol/emoji characters excluding whitespace,
/// controls, typographic punctuation, and joiners).
#[inline]
pub(super) fn is_sql_ident_start(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphabetic() || ch == '_'
    } else {
        unicode_ident::is_xid_start(ch)
            || (!is_rejected_non_ascii_ident(ch)
                && !matches!(ch, '\u{200C}' | '\u{200D}' | '\u{FE0E}' | '\u{FE0F}'))
    }
}

/// Returns `true` for a valid SQL unquoted identifier continuation character (ASCII
/// alphanumeric/`_`/`$`, Unicode `XID_Continue` including combining marks `Mn`/`Mc`, or non-ASCII
/// symbol/emoji/joiner characters excluding whitespace, controls, and typographic punctuation).
#[inline]
pub(super) fn is_sql_ident_cont(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$')
    } else {
        unicode_ident::is_xid_continue(ch) || !is_rejected_non_ascii_ident(ch)
    }
}

#[inline]
fn is_rejected_non_ascii_ident(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '\u{00AB}'
                | '\u{00BB}'
                | '\u{FEFF}'
                | '\u{2000}'..='\u{200B}'
                | '\u{2010}'..='\u{202F}'
                | '\u{2030}'..='\u{206F}'
                | '\u{3000}'..='\u{3003}'
                | '\u{3008}'..='\u{301F}'
                | '\u{FF01}'..='\u{FF0F}'
                | '\u{FF1A}'..='\u{FF20}'
                | '\u{FF3B}'..='\u{FF40}'
                | '\u{FF5B}'..='\u{FF65}'
        )
}

/// Scans a SQL unquoted identifier starting at `i` (after verifying `first_len` bytes of the
/// leading character via `is_sql_ident_start`), enforcing mid-loop deadline checks.
pub(super) fn scan_sql_ident(
    source: &str,
    i: usize,
    first_len: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let bytes = source.as_bytes();
    let (mut end, mut steps) = (i + first_len, 0usize);
    while end < bytes.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let nb = bytes[end];
        if nb.is_ascii() {
            if !(nb.is_ascii_alphanumeric() || matches!(nb, b'_' | b'$')) {
                break;
            }
            end += 1;
        } else if let Some(ch) = source[end..].chars().next()
            && is_sql_ident_cont(ch)
        {
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    Ok(end)
}

/// Returns `true` when `.` at `i` followed by an ASCII digit starts a leading-dot float literal
/// (e.g. `.5`, `(.5)`, `1 + .5`, `SELECT.5`, `WHERE.5`) rather than member access (`a.5`).
pub(super) fn is_leading_dot_number(source: &str, tokens: &[Tok], i: usize) -> bool {
    let bytes = source.as_bytes();
    if bytes.get(i + 1).is_none_or(|b| !b.is_ascii_digit()) {
        return false;
    }
    let Some(prev) = tokens.last().copied() else {
        return true;
    };
    if prev.end != i {
        return true;
    }
    if prev.kind == TokKind::Word {
        return is_expr_intro_kw(&source[prev.start..prev.end]);
    }
    !matches!(
        prev.kind,
        TokKind::QuotedIdent | TokKind::StringLit | TokKind::RParen | TokKind::Number
    ) && !(prev.kind == TokKind::Other && &source[prev.start..prev.end] == "]")
}

fn is_expr_intro_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const INTRO: &[&str] = &[
        "SELECT", "WHERE", "HAVING", "ON", "AND", "OR", "XOR", "NOT", "IS", "IN", "BETWEEN",
        "LIKE", "ILIKE", "CASE", "WHEN", "THEN", "ELSE", "RETURN", "LIMIT", "OFFSET", "BY",
        "DISTINCT", "ALL", "IF", "ELSIF", "ELSEIF", "WHILE", "UNTIL", "DIV", "MOD", "ESCAPE",
        "REGEXP", "RLIKE", "GLOB", "MATCH", "VALUES", "SET", "RETURNING",
    ];
    INTRO.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

/// Lexes a strict SQL numeric literal starting at `i` (either a digit or leading `.` when
/// `dot_start` is `true`). Stops before `..` range operators and fails closed on multiple dots
/// (`1.2.3`), dangling exponents (`1e+`), bad radix literals (`0x`, `0x1g`), or trailing junk.
pub(super) fn scan_sql_number(
    source: &str,
    i: usize,
    dot_start: bool,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let bytes = source.as_bytes();
    let end = if dot_start {
        let (p, ok) = scan_digits(bytes, i + 1, u8::is_ascii_digit, deadline)?;
        if !ok {
            return Err(FileSkipReason::ParseError);
        }
        scan_optional_exponent(bytes, p, deadline)?
    } else if bytes[i] == b'0'
        && let Some(pred) = radix_digit_pred(bytes.get(i + 1).copied())
    {
        let (p, ok) = scan_digits(bytes, i + 2, pred, deadline)?;
        if !ok {
            return Err(FileSkipReason::ParseError);
        }
        p
    } else {
        let (mut p, _) = scan_digits(bytes, i, u8::is_ascii_digit, deadline)?;
        if bytes.get(p) == Some(&b'.') && bytes.get(p + 1) != Some(&b'.') {
            p += 1;
            if bytes.get(p) == Some(&b'_') {
                return Err(FileSkipReason::ParseError);
            }
            (p, _) = scan_digits(bytes, p, u8::is_ascii_digit, deadline)?;
        }
        scan_optional_exponent(bytes, p, deadline)?
    };

    if bytes.get(end) == Some(&b'.') && bytes.get(end + 1) != Some(&b'.') {
        return Err(FileSkipReason::ParseError);
    }
    if let Some(ch) = source[end..].chars().next()
        && is_sql_ident_cont(ch)
    {
        return Err(FileSkipReason::ParseError);
    }
    Ok(end)
}

fn radix_digit_pred(prefix: Option<u8>) -> Option<fn(&u8) -> bool> {
    match prefix {
        Some(b'x' | b'X') => Some(u8::is_ascii_hexdigit),
        Some(b'b' | b'B') => Some(is_bin_digit),
        Some(b'o' | b'O') => Some(is_oct_digit),
        _ => None,
    }
}

fn is_bin_digit(b: &u8) -> bool {
    matches!(*b, b'0' | b'1')
}

fn is_oct_digit(b: &u8) -> bool {
    matches!(*b, b'0'..=b'7')
}

fn scan_optional_exponent(
    bytes: &[u8],
    end: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    if !bytes.get(end).is_some_and(|b| matches!(*b, b'e' | b'E')) {
        return Ok(end);
    }
    let mut p = end + 1;
    if bytes.get(p).is_some_and(|b| matches!(*b, b'+' | b'-')) {
        p += 1;
    }
    let (p, ok) = scan_digits(bytes, p, u8::is_ascii_digit, deadline)?;
    ok.then_some(p).ok_or(FileSkipReason::ParseError)
}

fn scan_digits(
    bytes: &[u8],
    start: usize,
    is_digit: fn(&u8) -> bool,
    deadline: Option<Instant>,
) -> Result<(usize, bool), FileSkipReason> {
    let (mut p, mut saw_digit, mut steps) = (start, false, 0usize);
    while p < bytes.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if is_digit(&bytes[p]) {
            saw_digit = true;
            p += 1;
        } else if saw_digit && bytes[p] == b'_' && bytes.get(p + 1).is_some_and(is_digit) {
            p += 1;
        } else {
            break;
        }
    }
    Ok((p, saw_digit))
}

/// Returns `true` when `BEGIN` at `tokens[i]` occupies an identifier position
/// (e.g. `CREATE VIRTUAL TABLE begin USING fts5(...)`, `CREATE TRIGGER tr ON begin BEGIN ...`)
/// rather than opening a procedural `BEGIN ... END` block.
pub(super) fn is_ident_begin(
    source: &str,
    tokens: &[Tok],
    i: usize,
    start: usize,
    begin_depth: usize,
) -> bool {
    if i <= start {
        return false;
    }
    let prev = tokens[i - 1];
    let is_dml_ident_prev = || {
        #[rustfmt::skip]
        const PREV_KWS: &[&str] = &["TABLE", "INDEX", "VIEW", "FROM", "INTO", "JOIN", "UPDATE", "ON"];
        prev.kind == TokKind::Dot
            || (prev.kind == TokKind::Word
                && PREV_KWS.iter().any(|kw| is_word_ci(source, prev, kw)))
    };
    if begin_depth > 0 {
        return is_dml_ident_prev();
    }
    if is_word_ci(source, tokens[start], "CREATE") {
        if !is_procedural_create_stmt(source, tokens, start, i) {
            return true;
        }
        let is_header_kind = prev.kind == TokKind::Word
            && ["TRIGGER", "FUNCTION", "PROCEDURE", "EVENT"]
                .iter()
                .any(|kw| is_word_ci(source, prev, kw))
            && i >= start + 2
            && tokens[i - 2].kind != TokKind::Dot
            && !is_word_ci(source, tokens[i - 2], "ON");
        let is_if_not_exists = is_word_ci(source, prev, "EXISTS")
            && i >= start + 3
            && is_word_ci(source, tokens[i - 2], "NOT")
            && is_word_ci(source, tokens[i - 3], "IF");
        return prev.kind == TokKind::Dot
            || is_word_ci(source, prev, "ON")
            || is_header_kind
            || is_if_not_exists;
    }
    #[rustfmt::skip]
    const PROC_STARTS: &[&str] = &["BEGIN", "DECLARE", "IF", "WHILE", "FOR", "REPEAT", "LOOP"];
    if tokens[start].kind == TokKind::Word
        && PROC_STARTS
            .iter()
            .any(|kw| is_word_ci(source, tokens[start], kw))
    {
        return is_dml_ident_prev();
    }
    true
}

fn is_procedural_create_stmt(source: &str, tokens: &[Tok], start: usize, limit: usize) -> bool {
    #[rustfmt::skip]
    const MODS: &[&str] = &[
        "OR", "REPLACE", "TEMP", "TEMPORARY", "UNLOGGED", "UNIQUE", "VIRTUAL", "MATERIALIZED",
        "CONSTRAINT", "GLOBAL", "LOCAL",
    ];
    let mut k = start + 1;
    while k < limit
        && tokens[k].kind == TokKind::Word
        && MODS.iter().any(|kw| is_word_ci(source, tokens[k], kw))
    {
        k += 1;
    }
    k < limit
        && tokens[k].kind == TokKind::Word
        && ["TRIGGER", "FUNCTION", "PROCEDURE", "EVENT"]
            .iter()
            .any(|kw| is_word_ci(source, tokens[k], kw))
}
