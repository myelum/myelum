//! Lean, zero-`unsafe` SQL lexer with paren-depth checking, comment/string/dollar-quote
//! validation, line tracking, and inner-loop deadline enforcement.

use std::time::Instant;

use crate::source::paths::FileSkipReason;

const MAX_PAREN_DEPTH: usize = 256;
pub(super) const DEADLINE_CHECK_STRIDE: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TokKind {
    Word,
    QuotedIdent,
    StringLit,
    Number,
    LParen,
    RParen,
    Semi,
    Dot,
    Comma,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Tok {
    pub(super) kind: TokKind,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) line: u32,
}

#[inline]
pub(super) fn check_deadline(deadline: Option<Instant>) -> Result<(), FileSkipReason> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        Err(FileSkipReason::Raced)
    } else {
        Ok(())
    }
}

pub(super) fn is_word_ci(source: &str, tok: Tok, kw: &str) -> bool {
    tok.kind == TokKind::Word && source[tok.start..tok.end].eq_ignore_ascii_case(kw)
}

pub(super) fn lex_sql(source: &str, deadline: Option<Instant>) -> Result<Vec<Tok>, FileSkipReason> {
    check_deadline(deadline)?;
    if !source.contains("\\'") {
        return lex_sql_with_mode(source, deadline, false);
    }
    let ansi = lex_sql_with_mode(source, deadline, false);
    if ansi == Err(FileSkipReason::Raced) {
        return Err(FileSkipReason::Raced);
    }
    match (ansi, lex_sql_with_mode(source, deadline, true)) {
        (Ok(ansi), Err(FileSkipReason::ParseError)) => Ok(ansi),
        (Err(FileSkipReason::ParseError), Ok(mysql)) => Ok(mysql),
        (Ok(ansi), Ok(mysql)) if ansi == mysql => Ok(ansi),
        (Ok(_), Ok(_)) => Err(FileSkipReason::ParseError),
        (Err(FileSkipReason::Raced), _) | (_, Err(FileSkipReason::Raced)) => {
            Err(FileSkipReason::Raced)
        }
        (Err(err), _) | (_, Err(err)) => Err(err),
    }
}

struct LexState<'a> {
    source: &'a str,
    line: u32,
    paren_depth: usize,
    backslash_escape: bool,
    deadline: Option<Instant>,
    tokens: Vec<Tok>,
}

fn lex_sql_with_mode(
    source: &str,
    deadline: Option<Instant>,
    backslash_escape: bool,
) -> Result<Vec<Tok>, FileSkipReason> {
    check_deadline(deadline)?;
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut steps = 0usize;
    let mut state = LexState {
        source,
        line: 1,
        paren_depth: 0,
        backslash_escape,
        deadline,
        tokens: Vec::with_capacity((bytes.len() / 8).min(4096)),
    };

    while i < bytes.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        i = lex_next_token(&mut state, i)?;
    }

    check_deadline(deadline)?;
    if state.paren_depth != 0 {
        return Err(FileSkipReason::ParseError);
    }
    Ok(state.tokens)
}

fn lex_next_token(state: &mut LexState<'_>, i: usize) -> Result<usize, FileSkipReason> {
    let bytes = state.source.as_bytes();
    let b = bytes[i];
    if b.is_ascii_whitespace() {
        if b == b'\n' {
            state.line = state.line.saturating_add(1);
        }
        return Ok(i + 1);
    }
    if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
        return skip_line_comment(bytes, i + 2, state.deadline);
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return skip_block_comment(bytes, i + 2, &mut state.line, state.deadline);
    }
    if b == b'\'' {
        let tok_line = state.line;
        let end = if state.backslash_escape {
            skip_escape_quoted(bytes, i + 1, &mut state.line, state.deadline)?
        } else {
            skip_quoted(bytes, i + 1, b'\'', &mut state.line, state.deadline)?
        };
        push_tok(&mut state.tokens, TokKind::StringLit, i, end, tok_line);
        return Ok(end);
    }
    if let Some((quote_idx, explicit_escape)) = probe_prefixed_string_literal(bytes, i) {
        let tok_line = state.line;
        let end = if explicit_escape || state.backslash_escape {
            skip_escape_quoted(bytes, quote_idx + 1, &mut state.line, state.deadline)?
        } else {
            skip_quoted(bytes, quote_idx + 1, b'\'', &mut state.line, state.deadline)?
        };
        push_tok(&mut state.tokens, TokKind::StringLit, i, end, tok_line);
        return Ok(end);
    }
    if b == b'$'
        && let Some((tag_end, true)) = probe_dollar_quote(bytes, i, state.deadline)?
    {
        let tok_line = state.line;
        let end = skip_dollar_quoted(
            bytes,
            tag_end,
            &bytes[i..tag_end],
            &mut state.line,
            state.deadline,
        )?;
        push_tok(&mut state.tokens, TokKind::StringLit, i, end, tok_line);
        return Ok(end);
    }
    if b == b'"' || b == b'`' {
        let tok_line = state.line;
        let end = skip_quoted(bytes, i + 1, b, &mut state.line, state.deadline)?;
        push_tok(&mut state.tokens, TokKind::QuotedIdent, i, end, tok_line);
        return Ok(end);
    }
    if b == b'\\' {
        return Err(FileSkipReason::ParseError);
    }
    lex_atom_token(state, i)
}

#[inline]
fn push_tok(tokens: &mut Vec<Tok>, kind: TokKind, start: usize, end: usize, line: u32) {
    tokens.push(Tok {
        kind,
        start,
        end,
        line,
    });
}

fn lex_atom_token(state: &mut LexState<'_>, i: usize) -> Result<usize, FileSkipReason> {
    let bytes = state.source.as_bytes();
    let len = bytes.len();
    let line = state.line;
    let b = bytes[i];
    if b == b'(' {
        state.paren_depth += 1;
        if state.paren_depth > MAX_PAREN_DEPTH {
            return Err(FileSkipReason::ParseError);
        }
        push_tok(&mut state.tokens, TokKind::LParen, i, i + 1, line);
        return Ok(i + 1);
    }
    if b == b')' {
        if state.paren_depth == 0 {
            return Err(FileSkipReason::ParseError);
        }
        state.paren_depth -= 1;
        push_tok(&mut state.tokens, TokKind::RParen, i, i + 1, line);
        return Ok(i + 1);
    }
    if matches!(b, b';' | b'.' | b',') {
        let kind = match b {
            b';' => TokKind::Semi,
            b'.' => TokKind::Dot,
            _ => TokKind::Comma,
        };
        push_tok(&mut state.tokens, kind, i, i + 1, line);
        return Ok(i + 1);
    }
    if b.is_ascii_alphabetic() || b == b'_' {
        let mut end = i + 1;
        let mut steps = 0usize;
        while end < len && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'$'))
        {
            steps += 1;
            if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
                check_deadline(state.deadline)?;
            }
            end += 1;
        }
        push_tok(&mut state.tokens, TokKind::Word, i, end, line);
        return Ok(end);
    }
    if b.is_ascii_digit() {
        let mut end = i + 1;
        let mut steps = 0usize;
        while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'.') {
            steps += 1;
            if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
                check_deadline(state.deadline)?;
            }
            end += 1;
        }
        push_tok(&mut state.tokens, TokKind::Number, i, end, line);
        return Ok(end);
    }
    if b < 0x20 {
        return Err(FileSkipReason::ParseError);
    }
    let ch_len = state.source[i..].chars().next().map_or(1, char::len_utf8);
    push_tok(&mut state.tokens, TokKind::Other, i, i + ch_len, line);
    Ok(i + ch_len)
}

pub(super) fn skip_line_comment(
    bytes: &[u8],
    mut i: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut steps = 0usize;
    while i < bytes.len() && bytes[i] != b'\n' {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        i += 1;
    }
    Ok(i)
}

pub(super) fn skip_block_comment(
    bytes: &[u8],
    mut i: usize,
    line: &mut u32,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut depth = 1usize;
    let mut steps = 0usize;
    while i < bytes.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if bytes[i] == b'\n' {
            *line = line.saturating_add(1);
            i += 1;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else {
            i += 1;
        }
    }
    Err(FileSkipReason::ParseError)
}

fn probe_prefixed_string_literal(bytes: &[u8], i: usize) -> Option<(usize, bool)> {
    let b = bytes[i].to_ascii_uppercase();
    if matches!(b, b'E' | b'X' | b'B' | b'N') && bytes.get(i + 1) == Some(&b'\'') {
        return Some((i + 1, b == b'E'));
    }
    if b == b'U' && bytes.get(i + 1) == Some(&b'&') && bytes.get(i + 2) == Some(&b'\'') {
        return Some((i + 2, false));
    }
    None
}

pub(super) fn skip_escape_quoted(
    bytes: &[u8],
    mut i: usize,
    line: &mut u32,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut steps = 0usize;
    while i < bytes.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let b = bytes[i];
        if b == b'\n' {
            *line = line.saturating_add(1);
        }
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return Err(FileSkipReason::ParseError);
            }
            if bytes[i + 1] == b'\n' {
                *line = line.saturating_add(1);
            }
            i += 2;
            continue;
        }
        if b == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(FileSkipReason::ParseError)
}

pub(super) fn skip_quoted(
    bytes: &[u8],
    mut i: usize,
    quote: u8,
    line: &mut u32,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut steps = 0usize;
    while i < bytes.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let b = bytes[i];
        if b == b'\n' {
            *line = line.saturating_add(1);
        }
        if b == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(FileSkipReason::ParseError)
}

fn probe_dollar_quote(
    bytes: &[u8],
    start: usize,
    deadline: Option<Instant>,
) -> Result<Option<(usize, bool)>, FileSkipReason> {
    let mut j = start + 1;
    if bytes.get(j) == Some(&b'$') {
        return Ok(Some((j + 1, true)));
    }
    if !bytes
        .get(j)
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        return Ok(None);
    }
    j += 1;
    let mut steps = 0usize;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        j += 1;
    }
    if bytes.get(j) == Some(&b'$') {
        Ok(Some((j + 1, true)))
    } else {
        Ok(None)
    }
}

pub(super) fn skip_dollar_quoted(
    bytes: &[u8],
    mut i: usize,
    tag: &[u8],
    line: &mut u32,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut steps = 0usize;
    while i + tag.len() <= bytes.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if &bytes[i..i + tag.len()] == tag {
            return Ok(i + tag.len());
        }
        if bytes[i] == b'\n' {
            *line = line.saturating_add(1);
        }
        i += 1;
    }
    Err(FileSkipReason::ParseError)
}

#[rustfmt::skip]
const SQL_NON_CALLS: &[&str] = &[
    "ALL", "AND", "ANY", "ARRAY", "AS", "BETWEEN", "BIGINT", "BINARY", "BIT", "BOOL", "BOOLEAN",
    "CASE", "CAST", "CHAR", "CHARACTER", "CHECK", "CONFLICT", "CONSTRAINT", "CREATE", "DECIMAL",
    "DEFAULT", "DELETE", "DISTINCT", "DOUBLE", "DROP", "ELSE", "ENUM", "EXCEPT", "EXISTS",
    "FILTER", "FLOAT", "FOREIGN", "FROM", "GENERATED", "GROUP", "HAVING", "IF", "ILIKE", "IN",
    "INDEX", "INNER", "INSERT", "INT", "INTEGER", "INTERSECT", "INTERVAL", "INTO", "IS", "JOIN",
    "KEY", "LATERAL", "LEFT", "LIKE", "LIMIT", "NOT", "NULL", "NUMERIC", "OFFSET", "ON", "ONLY",
    "OR", "ORDER", "OUTER", "OVER", "PARTITION", "PRIMARY", "REFERENCES", "RETURNING", "RIGHT",
    "ROW", "SELECT", "SET", "SMALLINT", "SOME", "TABLE", "THEN", "TIME", "TIMESTAMP",
    "TIMESTAMPTZ", "TINYINT", "TRIGGER", "TYPE", "UNION", "UNIQUE", "UPDATE", "USING", "VALUES",
    "VARBINARY", "VARBIT", "VARCHAR", "NVARCHAR", "VIEW", "WHEN", "WHERE", "WINDOW", "WITH",
    "WITHOUT",
];

pub(super) fn is_sql_non_call_keyword(word: &str) -> bool {
    SQL_NON_CALLS.iter().any(|k| word.eq_ignore_ascii_case(k))
}
