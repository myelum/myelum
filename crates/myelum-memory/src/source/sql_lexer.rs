//! Lean, zero-`unsafe` SQL lexer with paren-depth checking, comment/string/dollar-quote
//! validation, line tracking, and deadline enforcement.

use std::time::Instant;

use crate::source::paths::FileSkipReason;

const MAX_PAREN_DEPTH: usize = 256;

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

pub(super) fn lex_sql(source: &str, deadline: Option<Instant>) -> Result<Vec<Tok>, FileSkipReason> {
    if !source.contains("\\'") {
        return lex_sql_with_mode(source, deadline, false);
    }
    match (
        lex_sql_with_mode(source, deadline, false),
        lex_sql_with_mode(source, deadline, true),
    ) {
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

fn lex_sql_with_mode(
    source: &str,
    deadline: Option<Instant>,
    backslash_escape: bool,
) -> Result<Vec<Tok>, FileSkipReason> {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut paren_depth = 0usize;
    let mut tokens = Vec::with_capacity((bytes.len() / 8).min(4096));
    let mut steps = 0usize;

    while i < bytes.len() {
        steps += 1;
        if steps.is_multiple_of(256) && deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(FileSkipReason::Raced);
        }
        i = lex_next_token(
            source,
            i,
            &mut line,
            &mut paren_depth,
            backslash_escape,
            &mut tokens,
        )?;
    }

    if paren_depth != 0 {
        return Err(FileSkipReason::ParseError);
    }
    Ok(tokens)
}

fn lex_next_token(
    source: &str,
    mut i: usize,
    line: &mut u32,
    paren_depth: &mut usize,
    backslash_escape: bool,
    tokens: &mut Vec<Tok>,
) -> Result<usize, FileSkipReason> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let b = bytes[i];
    if b.is_ascii_whitespace() {
        if b == b'\n' {
            *line = line.saturating_add(1);
        }
        return Ok(i + 1);
    }
    if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
        i += 2;
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
        return Ok(i);
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return skip_block_comment(bytes, i + 2, line);
    }
    if b == b'\'' {
        let tok_line = *line;
        let end = if backslash_escape {
            skip_escape_quoted(bytes, i + 1, line)?
        } else {
            skip_quoted(bytes, i + 1, b'\'', line)?
        };
        push_tok(tokens, TokKind::StringLit, i, end, tok_line);
        return Ok(end);
    }
    if let Some((quote_idx, explicit_escape)) = probe_prefixed_string_literal(bytes, i) {
        let tok_line = *line;
        let end = if explicit_escape || backslash_escape {
            skip_escape_quoted(bytes, quote_idx + 1, line)?
        } else {
            skip_quoted(bytes, quote_idx + 1, b'\'', line)?
        };
        push_tok(tokens, TokKind::StringLit, i, end, tok_line);
        return Ok(end);
    }
    if b == b'$'
        && let Some((tag_end, true)) = probe_dollar_quote(bytes, i)
    {
        let tok_line = *line;
        let end = skip_dollar_quoted(bytes, tag_end, &bytes[i..tag_end], line)?;
        push_tok(tokens, TokKind::StringLit, i, end, tok_line);
        return Ok(end);
    }
    if b == b'"' || b == b'`' {
        return lex_quoted_tok(bytes, i, b, TokKind::QuotedIdent, line, tokens);
    }
    if b == b'\\' {
        return Err(FileSkipReason::ParseError);
    }
    lex_atom_token(source, bytes, i, *line, paren_depth, tokens)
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

fn lex_quoted_tok(
    bytes: &[u8],
    start: usize,
    quote: u8,
    kind: TokKind,
    line: &mut u32,
    tokens: &mut Vec<Tok>,
) -> Result<usize, FileSkipReason> {
    let tok_line = *line;
    let end = skip_quoted(bytes, start + 1, quote, line)?;
    push_tok(tokens, kind, start, end, tok_line);
    Ok(end)
}

fn lex_atom_token(
    source: &str,
    bytes: &[u8],
    i: usize,
    line: u32,
    paren_depth: &mut usize,
    tokens: &mut Vec<Tok>,
) -> Result<usize, FileSkipReason> {
    let len = bytes.len();
    let b = bytes[i];
    if b == b'(' {
        *paren_depth += 1;
        if *paren_depth > MAX_PAREN_DEPTH {
            return Err(FileSkipReason::ParseError);
        }
        push_tok(tokens, TokKind::LParen, i, i + 1, line);
        return Ok(i + 1);
    }
    if b == b')' {
        if *paren_depth == 0 {
            return Err(FileSkipReason::ParseError);
        }
        *paren_depth -= 1;
        push_tok(tokens, TokKind::RParen, i, i + 1, line);
        return Ok(i + 1);
    }
    if matches!(b, b';' | b'.' | b',') {
        let kind = match b {
            b';' => TokKind::Semi,
            b'.' => TokKind::Dot,
            _ => TokKind::Comma,
        };
        push_tok(tokens, kind, i, i + 1, line);
        return Ok(i + 1);
    }
    if b.is_ascii_alphabetic() || b == b'_' {
        let mut end = i + 1;
        while end < len && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'$'))
        {
            end += 1;
        }
        push_tok(tokens, TokKind::Word, i, end, line);
        return Ok(end);
    }
    if b.is_ascii_digit() {
        let mut end = i + 1;
        while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'.') {
            end += 1;
        }
        push_tok(tokens, TokKind::Number, i, end, line);
        return Ok(end);
    }
    if b < 0x20 {
        return Err(FileSkipReason::ParseError);
    }
    let ch_len = source[i..].chars().next().map_or(1, char::len_utf8);
    push_tok(tokens, TokKind::Other, i, i + ch_len, line);
    Ok(i + ch_len)
}

fn skip_block_comment(bytes: &[u8], mut i: usize, line: &mut u32) -> Result<usize, FileSkipReason> {
    let mut depth = 1usize;
    while i < bytes.len() {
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

fn skip_escape_quoted(bytes: &[u8], mut i: usize, line: &mut u32) -> Result<usize, FileSkipReason> {
    while i < bytes.len() {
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

fn skip_quoted(
    bytes: &[u8],
    mut i: usize,
    quote: u8,
    line: &mut u32,
) -> Result<usize, FileSkipReason> {
    while i < bytes.len() {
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

fn probe_dollar_quote(bytes: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut j = start + 1;
    if bytes.get(j) == Some(&b'$') {
        return Some((j + 1, true));
    }
    if !bytes
        .get(j)
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        return None;
    }
    j += 1;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    if bytes.get(j) == Some(&b'$') {
        Some((j + 1, true))
    } else {
        None
    }
}

fn skip_dollar_quoted(
    bytes: &[u8],
    mut i: usize,
    tag: &[u8],
    line: &mut u32,
) -> Result<usize, FileSkipReason> {
    while i + tag.len() <= bytes.len() {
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

pub(super) fn is_word_ci(source: &str, tok: Tok, kw: &str) -> bool {
    tok.kind == TokKind::Word && source[tok.start..tok.end].eq_ignore_ascii_case(kw)
}

/// Finds the end token index of the SQL statement beginning at `start`, distinguishing standalone
/// transaction `BEGIN` statements from procedural `BEGIN .. END` blocks (and nested `CASE .. END`).
pub(super) fn find_statement_end(source: &str, tokens: &[Tok], start: usize) -> usize {
    let mut depth = 0usize;
    let mut begin_depth = 0usize;
    let mut i = start;
    while i < tokens.len() {
        match tokens[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 => {
                let w = &source[tokens[i].start..tokens[i].end];
                let opens_block = (w.eq_ignore_ascii_case("BEGIN")
                    && !is_transaction_begin(source, tokens, i, start))
                    || (begin_depth > 0
                        && w.eq_ignore_ascii_case("CASE")
                        && !(i > 0 && is_word_ci(source, tokens[i - 1], "END")));
                if opens_block {
                    begin_depth += 1;
                } else if begin_depth > 0
                    && w.eq_ignore_ascii_case("END")
                    && !is_non_closing_end(source, tokens, i)
                {
                    begin_depth -= 1;
                }
            }
            TokKind::Semi if depth == 0 && begin_depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    tokens.len()
}

fn is_transaction_begin(source: &str, tokens: &[Tok], i: usize, start: usize) -> bool {
    if i != start {
        return false;
    }
    let Some(next) = tokens.get(i + 1) else {
        return true;
    };
    if next.kind == TokKind::Semi {
        return true;
    }
    if next.kind != TokKind::Word {
        return false;
    }
    #[rustfmt::skip]
    const TX_FOLLOWERS: &[&str] = &[
        "TRAN", "TRANSACTION", "WORK", "DEFERRED", "IMMEDIATE", "EXCLUSIVE", "ISOLATION", "READ",
        "DEFERRABLE", "NOT",
    ];
    let next_word = &source[next.start..next.end];
    TX_FOLLOWERS
        .iter()
        .any(|kw| next_word.eq_ignore_ascii_case(kw))
}

fn is_non_closing_end(source: &str, tokens: &[Tok], i: usize) -> bool {
    const NON_CLOSING: &[&str] = &["IF", "LOOP", "WHILE", "REPEAT", "FOR"];
    tokens.get(i + 1).is_some_and(|next| {
        next.kind == TokKind::Word && NON_CLOSING.iter().any(|kw| is_word_ci(source, *next, kw))
    })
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
