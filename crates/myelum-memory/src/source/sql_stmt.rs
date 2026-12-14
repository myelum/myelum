//! SQL statement boundary framing, non-CREATE statement validation, and shared token helpers.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};

/// Finds the end token index of the SQL statement beginning at `start`, distinguishing standalone
/// transaction `BEGIN` statements from procedural `BEGIN .. END` blocks (and nested `CASE .. END`).
/// Fails closed on unclosed procedural `BEGIN` blocks or deadline expiry.
pub(super) fn find_statement_end(
    source: &str,
    tokens: &[Tok],
    start: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut depth = 0usize;
    let mut begin_depth = 0usize;
    let mut i = start;
    let mut steps = 0usize;
    while i < tokens.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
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
            TokKind::Semi if depth == 0 && begin_depth == 0 => return Ok(i),
            _ => {}
        }
        i += 1;
    }
    check_deadline(deadline)?;
    if begin_depth != 0 {
        return Err(FileSkipReason::ParseError);
    }
    Ok(tokens.len())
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

/// Validates non-`CREATE` statements so unknown/malformed SQL fails closed as `ParseError`.
pub(super) fn validate_non_create_statement(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let Some(first) = stmt.first() else {
        return Ok(());
    };
    if first.kind != TokKind::Word {
        return Err(FileSkipReason::ParseError);
    }
    let w = &source[first.start..first.end];
    if w.eq_ignore_ascii_case("SELECT") {
        return validate_select_body(source, &stmt[1..]);
    }
    if w.eq_ignore_ascii_case("WITH") {
        return validate_with_stmt(source, stmt, deadline);
    }
    if w.eq_ignore_ascii_case("INSERT") || w.eq_ignore_ascii_case("REPLACE") {
        return validate_has_any_top_kw(
            source,
            &stmt[1..],
            &["VALUES", "SELECT", "DEFAULT", "SET", "WITH"],
            deadline,
        );
    }
    if w.eq_ignore_ascii_case("UPDATE") {
        return validate_has_any_top_kw(source, &stmt[1..], &["SET"], deadline);
    }
    if w.eq_ignore_ascii_case("DELETE") {
        return validate_has_any_top_kw(source, &stmt[1..], &["FROM"], deadline);
    }
    if w.eq_ignore_ascii_case("MERGE") {
        return validate_has_any_top_kw(source, &stmt[1..], &["USING"], deadline);
    }
    if w.eq_ignore_ascii_case("ALTER") {
        return (stmt.len() >= 4)
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    if w.eq_ignore_ascii_case("DROP") {
        return (stmt.len() >= 3)
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    if w.eq_ignore_ascii_case("BEGIN") {
        return if is_transaction_begin(source, stmt, 0, 0) {
            Ok(())
        } else {
            validate_has_any_top_kw(source, &stmt[1..], &["END"], deadline)
        };
    }
    if w.eq_ignore_ascii_case("VALUES") {
        return (stmt.get(1).map(|t| t.kind) == Some(TokKind::LParen))
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    #[rustfmt::skip]
    const SOLO_OK: &[&str] = &["COMMIT", "ROLLBACK", "END", "VACUUM", "ANALYZE", "REINDEX", "CHECKPOINT"];
    if SOLO_OK.iter().any(|kw| w.eq_ignore_ascii_case(kw)) {
        return Ok(());
    }
    #[rustfmt::skip]
    const NEEDS_ARG: &[&str] = &[
        "TRUNCATE", "START", "SAVEPOINT", "RELEASE", "SET", "PRAGMA", "USE", "SHOW", "EXPLAIN",
        "GRANT", "REVOKE", "COMMENT", "CALL", "DO", "PREPARE", "EXECUTE", "DEALLOCATE", "COPY",
        "ATTACH", "DETACH", "LOCK", "UNLOCK", "RESET", "DISCARD", "DECLARE", "FETCH", "CLOSE",
        "MOVE", "CLUSTER", "REFRESH", "SECURITY", "IMPORT", "LOAD", "LISTEN", "UNLISTEN", "NOTIFY",
    ];
    if NEEDS_ARG.iter().any(|kw| w.eq_ignore_ascii_case(kw)) && stmt.len() >= 2 {
        return Ok(());
    }
    Err(FileSkipReason::ParseError)
}

pub(super) fn validate_query_body(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let Some(first) = body.first() else {
        return Err(FileSkipReason::ParseError);
    };
    if first.kind == TokKind::LParen {
        let close = find_matching_rparen(body, 0, deadline)?;
        return (close > 1).then_some(()).ok_or(FileSkipReason::ParseError);
    }
    if first.kind != TokKind::Word {
        return Err(FileSkipReason::ParseError);
    }
    let w = &source[first.start..first.end];
    if w.eq_ignore_ascii_case("SELECT") {
        validate_select_body(source, &body[1..])
    } else if w.eq_ignore_ascii_case("WITH") {
        validate_with_stmt(source, body, deadline)
    } else if w.eq_ignore_ascii_case("VALUES") {
        (body.get(1).map(|t| t.kind) == Some(TokKind::LParen))
            .then_some(())
            .ok_or(FileSkipReason::ParseError)
    } else if w.eq_ignore_ascii_case("TABLE") && body.len() >= 2 {
        Ok(())
    } else {
        Err(FileSkipReason::ParseError)
    }
}

fn validate_select_body(source: &str, rest: &[Tok]) -> Result<(), FileSkipReason> {
    let Some(first) = rest.first() else {
        return Err(FileSkipReason::ParseError);
    };
    const BAD_AFTER_SELECT: &[&str] = &[
        "FROM",
        "WHERE",
        "GROUP",
        "ORDER",
        "HAVING",
        "LIMIT",
        "OFFSET",
        "UNION",
        "INTERSECT",
        "EXCEPT",
    ];
    if first.kind == TokKind::Word
        && BAD_AFTER_SELECT
            .iter()
            .any(|kw| is_word_ci(source, *first, kw))
    {
        return Err(FileSkipReason::ParseError);
    }
    Ok(())
}

fn validate_with_stmt(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if stmt.len() < 5 {
        return Err(FileSkipReason::ParseError);
    }
    validate_has_any_top_kw(source, &stmt[1..], &["AS"], deadline)?;
    validate_has_any_top_kw(
        source,
        &stmt[1..],
        &["SELECT", "INSERT", "UPDATE", "DELETE", "VALUES", "MERGE"],
        deadline,
    )
}

fn validate_has_any_top_kw(
    source: &str,
    slice: &[Tok],
    keywords: &[&str],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let mut depth = 0usize;
    for (idx, tok) in slice.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word
                if depth == 0
                    && keywords.iter().any(|kw| is_word_ci(source, *tok, kw))
                    && (is_word_ci(source, *tok, "END") || idx + 1 < slice.len()) =>
            {
                return Ok(());
            }
            _ => {}
        }
    }
    Err(FileSkipReason::ParseError)
}

pub(super) fn find_matching_rparen(
    tokens: &[Tok],
    lparen_idx: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut depth = 0usize;
    for (offset, tok) in tokens[lparen_idx..].iter().enumerate() {
        if offset > 0 && offset.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(lparen_idx + offset);
                }
            }
            _ => {}
        }
    }
    Err(FileSkipReason::ParseError)
}

pub(super) fn validate_comma_items(
    inner: &[Tok],
    require_non_empty: bool,
    require_ident_start: bool,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if inner.is_empty() {
        return (!require_non_empty)
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    let mut depth = 0usize;
    let mut item_start = 0usize;
    for (idx, tok) in inner.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Comma if depth == 0 => {
                validate_single_item(&inner[item_start..idx], require_ident_start)?;
                item_start = idx + 1;
            }
            _ => {}
        }
    }
    validate_single_item(&inner[item_start..], require_ident_start)
}

fn validate_single_item(item: &[Tok], require_ident_start: bool) -> Result<(), FileSkipReason> {
    let Some(first) = item.first() else {
        return Err(FileSkipReason::ParseError);
    };
    if require_ident_start && !matches!(first.kind, TokKind::Word | TokKind::QuotedIdent) {
        return Err(FileSkipReason::ParseError);
    }
    Ok(())
}

pub(super) fn read_object_name(
    source: &str,
    stmt: &[Tok],
    start: usize,
) -> Option<(String, usize)> {
    let tok = *stmt.get(start)?;
    if tok.kind == TokKind::Word && is_reserved_decl_name(&source[tok.start..tok.end]) {
        return None;
    }
    if !matches!(tok.kind, TokKind::Word | TokKind::QuotedIdent) {
        return None;
    }
    let mut end_idx = start;
    while end_idx + 2 < stmt.len()
        && stmt[end_idx + 1].kind == TokKind::Dot
        && matches!(stmt[end_idx + 2].kind, TokKind::Word | TokKind::QuotedIdent)
    {
        end_idx += 2;
    }
    let raw = source[stmt[start].start..stmt[end_idx].end].trim();
    (!raw.is_empty()).then(|| (raw.to_owned(), end_idx))
}

fn is_reserved_decl_name(word: &str) -> bool {
    #[rustfmt::skip]
    const RESERVED: &[&str] = &[
        "AS", "BEGIN", "CREATE", "DELETE", "DROP", "ELSE", "END", "EXISTS", "FROM", "FUNCTION",
        "IF", "IN", "INDEX", "INSERT", "INTO", "NOT", "ON", "OR", "SELECT", "SET", "TABLE", "THEN",
        "TRIGGER", "TYPE", "UPDATE", "VALUES", "VIEW", "WHEN", "WHERE", "WITH",
    ];
    RESERVED.iter().any(|kw| word.eq_ignore_ascii_case(kw))
}

pub(super) fn skip_optional_if_not_exists(
    source: &str,
    stmt: &[Tok],
    i: usize,
) -> Result<usize, FileSkipReason> {
    if !stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "IF")) {
        return Ok(i);
    }
    if i + 2 < stmt.len()
        && is_word_ci(source, stmt[i + 1], "NOT")
        && is_word_ci(source, stmt[i + 2], "EXISTS")
    {
        Ok(i + 3)
    } else {
        Err(FileSkipReason::ParseError)
    }
}

pub(super) fn match_create_object_kind(word: &str) -> Option<&'static str> {
    const KINDS: &[(&str, &str)] = &[
        ("TABLE", "table"),
        ("VIEW", "view"),
        ("FUNCTION", "fn"),
        ("INDEX", "index"),
        ("TRIGGER", "trigger"),
        ("TYPE", "type"),
    ];
    KINDS
        .iter()
        .find_map(|&(kw, lbl)| word.eq_ignore_ascii_case(kw).then_some(lbl))
}

pub(super) fn is_other_create_object_kind(word: &str) -> bool {
    #[rustfmt::skip]
    const OTHERS: &[&str] = &[
        "SCHEMA", "DATABASE", "EXTENSION", "SEQUENCE", "DOMAIN", "ROLE", "USER", "POLICY", "RULE",
        "PROCEDURE", "COLLATION", "TABLESPACE", "PUBLICATION", "SUBSCRIPTION", "AGGREGATE",
        "OPERATOR", "CAST", "EVENT", "SERVER", "FOREIGN",
    ];
    OTHERS.iter().any(|k| word.eq_ignore_ascii_case(k))
}

pub(super) fn is_create_modifier(word: &str) -> bool {
    #[rustfmt::skip]
    const MODS: &[&str] = &[
        "TEMP", "TEMPORARY", "UNLOGGED", "UNIQUE", "VIRTUAL", "MATERIALIZED", "CONSTRAINT",
        "GLOBAL", "LOCAL",
    ];
    MODS.iter().any(|m| word.eq_ignore_ascii_case(m))
}
