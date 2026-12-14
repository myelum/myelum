//! SQL statement framing, expression validation, shared token helpers, and non-CREATE dispatch.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::validate_set_stmt;
use crate::source::sql_clauses::{validate_query_body, validate_values_tuples, validate_with_stmt};
use crate::source::sql_dml::validate_dml_stmt;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_proc::{
    find_matching_block_end, validate_ddl_admin_stmt, validate_procedural_block,
};

/// Finds the end token index of the SQL statement beginning at `start`, distinguishing standalone
/// transaction `BEGIN` statements from procedural `BEGIN .. END` blocks (and nested `CASE .. END`).
/// Fails closed on unclosed procedural `BEGIN` blocks or deadline expiry.
pub(super) fn find_statement_end(
    source: &str,
    tokens: &[Tok],
    start: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut depth, mut begin_depth, mut i, mut steps) = (0usize, 0usize, start, 0usize);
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
    (begin_depth == 0)
        .then_some(tokens.len())
        .ok_or(FileSkipReason::ParseError)
}

pub(super) fn is_transaction_begin(source: &str, tokens: &[Tok], i: usize, start: usize) -> bool {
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

pub(super) fn is_non_closing_end(source: &str, tokens: &[Tok], i: usize) -> bool {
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
        return validate_query_body(source, stmt, deadline);
    }
    if w.eq_ignore_ascii_case("WITH") {
        return validate_with_stmt(source, stmt, deadline);
    }
    if w.eq_ignore_ascii_case("VALUES") {
        return validate_values_tuples(source, &stmt[1..], deadline);
    }
    if w.eq_ignore_ascii_case("INSERT")
        || w.eq_ignore_ascii_case("REPLACE")
        || w.eq_ignore_ascii_case("UPDATE")
        || w.eq_ignore_ascii_case("DELETE")
        || w.eq_ignore_ascii_case("MERGE")
    {
        return validate_dml_stmt(source, stmt, w, deadline);
    }
    if w.eq_ignore_ascii_case("ALTER") || w.eq_ignore_ascii_case("DROP") {
        return validate_ddl_admin_stmt(source, stmt, w, deadline);
    }
    if w.eq_ignore_ascii_case("BEGIN") {
        return validate_begin_stmt(source, stmt, deadline);
    }
    if w.eq_ignore_ascii_case("SET") {
        return validate_set_stmt(source, &stmt[1..], deadline);
    }
    #[rustfmt::skip]
    const SOLO_OK: &[&str] = &["COMMIT", "ROLLBACK", "END", "VACUUM", "ANALYZE", "REINDEX", "CHECKPOINT"];
    if SOLO_OK.iter().any(|kw| w.eq_ignore_ascii_case(kw)) {
        return Ok(());
    }
    #[rustfmt::skip]
    const NEEDS_ARG: &[&str] = &[
        "TRUNCATE", "START", "SAVEPOINT", "RELEASE", "PRAGMA", "USE", "SHOW", "EXPLAIN",
        "GRANT", "REVOKE", "COMMENT", "CALL", "DO", "PREPARE", "EXECUTE", "DEALLOCATE", "COPY",
        "ATTACH", "DETACH", "LOCK", "UNLOCK", "RESET", "DISCARD", "DECLARE", "FETCH", "CLOSE",
        "MOVE", "CLUSTER", "REFRESH", "SECURITY", "IMPORT", "LOAD", "LISTEN", "UNLISTEN", "NOTIFY",
    ];
    if NEEDS_ARG.iter().any(|kw| w.eq_ignore_ascii_case(kw)) && stmt.len() >= 2 {
        return validate_expr_slice(source, &stmt[1..], deadline);
    }
    Err(FileSkipReason::ParseError)
}

fn validate_begin_stmt(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if is_transaction_begin(source, stmt, 0, 0) {
        return Ok(());
    }
    let (mut i, mut steps) = (0usize, 0usize);
    while i < stmt.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if !is_word_ci(source, stmt[i], "BEGIN") {
            return Err(FileSkipReason::ParseError);
        }
        let end_idx = find_matching_block_end(source, stmt, i, deadline)?;
        let body_start = if stmt
            .get(i + 1)
            .is_some_and(|t| is_word_ci(source, *t, "TRY") || is_word_ci(source, *t, "CATCH"))
        {
            i + 2
        } else {
            i + 1
        };
        validate_procedural_block(source, &stmt[body_start..end_idx], deadline)?;
        i = end_idx + 1;
        if stmt
            .get(i)
            .is_some_and(|t| is_word_ci(source, *t, "TRY") || is_word_ci(source, *t, "CATCH"))
        {
            i += 1;
        }
    }
    Ok(())
}

/// Validates a non-empty SQL expression/clause slice (and recursively validates parenthesized
/// subqueries and sub-expressions).
pub(super) fn validate_expr_slice(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if slice.is_empty() || matches!(slice[0].kind, TokKind::Comma | TokKind::Dot) {
        return Err(FileSkipReason::ParseError);
    }
    const BAD_START: &[&str] = &["AND", "OR", "THEN", "ELSE", "END"];
    if BAD_START.iter().any(|kw| is_word_ci(source, slice[0], kw)) {
        return Err(FileSkipReason::ParseError);
    }
    let (mut i, mut case_depth, mut bdepth, mut steps) = (0usize, 0usize, 0usize, 0usize);
    while i < slice.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let tok = slice[i];
        match tok.kind {
            TokKind::LParen => {
                let close = find_matching_rparen(slice, i, deadline)?;
                validate_paren_subexpr(source, slice, i, close, deadline)?;
                i = close + 1;
                continue;
            }
            TokKind::Comma => {
                let next = slice.get(i + 1).ok_or(FileSkipReason::ParseError)?;
                if next.kind == TokKind::Comma {
                    return Err(FileSkipReason::ParseError);
                }
            }
            TokKind::Dot => {
                let next = slice.get(i + 1).ok_or(FileSkipReason::ParseError)?;
                let ok = matches!(next.kind, TokKind::Word | TokKind::QuotedIdent)
                    || (next.kind == TokKind::Other && &source[next.start..next.end] == "*");
                if !ok {
                    return Err(FileSkipReason::ParseError);
                }
            }
            TokKind::Other if &source[tok.start..tok.end] == "[" => bdepth += 1,
            TokKind::Other if &source[tok.start..tok.end] == "]" => {
                bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
            }
            TokKind::Other
                if is_dangling_op(&source[tok.start..tok.end])
                    && is_bad_after_op_or_kw(source, slice.get(i + 1)) =>
            {
                return Err(FileSkipReason::ParseError);
            }
            TokKind::Word if is_word_ci(source, tok, "CASE") => case_depth += 1,
            TokKind::Word if is_word_ci(source, tok, "END") => {
                case_depth = case_depth
                    .checked_sub(1)
                    .ok_or(FileSkipReason::ParseError)?;
            }
            TokKind::Word
                if is_dangling_expr_kw(&source[tok.start..tok.end])
                    && is_bad_after_op_or_kw(source, slice.get(i + 1)) =>
            {
                return Err(FileSkipReason::ParseError);
            }
            _ => {}
        }
        i += 1;
    }
    (case_depth == 0 && bdepth == 0)
        .then_some(())
        .ok_or(FileSkipReason::ParseError)
}

fn validate_paren_subexpr(
    source: &str,
    slice: &[Tok],
    lparen: usize,
    close: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let inner = &slice[lparen + 1..close];
    if inner.is_empty() {
        let prev = lparen.checked_sub(1).map(|p| slice[p]);
        let allow_empty = prev.is_some_and(|p| {
            p.kind == TokKind::QuotedIdent
                || (p.kind == TokKind::Word
                    && (is_word_ci(source, p, "OVER")
                        || !is_non_callable_before_empty_parens(&source[p.start..p.end])))
        });
        return allow_empty.then_some(()).ok_or(FileSkipReason::ParseError);
    }
    if is_word_ci(source, inner[0], "SELECT")
        || is_word_ci(source, inner[0], "WITH")
        || is_word_ci(source, inner[0], "VALUES")
    {
        validate_query_body(source, inner, deadline)
    } else {
        validate_expr_slice(source, inner, deadline)
    }
}

fn is_bad_after_op_or_kw(source: &str, next: Option<&Tok>) -> bool {
    const BAD_NEXT: &[&str] = &["AND", "OR", "THEN", "ELSE", "END"];
    next.is_none_or(|n| {
        n.kind == TokKind::Comma || BAD_NEXT.iter().any(|kw| is_word_ci(source, *n, kw))
    })
}

fn is_dangling_op(op: &str) -> bool {
    matches!(
        op,
        "+" | "-" | "/" | "%" | "=" | "<" | ">" | "!" | "|" | "&" | "^"
    )
}

fn is_dangling_expr_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const KWS: &[&str] = &[
        "AND", "OR", "NOT", "IS", "IN", "BETWEEN", "LIKE", "ILIKE", "AS", "WHEN", "THEN", "ELSE",
        "CASE", "OVER", "FILTER", "PARTITION", "COLLATE", "FROM",
    ];
    KWS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

fn is_non_callable_before_empty_parens(w: &str) -> bool {
    #[rustfmt::skip]
    const NON_CALL: &[&str] = &[
        "AND", "AS", "BETWEEN", "CHECK", "DEFAULT", "DISTINCT", "ELSE", "EXISTS", "FROM", "HAVING",
        "IN", "IS", "JOIN", "LIKE", "NOT", "ON", "OR", "SELECT", "THEN", "USING", "VALUES", "WHEN",
        "WHERE", "WITH",
    ];
    NON_CALL.iter().any(|kw| w.eq_ignore_ascii_case(kw))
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
    let (mut depth, mut item_start) = (0usize, 0usize);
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
    let first = item.first().ok_or(FileSkipReason::ParseError)?;
    if require_ident_start && !matches!(first.kind, TokKind::Word | TokKind::QuotedIdent) {
        return Err(FileSkipReason::ParseError);
    }
    Ok(())
}

pub(super) fn read_object_name(
    source: &str,
    stmt: &[Tok],
    start: usize,
    deadline: Option<Instant>,
) -> Result<Option<(String, usize)>, FileSkipReason> {
    let Some(tok) = stmt.get(start).copied() else {
        return Ok(None);
    };
    if tok.kind == TokKind::Word && is_reserved_decl_name(&source[tok.start..tok.end]) {
        return Ok(None);
    }
    if !matches!(tok.kind, TokKind::Word | TokKind::QuotedIdent) {
        return Ok(None);
    }
    let (mut end_idx, mut steps) = (start, 0usize);
    while end_idx + 2 < stmt.len()
        && stmt[end_idx + 1].kind == TokKind::Dot
        && matches!(stmt[end_idx + 2].kind, TokKind::Word | TokKind::QuotedIdent)
    {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        end_idx += 2;
    }
    let raw = source[stmt[start].start..stmt[end_idx].end].trim();
    Ok((!raw.is_empty()).then(|| (raw.to_owned(), end_idx)))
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
