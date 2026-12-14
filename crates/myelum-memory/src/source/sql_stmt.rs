//! SQL statement framing, expression validation, shared token helpers, and non-CREATE dispatch.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::validate_set_stmt;
use crate::source::sql_assign_special::validate_special_paren;
use crate::source::sql_clauses::{validate_query_body, validate_values_tuples, validate_with_stmt};
use crate::source::sql_dml::validate_dml_stmt;
use crate::source::sql_expr_kw::{PendingKw, is_prefix_non_clause_call};
use crate::source::sql_expr_rules::{
    is_non_callable_before_empty_parens, is_reserved_decl_name, mark_case_head, validate_dot_step,
};
use crate::source::sql_expr_state::{
    ExprState, step_state_atom, step_state_other, step_state_word,
};
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_lexer_num::is_ident_begin;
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
    let mut last_begin_idx: Option<usize> = None;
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
                let opens_begin = w.eq_ignore_ascii_case("BEGIN")
                    && !is_transaction_begin(source, tokens, i, start)
                    && !is_ident_begin(source, tokens, i, start, begin_depth, last_begin_idx);
                let opens_case = begin_depth > 0
                    && w.eq_ignore_ascii_case("CASE")
                    && !(i > 0 && is_word_ci(source, tokens[i - 1], "END"));
                if opens_begin || opens_case {
                    begin_depth += 1;
                    last_begin_idx = opens_begin.then_some(i).or(last_begin_idx);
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
    if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("TABLE") {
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
/// subqueries and sub-expressions), rejecting wildcards (`*`/`t.*`).
pub(super) fn validate_expr_slice(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    validate_expr_slice_opts(source, slice, false, false, true, deadline)
}

/// Validates a strict single scalar SQL expression/condition slice, rejecting wildcards, adjacent
/// value operands, and top-level comma lists (`WHERE 1, 2`).
pub(super) fn validate_strict_expr_slice(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    validate_expr_slice_opts(source, slice, false, true, false, deadline)
}

/// Validates a strict comma-separated list of scalar SQL expressions (`VALUES (...)`, cursor args,
/// `FOR EXECUTE ... USING`), rejecting wildcards and adjacent value operands within each item.
pub(super) fn validate_strict_expr_list(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    validate_expr_slice_opts(source, slice, false, true, true, deadline)
}

/// Validates a non-empty SQL projection/call-argument slice where standalone `*` / `t.*` wildcards
/// are permitted as whole items (but never inside arithmetic like `* + 1`).
pub(super) fn validate_proj_expr_slice(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    validate_expr_slice_opts(source, slice, true, false, true, deadline)
}

fn validate_expr_slice_opts(
    source: &str,
    slice: &[Tok],
    allow_wildcard: bool,
    strict: bool,
    allow_list: bool,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if slice.is_empty() || matches!(slice[0].kind, TokKind::Comma | TokKind::Dot) {
        return Err(FileSkipReason::ParseError);
    }
    const BAD_START: &[&str] = &["AND", "OR", "WHEN", "THEN", "ELSE", "END"];
    if BAD_START.iter().any(|kw| is_word_ci(source, slice[0], kw)) {
        return Err(FileSkipReason::ParseError);
    }
    let (mut i, mut steps) = (0usize, 0usize);
    let mut st = ExprState::new();
    while i < slice.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match slice[i].kind {
            TokKind::LParen => {
                if st.need_interval_unit
                    || !st.pending_kw.allows_lparen()
                    || (!st.expect_operand && !st.prev_callable && !st.prev_interval)
                {
                    return Err(FileSkipReason::ParseError);
                }
                mark_case_head(&mut st.case_stack);
                let close = find_matching_rparen(slice, i, deadline)?;
                if st.pending_kw == PendingKw::ExpectLParen && close == i + 1 {
                    return Err(FileSkipReason::ParseError);
                }
                let prev = i.checked_sub(1).map(|p| slice[p]);
                validate_paren_subexpr(
                    source,
                    &slice[i + 1..close],
                    prev,
                    st.is_strict(strict),
                    st.pending_kw,
                    deadline,
                )?;
                st.finish_lparen();
                i = close + 1;
                continue;
            }
            TokKind::Comma => st.step_comma(slice.get(i + 1), allow_list)?,
            TokKind::Dot => {
                validate_dot_step(source, slice, i, st.expect_operand)?;
                st.step_dot()?;
            }
            TokKind::Other => {
                i = step_state_other(source, slice, i, allow_wildcard, &mut st)?;
                continue;
            }
            TokKind::Word => step_state_word(source, slice, i, strict, &mut st)?,
            _ => step_state_atom(source, slice, i, strict, &mut st)?,
        }
        i += 1;
    }
    st.is_complete()
        .then_some(())
        .ok_or(FileSkipReason::ParseError)
}

fn validate_paren_subexpr(
    source: &str,
    inner: &[Tok],
    prev: Option<Tok>,
    strict: bool,
    pending_kw: PendingKw,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let is_callable = prev.is_some_and(|p| {
        p.kind == TokKind::QuotedIdent
            || (p.kind == TokKind::Word
                && !is_non_callable_before_empty_parens(&source[p.start..p.end]))
    });
    if inner.is_empty() {
        let allow_empty = match pending_kw {
            PendingKw::ExpectLParen => false,
            PendingKw::Over | PendingKw::In => true,
            _ => is_callable,
        };
        return allow_empty.then_some(()).ok_or(FileSkipReason::ParseError);
    }
    if let Some(p) = prev
        && p.kind == TokKind::Word
        && !is_prefix_non_clause_call(pending_kw, &source[p.start..p.end])
        && validate_special_paren(source, &source[p.start..p.end], inner, 1, deadline)?
    {
        return Ok(());
    }
    if is_word_ci(source, inner[0], "SELECT")
        || is_word_ci(source, inner[0], "WITH")
        || is_word_ci(source, inner[0], "VALUES")
        || (is_word_ci(source, inner[0], "TABLE")
            && inner
                .get(1)
                .is_some_and(|t| matches!(t.kind, TokKind::Word | TokKind::QuotedIdent)))
    {
        return validate_query_body(source, inner, deadline);
    }
    let allow_list = !prev.is_some_and(|p| is_word_ci(source, p, "CHECK"));
    validate_expr_slice_opts(
        source,
        inner,
        is_callable,
        strict || !is_callable,
        allow_list,
        deadline,
    )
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
