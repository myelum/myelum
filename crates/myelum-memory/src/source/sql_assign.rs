//! Fail-closed SQL `SET` statement and DML assignment (`UPDATE` / `MERGE` / `ON CONFLICT`)
//! validation with bracket-aware comma splitting and target checking.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign_rhs::{find_matching_rbracket, is_other, validate_rhs_scalar_tokens};
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::{find_matching_rparen, validate_comma_items, validate_expr_slice};

/// Validates a standalone or procedural `SET ...` statement fail-closed.
pub(super) fn validate_set_stmt(
    source: &str,
    rest: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if rest.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let body = strip_optional_set_scope(source, rest);
    if body.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    if is_set_directive(source, body) {
        return validate_expr_slice(source, &body[1..], deadline);
    }
    if body.len() == 2
        && body[0].kind == TokKind::Word
        && (is_word_ci(source, body[1], "ON") || is_word_ci(source, body[1], "OFF"))
    {
        return Ok(());
    }
    if let Some(to_idx) = find_top_level_to_before_eq(source, body, deadline)? {
        validate_assign_target(source, &body[..to_idx], true, deadline)?;
        return validate_expr_slice(source, &body[to_idx + 1..], deadline);
    }
    validate_set_assignments_inner(source, body, true, deadline)
}

/// Validates comma-separated DML `SET` assignments (`UPDATE`, `MERGE`, `ON CONFLICT`, `ON DUPLICATE`).
pub(super) fn validate_set_assignments(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    validate_set_assignments_inner(source, slice, false, deadline)
}

fn strip_optional_set_scope<'a>(source: &str, rest: &'a [Tok]) -> &'a [Tok] {
    const SCOPES: &[&str] = &["LOCAL", "SESSION", "GLOBAL", "PERSIST", "PERSIST_ONLY"];
    if rest.len() >= 2
        && SCOPES.iter().any(|kw| is_word_ci(source, rest[0], kw))
        && !is_other(source, rest[1], "=")
        && !is_word_ci(source, rest[1], "TO")
    {
        &rest[1..]
    } else {
        rest
    }
}

fn is_set_directive(source: &str, body: &[Tok]) -> bool {
    #[rustfmt::skip]
    const DIRECTIVES: &[&str] = &[
        "TRANSACTION", "CONSTRAINTS", "TIME", "ROLE", "AUTHORIZATION", "CHARACTERISTICS", "NAMES",
        "CHARACTER", "CHARSET", "SCHEMA", "CATALOG", "XML", "IDENTITY_INSERT", "ROWCOUNT",
        "DATEFORMAT", "LANGUAGE", "TEXTSIZE", "DEADLOCK_PRIORITY", "LOCK_TIMEOUT",
    ];
    body.len() >= 2
        && DIRECTIVES.iter().any(|kw| is_word_ci(source, body[0], kw))
        && !is_other(source, body[1], "=")
}

fn find_top_level_to_before_eq(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<Option<usize>, FileSkipReason> {
    let (mut depth, mut bdepth) = (0usize, 0usize);
    for (idx, tok) in slice.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Other if is_other(source, *tok, "[") => bdepth += 1,
            TokKind::Other if is_other(source, *tok, "]") => {
                bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
            }
            TokKind::Other if depth == 0 && bdepth == 0 && is_other(source, *tok, "=") => {
                return Ok(None);
            }
            TokKind::Word if depth == 0 && bdepth == 0 && is_word_ci(source, *tok, "TO") => {
                return Ok(Some(idx));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn validate_set_assignments_inner(
    source: &str,
    slice: &[Tok],
    allow_at_var: bool,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if slice.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let (mut depth, mut bdepth, mut start) = (0usize, 0usize, 0usize);
    for (idx, tok) in slice.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Other if is_other(source, *tok, "[") => bdepth += 1,
            TokKind::Other if is_other(source, *tok, "]") => {
                bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
            }
            TokKind::Comma if depth == 0 && bdepth == 0 => {
                validate_single_assignment(source, &slice[start..idx], allow_at_var, deadline)?;
                start = idx + 1;
            }
            _ => {}
        }
    }
    if bdepth != 0 {
        return Err(FileSkipReason::ParseError);
    }
    validate_single_assignment(source, &slice[start..], allow_at_var, deadline)
}

fn validate_single_assignment(
    source: &str,
    item: &[Tok],
    allow_at_var: bool,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if item.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let (mut depth, mut bdepth, mut eq_idx) = (0usize, 0usize, None);
    for (idx, tok) in item.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Other if is_other(source, *tok, "[") => bdepth += 1,
            TokKind::Other if is_other(source, *tok, "]") => {
                bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
            }
            TokKind::Other if depth == 0 && bdepth == 0 && is_other(source, *tok, "=") => {
                eq_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let eq = eq_idx.ok_or(FileSkipReason::ParseError)?;
    let lhs_end = if allow_at_var && eq > 0 && is_other(source, item[eq - 1], ":") {
        eq - 1
    } else {
        eq
    };
    validate_assign_target(source, &item[..lhs_end], allow_at_var, deadline)?;
    let rhs = &item[eq + 1..];
    validate_expr_slice(source, rhs, deadline)?;
    validate_rhs_scalar_tokens(source, rhs, 0, deadline)
}

fn validate_assign_target(
    source: &str,
    mut lhs: &[Tok],
    allow_at_var: bool,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if allow_at_var {
        let mut ats = 0usize;
        while ats < 2 && lhs.first().is_some_and(|t| is_other(source, *t, "@")) {
            lhs = &lhs[1..];
            ats += 1;
        }
    }
    let first = lhs.first().ok_or(FileSkipReason::ParseError)?;
    if first.kind == TokKind::LParen {
        let close = find_matching_rparen(lhs, 0, deadline)?;
        if close + 1 != lhs.len() {
            return Err(FileSkipReason::ParseError);
        }
        return validate_comma_items(&lhs[1..close], true, true, deadline);
    }
    if !matches!(first.kind, TokKind::Word | TokKind::QuotedIdent) {
        return Err(FileSkipReason::ParseError);
    }
    const BAD_LHS: &[&str] = &[
        "SELECT", "FROM", "WHERE", "AND", "OR", "SET", "VALUES", "INTO", "JOIN", "ON",
    ];
    if first.kind == TokKind::Word && BAD_LHS.iter().any(|kw| is_word_ci(source, *first, kw)) {
        return Err(FileSkipReason::ParseError);
    }
    let (mut end_idx, mut steps) = (0usize, 0usize);
    while end_idx + 2 < lhs.len()
        && lhs[end_idx + 1].kind == TokKind::Dot
        && matches!(lhs[end_idx + 2].kind, TokKind::Word | TokKind::QuotedIdent)
    {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        end_idx += 2;
    }
    let mut pos = end_idx + 1;
    let mut sub_steps = 0usize;
    while pos < lhs.len() {
        sub_steps += 1;
        if sub_steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if !is_other(source, lhs[pos], "[") {
            return Err(FileSkipReason::ParseError);
        }
        let close = find_matching_rbracket(source, lhs, pos, deadline)?;
        if close <= pos + 1 {
            return Err(FileSkipReason::ParseError);
        }
        validate_expr_slice(source, &lhs[pos + 1..close], deadline)?;
        pos = close + 1;
    }
    Ok(())
}
