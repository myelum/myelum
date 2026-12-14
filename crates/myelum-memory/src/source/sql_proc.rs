//! Fail-closed validation for SQL procedural `BEGIN ... END` blocks, triggers, and functions.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::validate_set_stmt;
use crate::source::sql_calls::{is_trigger_body_start_at, is_trigger_event, step_trigger_when};
use crate::source::sql_clauses::validate_query_body;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_lexer_num::{is_ident_begin, opens_procedural_block};
use crate::source::sql_proc_cf::{
    is_query_start, strip_control_flow_prefix, try_consume_cf_terminator, validate_for_execute,
};
use crate::source::sql_stmt::{
    find_matching_rparen, find_statement_end, is_non_closing_end, is_transaction_begin,
    read_object_name, validate_comma_items, validate_expr_slice, validate_non_create_statement,
    validate_strict_expr_slice,
};

const MAX_PROC_BLOCK_DEPTH: usize = 64;

/// Finds the matching `END` token index for a procedural `BEGIN` at `begin_idx`.
pub(super) fn find_matching_block_end(
    source: &str,
    tokens: &[Tok],
    begin_idx: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut depth, mut begin_depth, mut i, mut steps) = (0usize, 0usize, begin_idx, 0usize);
    let mut last_begin_idx: Option<usize> = None;
    while i < tokens.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tokens[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word
                if depth == 0
                    && opens_procedural_block(
                        source,
                        tokens,
                        i,
                        begin_idx,
                        begin_depth,
                        last_begin_idx,
                    ) =>
            {
                begin_depth += 1;
                if is_word_ci(source, tokens[i], "BEGIN") {
                    last_begin_idx = Some(i);
                }
            }
            TokKind::Word
                if depth == 0
                    && begin_depth > 0
                    && is_word_ci(source, tokens[i], "END")
                    && !is_non_closing_end(source, tokens, i) =>
            {
                begin_depth -= 1;
                if begin_depth == 0 {
                    return Ok(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(FileSkipReason::ParseError)
}

/// Validates statements inside a procedural `BEGIN ... END` block (triggers / functions / TRY).
pub(super) fn validate_procedural_block(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    validate_procedural_block_at(source, body, 0, deadline)
}

fn validate_procedural_block_at(
    source: &str,
    body: &[Tok],
    block_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if body.is_empty() || block_depth > MAX_PROC_BLOCK_DEPTH {
        return Err(FileSkipReason::ParseError);
    }
    let (mut idx, mut steps, mut cf_stack) = (0usize, 0usize, Vec::new());
    while idx < body.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if body[idx].kind == TokKind::Semi {
            idx += 1;
            continue;
        }
        let end = find_statement_end(source, body, idx, deadline)?;
        let raw_stmt = &body[idx..end];
        if !try_consume_cf_terminator(source, raw_stmt, &mut cf_stack, deadline)? {
            let stmt = strip_control_flow_prefix(source, raw_stmt, &mut cf_stack, deadline)?;
            validate_proc_stmt(source, stmt, block_depth, deadline)?;
        }
        idx = if end < body.len() && body[end].kind == TokKind::Semi {
            end + 1
        } else {
            end
        };
    }
    cf_stack
        .is_empty()
        .then_some(())
        .ok_or(FileSkipReason::ParseError)
}

fn validate_proc_stmt(
    source: &str,
    stmt: &[Tok],
    block_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let Some(first) = stmt.first() else {
        return Ok(());
    };
    if first.kind != TokKind::Word {
        return Ok(());
    }
    let w = &source[first.start..first.end];
    const SQL_STMTS: &[&str] = &[
        "SELECT", "WITH", "INSERT", "REPLACE", "UPDATE", "DELETE", "MERGE", "DROP", "ALTER", "SET",
    ];
    if w.eq_ignore_ascii_case("END") || w.eq_ignore_ascii_case("UNTIL") {
        return Err(FileSkipReason::ParseError);
    }
    if w.eq_ignore_ascii_case("BEGIN") {
        return validate_nested_begin(source, stmt, block_depth + 1, deadline);
    }
    if w.eq_ignore_ascii_case("RETURN") {
        return validate_proc_return(source, stmt, deadline);
    }
    if SQL_STMTS.iter().any(|kw| w.eq_ignore_ascii_case(kw)) {
        return validate_non_create_statement(source, stmt, deadline);
    }
    Ok(())
}

fn validate_proc_return(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let rest = &stmt[1..];
    if rest.is_empty() {
        return Ok(());
    }
    if is_word_ci(source, rest[0], "NEXT") {
        if rest.len() == 1 {
            return Ok(());
        }
        return match validate_strict_expr_slice(source, &rest[1..], deadline) {
            Ok(()) => Ok(()),
            Err(FileSkipReason::Raced) => Err(FileSkipReason::Raced),
            Err(_) => validate_strict_expr_slice(source, rest, deadline),
        };
    }
    if is_word_ci(source, rest[0], "QUERY") && rest.len() >= 2 {
        if is_word_ci(source, rest[1], "EXECUTE") {
            return validate_for_execute(source, &rest[2..], deadline);
        }
        if is_query_start(source, rest[1])
            || is_word_ci(source, rest[1], "TABLE")
            || (rest[1].kind == TokKind::LParen
                && rest.get(2).is_some_and(|t| is_query_start(source, *t)))
        {
            return validate_query_body(source, &rest[1..], deadline);
        }
    }
    validate_strict_expr_slice(source, rest, deadline)
}

fn validate_nested_begin(
    source: &str,
    stmt: &[Tok],
    next_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if is_transaction_begin(source, stmt, 0, 0) {
        return Ok(());
    }
    let is_tc = |k: usize| {
        stmt.get(k)
            .is_some_and(|t| is_word_ci(source, *t, "TRY") || is_word_ci(source, *t, "CATCH"))
    };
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
        let body_start = i + 1 + usize::from(is_tc(i + 1));
        validate_procedural_block_at(source, &stmt[body_start..end_idx], next_depth, deadline)?;
        i = end_idx + 1 + usize::from(is_tc(end_idx + 1));
    }
    Ok(())
}

/// Validates the tail of `CREATE TRIGGER <name> ...`, returning the `ON <table>` target token idx.
pub(super) fn validate_trigger_tail(
    source: &str,
    stmt: &[Tok],
    after: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut depth, mut case_depth, mut seen_event, mut when_idx) = (0usize, 0usize, false, None);
    let (mut target_end, mut body_idx) = (None, None);
    let (mut i, mut steps) = (after, 0usize);

    while i < stmt.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match stmt[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 => {
                let w = &source[stmt[i].start..stmt[i].end];
                if target_end.is_none() && w.eq_ignore_ascii_case("ON") {
                    let (_, end) = read_object_name(source, stmt, i + 1, deadline)?
                        .ok_or(FileSkipReason::ParseError)?;
                    target_end = Some(end);
                    i = end + 1;
                    continue;
                }
                if when_idx.is_some()
                    && step_trigger_when(source, stmt, i, seen_event, &mut case_depth)
                {
                    body_idx = Some(i);
                    break;
                }
                if when_idx.is_some() {
                    i += 1;
                    continue;
                }
                let cont_event = i > after
                    && (stmt[i - 1].kind == TokKind::Comma
                        || is_word_ci(source, stmt[i - 1], "OR"));
                if (!seen_event || cont_event) && is_trigger_event(w) {
                    seen_event = true;
                } else if target_end.is_some() && w.eq_ignore_ascii_case("WHEN") {
                    when_idx = Some(i);
                } else if target_end.is_some()
                    && is_trigger_body_start_at(source, stmt, i, seen_event, false)
                {
                    body_idx = Some(i);
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let t_end = target_end.ok_or(FileSkipReason::ParseError)?;
    let b_idx = body_idx.ok_or(FileSkipReason::ParseError)?;
    if !seen_event {
        return Err(FileSkipReason::ParseError);
    }
    if let Some(wi) = when_idx {
        validate_strict_expr_slice(source, &stmt[wi + 1..b_idx], deadline)?;
    }
    validate_trigger_body(source, stmt, b_idx, deadline)?;
    Ok(t_end)
}

fn validate_trigger_body(
    source: &str,
    stmt: &[Tok],
    b_idx: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let bw = &source[stmt[b_idx].start..stmt[b_idx].end];
    if bw.eq_ignore_ascii_case("EXECUTE") {
        let ok_kind = stmt.get(b_idx + 1).is_some_and(|t| {
            is_word_ci(source, *t, "FUNCTION") || is_word_ci(source, *t, "PROCEDURE")
        });
        let (_, fn_end) = read_object_name(source, stmt, b_idx + 2, deadline)?
            .ok_or(FileSkipReason::ParseError)?;
        if !ok_kind || stmt.get(fn_end + 1).map(|t| t.kind) != Some(TokKind::LParen) {
            return Err(FileSkipReason::ParseError);
        }
        let close = find_matching_rparen(stmt, fn_end + 1, deadline)?;
        return (close + 1 == stmt.len())
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    if bw.eq_ignore_ascii_case("BEGIN") {
        let end_idx = find_matching_block_end(source, stmt, b_idx, deadline)?;
        if end_idx + 1 != stmt.len() {
            return Err(FileSkipReason::ParseError);
        }
        return validate_procedural_block(source, &stmt[b_idx + 1..end_idx], deadline);
    }
    if b_idx + 1 >= stmt.len() {
        return Err(FileSkipReason::ParseError);
    }
    const SQL_BODY: &[&str] = &["SELECT", "WITH", "INSERT", "UPDATE", "DELETE"];
    if SQL_BODY.iter().any(|kw| bw.eq_ignore_ascii_case(kw)) {
        validate_non_create_statement(source, &stmt[b_idx..], deadline)
    } else if bw.eq_ignore_ascii_case("SET") {
        validate_set_stmt(source, &stmt[b_idx + 1..], deadline)
    } else if bw.eq_ignore_ascii_case("RETURN") {
        validate_proc_return(source, &stmt[b_idx..], deadline)
    } else {
        validate_expr_slice(source, &stmt[b_idx + 1..], deadline)
    }
}

/// Validates the tail of `CREATE FUNCTION <name>(...) ...` / `CREATE PROCEDURE <name>(...) ...`.
pub(super) fn validate_fn_tail(
    source: &str,
    stmt: &[Tok],
    after: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if stmt.get(after).map(|t| t.kind) != Some(TokKind::LParen) {
        return Err(FileSkipReason::ParseError);
    }
    let close = find_matching_rparen(stmt, after, deadline)?;
    if close > after + 1 {
        validate_comma_items(&stmt[after + 1..close], false, false, deadline)?;
    }
    let (mut depth, mut i, mut steps) = (0usize, close + 1, 0usize);
    while i < stmt.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match stmt[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 && is_word_ci(source, stmt[i], "AS") => {
                return validate_fn_as_body(source, stmt, i + 1, deadline);
            }
            TokKind::Word
                if depth == 0
                    && is_word_ci(source, stmt[i], "BEGIN")
                    && !is_ident_begin(source, stmt, i, 0, 0, None) =>
            {
                let end_idx = find_matching_block_end(source, stmt, i, deadline)?;
                return validate_procedural_block(source, &stmt[i + 1..end_idx], deadline);
            }
            TokKind::Word if depth == 0 && is_word_ci(source, stmt[i], "RETURN") => {
                return validate_strict_expr_slice(source, &stmt[i + 1..], deadline);
            }
            _ => {}
        }
        i += 1;
    }
    Err(FileSkipReason::ParseError)
}

fn validate_fn_as_body(
    source: &str,
    stmt: &[Tok],
    idx: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let tok = stmt.get(idx).ok_or(FileSkipReason::ParseError)?;
    if tok.kind == TokKind::StringLit {
        if let Some(tail) = stmt.get(idx + 1..)
            && !tail.is_empty()
        {
            validate_expr_slice(source, tail, deadline)?;
            let last = tail.last().ok_or(FileSkipReason::ParseError)?;
            if is_word_ci(source, *last, "LANGUAGE") {
                return Err(FileSkipReason::ParseError);
            }
        }
        Ok(())
    } else if is_word_ci(source, *tok, "BEGIN") {
        let end_idx = find_matching_block_end(source, stmt, idx, deadline)?;
        validate_procedural_block(source, &stmt[idx + 1..end_idx], deadline)
    } else if is_word_ci(source, *tok, "RETURN") {
        validate_strict_expr_slice(source, &stmt[idx + 1..], deadline)
    } else {
        Err(FileSkipReason::ParseError)
    }
}

/// Validates `DROP` and `ALTER` DDL statements fail-closed.
pub(super) fn validate_ddl_admin_stmt(
    source: &str,
    stmt: &[Tok],
    kind: &str,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let mut i = 1usize;
    if stmt.get(i).map(|t| t.kind) != Some(TokKind::Word) {
        return Err(FileSkipReason::ParseError);
    }
    i += 1;
    if stmt.get(i).is_some_and(|t| {
        is_word_ci(source, *t, "TABLE")
            || is_word_ci(source, *t, "VIEW")
            || is_word_ci(source, *t, "INDEX")
            || is_word_ci(source, *t, "CONCURRENTLY")
    }) {
        i += 1;
    }
    if stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "IF")) {
        if !stmt
            .get(i + 1)
            .is_some_and(|t| is_word_ci(source, *t, "EXISTS"))
        {
            return Err(FileSkipReason::ParseError);
        }
        i += 2;
    }
    let (_, name_end) =
        read_object_name(source, stmt, i, deadline)?.ok_or(FileSkipReason::ParseError)?;
    let rest = stmt.get(name_end + 1..).unwrap_or(&[]);
    if kind.eq_ignore_ascii_case("DROP") {
        return if rest.is_empty() {
            Ok(())
        } else {
            validate_expr_slice(source, rest, deadline)
        };
    }
    validate_expr_slice(source, rest, deadline)?;
    let last = rest.last().ok_or(FileSkipReason::ParseError)?;
    const DANGLING_ALTER: &[&str] = &["ADD", "DROP", "ALTER", "RENAME", "SET", "OWNER", "TO"];
    if last.kind == TokKind::Word
        && DANGLING_ALTER
            .iter()
            .any(|kw| is_word_ci(source, *last, kw))
    {
        return Err(FileSkipReason::ParseError);
    }
    Ok(())
}
