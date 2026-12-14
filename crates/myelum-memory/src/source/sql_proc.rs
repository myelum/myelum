//! Fail-closed validation for SQL procedural `BEGIN ... END` blocks, triggers, and functions.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::validate_set_stmt;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::{
    find_matching_rparen, find_statement_end, is_non_closing_end, is_transaction_begin,
    read_object_name, validate_comma_items, validate_expr_slice, validate_non_create_statement,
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
    while i < tokens.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tokens[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word
                if depth == 0 && opens_procedural_block(source, tokens, i, begin_depth) =>
            {
                begin_depth += 1;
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

fn opens_procedural_block(source: &str, tokens: &[Tok], i: usize, begin_depth: usize) -> bool {
    is_word_ci(source, tokens[i], "BEGIN")
        || (begin_depth > 0
            && is_word_ci(source, tokens[i], "CASE")
            && !(i > 0 && is_word_ci(source, tokens[i - 1], "END")))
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
    let (mut idx, mut steps) = (0usize, 0usize);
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
        let stmt = strip_control_flow_prefix(source, &body[idx..end], deadline)?;
        if let Some(first) = stmt.first()
            && first.kind == TokKind::Word
        {
            let w = &source[first.start..first.end];
            const SQL_STMTS: &[&str] = &[
                "SELECT", "WITH", "INSERT", "REPLACE", "UPDATE", "DELETE", "MERGE", "DROP",
                "ALTER", "SET",
            ];
            if w.eq_ignore_ascii_case("BEGIN") {
                validate_nested_begin(source, stmt, block_depth + 1, deadline)?;
            } else if SQL_STMTS.iter().any(|kw| w.eq_ignore_ascii_case(kw)) {
                validate_non_create_statement(source, stmt, deadline)?;
            }
        }
        idx = if end < body.len() && body[end].kind == TokKind::Semi {
            end + 1
        } else {
            end
        };
    }
    Ok(())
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
        validate_procedural_block_at(source, &stmt[body_start..end_idx], next_depth, deadline)?;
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

fn strip_control_flow_prefix<'a>(
    source: &str,
    mut stmt: &'a [Tok],
    deadline: Option<Instant>,
) -> Result<&'a [Tok], FileSkipReason> {
    let mut outer_steps = 0usize;
    loop {
        outer_steps += 1;
        if outer_steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let Some(first) = stmt.first() else {
            return Ok(stmt);
        };
        if first.kind != TokKind::Word {
            return Ok(stmt);
        }
        let w = &source[first.start..first.end];
        if w.eq_ignore_ascii_case("ELSE")
            || w.eq_ignore_ascii_case("REPEAT")
            || w.eq_ignore_ascii_case("LOOP")
        {
            stmt = &stmt[1..];
            continue;
        }
        let delim = if w.eq_ignore_ascii_case("IF")
            || w.eq_ignore_ascii_case("ELSIF")
            || w.eq_ignore_ascii_case("ELSEIF")
        {
            "THEN"
        } else if w.eq_ignore_ascii_case("WHILE") {
            "DO"
        } else if w.eq_ignore_ascii_case("FOR") {
            "LOOP"
        } else {
            return Ok(stmt);
        };
        let (mut depth, mut cdepth, mut next_stmt) = (0usize, 0usize, None);
        for (i, tok) in stmt.iter().enumerate().skip(1) {
            if i.is_multiple_of(DEADLINE_CHECK_STRIDE) {
                check_deadline(deadline)?;
            }
            match tok.kind {
                TokKind::LParen => depth += 1,
                TokKind::RParen => depth = depth.saturating_sub(1),
                TokKind::Word if depth == 0 && is_word_ci(source, *tok, "CASE") => cdepth += 1,
                TokKind::Word if depth == 0 && cdepth > 0 && is_word_ci(source, *tok, "END") => {
                    cdepth -= 1;
                }
                TokKind::Word if depth == 0 && cdepth == 0 && is_word_ci(source, *tok, delim) => {
                    next_stmt = Some(&stmt[i + 1..]);
                    break;
                }
                _ => {}
            }
        }
        match next_stmt {
            Some(rest) => stmt = rest,
            None => return Ok(stmt),
        }
    }
}

/// Validates the tail of `CREATE TRIGGER <name> ...`, returning the `ON <table>` target token idx.
pub(super) fn validate_trigger_tail(
    source: &str,
    stmt: &[Tok],
    after: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut depth, mut seen_event, mut when_idx) = (0usize, false, None);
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
                let cont_event = i > after
                    && (stmt[i - 1].kind == TokKind::Comma
                        || is_word_ci(source, stmt[i - 1], "OR"));
                if (!seen_event || cont_event) && is_trigger_event(w) {
                    seen_event = true;
                } else if target_end.is_some() && w.eq_ignore_ascii_case("WHEN") {
                    when_idx = Some(i);
                } else if target_end.is_some() && is_trigger_body_start(w, seen_event) {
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
        validate_expr_slice(source, &stmt[wi + 1..b_idx], deadline)?;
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
            TokKind::Word if depth == 0 && is_word_ci(source, stmt[i], "BEGIN") => {
                let end_idx = find_matching_block_end(source, stmt, i, deadline)?;
                return validate_procedural_block(source, &stmt[i + 1..end_idx], deadline);
            }
            TokKind::Word if depth == 0 && is_word_ci(source, stmt[i], "RETURN") => {
                return validate_expr_slice(source, &stmt[i + 1..], deadline);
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
        validate_expr_slice(source, &stmt[idx + 1..], deadline)
    } else {
        Err(FileSkipReason::ParseError)
    }
}

fn is_trigger_event(w: &str) -> bool {
    const EVENTS: &[&str] = &["INSERT", "UPDATE", "DELETE", "TRUNCATE"];
    EVENTS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

fn is_trigger_body_start(w: &str, seen_event: bool) -> bool {
    #[rustfmt::skip]
    const ALWAYS: &[&str] = &[
        "BEGIN", "EXECUTE", "SET", "CALL", "DO", "RETURN", "DECLARE", "IF", "SELECT", "WITH", "AS",
    ];
    const POST_EVENT: &[&str] = &["INSERT", "UPDATE", "DELETE"];
    ALWAYS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
        || (seen_event && POST_EVENT.iter().any(|kw| w.eq_ignore_ascii_case(kw)))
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
