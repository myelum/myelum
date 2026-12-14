//! Fail-closed SQL DML (`INSERT`/`UPDATE`/`DELETE`/`MERGE`) and `SET` assignment validation.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::validate_set_assignments;
use crate::source::sql_clauses::{
    validate_from_clause, validate_query_body, validate_values_tuples,
};
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::{
    find_matching_rparen, read_object_name, validate_comma_items, validate_expr_slice,
    validate_proj_expr_slice, validate_strict_expr_slice,
};

/// Validates `INSERT` / `REPLACE`, `UPDATE`, `DELETE`, and `MERGE` statements fail-closed.
pub(super) fn validate_dml_stmt(
    source: &str,
    stmt: &[Tok],
    kind: &str,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if kind.eq_ignore_ascii_case("INSERT") || kind.eq_ignore_ascii_case("REPLACE") {
        validate_insert_stmt(source, stmt, deadline)
    } else if kind.eq_ignore_ascii_case("UPDATE") {
        validate_update_stmt(source, stmt, deadline)
    } else if kind.eq_ignore_ascii_case("DELETE") {
        validate_delete_stmt(source, stmt, deadline)
    } else {
        validate_merge_stmt(source, stmt, deadline)
    }
}

fn validate_insert_stmt(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let mut i = 1usize;
    if stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "OR")) {
        if stmt.get(i + 1).map(|t| t.kind) != Some(TokKind::Word) {
            return Err(FileSkipReason::ParseError);
        }
        i += 2;
    }
    if stmt
        .get(i)
        .is_some_and(|t| is_word_ci(source, *t, "IGNORE"))
    {
        i += 1;
    }
    if stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "INTO")) {
        i += 1;
    }
    let (_, tbl_end) =
        read_object_name(source, stmt, i, deadline)?.ok_or(FileSkipReason::ParseError)?;
    i = tbl_end + 1;
    if stmt.get(i).map(|t| t.kind) == Some(TokKind::LParen) {
        let close = find_matching_rparen(stmt, i, deadline)?;
        validate_comma_items(&stmt[i + 1..close], true, true, deadline)?;
        i = close + 1;
    }
    let tok = stmt.get(i).ok_or(FileSkipReason::ParseError)?;
    if is_word_ci(source, *tok, "DEFAULT") {
        if !stmt
            .get(i + 1)
            .is_some_and(|t| is_word_ci(source, *t, "VALUES"))
        {
            return Err(FileSkipReason::ParseError);
        }
        return validate_dml_tail(source, &stmt[i + 2..], deadline);
    }
    if is_word_ci(source, *tok, "VALUES") {
        return validate_values_tuples(source, &stmt[i + 1..], deadline);
    }
    if is_word_ci(source, *tok, "SELECT") || is_word_ci(source, *tok, "WITH") {
        let end = find_clause_boundary(source, stmt, i + 1, &["ON", "RETURNING"], true, deadline)?;
        validate_query_body(source, &stmt[i..end], deadline)?;
        return validate_dml_tail(source, &stmt[end..], deadline);
    }
    if is_word_ci(source, *tok, "SET") {
        let end = find_clause_boundary(source, stmt, i + 1, &["ON", "RETURNING"], true, deadline)?;
        validate_set_assignments(source, &stmt[i + 1..end], deadline)?;
        return validate_dml_tail(source, &stmt[end..], deadline);
    }
    Err(FileSkipReason::ParseError)
}

fn validate_update_stmt(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let mut i = 1usize;
    if stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "OR")) {
        if stmt.get(i + 1).map(|t| t.kind) != Some(TokKind::Word) {
            return Err(FileSkipReason::ParseError);
        }
        i += 2;
    }
    if stmt
        .get(i)
        .is_some_and(|t| is_word_ci(source, *t, "ONLY") || is_word_ci(source, *t, "IGNORE"))
    {
        i += 1;
    }
    let (_, tbl_end) =
        read_object_name(source, stmt, i, deadline)?.ok_or(FileSkipReason::ParseError)?;
    let set_idx = find_dml_clause(source, stmt, tbl_end + 1, &["SET"], deadline)?;
    if set_idx >= stmt.len() {
        return Err(FileSkipReason::ParseError);
    }
    if tbl_end + 1 < set_idx {
        validate_expr_slice(source, &stmt[tbl_end + 1..set_idx], deadline)?;
    }
    let next = find_dml_clause(
        source,
        stmt,
        set_idx + 1,
        &["FROM", "WHERE", "ORDER", "LIMIT", "RETURNING"],
        deadline,
    )?;
    validate_set_assignments(source, &stmt[set_idx + 1..next], deadline)?;
    validate_dml_tail(source, &stmt[next..], deadline)
}

fn validate_delete_stmt(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let from_idx = find_dml_clause(source, stmt, 1, &["FROM"], deadline)?;
    if from_idx >= stmt.len() {
        return Err(FileSkipReason::ParseError);
    }
    if from_idx > 1 {
        validate_expr_slice(source, &stmt[1..from_idx], deadline)?;
    }
    let mut pos = from_idx + 1;
    if stmt
        .get(pos)
        .is_some_and(|t| is_word_ci(source, *t, "ONLY"))
    {
        pos += 1;
    }
    let (_, tbl_end) =
        read_object_name(source, stmt, pos, deadline)?.ok_or(FileSkipReason::ParseError)?;
    let next = find_dml_clause(
        source,
        stmt,
        tbl_end + 1,
        &["USING", "WHERE", "ORDER", "LIMIT", "RETURNING"],
        deadline,
    )?;
    if tbl_end + 1 < next {
        validate_expr_slice(source, &stmt[tbl_end + 1..next], deadline)?;
    }
    validate_dml_tail(source, &stmt[next..], deadline)
}

fn validate_merge_stmt(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let mut i = 1usize;
    if stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "INTO")) {
        i += 1;
    }
    let (_, tbl_end) =
        read_object_name(source, stmt, i, deadline)?.ok_or(FileSkipReason::ParseError)?;
    let using_idx = find_dml_clause(source, stmt, tbl_end + 1, &["USING"], deadline)?;
    if using_idx >= stmt.len() {
        return Err(FileSkipReason::ParseError);
    }
    let on_idx = find_dml_clause(source, stmt, using_idx + 1, &["ON"], deadline)?;
    if on_idx >= stmt.len() {
        return Err(FileSkipReason::ParseError);
    }
    let when_idx = find_dml_clause(source, stmt, on_idx + 1, &["WHEN"], deadline)?;
    if when_idx >= stmt.len() {
        return Err(FileSkipReason::ParseError);
    }
    validate_expr_slice(source, &stmt[using_idx + 1..on_idx], deadline)?;
    validate_strict_expr_slice(source, &stmt[on_idx + 1..when_idx], deadline)?;
    let (mut pos, mut steps) = (when_idx, 0usize);
    while pos < stmt.len() && is_word_ci(source, stmt[pos], "WHEN") {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let branch_end = find_dml_clause(source, stmt, pos + 1, &["WHEN", "RETURNING"], deadline)?;
        let then_idx = find_dml_clause(source, stmt, pos + 1, &["THEN"], deadline)?;
        if then_idx >= branch_end {
            return Err(FileSkipReason::ParseError);
        }
        validate_expr_slice(source, &stmt[pos + 1..then_idx], deadline)?;
        validate_merge_action(source, &stmt[then_idx + 1..branch_end], deadline)?;
        pos = branch_end;
    }
    if pos < stmt.len() {
        validate_dml_tail(source, &stmt[pos..], deadline)?;
    }
    Ok(())
}

fn validate_merge_action(
    source: &str,
    action: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let first = action.first().ok_or(FileSkipReason::ParseError)?;
    if is_word_ci(source, *first, "UPDATE") {
        if !action.get(1).is_some_and(|t| is_word_ci(source, *t, "SET")) {
            return Err(FileSkipReason::ParseError);
        }
        return validate_set_assignments(source, &action[2..], deadline);
    }
    if is_word_ci(source, *first, "DELETE") {
        return (action.len() == 1)
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    if is_word_ci(source, *first, "DO") {
        let ok = action.len() == 2 && is_word_ci(source, action[1], "NOTHING");
        return ok.then_some(()).ok_or(FileSkipReason::ParseError);
    }
    if is_word_ci(source, *first, "INSERT") {
        let mut i = 1usize;
        if action.get(i).map(|t| t.kind) == Some(TokKind::LParen) {
            let close = find_matching_rparen(action, i, deadline)?;
            validate_comma_items(&action[i + 1..close], true, true, deadline)?;
            i = close + 1;
        }
        let tok = action.get(i).ok_or(FileSkipReason::ParseError)?;
        if is_word_ci(source, *tok, "DEFAULT") {
            let ok = action.len() == i + 2 && is_word_ci(source, action[i + 1], "VALUES");
            return ok.then_some(()).ok_or(FileSkipReason::ParseError);
        }
        if is_word_ci(source, *tok, "VALUES") {
            return validate_values_tuples(source, &action[i + 1..], deadline);
        }
    }
    Err(FileSkipReason::ParseError)
}

/// Validates trailing DML clauses (`FROM`, `USING`, `WHERE`, `ORDER BY`, `LIMIT`, `OFFSET`,
/// `RETURNING`, `ON CONFLICT` / `ON DUPLICATE`).
pub(super) fn validate_dml_tail(
    source: &str,
    tail: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if tail.is_empty() {
        return Ok(());
    }
    #[rustfmt::skip]
    const DML_CL: &[&str] = &[
        "FROM", "USING", "WHERE", "ORDER", "LIMIT", "OFFSET", "RETURNING", "ON",
    ];
    let (mut i, mut steps) = (0usize, 0usize);
    while i < tail.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let tok = tail[i];
        if !DML_CL.iter().any(|kw| is_word_ci(source, tok, kw))
            || (is_word_ci(source, tok, "ON") && !is_upsert_on(source, tail, i))
        {
            return Err(FileSkipReason::ParseError);
        }
        let body_start = if is_word_ci(source, tok, "ORDER") {
            if !tail
                .get(i + 1)
                .is_some_and(|t| is_word_ci(source, *t, "BY"))
            {
                return Err(FileSkipReason::ParseError);
            }
            i + 2
        } else {
            i + 1
        };
        let scan_start = if is_word_ci(source, tok, "ON")
            && tail
                .get(body_start)
                .is_some_and(|t| is_word_ci(source, *t, "CONFLICT"))
        {
            let do_idx = find_dml_clause(source, tail, body_start + 1, &["DO"], deadline)?;
            if do_idx >= tail.len() {
                return Err(FileSkipReason::ParseError);
            }
            do_idx + 1
        } else {
            body_start
        };
        let next = find_clause_boundary(source, tail, scan_start, DML_CL, true, deadline)?;
        let body = &tail[body_start..next];
        if is_word_ci(source, tok, "FROM") {
            validate_from_clause(source, body, deadline)?;
        } else if is_word_ci(source, tok, "ON") {
            validate_upsert_body(source, body, deadline)?;
        } else if is_word_ci(source, tok, "RETURNING") {
            validate_proj_expr_slice(source, body, deadline)?;
        } else if is_word_ci(source, tok, "WHERE")
            || is_word_ci(source, tok, "LIMIT")
            || is_word_ci(source, tok, "OFFSET")
        {
            validate_strict_expr_slice(source, body, deadline)?;
        } else {
            validate_expr_slice(source, body, deadline)?;
        }
        i = next;
    }
    Ok(())
}

fn validate_upsert_body(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let first = body.first().ok_or(FileSkipReason::ParseError)?;
    if is_word_ci(source, *first, "CONFLICT") {
        let do_idx = find_dml_clause(source, body, 1, &["DO"], deadline)?;
        if do_idx + 1 >= body.len() {
            return Err(FileSkipReason::ParseError);
        }
        let target = &body[1..do_idx];
        if !target.is_empty() {
            validate_expr_slice(source, target, deadline)?;
            if target
                .last()
                .is_some_and(|t| is_word_ci(source, *t, "WHERE"))
            {
                return Err(FileSkipReason::ParseError);
            }
        }
        let action = body[do_idx + 1];
        if is_word_ci(source, action, "NOTHING") {
            return (do_idx + 2 == body.len())
                .then_some(())
                .ok_or(FileSkipReason::ParseError);
        }
        if is_word_ci(source, action, "UPDATE")
            && body
                .get(do_idx + 2)
                .is_some_and(|t| is_word_ci(source, *t, "SET"))
        {
            return validate_set_assignments(source, &body[do_idx + 3..], deadline);
        }
        return Err(FileSkipReason::ParseError);
    }
    if is_word_ci(source, *first, "DUPLICATE")
        && body.get(1).is_some_and(|t| is_word_ci(source, *t, "KEY"))
        && body
            .get(2)
            .is_some_and(|t| is_word_ci(source, *t, "UPDATE"))
    {
        return validate_set_assignments(source, &body[3..], deadline);
    }
    Err(FileSkipReason::ParseError)
}

/// Scans forward at paren depth 0 for the next clause keyword in `clauses`, ignoring expression
/// occurrences (`IS [NOT] DISTINCT FROM` and `WITHIN GROUP`).
pub(super) fn find_dml_clause(
    source: &str,
    tokens: &[Tok],
    start: usize,
    clauses: &[&str],
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    find_clause_boundary(source, tokens, start, clauses, false, deadline)
}

/// Scans forward at paren depth 0 for clause boundaries, optionally restricting `ON` to upsert
/// clauses (`ON CONFLICT` / `ON DUPLICATE`).
pub(super) fn find_clause_boundary(
    source: &str,
    tokens: &[Tok],
    start: usize,
    clauses: &[&str],
    upsert_only_on: bool,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut depth, mut bdepth, mut cdepth, mut i, mut steps) =
        (0usize, 0usize, 0usize, start, 0usize);
    while i < tokens.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tokens[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Other if &source[tokens[i].start..tokens[i].end] == "[" => bdepth += 1,
            TokKind::Other if &source[tokens[i].start..tokens[i].end] == "]" => {
                bdepth = bdepth.saturating_sub(1);
            }
            TokKind::Word if depth == 0 && bdepth == 0 => {
                if is_word_ci(source, tokens[i], "CASE") {
                    cdepth += 1;
                } else if cdepth > 0 && is_word_ci(source, tokens[i], "END") {
                    cdepth -= 1;
                } else if cdepth == 0
                    && clauses.iter().any(|kw| is_word_ci(source, tokens[i], kw))
                    && !is_non_boundary_expr_kw(source, tokens, start, i, upsert_only_on)
                {
                    return Ok(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(tokens.len())
}

fn is_non_boundary_expr_kw(
    source: &str,
    tokens: &[Tok],
    start: usize,
    i: usize,
    upsert_only_on: bool,
) -> bool {
    if is_word_ci(source, tokens[i], "FROM")
        && i >= start + 2
        && is_word_ci(source, tokens[i - 1], "DISTINCT")
        && (is_word_ci(source, tokens[i - 2], "IS")
            || (i >= start + 3
                && is_word_ci(source, tokens[i - 2], "NOT")
                && is_word_ci(source, tokens[i - 3], "IS")))
    {
        return true;
    }
    if is_word_ci(source, tokens[i], "GROUP")
        && i > start
        && is_word_ci(source, tokens[i - 1], "WITHIN")
    {
        return true;
    }
    upsert_only_on && is_word_ci(source, tokens[i], "ON") && !is_upsert_on(source, tokens, i)
}

fn is_upsert_on(source: &str, tokens: &[Tok], i: usize) -> bool {
    tokens.get(i + 1).is_some_and(|next| {
        is_word_ci(source, *next, "CONFLICT") || is_word_ci(source, *next, "DUPLICATE")
    })
}
