//! Fail-closed SQL `SELECT`, `WITH` (CTE), `FROM`/`JOIN`, `VALUES`, and set-op clause validation.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_dml::{
    find_clause_boundary, find_dml_clause, validate_dml_stmt, validate_dml_tail,
};
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::{
    find_matching_rparen, read_object_name, validate_comma_items, validate_expr_slice,
    validate_proj_expr_slice, validate_strict_expr_slice,
};

/// Validates a SQL query body (`SELECT`, `WITH`, `VALUES`, `TABLE`, or parenthesized query)
/// including top-level set operations (`UNION` / `INTERSECT` / `EXCEPT`).
pub(super) fn validate_query_body(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if body.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let (mut depth, mut start, mut i, mut steps) = (0usize, 0usize, 0usize, 0usize);
    while i < body.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match body[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 && is_set_op(source, body[i]) => {
                validate_query_branch(source, &body[start..i], deadline)?;
                i += 1;
                if body.get(i).is_some_and(|t| {
                    is_word_ci(source, *t, "ALL") || is_word_ci(source, *t, "DISTINCT")
                }) {
                    i += 1;
                }
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    validate_query_branch(source, &body[start..], deadline)
}

fn validate_query_branch(
    source: &str,
    branch: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let first = branch.first().ok_or(FileSkipReason::ParseError)?;
    if first.kind == TokKind::LParen {
        let close = find_matching_rparen(branch, 0, deadline)?;
        validate_query_body(source, &branch[1..close], deadline)?;
        return validate_trailing_query_clauses(source, &branch[close + 1..], deadline);
    }
    if first.kind != TokKind::Word {
        return Err(FileSkipReason::ParseError);
    }
    let w = &source[first.start..first.end];
    if w.eq_ignore_ascii_case("SELECT") {
        validate_select_clauses(source, &branch[1..], deadline)
    } else if w.eq_ignore_ascii_case("WITH") {
        validate_with_stmt(source, branch, deadline)
    } else if w.eq_ignore_ascii_case("VALUES") {
        validate_values_tuples(source, &branch[1..], deadline)
    } else if w.eq_ignore_ascii_case("TABLE") {
        let (_, end) =
            read_object_name(source, branch, 1, deadline)?.ok_or(FileSkipReason::ParseError)?;
        validate_trailing_query_clauses(source, &branch[end + 1..], deadline)
    } else {
        Err(FileSkipReason::ParseError)
    }
}

fn validate_select_clauses(
    source: &str,
    rest: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if rest.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let mut pos = 0usize;
    if is_word_ci(source, rest[0], "ALL") || is_word_ci(source, rest[0], "DISTINCT") {
        pos = 1;
        if rest.get(pos).is_some_and(|t| is_word_ci(source, *t, "ON")) {
            if rest.get(pos + 1).map(|t| t.kind) != Some(TokKind::LParen) {
                return Err(FileSkipReason::ParseError);
            }
            let close = find_matching_rparen(rest, pos + 1, deadline)?;
            validate_expr_slice(source, &rest[pos + 2..close], deadline)?;
            pos = close + 1;
        }
    }
    let clause_pos = find_next_select_clause(source, rest, pos, deadline)?;
    validate_proj_expr_slice(source, &rest[pos..clause_pos], deadline)?;
    validate_select_tail_clauses(source, &rest[clause_pos..], deadline)
}

fn validate_select_tail_clauses(
    source: &str,
    tail: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let (mut seen_mask, mut prev_rank, mut i, mut steps) = (0u16, 0u8, 0usize, 0usize);
    while i < tail.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let kw_tok = tail[i];
        let (bit, rank, body_start) = select_clause_header(source, tail, i)?;
        if rank < prev_rank || (bit != 0 && (seen_mask & bit) != 0) {
            return Err(FileSkipReason::ParseError);
        }
        prev_rank = rank;
        seen_mask |= bit;
        let next = find_next_select_clause(source, tail, body_start, deadline)?;
        let body = &tail[body_start..next];
        if is_word_ci(source, kw_tok, "FROM") {
            validate_from_clause(source, body, deadline)?;
        } else if is_word_ci(source, kw_tok, "WINDOW") {
            validate_window_clause(source, body, deadline)?;
        } else if is_word_ci(source, kw_tok, "FETCH") || is_word_ci(source, kw_tok, "FOR") {
            if body.is_empty() {
                return Err(FileSkipReason::ParseError);
            }
        } else if (bit & (2 | 8 | 64 | 128)) != 0 {
            validate_strict_expr_slice(source, body, deadline)?;
        } else {
            validate_expr_slice(source, body, deadline)?;
        }
        i = next;
    }
    Ok(())
}

fn select_clause_header(
    source: &str,
    tail: &[Tok],
    i: usize,
) -> Result<(u16, u8, usize), FileSkipReason> {
    let tok = tail[i];
    if tok.kind != TokKind::Word {
        return Err(FileSkipReason::ParseError);
    }
    let w = &source[tok.start..tok.end];
    if w.eq_ignore_ascii_case("GROUP") || w.eq_ignore_ascii_case("ORDER") {
        if !tail
            .get(i + 1)
            .is_some_and(|t| is_word_ci(source, *t, "BY"))
        {
            return Err(FileSkipReason::ParseError);
        }
        return Ok(if w.eq_ignore_ascii_case("GROUP") {
            (4, 3, i + 2)
        } else {
            (32, 6, i + 2)
        });
    }
    const SPEC: &[(&str, u16, u8)] = &[
        ("FROM", 1, 1),
        ("WHERE", 2, 2),
        ("HAVING", 8, 4),
        ("WINDOW", 16, 5),
        ("LIMIT", 64, 7),
        ("OFFSET", 128, 7),
        ("FETCH", 256, 7),
        ("FOR", 0, 8),
    ];
    let (bit, rank) = SPEC
        .iter()
        .find_map(|&(kw, b, r)| w.eq_ignore_ascii_case(kw).then_some((b, r)))
        .ok_or(FileSkipReason::ParseError)?;
    Ok((bit, rank, i + 1))
}

fn validate_trailing_query_clauses(
    source: &str,
    tail: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if tail.is_empty() {
        return Ok(());
    }
    const ALLOWED: &[&str] = &["ORDER", "LIMIT", "OFFSET", "FETCH", "FOR"];
    if !ALLOWED.iter().any(|kw| is_word_ci(source, tail[0], kw)) {
        return Err(FileSkipReason::ParseError);
    }
    validate_select_tail_clauses(source, tail, deadline)
}

fn validate_window_clause(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let (_, name_end) =
        read_object_name(source, body, 0, deadline)?.ok_or(FileSkipReason::ParseError)?;
    if !body
        .get(name_end + 1)
        .is_some_and(|t| is_word_ci(source, *t, "AS"))
    {
        return Err(FileSkipReason::ParseError);
    }
    validate_expr_slice(source, &body[name_end + 2..], deadline)
}

/// Validates a `FROM ...` clause including `JOIN`, `ON`, and `USING` segments.
pub(super) fn validate_from_clause(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if body.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let (mut depth, mut i, mut steps) = (0usize, 0usize, 0usize);
    let (mut seg_start, mut expect_join) = (0usize, false);
    while i < body.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match body[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 && is_join_modifier(source, body[i]) => {
                if !expect_join {
                    validate_from_segment(source, &body[seg_start..i], deadline)?;
                }
                expect_join = true;
            }
            TokKind::Word if depth == 0 && is_word_ci(source, body[i], "JOIN") => {
                if !expect_join {
                    validate_from_segment(source, &body[seg_start..i], deadline)?;
                }
                expect_join = false;
                seg_start = i + 1;
            }
            _ if depth == 0 && expect_join => return Err(FileSkipReason::ParseError),
            _ => {}
        }
        i += 1;
    }
    if expect_join {
        return Err(FileSkipReason::ParseError);
    }
    validate_from_segment(source, &body[seg_start..], deadline)
}

fn validate_from_segment(
    source: &str,
    seg: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if seg.is_empty() || is_word_ci(source, seg[0], "ON") || is_word_ci(source, seg[0], "USING") {
        return Err(FileSkipReason::ParseError);
    }
    let (mut depth, mut i, mut steps) = (0usize, 0usize, 0usize);
    while i < seg.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match seg[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 && is_word_ci(source, seg[i], "ON") => {
                validate_expr_slice(source, &seg[..i], deadline)?;
                return validate_strict_expr_slice(source, &seg[i + 1..], deadline);
            }
            TokKind::Word if depth == 0 && is_word_ci(source, seg[i], "USING") => {
                validate_expr_slice(source, &seg[..i], deadline)?;
                if seg.get(i + 1).map(|t| t.kind) != Some(TokKind::LParen) {
                    return Err(FileSkipReason::ParseError);
                }
                let close = find_matching_rparen(seg, i + 1, deadline)?;
                validate_comma_items(&seg[i + 2..close], true, true, deadline)?;
                return (close + 1 == seg.len())
                    .then_some(())
                    .ok_or(FileSkipReason::ParseError);
            }
            _ => {}
        }
        i += 1;
    }
    validate_expr_slice(source, seg, deadline)
}

/// Validates a `VALUES (...), (...)` tuple list plus any trailing DML/query clauses.
pub(super) fn validate_values_tuples(
    source: &str,
    rest: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    const TAIL_CL: &[&str] = &["ON", "RETURNING", "ORDER", "LIMIT", "OFFSET"];
    let end = find_clause_boundary(source, rest, 0, TAIL_CL, true, deadline)?;
    let tuples = &rest[..end];
    if tuples.is_empty() || tuples[0].kind != TokKind::LParen {
        return Err(FileSkipReason::ParseError);
    }
    let (mut i, mut steps) = (0usize, 0usize);
    loop {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if tuples.get(i).map(|t| t.kind) != Some(TokKind::LParen) {
            return Err(FileSkipReason::ParseError);
        }
        let close = find_matching_rparen(tuples, i, deadline)?;
        validate_strict_expr_slice(source, &tuples[i + 1..close], deadline)?;
        i = close + 1;
        if i == tuples.len() {
            break;
        }
        if tuples[i].kind != TokKind::Comma {
            return Err(FileSkipReason::ParseError);
        }
        i += 1;
    }
    validate_dml_tail(source, &rest[end..], deadline)
}

/// Validates a `WITH [RECURSIVE] ...` CTE statement and its main query/DML statement.
pub(super) fn validate_with_stmt(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let mut i = 1usize;
    if stmt
        .get(i)
        .is_some_and(|t| is_word_ci(source, *t, "RECURSIVE"))
    {
        i += 1;
    }
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let (_, name_end) =
            read_object_name(source, stmt, i, deadline)?.ok_or(FileSkipReason::ParseError)?;
        i = name_end + 1;
        if stmt.get(i).map(|t| t.kind) == Some(TokKind::LParen) {
            let close = find_matching_rparen(stmt, i, deadline)?;
            validate_comma_items(&stmt[i + 1..close], true, true, deadline)?;
            i = close + 1;
        }
        if !stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "AS")) {
            return Err(FileSkipReason::ParseError);
        }
        i += 1;
        if stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "NOT")) {
            i += 1;
        }
        if stmt
            .get(i)
            .is_some_and(|t| is_word_ci(source, *t, "MATERIALIZED"))
        {
            i += 1;
        }
        if stmt.get(i).map(|t| t.kind) != Some(TokKind::LParen) {
            return Err(FileSkipReason::ParseError);
        }
        let close = find_matching_rparen(stmt, i, deadline)?;
        validate_cte_body(source, &stmt[i + 1..close], deadline)?;
        i = close + 1;
        if stmt.get(i).map(|t| t.kind) == Some(TokKind::Comma) {
            i += 1;
            continue;
        }
        break;
    }
    let main = stmt.get(i..).ok_or(FileSkipReason::ParseError)?;
    let first = main.first().ok_or(FileSkipReason::ParseError)?;
    if first.kind != TokKind::Word {
        return Err(FileSkipReason::ParseError);
    }
    let w = &source[first.start..first.end];
    if w.eq_ignore_ascii_case("SELECT") || w.eq_ignore_ascii_case("VALUES") {
        validate_query_body(source, main, deadline)
    } else if w.eq_ignore_ascii_case("INSERT")
        || w.eq_ignore_ascii_case("REPLACE")
        || w.eq_ignore_ascii_case("UPDATE")
        || w.eq_ignore_ascii_case("DELETE")
        || w.eq_ignore_ascii_case("MERGE")
    {
        validate_dml_stmt(source, main, w, deadline)
    } else {
        Err(FileSkipReason::ParseError)
    }
}

fn validate_cte_body(
    source: &str,
    body: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let first = body.first().ok_or(FileSkipReason::ParseError)?;
    if first.kind == TokKind::Word {
        let w = &source[first.start..first.end];
        if w.eq_ignore_ascii_case("INSERT")
            || w.eq_ignore_ascii_case("REPLACE")
            || w.eq_ignore_ascii_case("UPDATE")
            || w.eq_ignore_ascii_case("DELETE")
            || w.eq_ignore_ascii_case("MERGE")
        {
            return validate_dml_stmt(source, body, w, deadline);
        }
    }
    validate_query_body(source, body, deadline)
}

fn find_next_select_clause(
    source: &str,
    tokens: &[Tok],
    start: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    const CLAUSES: &[&str] = &[
        "FROM", "WHERE", "GROUP", "HAVING", "WINDOW", "ORDER", "LIMIT", "OFFSET", "FETCH", "FOR",
    ];
    find_dml_clause(source, tokens, start, CLAUSES, deadline)
}

fn is_set_op(source: &str, tok: Tok) -> bool {
    is_word_ci(source, tok, "UNION")
        || is_word_ci(source, tok, "INTERSECT")
        || is_word_ci(source, tok, "EXCEPT")
}

fn is_join_modifier(source: &str, tok: Tok) -> bool {
    const MODS: &[&str] = &[
        "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "NATURAL", "OUTER",
    ];
    MODS.iter().any(|kw| is_word_ci(source, tok, kw))
}
