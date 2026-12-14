//! Fail-closed SQL DML (`INSERT`/`UPDATE`/`DELETE`/`MERGE`), `DROP`/`ALTER`, and expression validation.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_clauses::{
    validate_from_clause, validate_query_body, validate_values_tuples,
};
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::{find_matching_rparen, read_object_name, validate_comma_items};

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
        return stmt
            .get(i + 1)
            .is_some_and(|t| is_word_ci(source, *t, "VALUES"))
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    if is_word_ci(source, *tok, "VALUES") {
        return validate_values_tuples(source, &stmt[i + 1..], deadline);
    }
    if is_word_ci(source, *tok, "SELECT") || is_word_ci(source, *tok, "WITH") {
        let end = find_dml_clause(source, stmt, i + 1, &["ON", "RETURNING"], deadline)?;
        validate_query_body(source, &stmt[i..end], deadline)?;
        return validate_dml_tail(source, &stmt[end..], deadline);
    }
    if is_word_ci(source, *tok, "SET") {
        return validate_expr_slice(source, &stmt[i + 1..], deadline);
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
    validate_expr_slice(source, &stmt[set_idx + 1..next], deadline)?;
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
    let on_idx = find_dml_clause(source, stmt, using_idx + 1, &["ON"], deadline)?;
    let when_idx = find_dml_clause(source, stmt, on_idx + 1, &["WHEN"], deadline)?;
    if using_idx >= stmt.len() || on_idx >= stmt.len() || when_idx + 1 >= stmt.len() {
        return Err(FileSkipReason::ParseError);
    }
    validate_expr_slice(source, &stmt[using_idx + 1..on_idx], deadline)?;
    validate_expr_slice(source, &stmt[on_idx + 1..when_idx], deadline)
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
        let next = find_dml_clause(source, tail, body_start, DML_CL, deadline)?;
        let body = &tail[body_start..next];
        if is_word_ci(source, tok, "FROM") {
            validate_from_clause(source, body, deadline)?;
        } else if is_word_ci(source, tok, "ON") {
            if body.len() < 2 {
                return Err(FileSkipReason::ParseError);
            }
            validate_expr_slice(source, body, deadline)?;
        } else {
            validate_expr_slice(source, body, deadline)?;
        }
        i = next;
    }
    Ok(())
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

/// Scans forward at paren depth 0 for the next token matching any keyword in `clauses`.
pub(super) fn find_dml_clause(
    source: &str,
    tokens: &[Tok],
    start: usize,
    clauses: &[&str],
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut depth, mut i, mut steps) = (0usize, start, 0usize);
    while i < tokens.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tokens[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word
                if depth == 0 && clauses.iter().any(|kw| is_word_ci(source, tokens[i], kw)) =>
            {
                return Ok(i);
            }
            _ => {}
        }
        i += 1;
    }
    Ok(tokens.len())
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
    let (mut i, mut case_depth, mut steps) = (0usize, 0usize, 0usize);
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
    (case_depth == 0)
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
        "CASE", "OVER", "FILTER", "PARTITION", "COLLATE",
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
