//! Fail-closed `CREATE` DDL syntax validation with deadline checks and DDL target tracking.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::{
    find_matching_rparen, is_create_modifier, is_other_create_object_kind,
    match_create_object_kind, read_object_name, skip_optional_if_not_exists, validate_comma_items,
    validate_query_body,
};

/// Validated `CREATE` declaration metadata plus optional DDL `ON <table>` target token index.
pub(super) enum CreateParseOutcome {
    Declared {
        kind_label: &'static str,
        name: String,
        name_end_idx: usize,
        ddl_target_end_idx: Option<usize>,
    },
    Anonymous {
        ddl_target_end_idx: Option<usize>,
    },
}

/// Parses and validates a `CREATE ...` statement, failing closed on incomplete or malformed DDL.
pub(super) fn parse_and_validate_create(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
) -> Result<CreateParseOutcome, FileSkipReason> {
    let (mut i, mut is_virtual) = (1usize, false);
    let (mut kind_label, mut other_kind) = (None, None);
    while i < stmt.len() {
        if i.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if stmt[i].kind != TokKind::Word {
            return Err(FileSkipReason::ParseError);
        }
        let w = &source[stmt[i].start..stmt[i].end];
        if let Some(lbl) = match_create_object_kind(w) {
            kind_label = Some(lbl);
            i += 1;
            break;
        }
        if is_other_create_object_kind(w) {
            other_kind = Some(w);
            i += 1;
            break;
        }
        if w.eq_ignore_ascii_case("OR") {
            let ok = stmt
                .get(i + 1)
                .is_some_and(|t| is_word_ci(source, *t, "REPLACE"));
            if !ok {
                return Err(FileSkipReason::ParseError);
            }
            i += 2;
        } else if is_create_modifier(w) {
            is_virtual |= w.eq_ignore_ascii_case("VIRTUAL");
            i += 1;
        } else {
            return Err(FileSkipReason::ParseError);
        }
    }

    if let Some(kind_word) = other_kind {
        return validate_other_create(source, stmt, kind_word, i, deadline);
    }
    let label = kind_label.ok_or(FileSkipReason::ParseError)?;
    if label == "index"
        && stmt
            .get(i)
            .is_some_and(|t| is_word_ci(source, *t, "CONCURRENTLY"))
    {
        i += 1;
    }
    i = skip_optional_if_not_exists(source, stmt, i)?;

    if label == "index" && stmt.get(i).is_some_and(|t| is_word_ci(source, *t, "ON")) {
        let target_end = validate_index_tail(source, stmt, i, deadline)?;
        return Ok(CreateParseOutcome::Anonymous {
            ddl_target_end_idx: Some(target_end),
        });
    }

    let (name, name_end_idx) =
        read_object_name(source, stmt, i).ok_or(FileSkipReason::ParseError)?;
    let after = name_end_idx + 1;
    let ddl_target_end_idx = match label {
        "table" => validate_table_tail(source, stmt, after, is_virtual, deadline).map(|()| None)?,
        "view" => validate_view_tail(source, stmt, after, deadline).map(|()| None)?,
        "index" => Some(validate_index_tail(source, stmt, after, deadline)?),
        "trigger" => Some(validate_trigger_tail(source, stmt, after, deadline)?),
        "fn" => validate_fn_tail(source, stmt, after, deadline).map(|()| None)?,
        "type" => validate_type_tail(source, stmt, after, deadline).map(|()| None)?,
        _ => return Err(FileSkipReason::ParseError),
    };
    Ok(CreateParseOutcome::Declared {
        kind_label: label,
        name,
        name_end_idx,
        ddl_target_end_idx,
    })
}

fn validate_other_create(
    source: &str,
    stmt: &[Tok],
    kind_word: &str,
    mut i: usize,
    deadline: Option<Instant>,
) -> Result<CreateParseOutcome, FileSkipReason> {
    if kind_word.eq_ignore_ascii_case("FOREIGN") {
        let ok = stmt
            .get(i)
            .is_some_and(|t| is_word_ci(source, *t, "DATA") || is_word_ci(source, *t, "TABLE"));
        if !ok {
            return Err(FileSkipReason::ParseError);
        }
        i += 1;
    }
    i = skip_optional_if_not_exists(source, stmt, i)?;
    if kind_word.eq_ignore_ascii_case("CAST") {
        (stmt.get(i).map(|t| t.kind) == Some(TokKind::LParen))
            .then_some(())
            .ok_or(FileSkipReason::ParseError)?;
    } else if kind_word.eq_ignore_ascii_case("OPERATOR") {
        (i + 1 < stmt.len())
            .then_some(())
            .ok_or(FileSkipReason::ParseError)?;
    } else {
        let (_, name_end) = read_object_name(source, stmt, i).ok_or(FileSkipReason::ParseError)?;
        if kind_word.eq_ignore_ascii_case("PROCEDURE") {
            validate_fn_tail(source, stmt, name_end + 1, deadline)?;
        }
    }
    Ok(CreateParseOutcome::Anonymous {
        ddl_target_end_idx: None,
    })
}

fn validate_table_tail(
    source: &str,
    stmt: &[Tok],
    after: usize,
    is_virtual: bool,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let first = stmt.get(after).ok_or(FileSkipReason::ParseError)?;
    if first.kind == TokKind::LParen {
        let close = find_matching_rparen(stmt, after, deadline)?;
        validate_comma_items(&stmt[after + 1..close], true, true, deadline)?;
        let tail = close + 1;
        if tail < stmt.len() {
            if stmt[tail].kind != TokKind::Word {
                return Err(FileSkipReason::ParseError);
            }
            let kw = &source[stmt[tail].start..stmt[tail].end];
            if kw.eq_ignore_ascii_case("AS") {
                return validate_query_body(source, &stmt[tail + 1..], deadline);
            }
            #[rustfmt::skip]
            const TABLE_TAILS: &[&str] = &[
                "WITHOUT", "STRICT", "INHERITS", "PARTITION", "TABLESPACE", "USING", "WITH", "ON",
                "ENGINE", "DEFAULT", "CHARSET", "CHARACTER", "COLLATE", "COMMENT", "AUTO_INCREMENT",
                "ROW_FORMAT", "DISTRIBUTED", "CLUSTER", "OPTIONS", "STORAGE", "LIKE",
            ];
            if !TABLE_TAILS.iter().any(|t| kw.eq_ignore_ascii_case(t))
                || (!kw.eq_ignore_ascii_case("STRICT") && tail + 1 >= stmt.len())
            {
                return Err(FileSkipReason::ParseError);
            }
        }
        return Ok(());
    }
    if is_word_ci(source, *first, "AS") {
        return validate_query_body(source, &stmt[after + 1..], deadline);
    }
    if is_word_ci(source, *first, "LIKE")
        || is_word_ci(source, *first, "OF")
        || (is_virtual && is_word_ci(source, *first, "USING"))
    {
        read_object_name(source, stmt, after + 1).ok_or(FileSkipReason::ParseError)?;
        return Ok(());
    }
    if is_word_ci(source, *first, "PARTITION")
        && stmt
            .get(after + 1)
            .is_some_and(|t| is_word_ci(source, *t, "OF"))
    {
        let (_, parent_end) =
            read_object_name(source, stmt, after + 2).ok_or(FileSkipReason::ParseError)?;
        return (parent_end + 1 < stmt.len())
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    Err(FileSkipReason::ParseError)
}

fn validate_view_tail(
    source: &str,
    stmt: &[Tok],
    mut i: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if stmt.get(i).map(|t| t.kind) == Some(TokKind::LParen) {
        let close = find_matching_rparen(stmt, i, deadline)?;
        validate_comma_items(&stmt[i + 1..close], true, true, deadline)?;
        i = close + 1;
    }
    let mut steps = 0usize;
    while i < stmt.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if stmt[i].kind != TokKind::Word {
            return Err(FileSkipReason::ParseError);
        }
        let w = &source[stmt[i].start..stmt[i].end];
        if w.eq_ignore_ascii_case("AS") {
            return validate_query_body(source, &stmt[i + 1..], deadline);
        }
        if w.eq_ignore_ascii_case("WITH")
            && stmt.get(i + 1).map(|t| t.kind) == Some(TokKind::LParen)
        {
            i = find_matching_rparen(stmt, i + 1, deadline)? + 1;
        } else if w.eq_ignore_ascii_case("USING") || w.eq_ignore_ascii_case("TABLESPACE") {
            i = read_object_name(source, stmt, i + 1)
                .ok_or(FileSkipReason::ParseError)?
                .1
                + 1;
        } else {
            return Err(FileSkipReason::ParseError);
        }
    }
    Err(FileSkipReason::ParseError)
}

fn validate_index_tail(
    source: &str,
    stmt: &[Tok],
    after: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    if !stmt
        .get(after)
        .is_some_and(|t| is_word_ci(source, *t, "ON"))
    {
        return Err(FileSkipReason::ParseError);
    }
    let mut pos = after + 1;
    if stmt
        .get(pos)
        .is_some_and(|t| is_word_ci(source, *t, "ONLY"))
    {
        pos += 1;
    }
    let (_, target_end) = read_object_name(source, stmt, pos).ok_or(FileSkipReason::ParseError)?;
    let mut k = target_end + 1;
    if stmt.get(k).is_some_and(|t| is_word_ci(source, *t, "USING")) {
        k = read_object_name(source, stmt, k + 1)
            .ok_or(FileSkipReason::ParseError)?
            .1
            + 1;
    }
    if stmt.get(k).map(|t| t.kind) != Some(TokKind::LParen) {
        return Err(FileSkipReason::ParseError);
    }
    let close = find_matching_rparen(stmt, k, deadline)?;
    validate_comma_items(&stmt[k + 1..close], true, false, deadline)?;
    let tail = close + 1;
    if tail < stmt.len() {
        if stmt[tail].kind != TokKind::Word {
            return Err(FileSkipReason::ParseError);
        }
        let kw = &source[stmt[tail].start..stmt[tail].end];
        #[rustfmt::skip]
        const INDEX_TAILS: &[&str] = &[
            "INCLUDE", "NULLS", "WITH", "TABLESPACE", "WHERE", "COMMENT", "USING", "ALGORITHM",
            "LOCK", "VISIBLE", "INVISIBLE",
        ];
        if !INDEX_TAILS.iter().any(|t| kw.eq_ignore_ascii_case(t))
            || (!(kw.eq_ignore_ascii_case("VISIBLE") || kw.eq_ignore_ascii_case("INVISIBLE"))
                && tail + 1 >= stmt.len())
        {
            return Err(FileSkipReason::ParseError);
        }
    }
    Ok(target_end)
}

fn validate_trigger_tail(
    source: &str,
    stmt: &[Tok],
    after: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut depth, mut seen_event) = (0usize, false);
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
                    let (_, end) =
                        read_object_name(source, stmt, i + 1).ok_or(FileSkipReason::ParseError)?;
                    target_end = Some(end);
                    i = end + 1;
                    continue;
                }
                let cont_event = i > after
                    && (stmt[i - 1].kind == TokKind::Comma
                        || is_word_ci(source, stmt[i - 1], "OR"));
                if (!seen_event || cont_event) && is_trigger_event(w) {
                    seen_event = true;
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
    if is_word_ci(source, stmt[b_idx], "EXECUTE") {
        let ok_kind = stmt.get(b_idx + 1).is_some_and(|t| {
            is_word_ci(source, *t, "FUNCTION") || is_word_ci(source, *t, "PROCEDURE")
        });
        let (_, fn_end) =
            read_object_name(source, stmt, b_idx + 2).ok_or(FileSkipReason::ParseError)?;
        if !ok_kind || stmt.get(fn_end + 1).map(|t| t.kind) != Some(TokKind::LParen) {
            return Err(FileSkipReason::ParseError);
        }
    } else if b_idx + 1 >= stmt.len() {
        return Err(FileSkipReason::ParseError);
    }
    Ok(t_end)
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

fn validate_fn_tail(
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
                return is_fn_as_body(source, stmt.get(i + 1))
                    .then_some(())
                    .ok_or(FileSkipReason::ParseError);
            }
            TokKind::Word
                if depth == 0
                    && (is_word_ci(source, stmt[i], "BEGIN")
                        || is_word_ci(source, stmt[i], "RETURN"))
                    && i + 1 < stmt.len() =>
            {
                return Ok(());
            }
            _ => {}
        }
        i += 1;
    }
    Err(FileSkipReason::ParseError)
}

fn is_fn_as_body(source: &str, next: Option<&Tok>) -> bool {
    next.is_some_and(|tok| {
        tok.kind == TokKind::StringLit
            || is_word_ci(source, *tok, "BEGIN")
            || is_word_ci(source, *tok, "RETURN")
    })
}

fn validate_type_tail(
    source: &str,
    stmt: &[Tok],
    after: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let first = stmt.get(after).ok_or(FileSkipReason::ParseError)?;
    let lparen = if first.kind == TokKind::LParen {
        after
    } else if is_word_ci(source, *first, "AS") {
        let next = stmt.get(after + 1).ok_or(FileSkipReason::ParseError)?;
        if next.kind == TokKind::LParen {
            after + 1
        } else if (is_word_ci(source, *next, "ENUM") || is_word_ci(source, *next, "RANGE"))
            && stmt.get(after + 2).map(|t| t.kind) == Some(TokKind::LParen)
        {
            after + 2
        } else {
            return Err(FileSkipReason::ParseError);
        }
    } else {
        return Err(FileSkipReason::ParseError);
    };
    let close = find_matching_rparen(stmt, lparen, deadline)?;
    validate_comma_items(&stmt[lparen + 1..close], true, false, deadline)
}
