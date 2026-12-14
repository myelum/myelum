//! Strict syntax validators for SQL/XML (`XMLELEMENT`, `XMLFOREST`, `XMLATTRIBUTES`) and SQL/JSON
//! (`JSON_OBJECT`, `JSON_ARRAY`, `JSON_VALUE`, `JSON_QUERY`) scalar expressions.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::find_top_level_kw;
use crate::source::sql_assign_kw::{
    can_precede_clause, find_first_top_level_comma, find_top_level_any_kw,
    find_top_level_single_colon, is_subquery_head, split_top_level_commas, validate_sql_type_spec,
};
use crate::source::sql_assign_rhs::validate_rhs_scalar_tokens;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};

pub(super) fn validate_xml_as_list(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if inner.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let parts = split_top_level_commas(source, inner, deadline)?;
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let expr = if part.len() >= 3
            && is_word_ci(source, part[part.len() - 2], "AS")
            && matches!(
                part[part.len() - 1].kind,
                TokKind::Word | TokKind::QuotedIdent
            ) {
            &part[..part.len() - 2]
        } else {
            part
        };
        if expr.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        validate_rhs_scalar_tokens(source, expr, nested_depth, deadline)?;
    }
    Ok(())
}

pub(super) fn validate_xmlelement(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if inner.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let parts = split_top_level_commas(source, inner, deadline)?;
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if part.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        if idx == 0 && is_word_ci(source, part[0], "NAME") {
            if part.len() != 2 || !matches!(part[1].kind, TokKind::Word | TokKind::QuotedIdent) {
                return Err(FileSkipReason::ParseError);
            }
            continue;
        }
        validate_rhs_scalar_tokens(source, part, nested_depth, deadline)?;
    }
    Ok(())
}

pub(super) fn validate_json_object(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if inner.is_empty() {
        return Ok(());
    }
    let body = strip_and_validate_json_suffix(source, inner, deadline)?;
    if body.is_empty() {
        return Ok(());
    }
    let parts = split_top_level_commas(source, body, deadline)?;
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if part.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        if let Some(vi) = find_value_delimiter(source, part, deadline)? {
            let mut key = &part[..vi];
            if key.first().is_some_and(|t| is_word_ci(source, *t, "KEY")) {
                key = &key[1..];
            }
            let val = strip_optional_format_json(source, &part[vi + 1..], deadline)?;
            if key.is_empty() || val.is_empty() {
                return Err(FileSkipReason::ParseError);
            }
            validate_rhs_scalar_tokens(source, key, nested_depth, deadline)?;
            validate_rhs_scalar_tokens(source, val, nested_depth, deadline)?;
        } else if let Some(ci) = find_top_level_single_colon(source, part, deadline)? {
            let key = &part[..ci];
            let val = strip_optional_format_json(source, &part[ci + 1..], deadline)?;
            if key.is_empty() || val.is_empty() {
                return Err(FileSkipReason::ParseError);
            }
            validate_rhs_scalar_tokens(source, key, nested_depth, deadline)?;
            validate_rhs_scalar_tokens(source, val, nested_depth, deadline)?;
        } else {
            let elem = strip_optional_format_json(source, part, deadline)?;
            if elem.is_empty() {
                return Err(FileSkipReason::ParseError);
            }
            validate_rhs_scalar_tokens(source, elem, nested_depth, deadline)?;
        }
    }
    Ok(())
}

pub(super) fn validate_json_array(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if inner.is_empty() {
        return Ok(());
    }
    let body = strip_and_validate_json_suffix(source, inner, deadline)?;
    if is_subquery_head(source, body) {
        let q = strip_optional_format_json(source, body, deadline)?;
        return if q.first().is_some_and(|t| is_word_ci(source, *t, "TABLE")) {
            Ok(())
        } else {
            crate::source::sql_clauses::validate_query_body(source, q, deadline)
        };
    }
    if body.is_empty() {
        return Ok(());
    }
    let parts = split_top_level_commas(source, body, deadline)?;
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let elem = strip_optional_format_json(source, part, deadline)?;
        if elem.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        validate_rhs_scalar_tokens(source, elem, nested_depth, deadline)?;
    }
    Ok(())
}

fn find_value_delimiter(
    source: &str,
    part: &[Tok],
    deadline: Option<Instant>,
) -> Result<Option<usize>, FileSkipReason> {
    let (mut depth, mut bdepth) = (0usize, 0usize);
    for (idx, tok) in part.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Other if crate::source::sql_assign::is_other(source, *tok, "[") => bdepth += 1,
            TokKind::Other if crate::source::sql_assign::is_other(source, *tok, "]") => {
                bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
            }
            TokKind::Word
                if depth == 0
                    && bdepth == 0
                    && idx > 0
                    && idx + 1 < part.len()
                    && is_word_ci(source, *tok, "VALUE")
                    && !(idx == 1 && is_word_ci(source, part[0], "KEY"))
                    && can_precede_clause(source, part[idx - 1]) =>
            {
                return Ok(Some(idx));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn strip_optional_format_json<'a>(
    source: &str,
    item: &'a [Tok],
    deadline: Option<Instant>,
) -> Result<&'a [Tok], FileSkipReason> {
    let Some(fi) = find_top_level_kw(source, item, "FORMAT", Some("JSON"), deadline)? else {
        return Ok(item);
    };
    let tail = &item[fi + 2..];
    if !(tail.is_empty()
        || (tail.len() == 2
            && is_word_ci(source, tail[0], "ENCODING")
            && matches!(tail[1].kind, TokKind::Word | TokKind::QuotedIdent)))
    {
        return Err(FileSkipReason::ParseError);
    }
    Ok(&item[..fi])
}

pub(super) fn validate_json_value_or_query(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let Some(comma) = find_first_top_level_comma(source, inner, deadline)? else {
        return Err(FileSkipReason::ParseError);
    };
    let (mut doc, rest) = (&inner[..comma], &inner[comma + 1..]);
    if let Some(fi) = find_top_level_kw(source, doc, "FORMAT", Some("JSON"), deadline)? {
        let fmt_tail = &doc[fi + 2..];
        if !(fmt_tail.is_empty()
            || (fmt_tail.len() == 2
                && is_word_ci(source, fmt_tail[0], "ENCODING")
                && matches!(fmt_tail[1].kind, TokKind::Word | TokKind::QuotedIdent)))
        {
            return Err(FileSkipReason::ParseError);
        }
        doc = &doc[..fi];
    }
    if doc.is_empty() || rest.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    #[rustfmt::skip]
    const CLAUSE_HEADS: &[&str] = &[
        "PASSING", "RETURNING", "WITH", "WITHOUT", "KEEP", "OMIT", "ERROR", "NULL", "EMPTY",
        "DEFAULT", "TRUE", "FALSE", "STRICT",
    ];
    let split = find_top_level_any_kw(source, &rest[1..], CLAUSE_HEADS, deadline)?.map(|i| i + 1);
    let (path, clauses) = match split {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, &[][..]),
    };
    validate_rhs_scalar_tokens(source, doc, nested_depth, deadline)?;
    validate_rhs_scalar_tokens(source, path, nested_depth, deadline)?;
    validate_json_path_clauses(source, clauses, nested_depth, deadline)
}

fn validate_json_path_clauses(
    source: &str,
    clauses: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    #[rustfmt::skip]
    const HEADS: &[&str] = &[
        "PASSING", "RETURNING", "WITH", "WITHOUT", "KEEP", "OMIT", "ERROR", "NULL", "EMPTY",
        "DEFAULT", "TRUE", "FALSE", "STRICT", "FORMAT",
    ];
    let (mut i, mut steps) = (0usize, 0usize);
    while i < clauses.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let tok = clauses[i];
        if tok.kind != TokKind::Word {
            return Err(FileSkipReason::ParseError);
        }
        if is_word_ci(source, tok, "PASSING") {
            let tail = &clauses[i + 1..];
            let end = find_top_level_any_kw(source, tail, HEADS, deadline)?.unwrap_or(tail.len());
            validate_xml_as_list(source, &tail[..end], nested_depth, deadline)?;
            i += 1 + end;
        } else if is_word_ci(source, tok, "RETURNING") {
            let tail = &clauses[i + 1..];
            let end = find_top_level_any_kw(source, tail, HEADS, deadline)?.unwrap_or(tail.len());
            validate_sql_type_spec(source, &tail[..end], deadline)?;
            i += 1 + end;
        } else if is_word_ci(source, tok, "DEFAULT") {
            let tail = &clauses[i + 1..];
            let Some(on_i) = find_top_level_kw(source, tail, "ON", None, deadline)? else {
                return Err(FileSkipReason::ParseError);
            };
            if on_i == 0 || !is_on_empty_or_error(source, tail.get(on_i + 1).copied()) {
                return Err(FileSkipReason::ParseError);
            }
            validate_rhs_scalar_tokens(source, &tail[..on_i], nested_depth, deadline)?;
            i += 1 + on_i + 2;
        } else if is_word_ci(source, tok, "STRICT") {
            i += 1;
        } else if is_word_ci(source, tok, "FORMAT")
            && clauses
                .get(i + 1)
                .is_some_and(|n| is_word_ci(source, *n, "JSON"))
        {
            i += 2;
            if clauses
                .get(i)
                .is_some_and(|n| is_word_ci(source, *n, "ENCODING"))
                && clauses
                    .get(i + 1)
                    .is_some_and(|n| matches!(n.kind, TokKind::Word | TokKind::QuotedIdent))
            {
                i += 2;
            }
        } else if let Some(step) = match_json_kw_clause(source, &clauses[i..]) {
            i += step;
        } else {
            return Err(FileSkipReason::ParseError);
        }
    }
    Ok(())
}

fn match_json_kw_clause(source: &str, s: &[Tok]) -> Option<usize> {
    let w = |idx: usize, kw: &str| s.get(idx).is_some_and(|t| is_word_ci(source, *t, kw));
    if w(0, "WITH") || w(0, "WITHOUT") {
        let mut k = 1;
        if w(k, "CONDITIONAL") || w(k, "UNCONDITIONAL") {
            k += 1;
        }
        if w(k, "ARRAY") || w(k, "UNIQUE") {
            k += 1;
        }
        if w(k, "WRAPPER") || w(k, "KEYS") {
            return Some(k + 1);
        }
        return (k > 1).then_some(k);
    }
    if (w(0, "KEEP") || w(0, "OMIT")) && w(1, "QUOTES") {
        if w(2, "ON") && w(3, "SCALAR") && w(4, "STRING") {
            return Some(5);
        }
        return Some(2);
    }
    if w(0, "EMPTY") && (w(1, "ARRAY") || w(1, "OBJECT")) && w(2, "ON") {
        return is_on_empty_or_error(source, s.get(3).copied()).then_some(4);
    }
    if (w(0, "NULL") || w(0, "ERROR") || w(0, "EMPTY") || w(0, "TRUE") || w(0, "FALSE"))
        && w(1, "ON")
    {
        return is_on_empty_or_error(source, s.get(2).copied()).then_some(3);
    }
    None
}

fn is_on_empty_or_error(source: &str, tok: Option<Tok>) -> bool {
    tok.is_some_and(|t| is_word_ci(source, t, "EMPTY") || is_word_ci(source, t, "ERROR"))
}

fn strip_and_validate_json_suffix<'a>(
    source: &str,
    inner: &'a [Tok],
    deadline: Option<Instant>,
) -> Result<&'a [Tok], FileSkipReason> {
    let tail_start = find_last_top_level_comma(source, inner, deadline)?.map_or(0, |c| c + 1);
    let tail = &inner[tail_start..];
    let mut rel_split = tail.len();
    for (kw, second) in [
        ("NULL", Some("ON")),
        ("ABSENT", Some("ON")),
        ("WITH", Some("UNIQUE")),
        ("WITHOUT", Some("UNIQUE")),
        ("RETURNING", None),
    ] {
        if let Some(idx) = find_top_level_kw(source, tail, kw, second, deadline)? {
            rel_split = rel_split.min(idx);
        }
    }
    let split = tail_start + rel_split;
    let suffix = &inner[split..];
    #[rustfmt::skip]
    const SUFFIX_HEADS: &[&str] = &["NULL", "ABSENT", "WITH", "WITHOUT", "STRICT", "FORMAT", "RETURNING"];
    let (mut i, mut steps) = (0usize, 0usize);
    while i < suffix.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let s = &suffix[i..];
        let w = |idx: usize, kw: &str| s.get(idx).is_some_and(|t| is_word_ci(source, *t, kw));
        if (w(0, "NULL") || w(0, "ABSENT")) && w(1, "ON") && w(2, "NULL") {
            i += 3;
        } else if (w(0, "WITH") || w(0, "WITHOUT")) && w(1, "UNIQUE") {
            i += if w(2, "KEYS") { 3 } else { 2 };
        } else if w(0, "STRICT") {
            i += 1;
        } else if w(0, "FORMAT") && w(1, "JSON") {
            i += 2;
        } else if w(0, "RETURNING") {
            let tail = &s[1..];
            let end =
                find_top_level_any_kw(source, tail, SUFFIX_HEADS, deadline)?.unwrap_or(tail.len());
            validate_sql_type_spec(source, &tail[..end], deadline)?;
            i += 1 + end;
        } else {
            return Err(FileSkipReason::ParseError);
        }
    }
    Ok(&inner[..split])
}

fn find_last_top_level_comma(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<Option<usize>, FileSkipReason> {
    let (mut depth, mut bdepth, mut last) = (0usize, 0usize, None);
    for (idx, tok) in slice.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Other if crate::source::sql_assign::is_other(source, *tok, "[") => bdepth += 1,
            TokKind::Other if crate::source::sql_assign::is_other(source, *tok, "]") => {
                bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
            }
            TokKind::Comma if depth == 0 && bdepth == 0 => last = Some(idx),
            _ => {}
        }
    }
    Ok(last)
}
