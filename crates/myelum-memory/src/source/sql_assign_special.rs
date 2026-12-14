//! Strict syntax validators for SQL special parenthesized forms (`CAST`, `CONVERT`, `EXTRACT`,
//! `SUBSTRING`, `TRIM`, `OVERLAY`, `FILTER`, `OVER`, `WITHIN GROUP`, SQL/XML, and SQL/JSON).

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::{ItemMode, find_top_level_kw, is_other};
use crate::source::sql_assign_json::{
    validate_json_array, validate_json_object, validate_json_value_or_query, validate_xml_as_list,
    validate_xmlelement,
};
use crate::source::sql_assign_kw::{
    can_precede_clause, find_last_top_level_kw, split_top_level_commas, validate_comma_items,
    validate_comma_list, validate_comma_scalar_items, validate_sql_type_spec,
};
use crate::source::sql_assign_rhs::validate_rhs_scalar_tokens;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};

/// Validates special SQL parenthesized constructs when `name` matches one; returns `Ok(false)` for
/// ordinary function calls.
pub(super) fn validate_special_paren(
    source: &str,
    name: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<bool, FileSkipReason> {
    if name.eq_ignore_ascii_case("CAST")
        || name.eq_ignore_ascii_case("TRY_CAST")
        || name.eq_ignore_ascii_case("TREAT")
    {
        validate_cast(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("CONVERT") || name.eq_ignore_ascii_case("TRY_CONVERT") {
        validate_convert(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("EXTRACT") {
        validate_extract(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("SUBSTRING") {
        validate_substring(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("TRIM") {
        validate_trim(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("OVERLAY") {
        validate_overlay(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("FILTER") {
        if inner.len() < 2 || !is_word_ci(source, inner[0], "WHERE") {
            return Err(FileSkipReason::ParseError);
        }
        validate_rhs_scalar_tokens(source, &inner[1..], nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("GROUP") {
        if inner.len() < 3
            || !is_word_ci(source, inner[0], "ORDER")
            || !is_word_ci(source, inner[1], "BY")
        {
            return Err(FileSkipReason::ParseError);
        }
        validate_comma_list(source, &inner[2..], nested_depth, true, deadline)?;
    } else if name.eq_ignore_ascii_case("OVER") {
        if !inner.is_empty() {
            validate_over(source, inner, nested_depth, deadline)?;
        }
    } else if name.eq_ignore_ascii_case("XMLFOREST") || name.eq_ignore_ascii_case("XMLATTRIBUTES") {
        validate_xml_as_list(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("XMLELEMENT") {
        validate_xmlelement(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("JSON_OBJECT") {
        validate_json_object(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("JSON_ARRAY") {
        validate_json_array(source, inner, nested_depth, deadline)?;
    } else if name.eq_ignore_ascii_case("JSON_VALUE") || name.eq_ignore_ascii_case("JSON_QUERY") {
        validate_json_value_or_query(source, inner, nested_depth, deadline)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn validate_cast(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let Some(as_idx) = find_top_level_kw(source, inner, "AS", None, deadline)? else {
        return Err(FileSkipReason::ParseError);
    };
    let (expr, ty) = (&inner[..as_idx], &inner[as_idx + 1..]);
    if expr.is_empty() || ty.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    validate_rhs_scalar_tokens(source, expr, nested_depth, deadline)?;
    validate_sql_type_spec(source, ty, deadline)
}

fn validate_convert(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if let Some(using_idx) = find_top_level_kw(source, inner, "USING", None, deadline)? {
        let (expr, cs) = (&inner[..using_idx], &inner[using_idx + 1..]);
        if expr.is_empty()
            || cs.len() != 1
            || !matches!(
                cs[0].kind,
                TokKind::Word | TokKind::QuotedIdent | TokKind::StringLit
            )
        {
            return Err(FileSkipReason::ParseError);
        }
        return validate_rhs_scalar_tokens(source, expr, nested_depth, deadline);
    }
    let parts = split_top_level_commas(source, inner, deadline)?;
    match parts.as_slice() {
        [a, b] => {
            if a.is_empty() || b.is_empty() {
                return Err(FileSkipReason::ParseError);
            }
            let tsql = match validate_sql_type_spec(source, a, deadline) {
                Ok(()) => validate_rhs_scalar_tokens(source, b, nested_depth, deadline),
                Err(FileSkipReason::ParseError) => Err(FileSkipReason::ParseError),
                Err(e) => return Err(e),
            };
            if tsql.is_ok() {
                return Ok(());
            }
            if !matches!(tsql, Err(FileSkipReason::ParseError)) {
                return tsql;
            }
            validate_rhs_scalar_tokens(source, a, nested_depth, deadline)?;
            validate_sql_type_spec(source, b, deadline)
        }
        [ty, expr, style] => {
            if ty.is_empty() || expr.is_empty() || style.is_empty() {
                return Err(FileSkipReason::ParseError);
            }
            validate_sql_type_spec(source, ty, deadline)?;
            validate_rhs_scalar_tokens(source, expr, nested_depth, deadline)?;
            validate_rhs_scalar_tokens(source, style, nested_depth, deadline)
        }
        _ => Err(FileSkipReason::ParseError),
    }
}

fn validate_extract(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let Some(from_idx) = find_top_level_kw(source, inner, "FROM", None, deadline)? else {
        return Err(FileSkipReason::ParseError);
    };
    let (field, expr) = (&inner[..from_idx], &inner[from_idx + 1..]);
    if field.len() != 1 || field[0].kind != TokKind::Word || expr.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    validate_rhs_scalar_tokens(source, expr, nested_depth, deadline)
}

fn validate_substring(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if inner.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let from_idx = find_top_level_kw(source, inner, "FROM", None, deadline)?;
    let for_idx = find_top_level_kw(source, inner, "FOR", None, deadline)?;
    if from_idx.is_none() && for_idx.is_none() {
        return validate_comma_scalar_items(source, inner, nested_depth, deadline);
    }
    if let Some(fi) = from_idx {
        let (expr, tail) = (&inner[..fi], &inner[fi + 1..]);
        if expr.is_empty() || tail.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        validate_rhs_scalar_tokens(source, expr, nested_depth, deadline)?;
        if let Some(ti) = find_top_level_kw(source, tail, "FOR", None, deadline)? {
            let (pos, len) = (&tail[..ti], &tail[ti + 1..]);
            if pos.is_empty() || len.is_empty() {
                return Err(FileSkipReason::ParseError);
            }
            validate_rhs_scalar_tokens(source, pos, nested_depth, deadline)?;
            return validate_rhs_scalar_tokens(source, len, nested_depth, deadline);
        }
        return validate_rhs_scalar_tokens(source, tail, nested_depth, deadline);
    }
    let Some(ti) = for_idx else {
        return Err(FileSkipReason::ParseError);
    };
    let (expr, len) = (&inner[..ti], &inner[ti + 1..]);
    if expr.is_empty() || len.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    validate_rhs_scalar_tokens(source, expr, nested_depth, deadline)?;
    validate_rhs_scalar_tokens(source, len, nested_depth, deadline)
}

fn validate_trim(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if inner.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    let Some(from_idx) = find_top_level_kw(source, inner, "FROM", None, deadline)? else {
        return validate_comma_scalar_items(source, inner, nested_depth, deadline);
    };
    let (mut before, after) = (&inner[..from_idx], &inner[from_idx + 1..]);
    if after.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    if before.first().is_some_and(|t| {
        is_word_ci(source, *t, "LEADING")
            || is_word_ci(source, *t, "TRAILING")
            || is_word_ci(source, *t, "BOTH")
    }) {
        before = &before[1..];
    }
    if !before.is_empty() {
        validate_rhs_scalar_tokens(source, before, nested_depth, deadline)?;
    }
    validate_rhs_scalar_tokens(source, after, nested_depth, deadline)
}

fn validate_overlay(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let Some(pi) = find_top_level_kw(source, inner, "PLACING", None, deadline)? else {
        return Err(FileSkipReason::ParseError);
    };
    let (base, rest) = (&inner[..pi], &inner[pi + 1..]);
    if base.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    validate_rhs_scalar_tokens(source, base, nested_depth, deadline)?;
    let Some(fi) = find_top_level_kw(source, rest, "FROM", None, deadline)? else {
        return Err(FileSkipReason::ParseError);
    };
    let (repl, tail) = (&rest[..fi], &rest[fi + 1..]);
    if repl.is_empty() || tail.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    validate_rhs_scalar_tokens(source, repl, nested_depth, deadline)?;
    if let Some(ti) = find_top_level_kw(source, tail, "FOR", None, deadline)? {
        let (pos, len) = (&tail[..ti], &tail[ti + 1..]);
        if pos.is_empty() || len.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        validate_rhs_scalar_tokens(source, pos, nested_depth, deadline)?;
        return validate_rhs_scalar_tokens(source, len, nested_depth, deadline);
    }
    validate_rhs_scalar_tokens(source, tail, nested_depth, deadline)
}

fn validate_over(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let frame_idx = find_window_frame_head(source, inner, deadline)?;
    let (before_frame, frame) = match frame_idx {
        Some(idx) => (&inner[..idx], Some(&inner[idx + 1..])),
        None => (inner, None),
    };
    let ord_idx = find_top_level_kw(source, before_frame, "ORDER", Some("BY"), deadline)?;
    let (before_ord, ord) = match ord_idx {
        Some(idx) => (&before_frame[..idx], Some(&before_frame[idx + 2..])),
        None => (before_frame, None),
    };
    let part_idx = find_top_level_kw(source, before_ord, "PARTITION", Some("BY"), deadline)?;
    let (win_name, part) = match part_idx {
        Some(idx) => (&before_ord[..idx], Some(&before_ord[idx + 2..])),
        None => (before_ord, None),
    };
    if !win_name.is_empty()
        && (win_name.len() != 1
            || !matches!(win_name[0].kind, TokKind::Word | TokKind::QuotedIdent))
    {
        return Err(FileSkipReason::ParseError);
    }
    if let Some(p) = part {
        if p.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        validate_comma_list(source, p, nested_depth, false, deadline)?;
    }
    if let Some(o) = ord {
        if o.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        validate_comma_list(source, o, nested_depth, true, deadline)?;
    }
    if let Some(f) = frame {
        validate_window_frame(source, f, nested_depth, deadline)?;
    }
    Ok(())
}

fn validate_window_frame(
    source: &str,
    mut slice: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if let Some(ex) = find_top_level_kw(source, slice, "EXCLUDE", None, deadline)? {
        let excl = &slice[ex + 1..];
        let valid_excl = (excl.len() == 1
            && (is_word_ci(source, excl[0], "GROUP") || is_word_ci(source, excl[0], "TIES")))
            || (excl.len() == 2
                && ((is_word_ci(source, excl[0], "CURRENT")
                    && is_word_ci(source, excl[1], "ROW"))
                    || (is_word_ci(source, excl[0], "NO")
                        && is_word_ci(source, excl[1], "OTHERS"))));
        if !valid_excl {
            return Err(FileSkipReason::ParseError);
        }
        slice = &slice[..ex];
    }
    if slice.is_empty() {
        return Err(FileSkipReason::ParseError);
    }
    if is_word_ci(source, slice[0], "BETWEEN") {
        let rest = &slice[1..];
        let Some(and_idx) = find_top_level_kw(source, rest, "AND", None, deadline)? else {
            return Err(FileSkipReason::ParseError);
        };
        validate_frame_bound(source, &rest[..and_idx], nested_depth, deadline)?;
        return validate_frame_bound(source, &rest[and_idx + 1..], nested_depth, deadline);
    }
    validate_frame_bound(source, slice, nested_depth, deadline)
}

fn validate_frame_bound(
    source: &str,
    bound: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if bound.len() == 2
        && is_word_ci(source, bound[0], "CURRENT")
        && is_word_ci(source, bound[1], "ROW")
    {
        return Ok(());
    }
    if bound.len() < 2
        || !(is_word_ci(source, bound[bound.len() - 1], "PRECEDING")
            || is_word_ci(source, bound[bound.len() - 1], "FOLLOWING"))
    {
        return Err(FileSkipReason::ParseError);
    }
    let expr = &bound[..bound.len() - 1];
    if expr.len() == 1 && is_word_ci(source, expr[0], "UNBOUNDED") {
        return Ok(());
    }
    validate_rhs_scalar_tokens(source, expr, nested_depth, deadline)
}

/// Validates a function call argument list (with optional `DISTINCT`/`ALL`, `ORDER BY`, or
/// `GROUP_CONCAT ... SEPARATOR`) or parenthesized scalar comma list inside an assignment RHS.
pub(super) fn validate_call_arg_list(
    source: &str,
    mut inner: &[Tok],
    nested_depth: usize,
    is_call: bool,
    allow_sep: bool,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if is_call && inner.len() == 1 && is_other(source, inner[0], "*") {
        return Ok(());
    }
    if is_call
        && inner.len() > 1
        && inner[1].kind != TokKind::Comma
        && (is_word_ci(source, inner[0], "DISTINCT") || is_word_ci(source, inner[0], "ALL"))
    {
        inner = &inner[1..];
    }
    let (mut before_sep, mut sep_expr) = (inner, None);
    if allow_sep
        && let Some(sep_idx) = find_last_top_level_kw(source, inner, "SEPARATOR", deadline)?
        && sep_idx > 0
        && sep_idx + 1 < inner.len()
        && can_precede_clause(source, inner[sep_idx - 1])
    {
        before_sep = &inner[..sep_idx];
        sep_expr = Some(&inner[sep_idx + 1..]);
    }
    if let Some(sep) = sep_expr {
        validate_rhs_scalar_tokens(source, sep, nested_depth, deadline)?;
    }
    if is_call
        && let Some(ord_idx) = find_top_level_kw(source, before_sep, "ORDER", Some("BY"), deadline)?
    {
        let (args, ord_tail) = (&before_sep[..ord_idx], &before_sep[ord_idx + 2..]);
        if args.is_empty() || ord_tail.is_empty() {
            return Err(FileSkipReason::ParseError);
        }
        validate_comma_items(source, args, nested_depth, ItemMode::CallArg, deadline)?;
        return validate_comma_items(source, ord_tail, nested_depth, ItemMode::OrderKey, deadline);
    }
    let mode = if is_call {
        ItemMode::CallArg
    } else {
        ItemMode::Scalar
    };
    validate_comma_items(source, before_sep, nested_depth, mode, deadline)
}

fn find_window_frame_head(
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
            TokKind::Word
                if depth == 0
                    && bdepth == 0
                    && idx + 1 < slice.len()
                    && (is_word_ci(source, *tok, "ROWS")
                        || is_word_ci(source, *tok, "RANGE")
                        || is_word_ci(source, *tok, "GROUPS"))
                    && (idx == 0 || can_precede_clause(source, slice[idx - 1])) =>
            {
                last = Some(idx);
            }
            _ => {}
        }
    }
    Ok(last)
}
