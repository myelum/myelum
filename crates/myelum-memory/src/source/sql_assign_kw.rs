//! Keyword lookup tables, SQL type-spec validator, and token-scanning helpers for strict SQL
//! `SET` RHS validation.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::{find_matching_rbracket, is_other};
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::find_matching_rparen;

pub(super) fn is_rhs_infix_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const INFIX: &[&str] = &[
        "AND", "OR", "XOR", "IS", "NOT", "IN", "BETWEEN", "LIKE", "ILIKE", "SIMILAR", "REGEXP",
        "RLIKE", "GLOB", "MATCH", "ESCAPE", "COLLATE", "AT", "DIV", "MOD", "SOUNDS", "OVER",
        "FILTER", "WITHIN", "MEMBER", "SUBMULTISET",
    ];
    INFIX.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_rhs_prefix_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const PREFIX: &[&str] = &[
        "NOT", "EXISTS", "ANY", "ALL", "SOME", "UNIQUE", "DISTINCT", "FROM", "TO", "GROUP",
        "SIMILAR", "LIKE", "ILIKE", "IN", "BETWEEN", "IS", "ESCAPE", "COLLATE", "AT", "SOUNDS",
        "REGEXP", "RLIKE", "GLOB", "MATCH", "OPERATOR", "ONLY", "LATERAL", "ARRAY", "ROW",
        "STRUCT", "MAP", "BINARY", "NATIONAL", "NCHAR",
    ];
    PREFIX.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_type_lit_prefix(w: &str) -> bool {
    #[rustfmt::skip]
    const TYPES: &[&str] = &[
        "DATE", "TIME", "TIMESTAMP", "INTERVAL", "NUMERIC", "DECIMAL", "JSON", "JSONB", "UUID",
        "INET", "CIDR", "BYTEA", "BIT", "VARBIT", "CHAR", "VARCHAR", "TEXT", "INT", "INTEGER",
        "BIGINT", "SMALLINT", "FLOAT", "REAL", "DOUBLE", "BOOLEAN", "BOOL", "CHARACTER",
    ];
    TYPES.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_type_lit_continuation(w: &str) -> bool {
    #[rustfmt::skip]
    const CONT: &[&str] = &["WITH", "WITHOUT", "TIME", "ZONE", "PRECISION", "VARYING", "LOCAL"];
    CONT.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_cast_type_continuation(w: &str) -> bool {
    #[rustfmt::skip]
    const CONT: &[&str] = &[
        "PRECISION", "VARYING", "WITH", "WITHOUT", "TIME", "ZONE", "UNSIGNED", "SIGNED",
        "CHARACTER", "SET", "INT", "INTEGER", "DOUBLE", "LOCAL",
    ];
    CONT.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_interval_unit_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const UNITS: &[&str] = &[
        "YEAR", "YEARS", "QUARTER", "QUARTERS", "MONTH", "MONTHS", "WEEK", "WEEKS", "DAY", "DAYS",
        "HOUR", "HOURS", "MINUTE", "MINUTES", "SECOND", "SECONDS", "MILLISECOND", "MILLISECONDS",
        "MICROSECOND", "MICROSECONDS", "SECOND_MICROSECOND", "MINUTE_MICROSECOND", "MINUTE_SECOND",
        "HOUR_MICROSECOND", "HOUR_SECOND", "HOUR_MINUTE", "DAY_MICROSECOND", "DAY_SECOND",
        "DAY_MINUTE", "DAY_HOUR", "YEAR_MONTH",
    ];
    UNITS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn is_sql_type_mod_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const MODS: &[&str] = &[
        "PRECISION", "VARYING", "WITH", "WITHOUT", "TIME", "ZONE", "LOCAL", "UNSIGNED", "SIGNED",
        "ZEROFILL", "BINARY", "VARBINARY", "CHARACTER", "CHAR", "VARCHAR", "NCHAR", "NVARCHAR",
        "BYTE", "ARRAY", "INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "DOUBLE", "FLOAT",
        "REAL", "BIT", "NATIONAL", "LARGE", "OBJECT", "YEAR", "MONTH", "DAY", "HOUR", "MINUTE",
        "SECOND", "TO", "TEXT", "BLOB", "CLOB",
    ];
    MODS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn can_precede_separator_clause(source: &str, tok: Tok) -> bool {
    match tok.kind {
        TokKind::Number | TokKind::StringLit | TokKind::QuotedIdent | TokKind::RParen => true,
        TokKind::Other => is_other(source, tok, "]"),
        TokKind::Word => {
            let w = &source[tok.start..tok.end];
            !is_rhs_prefix_kw(w) && !is_rhs_infix_kw(w)
        }
        _ => false,
    }
}

pub(super) fn validate_sql_type_spec(
    source: &str,
    slice: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if slice.is_empty() || !matches!(slice[0].kind, TokKind::Word | TokKind::QuotedIdent) {
        return Err(FileSkipReason::ParseError);
    }
    let mut i = 1usize;
    let mut dots = 0usize;
    while i < slice.len() && slice[i].kind == TokKind::Dot && dots < 2 {
        i += 1;
        if i >= slice.len() || !matches!(slice[i].kind, TokKind::Word | TokKind::QuotedIdent) {
            return Err(FileSkipReason::ParseError);
        }
        i += 1;
        dots += 1;
    }
    while i < slice.len() {
        if i.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let tok = slice[i];
        match tok.kind {
            TokKind::LParen => {
                let close = find_matching_rparen(slice, i, deadline)?;
                validate_type_params(source, &slice[i + 1..close], deadline)?;
                i = close + 1;
            }
            TokKind::Other if is_other(source, tok, "[") => {
                let close = find_matching_rbracket(source, slice, i, deadline)?;
                let br = &slice[i + 1..close];
                if !(br.is_empty() || (br.len() == 1 && br[0].kind == TokKind::Number)) {
                    return Err(FileSkipReason::ParseError);
                }
                i = close + 1;
            }
            TokKind::Word => {
                i = step_sql_type_word(source, slice, i)?;
            }
            _ => return Err(FileSkipReason::ParseError),
        }
    }
    Ok(())
}

fn step_sql_type_word(source: &str, slice: &[Tok], i: usize) -> Result<usize, FileSkipReason> {
    let tok = slice[i];
    let w = &source[tok.start..tok.end];
    if w.eq_ignore_ascii_case("SET")
        || w.eq_ignore_ascii_case("CHARSET")
        || w.eq_ignore_ascii_case("COLLATE")
    {
        let valid_next = slice.get(i + 1).is_some_and(|next| {
            matches!(
                next.kind,
                TokKind::Word | TokKind::QuotedIdent | TokKind::StringLit
            )
        });
        return valid_next
            .then_some(i + 2)
            .ok_or(FileSkipReason::ParseError);
    }
    is_sql_type_mod_kw(w)
        .then_some(i + 1)
        .ok_or(FileSkipReason::ParseError)
}

fn validate_type_params(
    source: &str,
    inner: &[Tok],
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
        if part.is_empty() || part.len() > 2 {
            return Err(FileSkipReason::ParseError);
        }
        for tok in *part {
            let ok = matches!(
                tok.kind,
                TokKind::Number | TokKind::Word | TokKind::QuotedIdent | TokKind::StringLit
            ) || is_other(source, *tok, "*");
            if !ok {
                return Err(FileSkipReason::ParseError);
            }
        }
    }
    Ok(())
}

pub(super) fn split_top_level_commas<'a>(
    source: &str,
    slice: &'a [Tok],
    deadline: Option<Instant>,
) -> Result<Vec<&'a [Tok]>, FileSkipReason> {
    let (mut depth, mut bdepth, mut start) = (0usize, 0usize, 0usize);
    let mut out = Vec::new();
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
                out.push(&slice[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    out.push(&slice[start..]);
    Ok(out)
}

pub(super) fn find_first_top_level_comma(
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
            TokKind::Comma if depth == 0 && bdepth == 0 => return Ok(Some(idx)),
            _ => {}
        }
    }
    Ok(None)
}

pub(super) fn find_top_level_any_kw(
    source: &str,
    slice: &[Tok],
    kws: &[&str],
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
            TokKind::Word
                if depth == 0
                    && bdepth == 0
                    && kws.iter().any(|kw| is_word_ci(source, *tok, kw)) =>
            {
                return Ok(Some(idx));
            }
            _ => {}
        }
    }
    Ok(None)
}

pub(super) fn find_last_top_level_kw(
    source: &str,
    slice: &[Tok],
    kw: &str,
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
            TokKind::Other if is_other(source, *tok, "[") => bdepth += 1,
            TokKind::Other if is_other(source, *tok, "]") => {
                bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
            }
            TokKind::Word if depth == 0 && bdepth == 0 && is_word_ci(source, *tok, kw) => {
                last = Some(idx);
            }
            _ => {}
        }
    }
    Ok(last)
}

pub(super) fn find_top_level_single_colon(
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
            TokKind::Other if depth == 0 && bdepth == 0 && is_other(source, *tok, ":") => {
                let prev_colon = idx > 0 && is_other(source, slice[idx - 1], ":");
                let next_colon = slice
                    .get(idx + 1)
                    .is_some_and(|n| is_other(source, *n, ":"));
                if !prev_colon && !next_colon {
                    return Ok(Some(idx));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}
