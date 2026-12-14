//! Strict RHS scalar-token and bracket validator for SQL `SET` assignments, rejecting juxtaposed
//! value operands (e.g. `SET a = 1 b = 2`) while allowing valid arrays, casts, intervals, and CASE.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::find_matching_rparen;

const MAX_NESTING_DEPTH: usize = 64;

#[derive(Default)]
struct RhsState {
    case_depth: usize,
    after_value: bool,
    prev_callable: bool,
    prev_type_lit: bool,
    prev_interval: bool,
    interval_unit: bool,
    in_cast_type: bool,
    prev_colon: bool,
    prev_at_time: bool,
}

impl RhsState {
    fn reset_value(&mut self, callable: bool) {
        self.after_value = true;
        self.prev_callable = callable;
        self.prev_type_lit = false;
        self.prev_interval = false;
        self.interval_unit = false;
        self.in_cast_type = false;
        self.prev_colon = false;
        self.prev_at_time = false;
    }

    fn reset_open(&mut self) {
        self.after_value = false;
        self.prev_callable = false;
        self.prev_type_lit = false;
        self.prev_interval = false;
        self.interval_unit = false;
        self.in_cast_type = false;
        self.prev_colon = false;
        self.prev_at_time = false;
    }
}

/// Rejects juxtaposed value operands (e.g. `SET a = 1 b = 2`) in scalar assignment RHS slices.
pub(super) fn validate_rhs_scalar_tokens(
    source: &str,
    slice: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if nested_depth > MAX_NESTING_DEPTH {
        return Err(FileSkipReason::ParseError);
    }
    let mut st = RhsState::default();
    let (mut i, mut steps) = (0usize, 0usize);
    while i < slice.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let tok = slice[i];
        match tok.kind {
            TokKind::LParen => {
                if st.after_value && !st.prev_callable {
                    return Err(FileSkipReason::ParseError);
                }
                let close = find_matching_rparen(slice, i, deadline)?;
                let inner = &slice[i + 1..close];
                if !st.prev_callable && should_validate_paren_scalar(source, slice, i, inner) {
                    validate_comma_scalar_items(source, inner, nested_depth + 1, deadline)?;
                }
                i = close + 1;
                st.reset_value(false);
                continue;
            }
            TokKind::Other if is_other(source, tok, "[") => {
                let close = find_matching_rbracket(source, slice, i, deadline)?;
                validate_comma_scalar_items(
                    source,
                    &slice[i + 1..close],
                    nested_depth + 1,
                    deadline,
                )?;
                i = close + 1;
                st.reset_value(false);
                continue;
            }
            TokKind::Other if is_other(source, tok, "]") => {
                return Err(FileSkipReason::ParseError);
            }
            TokKind::Comma => return Err(FileSkipReason::ParseError),
            TokKind::Dot => st.reset_open(),
            TokKind::Other => {
                let is_colon = is_other(source, tok, ":");
                let entering_cast = st.prev_colon && is_colon;
                st.reset_open();
                st.prev_colon = is_colon && !entering_cast;
                st.in_cast_type = entering_cast;
            }
            TokKind::Number => {
                if st.after_value {
                    return Err(FileSkipReason::ParseError);
                }
                st.reset_value(false);
            }
            TokKind::StringLit => {
                if st.after_value && !st.prev_type_lit {
                    return Err(FileSkipReason::ParseError);
                }
                let was_interval = st.prev_interval;
                st.reset_value(false);
                st.interval_unit = was_interval;
            }
            TokKind::QuotedIdent => {
                if st.after_value {
                    return Err(FileSkipReason::ParseError);
                }
                st.reset_value(true);
            }
            TokKind::Word => step_rhs_word(&source[tok.start..tok.end], &mut st)?,
            TokKind::RParen | TokKind::Semi => return Err(FileSkipReason::ParseError),
        }
        i += 1;
    }
    (st.case_depth == 0)
        .then_some(())
        .ok_or(FileSkipReason::ParseError)
}

fn should_validate_paren_scalar(source: &str, slice: &[Tok], lparen: usize, inner: &[Tok]) -> bool {
    let Some(first) = inner.first() else {
        return false;
    };
    const NON_SCALAR_HEAD: &[&str] = &[
        "SELECT",
        "WITH",
        "VALUES",
        "WHERE",
        "PARTITION",
        "ORDER",
        "DISTINCT",
    ];
    if NON_SCALAR_HEAD
        .iter()
        .any(|kw| is_word_ci(source, *first, kw))
    {
        return false;
    }
    let prev = lparen.checked_sub(1).map(|p| slice[p]);
    const SPECIAL_PREV: &[&str] = &["OVER", "FILTER", "GROUP", "USING", "EXISTS"];
    !prev.is_some_and(|p| SPECIAL_PREV.iter().any(|kw| is_word_ci(source, p, kw)))
}

fn step_rhs_word(w: &str, st: &mut RhsState) -> Result<(), FileSkipReason> {
    if w.eq_ignore_ascii_case("CASE") {
        if st.after_value {
            return Err(FileSkipReason::ParseError);
        }
        st.case_depth += 1;
        st.reset_open();
        return Ok(());
    }
    if w.eq_ignore_ascii_case("END") {
        st.case_depth = st
            .case_depth
            .checked_sub(1)
            .ok_or(FileSkipReason::ParseError)?;
        st.reset_value(false);
        return Ok(());
    }
    if st.case_depth > 0
        && (w.eq_ignore_ascii_case("WHEN")
            || w.eq_ignore_ascii_case("THEN")
            || w.eq_ignore_ascii_case("ELSE"))
    {
        st.reset_open();
        return Ok(());
    }
    if st.after_value {
        return step_word_after_value(w, st);
    }
    let was_cast = st.in_cast_type;
    let was_at_time = st.prev_at_time;
    st.reset_open();
    if was_at_time && w.eq_ignore_ascii_case("TIME") {
        st.prev_type_lit = true;
        st.after_value = true;
        return Ok(());
    }
    if is_rhs_prefix_kw(w) {
        return Ok(());
    }
    st.after_value = true;
    st.prev_callable = true;
    st.in_cast_type = was_cast;
    st.prev_type_lit = is_type_lit_prefix(w);
    st.prev_interval = w.eq_ignore_ascii_case("INTERVAL");
    Ok(())
}

fn step_word_after_value(w: &str, st: &mut RhsState) -> Result<(), FileSkipReason> {
    if is_rhs_infix_kw(w) {
        let is_at = w.eq_ignore_ascii_case("AT");
        st.reset_open();
        st.prev_at_time = is_at;
        return Ok(());
    }
    if st.interval_unit && w.eq_ignore_ascii_case("TO") {
        st.reset_open();
        st.interval_unit = true;
        return Ok(());
    }
    if st.interval_unit && is_interval_unit_kw(w) {
        st.reset_value(false);
        st.interval_unit = true;
        return Ok(());
    }
    if st.in_cast_type && is_cast_type_continuation(w) {
        st.reset_value(true);
        st.in_cast_type = true;
        return Ok(());
    }
    if st.prev_type_lit && is_type_lit_continuation(w) {
        if w.eq_ignore_ascii_case("ZONE") {
            st.reset_open();
        } else {
            st.reset_value(false);
            st.prev_type_lit = true;
        }
        return Ok(());
    }
    Err(FileSkipReason::ParseError)
}

fn validate_comma_scalar_items(
    source: &str,
    inner: &[Tok],
    nested_depth: usize,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if inner.is_empty() {
        return Ok(());
    }
    let (mut depth, mut bdepth, mut start) = (0usize, 0usize, 0usize);
    for (idx, tok) in inner.iter().enumerate() {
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
                validate_rhs_scalar_tokens(source, &inner[start..idx], nested_depth, deadline)?;
                start = idx + 1;
            }
            _ => {}
        }
    }
    validate_rhs_scalar_tokens(source, &inner[start..], nested_depth, deadline)
}

pub(super) fn find_matching_rbracket(
    source: &str,
    tokens: &[Tok],
    lbracket_idx: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut pdepth, mut bdepth) = (0usize, 0usize);
    for (offset, tok) in tokens[lbracket_idx..].iter().enumerate() {
        if offset > 0 && offset.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => pdepth += 1,
            TokKind::RParen => pdepth = pdepth.saturating_sub(1),
            TokKind::Other if pdepth == 0 && is_other(source, *tok, "[") => bdepth += 1,
            TokKind::Other if pdepth == 0 && is_other(source, *tok, "]") => {
                bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
                if bdepth == 0 {
                    return Ok(lbracket_idx + offset);
                }
            }
            _ => {}
        }
    }
    Err(FileSkipReason::ParseError)
}

#[inline]
pub(super) fn is_other(source: &str, tok: Tok, sym: &str) -> bool {
    tok.kind == TokKind::Other && &source[tok.start..tok.end] == sym
}

fn is_rhs_infix_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const INFIX: &[&str] = &[
        "AND", "OR", "XOR", "IS", "NOT", "IN", "BETWEEN", "LIKE", "ILIKE", "SIMILAR", "REGEXP",
        "RLIKE", "GLOB", "MATCH", "ESCAPE", "COLLATE", "AT", "DIV", "MOD", "SOUNDS", "OVER",
        "FILTER", "WITHIN", "MEMBER", "SUBMULTISET",
    ];
    INFIX.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

fn is_rhs_prefix_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const PREFIX: &[&str] = &[
        "NOT", "EXISTS", "ANY", "ALL", "SOME", "UNIQUE", "DISTINCT", "FROM", "TO", "GROUP",
        "SIMILAR", "LIKE", "ILIKE", "IN", "BETWEEN", "IS", "ESCAPE", "COLLATE", "AT", "SOUNDS",
        "REGEXP", "RLIKE", "GLOB", "MATCH", "OPERATOR", "ONLY", "LATERAL", "ARRAY", "ROW",
        "STRUCT", "MAP", "BINARY", "NATIONAL", "NCHAR",
    ];
    PREFIX.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

fn is_type_lit_prefix(w: &str) -> bool {
    #[rustfmt::skip]
    const TYPES: &[&str] = &[
        "DATE", "TIME", "TIMESTAMP", "INTERVAL", "NUMERIC", "DECIMAL", "JSON", "JSONB", "UUID",
        "INET", "CIDR", "BYTEA", "BIT", "VARBIT", "CHAR", "VARCHAR", "TEXT", "INT", "INTEGER",
        "BIGINT", "SMALLINT", "FLOAT", "REAL", "DOUBLE", "BOOLEAN", "BOOL", "CHARACTER",
    ];
    TYPES.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

fn is_type_lit_continuation(w: &str) -> bool {
    #[rustfmt::skip]
    const CONT: &[&str] = &["WITH", "WITHOUT", "TIME", "ZONE", "PRECISION", "VARYING", "LOCAL"];
    CONT.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

fn is_cast_type_continuation(w: &str) -> bool {
    #[rustfmt::skip]
    const CONT: &[&str] = &[
        "PRECISION", "VARYING", "WITH", "WITHOUT", "TIME", "ZONE", "UNSIGNED", "SIGNED",
        "CHARACTER", "SET", "INT", "INTEGER", "DOUBLE", "LOCAL",
    ];
    CONT.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

fn is_interval_unit_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const UNITS: &[&str] = &[
        "YEAR", "YEARS", "MONTH", "MONTHS", "WEEK", "WEEKS", "DAY", "DAYS", "HOUR", "HOURS",
        "MINUTE", "MINUTES", "SECOND", "SECONDS", "MILLISECOND", "MILLISECONDS", "MICROSECOND",
        "MICROSECONDS",
    ];
    UNITS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}
