//! Strict RHS scalar-token and bracket validator for SQL `SET` assignments, rejecting juxtaposed
//! value operands (e.g. `SET a = 1 b = 2`) while allowing valid arrays, casts, intervals, and CASE.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign::{ItemMode, find_matching_rbracket, find_top_level_kw, is_other};
use crate::source::sql_assign_kw::{
    can_precede_clause, find_last_top_level_kw, is_cast_type_continuation, is_interval_unit_kw,
    is_subquery_head, is_type_lit_continuation, is_type_lit_prefix, validate_bracket_items,
    validate_comma_items,
};
use crate::source::sql_assign_special::validate_special_paren;
use crate::source::sql_clauses::validate_query_body;
use crate::source::sql_expr_kw::{
    PendingKw, PendingWordAction, can_start_operand, classify_infix_kw, is_infix_only_reserved_kw,
    is_postfix_null_kw, is_strict_prefix_kw, next_continues_interval, next_is_interval_unit,
    step_pending_word,
};
use crate::source::sql_expr_rules::{
    CaseFrame, is_bad_after_op_or_kw, mark_case_head, step_case_kw, step_other_op,
};
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::find_matching_rparen;

const MAX_NESTING_DEPTH: usize = 64;

#[derive(Default)]
struct RhsState {
    case_stack: Vec<CaseFrame>,
    after_value: bool,
    prev_callable: bool,
    prev_type_lit: bool,
    prev_interval: bool,
    interval_unit: bool,
    need_interval_unit: bool,
    in_cast_type: bool,
    pending_kw: PendingKw,
}

impl RhsState {
    fn reset_value(&mut self, callable: bool) {
        let case_stack = std::mem::take(&mut self.case_stack);
        *self = Self {
            case_stack,
            after_value: true,
            prev_callable: callable,
            ..Self::default()
        };
    }

    fn reset_open(&mut self) {
        let case_stack = std::mem::take(&mut self.case_stack);
        *self = Self {
            case_stack,
            ..Self::default()
        };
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
        if st.need_interval_unit && tok.kind != TokKind::Word {
            return Err(FileSkipReason::ParseError);
        }
        match tok.kind {
            TokKind::LParen => {
                mark_case_head(&mut st.case_stack);
                i = step_rhs_lparen(source, slice, i, nested_depth, &mut st, deadline)?;
                continue;
            }
            TokKind::Other if is_other(source, tok, "[") => {
                i = step_rhs_lbracket(source, slice, i, nested_depth, &mut st, deadline)?;
                continue;
            }
            TokKind::Other if is_other(source, tok, "]") => {
                return Err(FileSkipReason::ParseError);
            }
            TokKind::Comma | TokKind::RParen | TokKind::Semi => {
                return Err(FileSkipReason::ParseError);
            }
            TokKind::Dot => {
                if st.pending_kw != PendingKw::None {
                    return Err(FileSkipReason::ParseError);
                }
                mark_case_head(&mut st.case_stack);
                let keep = st.prev_interval;
                st.reset_open();
                st.prev_interval = keep;
            }
            TokKind::Other => {
                if !st.pending_kw.allows_expr_start() {
                    return Err(FileSkipReason::ParseError);
                }
                mark_case_head(&mut st.case_stack);
                i = step_rhs_other(source, slice, i, &mut st)?;
                continue;
            }
            TokKind::Number | TokKind::StringLit | TokKind::QuotedIdent => {
                if !st.pending_kw.allows_atom(tok.kind) {
                    return Err(FileSkipReason::ParseError);
                }
                mark_case_head(&mut st.case_stack);
                if st.pending_kw == PendingKw::Over {
                    st.reset_value(false);
                } else {
                    step_rhs_literal(source, slice, i, &mut st)?;
                }
            }
            TokKind::Word => step_rhs_word_tok(source, slice, i, &mut st)?,
        }
        i += 1;
    }
    (st.case_stack.is_empty()
        && !st.need_interval_unit
        && st.pending_kw == PendingKw::None
        && (slice.is_empty() || st.after_value))
        .then_some(())
        .ok_or(FileSkipReason::ParseError)
}

fn step_rhs_lbracket(
    source: &str,
    slice: &[Tok],
    i: usize,
    nested_depth: usize,
    st: &mut RhsState,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    if !st.pending_kw.allows_expr_start() {
        return Err(FileSkipReason::ParseError);
    }
    mark_case_head(&mut st.case_stack);
    let was_interval = st.prev_interval;
    let close = find_matching_rbracket(source, slice, i, deadline)?;
    validate_bracket_items(source, &slice[i + 1..close], nested_depth + 1, deadline)?;
    st.reset_value(false);
    st.interval_unit = was_interval;
    st.need_interval_unit = was_interval;
    Ok(close + 1)
}

fn step_rhs_word_tok(
    source: &str,
    slice: &[Tok],
    i: usize,
    st: &mut RhsState,
) -> Result<(), FileSkipReason> {
    if st.prev_interval && next_continues_interval(source, slice, i) {
        mark_case_head(&mut st.case_stack);
        st.reset_value(true);
        st.prev_interval = true;
        return Ok(());
    }
    if st.prev_interval && next_is_interval_unit(source, slice, i) {
        mark_case_head(&mut st.case_stack);
        st.reset_value(false);
        st.interval_unit = true;
        st.need_interval_unit = true;
        return Ok(());
    }
    let tok = slice[i];
    step_rhs_word(source, &source[tok.start..tok.end], slice.get(i + 1), st)
}

fn step_rhs_lparen(
    source: &str,
    slice: &[Tok],
    i: usize,
    nested_depth: usize,
    st: &mut RhsState,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    if !st.pending_kw.allows_lparen() || (st.after_value && !st.prev_callable && !st.prev_interval)
    {
        return Err(FileSkipReason::ParseError);
    }
    let is_call = st.after_value && st.prev_callable;
    let was_interval = st.prev_interval;
    let close = find_matching_rparen(slice, i, deadline)?;
    let inner = &slice[i + 1..close];
    let prev = i.checked_sub(1).map(|p| slice[p]);
    let handled = match prev {
        Some(p) if p.kind == TokKind::Word => validate_special_paren(
            source,
            &source[p.start..p.end],
            inner,
            nested_depth + 1,
            deadline,
        )?,
        _ => false,
    };
    if !handled && !inner.is_empty() {
        if is_subquery_head(source, inner) {
            if !is_word_ci(source, inner[0], "TABLE") {
                validate_query_body(source, inner, deadline)?;
            }
        } else {
            let allow_sep = is_call
                && prev.is_some_and(|p| {
                    p.kind == TokKind::Word && is_word_ci(source, p, "GROUP_CONCAT")
                });
            validate_call_arg_list(
                source,
                inner,
                nested_depth + 1,
                is_call,
                allow_sep,
                deadline,
            )?;
        }
    }
    st.reset_value(false);
    st.interval_unit = was_interval;
    st.need_interval_unit = was_interval;
    Ok(close + 1)
}

fn step_rhs_other(
    source: &str,
    slice: &[Tok],
    i: usize,
    st: &mut RhsState,
) -> Result<usize, FileSkipReason> {
    let (next_i, next_expect) = step_other_op(source, slice, i, !st.after_value, false, 0)?;
    let span = &source[slice[i].start..slice[next_i - 1].end];
    let keep_interval = st.prev_interval && matches!(span, "+" | "-");
    let entering_cast = span == "::";
    if next_expect {
        st.reset_open();
    } else {
        st.reset_value(false);
    }
    st.in_cast_type = entering_cast;
    st.prev_interval = keep_interval;
    Ok(next_i)
}

fn step_rhs_literal(
    source: &str,
    slice: &[Tok],
    i: usize,
    st: &mut RhsState,
) -> Result<(), FileSkipReason> {
    let tok = slice[i];
    let was_interval = st.prev_interval;
    match tok.kind {
        TokKind::Number => {
            if st.after_value && !was_interval {
                return Err(FileSkipReason::ParseError);
            }
            st.reset_value(false);
            st.interval_unit = was_interval;
            st.need_interval_unit = was_interval;
        }
        TokKind::StringLit => {
            if st.after_value && !st.prev_type_lit {
                return Err(FileSkipReason::ParseError);
            }
            st.reset_value(false);
            st.interval_unit = was_interval;
        }
        TokKind::QuotedIdent => {
            if was_interval && next_continues_interval(source, slice, i) {
                st.reset_value(true);
                st.prev_interval = true;
                return Ok(());
            }
            if st.after_value && !(was_interval && next_is_interval_unit(source, slice, i)) {
                return Err(FileSkipReason::ParseError);
            }
            st.reset_value(true);
            st.interval_unit = was_interval;
            st.need_interval_unit = was_interval;
        }
        _ => {}
    }
    Ok(())
}

fn validate_call_arg_list(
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

fn step_rhs_word(
    source: &str,
    w: &str,
    next: Option<&Tok>,
    st: &mut RhsState,
) -> Result<(), FileSkipReason> {
    if let Some(is_end) = step_case_kw(w, &mut st.case_stack, st.after_value, 0, true)? {
        if !st.pending_kw.allows_expr_start() {
            return Err(FileSkipReason::ParseError);
        }
        if is_end {
            st.reset_value(false);
        } else {
            st.reset_open();
        }
        return Ok(());
    }
    mark_case_head(&mut st.case_stack);
    if st.pending_kw != PendingKw::None {
        match step_pending_word(st.pending_kw, w, true)? {
            PendingWordAction::Open(next_pending) => {
                st.reset_open();
                st.pending_kw = next_pending;
                return Ok(());
            }
            PendingWordAction::CompleteValue => {
                st.reset_value(false);
                return Ok(());
            }
            PendingWordAction::FallthroughOperand => {
                st.pending_kw = PendingKw::None;
            }
        }
    }
    if st.after_value {
        return step_word_after_value(w, st);
    }
    if is_infix_only_reserved_kw(w) {
        return Err(FileSkipReason::ParseError);
    }
    let was_cast = st.in_cast_type;
    st.reset_open();
    if w.eq_ignore_ascii_case("NOT")
        || (next.is_some_and(|n| can_start_operand(source, *n))
            && !is_bad_after_op_or_kw(source, next)
            && is_strict_prefix_kw(w))
    {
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
    if st.need_interval_unit {
        if is_interval_unit_kw(w) {
            st.reset_value(false);
            st.interval_unit = true;
            return Ok(());
        }
        return Err(FileSkipReason::ParseError);
    }
    if is_postfix_null_kw(w) {
        st.reset_value(false);
        return Ok(());
    }
    if let Some(pending) = classify_infix_kw(w) {
        st.reset_open();
        st.pending_kw = pending;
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
