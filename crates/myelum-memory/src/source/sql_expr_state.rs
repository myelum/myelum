//! Shared operand-adjacency state machine for `validate_expr_slice` / `validate_strict_expr_slice`.

use crate::source::paths::FileSkipReason;
use crate::source::sql_assign_kw::{
    is_cast_type_continuation, is_interval_unit_kw, is_type_lit_continuation, is_type_lit_prefix,
};
use crate::source::sql_expr_kw::{
    PendingKw, PendingWordAction, can_start_operand, classify_infix_kw, is_clause_str_prefix,
    is_infix_only_reserved_kw, is_non_strict_dangling_kw, is_postfix_null_kw, is_strict_prefix_kw,
    next_continues_interval, next_is_interval_unit, step_pending_word,
};
use crate::source::sql_expr_rules::{
    CaseFrame, check_case_between, is_bad_after_op_or_kw, is_dangling_expr_kw, mark_case_head,
    step_between_infix, step_case_kw, step_expr_other,
};
use crate::source::sql_lexer::{Tok, TokKind};

#[derive(Default)]
pub(super) struct ExprState {
    pub(super) case_stack: Vec<CaseFrame>,
    pub(super) between_scopes: Vec<(usize, usize)>,
    pub(super) bdepth: usize,
    pub(super) expect_operand: bool,
    pub(super) prev_callable: bool,
    pub(super) prev_type_lit: bool,
    pub(super) prev_interval: bool,
    pub(super) interval_unit: bool,
    pub(super) need_interval_unit: bool,
    pub(super) in_cast_type: bool,
    pub(super) pending_kw: PendingKw,
    pub(super) prev_clause_num: bool,
    pub(super) prev_clause_str: bool,
    pub(super) prev_str_line: Option<u32>,
}

impl ExprState {
    pub(super) fn new() -> Self {
        Self {
            expect_operand: true,
            ..Self::default()
        }
    }

    pub(super) fn is_strict(&self, strict: bool) -> bool {
        strict || !self.case_stack.is_empty()
    }

    pub(super) fn scope(&self) -> (usize, usize) {
        (self.case_stack.len(), self.bdepth)
    }

    fn reset(&mut self, expect_operand: bool, callable: bool) {
        let case_stack = std::mem::take(&mut self.case_stack);
        let between_scopes = std::mem::take(&mut self.between_scopes);
        let bdepth = self.bdepth;
        *self = Self {
            case_stack,
            between_scopes,
            bdepth,
            expect_operand,
            prev_callable: callable,
            ..Self::default()
        };
    }

    pub(super) fn reset_open(&mut self) {
        self.reset(true, false);
    }

    pub(super) fn reset_value(&mut self, callable: bool) {
        self.reset(false, callable);
    }

    pub(super) fn step_comma(
        &mut self,
        next: Option<&Tok>,
        allow_list: bool,
    ) -> Result<(), FileSkipReason> {
        let in_case = self
            .case_stack
            .last()
            .is_some_and(|f| self.bdepth == f.bdepth);
        if in_case
            || self.between_scopes.last() == Some(&self.scope())
            || (!allow_list && self.bdepth == 0)
            || self.expect_operand
            || self.need_interval_unit
            || self.pending_kw != PendingKw::None
        {
            return Err(FileSkipReason::ParseError);
        }
        if next.is_none_or(|n| n.kind == TokKind::Comma) {
            return Err(FileSkipReason::ParseError);
        }
        self.reset_open();
        Ok(())
    }

    pub(super) fn step_dot(&mut self) -> Result<(), FileSkipReason> {
        if self.need_interval_unit || self.pending_kw != PendingKw::None {
            return Err(FileSkipReason::ParseError);
        }
        mark_case_head(&mut self.case_stack);
        let (keep_iv, keep_cast) = (self.prev_interval, self.in_cast_type);
        self.reset_open();
        self.prev_interval = keep_iv;
        self.in_cast_type = keep_cast;
        Ok(())
    }

    pub(super) fn finish_lparen(&mut self) {
        let (was_iv, was_cast) = (self.prev_interval, self.in_cast_type);
        self.reset_value(false);
        self.in_cast_type = was_cast;
        self.interval_unit = was_iv;
        self.need_interval_unit = was_iv;
    }

    pub(super) fn is_complete(&self) -> bool {
        self.case_stack.is_empty()
            && self.between_scopes.is_empty()
            && self.bdepth == 0
            && !self.expect_operand
            && !self.need_interval_unit
            && self.pending_kw == PendingKw::None
    }
}

/// Steps a `TokKind::Other` token (brackets or operators), updating `ExprState`.
pub(super) fn step_state_other(
    source: &str,
    slice: &[Tok],
    i: usize,
    allow_wildcard: bool,
    st: &mut ExprState,
) -> Result<usize, FileSkipReason> {
    if st.need_interval_unit
        || !st.pending_kw.allows_expr_start()
        || (&source[slice[i].start..slice[i].end] == "]"
            && st.between_scopes.last() == Some(&st.scope()))
    {
        return Err(FileSkipReason::ParseError);
    }
    let (next_i, next_exp, mark_head) = step_expr_other(
        source,
        slice,
        i,
        st.expect_operand,
        allow_wildcard,
        &mut st.bdepth,
    )?;
    if mark_head {
        mark_case_head(&mut st.case_stack);
    }
    let span = &source[slice[i].start..slice[next_i - 1].end];
    let keep_iv = st.prev_interval && matches!(span, "+" | "-");
    let entering_cast = span == "::";
    let keep_cast = st.in_cast_type && span == "[]";
    if next_exp {
        st.reset_open();
        st.in_cast_type = entering_cast;
        st.prev_interval = keep_iv;
    } else {
        st.reset_value(false);
        st.in_cast_type = keep_cast;
    }
    Ok(next_i)
}

/// Steps a `Number`, `StringLit`, or `QuotedIdent` token, rejecting adjacent operands.
pub(super) fn step_state_atom(
    source: &str,
    slice: &[Tok],
    i: usize,
    strict: bool,
    st: &mut ExprState,
) -> Result<(), FileSkipReason> {
    if st.need_interval_unit || !st.pending_kw.allows_atom(slice[i].kind) {
        return Err(FileSkipReason::ParseError);
    }
    let tok = slice[i];
    if st.pending_kw == PendingKw::Over {
        mark_case_head(&mut st.case_stack);
        st.reset_value(false);
        return Ok(());
    }
    let strict_here = st.is_strict(strict);
    let was_iv = st.prev_interval;
    mark_case_head(&mut st.case_stack);
    match tok.kind {
        TokKind::Number => {
            if !st.expect_operand && !was_iv && !(!strict_here && st.prev_clause_num) {
                return Err(FileSkipReason::ParseError);
            }
            st.reset_value(false);
            st.interval_unit = was_iv;
            st.need_interval_unit = was_iv;
        }
        TokKind::StringLit => {
            let multiline = st.prev_str_line.is_some_and(|l| l < tok.line);
            if !st.expect_operand
                && !st.prev_type_lit
                && !multiline
                && !(!strict_here && st.prev_clause_str)
            {
                return Err(FileSkipReason::ParseError);
            }
            st.reset_value(false);
            st.interval_unit = was_iv;
            st.prev_str_line = Some(tok.line);
        }
        TokKind::QuotedIdent => {
            if was_iv && next_continues_interval(source, slice, i) {
                st.reset_value(true);
                st.prev_interval = true;
                return Ok(());
            }
            if was_iv && next_is_interval_unit(source, slice, i) {
                st.reset_value(true);
                st.interval_unit = true;
                st.need_interval_unit = true;
                return Ok(());
            }
            if !st.expect_operand && strict_here {
                return Err(FileSkipReason::ParseError);
            }
            st.reset_value(true);
        }
        _ => return Err(FileSkipReason::ParseError),
    }
    Ok(())
}

/// Steps a `TokKind::Word` token, handling `CASE`, infix/prefix keywords, interval units, casts,
/// and rejecting adjacent operands inside strict expressions and `CASE` blocks.
pub(super) fn step_state_word(
    source: &str,
    slice: &[Tok],
    i: usize,
    strict: bool,
    st: &mut ExprState,
) -> Result<(), FileSkipReason> {
    let w = &source[slice[i].start..slice[i].end];
    let next = slice.get(i + 1);
    let strict_here = st.is_strict(strict);
    let prev_scope = st.scope();
    if let Some(is_end) = step_case_kw(
        w,
        &mut st.case_stack,
        !st.expect_operand,
        st.bdepth,
        strict_here,
    )? {
        if st.need_interval_unit || !st.pending_kw.allows_expr_start() {
            return Err(FileSkipReason::ParseError);
        }
        check_case_between(w, prev_scope, &st.between_scopes)?;
        if is_end {
            st.reset_value(false);
        } else {
            st.reset_open();
        }
        return Ok(());
    }
    mark_case_head(&mut st.case_stack);
    if st.need_interval_unit {
        if is_interval_unit_kw(w) {
            st.reset_value(false);
            st.interval_unit = true;
            return Ok(());
        }
        return Err(FileSkipReason::ParseError);
    }
    if st.pending_kw != PendingKw::None {
        match step_pending_word(st.pending_kw, w, strict_here)? {
            PendingWordAction::Open(next_pending) => {
                if is_bad_after_op_or_kw(source, next) {
                    return Err(FileSkipReason::ParseError);
                }
                step_between_infix(
                    "",
                    next_pending == PendingKw::Between,
                    st.scope(),
                    &mut st.between_scopes,
                )?;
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
    if st.prev_interval {
        if next_continues_interval(source, slice, i) {
            st.reset_value(true);
            st.prev_interval = true;
            return Ok(());
        }
        if next_is_interval_unit(source, slice, i) {
            st.reset_value(false);
            st.interval_unit = true;
            st.need_interval_unit = true;
            return Ok(());
        }
    }
    if !st.expect_operand {
        return step_word_after_value(source, w, next, strict_here, st);
    }
    step_word_expecting_operand(source, w, next, strict_here, st)
}

fn step_word_after_value(
    source: &str,
    w: &str,
    next: Option<&Tok>,
    strict_here: bool,
    st: &mut ExprState,
) -> Result<(), FileSkipReason> {
    if is_postfix_null_kw(w) {
        st.reset_value(false);
        return Ok(());
    }
    if let Some(pending) = classify_infix_kw(w) {
        if is_bad_after_op_or_kw(source, next) {
            return Err(FileSkipReason::ParseError);
        }
        step_between_infix(
            w,
            pending == PendingKw::Between,
            st.scope(),
            &mut st.between_scopes,
        )?;
        st.reset_open();
        st.pending_kw = pending;
        return Ok(());
    }
    if !strict_here && is_non_strict_dangling_kw(w) {
        if is_bad_after_op_or_kw(source, next) || st.between_scopes.last() == Some(&st.scope()) {
            return Err(FileSkipReason::ParseError);
        }
        st.reset_open();
        return Ok(());
    }
    if st.interval_unit && w.eq_ignore_ascii_case("TO") {
        if is_bad_after_op_or_kw(source, next) {
            return Err(FileSkipReason::ParseError);
        }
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
    if strict_here {
        return Err(FileSkipReason::ParseError);
    }
    st.reset_value(true);
    set_word_hints(w, st);
    Ok(())
}

fn step_word_expecting_operand(
    source: &str,
    w: &str,
    next: Option<&Tok>,
    strict_here: bool,
    st: &mut ExprState,
) -> Result<(), FileSkipReason> {
    if w.eq_ignore_ascii_case("AND") || w.eq_ignore_ascii_case("OR") {
        return Err(FileSkipReason::ParseError);
    }
    if strict_here && is_infix_only_reserved_kw(w) {
        return Err(FileSkipReason::ParseError);
    }
    let was_cast = st.in_cast_type;
    st.reset_open();
    if w.eq_ignore_ascii_case("NOT") {
        if is_bad_after_op_or_kw(source, next) {
            return Err(FileSkipReason::ParseError);
        }
        return Ok(());
    }
    if !strict_here && is_dangling_expr_kw(w) {
        if is_bad_after_op_or_kw(source, next) {
            return Err(FileSkipReason::ParseError);
        }
        return Ok(());
    }
    if next.is_some_and(|n| can_start_operand(source, *n))
        && !is_bad_after_op_or_kw(source, next)
        && (is_strict_prefix_kw(w) || (!strict_here && is_non_strict_prefix_kw(w)))
    {
        return Ok(());
    }
    st.expect_operand = false;
    st.prev_callable = true;
    st.in_cast_type = was_cast;
    set_word_hints(w, st);
    Ok(())
}

fn set_word_hints(w: &str, st: &mut ExprState) {
    st.prev_type_lit = is_type_lit_prefix(w);
    st.prev_interval = w.eq_ignore_ascii_case("INTERVAL");
    st.prev_clause_num = is_clause_num_prefix(w);
    st.prev_clause_str = is_clause_str_prefix(w);
}

fn is_non_strict_prefix_kw(w: &str) -> bool {
    const KWS: &[&str] = &["DISTINCT", "ONLY", "LATERAL", "OPERATOR"];
    KWS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

fn is_clause_num_prefix(w: &str) -> bool {
    #[rustfmt::skip]
    const KWS: &[&str] = &[
        "DEFAULT", "LIMIT", "OFFSET", "FETCH", "FIRST", "NEXT", "TOP", "ROWS", "RANGE", "GROUPS",
        "BY", "FOR", "TO", "PLACING", "START", "INCREMENT", "MINVALUE", "MAXVALUE", "CACHE",
        "RESTART", "AUTO_INCREMENT", "RETURN", "USING", "VALUES", "VALUE", "CHECK", "GENERATED",
        "WITH", "NO", "PRECISION",
    ];
    KWS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}
