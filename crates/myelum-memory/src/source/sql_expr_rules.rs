//! Shared strict SQL `CASE` state machine, multi-char operator & `*` wildcard/multiplication
//! validation, and expression keyword helpers.

use crate::source::paths::FileSkipReason;
use crate::source::sql_lexer::{Tok, TokKind, is_word_ci};

const MAX_CASE_DEPTH: usize = 64;

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum CaseStage {
    Init,
    Head,
    When,
    Then,
    Else,
}

pub(super) fn mark_case_head(stack: &mut [CaseStage]) {
    if let Some(top @ CaseStage::Init) = stack.last_mut() {
        *top = CaseStage::Head;
    }
}

/// Steps a `CASE`/`WHEN`/`THEN`/`ELSE`/`END` keyword on `stack`.
/// Returns `Ok(None)` if `w` is not a `CASE` clause keyword, `Ok(Some(true))` on `END` (value),
/// or `Ok(Some(false))` on `CASE`/`WHEN`/`THEN`/`ELSE` (expects expression).
pub(super) fn step_case_kw(
    w: &str,
    stack: &mut Vec<CaseStage>,
    has_val: bool,
    reject_case_after_val: bool,
) -> Result<Option<bool>, FileSkipReason> {
    if w.eq_ignore_ascii_case("CASE") {
        if (reject_case_after_val && has_val) || stack.len() >= MAX_CASE_DEPTH {
            return Err(FileSkipReason::ParseError);
        }
        mark_case_head(stack);
        stack.push(CaseStage::Init);
        return Ok(Some(false));
    }
    if w.eq_ignore_ascii_case("WHEN") {
        return match stack.last_mut() {
            Some(s @ CaseStage::Init) => {
                *s = CaseStage::When;
                Ok(Some(false))
            }
            Some(s @ (CaseStage::Head | CaseStage::Then)) if has_val => {
                *s = CaseStage::When;
                Ok(Some(false))
            }
            _ => Err(FileSkipReason::ParseError),
        };
    }
    if w.eq_ignore_ascii_case("THEN") {
        return match stack.last_mut() {
            Some(s @ CaseStage::When) if has_val => {
                *s = CaseStage::Then;
                Ok(Some(false))
            }
            _ => Err(FileSkipReason::ParseError),
        };
    }
    if w.eq_ignore_ascii_case("ELSE") {
        return match stack.last_mut() {
            Some(s @ CaseStage::Then) if has_val => {
                *s = CaseStage::Else;
                Ok(Some(false))
            }
            _ => Err(FileSkipReason::ParseError),
        };
    }
    if w.eq_ignore_ascii_case("END") {
        return match stack.pop() {
            Some(CaseStage::Then | CaseStage::Else) if has_val => Ok(Some(true)),
            _ => Err(FileSkipReason::ParseError),
        };
    }
    Ok(None)
}

/// Steps a `TokKind::Other` token (including `[` / `]` brackets) inside `validate_expr_slice`.
/// Returns `Ok((next_idx, expect_operand, mark_case_head))`.
pub(super) fn step_expr_other(
    source: &str,
    slice: &[Tok],
    i: usize,
    expect_operand: bool,
    allow_wildcard: bool,
    bdepth: &mut usize,
) -> Result<(usize, bool, bool), FileSkipReason> {
    let sym = &source[slice[i].start..slice[i].end];
    if sym == "[" {
        let empty_suffix = !expect_operand
            && slice
                .get(i + 1)
                .is_some_and(|n| n.kind == TokKind::Other && &source[n.start..n.end] == "]");
        if empty_suffix {
            return Ok((i + 2, false, true));
        }
        *bdepth += 1;
        return Ok((i + 1, true, true));
    }
    if sym == "]" {
        if expect_operand {
            return Err(FileSkipReason::ParseError);
        }
        *bdepth = bdepth.checked_sub(1).ok_or(FileSkipReason::ParseError)?;
        return Ok((i + 1, false, false));
    }
    let (next_i, next_exp) =
        step_other_op(source, slice, i, expect_operand, allow_wildcard, *bdepth)?;
    Ok((next_i, next_exp, true))
}

/// Steps one or more adjacent `TokKind::Other` operator tokens at `i` (excluding `[` / `]`),
/// enforcing operand/operator state and wildcard rules. Returns `Ok((next_idx, expect_operand))`.
pub(super) fn step_other_op(
    source: &str,
    slice: &[Tok],
    i: usize,
    expect_operand: bool,
    allow_wildcard: bool,
    bdepth: usize,
) -> Result<(usize, bool), FileSkipReason> {
    if let Some(res) = try_multi_char_op(source, slice, i, expect_operand)? {
        return Ok(res);
    }
    let sym = &source[slice[i].start..slice[i].end];
    let next = slice.get(i + 1);
    match sym {
        "*" => step_star_op(source, slice, i, expect_operand, allow_wildcard),
        "+" | "-" | "~" | "!" | "@" | "#" => {
            if is_bad_after_op_or_kw(source, next) {
                return Err(FileSkipReason::ParseError);
            }
            Ok((i + 1, true))
        }
        "/" | "%" | "=" | "<" | ">" | "|" | "&" | "^" => {
            if expect_operand || is_bad_after_op_or_kw(source, next) {
                return Err(FileSkipReason::ParseError);
            }
            Ok((i + 1, true))
        }
        "?" => {
            if expect_operand {
                Ok((i + 1, false))
            } else if is_bad_after_op_or_kw(source, next) {
                Err(FileSkipReason::ParseError)
            } else {
                Ok((i + 1, true))
            }
        }
        "$" => {
            let ok = expect_operand
                && next.is_some_and(|n| {
                    slice[i].end == n.start && matches!(n.kind, TokKind::Number | TokKind::Word)
                });
            ok.then_some((i + 1, true))
                .ok_or(FileSkipReason::ParseError)
        }
        ":" => step_colon_op(source, slice, i, expect_operand, bdepth),
        _ => Err(FileSkipReason::ParseError),
    }
}

fn try_multi_char_op(
    source: &str,
    slice: &[Tok],
    i: usize,
    expect_operand: bool,
) -> Result<Option<(usize, bool)>, FileSkipReason> {
    let mut adj = 1usize;
    while adj < 4
        && i + adj < slice.len()
        && slice[i + adj].kind == TokKind::Other
        && slice[i + adj - 1].end == slice[i + adj].start
    {
        adj += 1;
    }
    for len in (2..=adj).rev() {
        let op = &source[slice[i].start..slice[i + len - 1].end];
        let next = slice.get(i + len);
        if matches!(op, "|/" | "||/") {
            if !expect_operand || is_bad_after_op_or_kw(source, next) {
                return Err(FileSkipReason::ParseError);
            }
            return Ok(Some((i + len, true)));
        }
        if op == "@@" {
            if !expect_operand {
                return (!is_bad_after_op_or_kw(source, next))
                    .then_some(Some((i + len, true)))
                    .ok_or(FileSkipReason::ParseError);
            }
            let sysvar =
                next.is_some_and(|n| slice[i + len - 1].end == n.start && n.kind == TokKind::Word);
            return sysvar
                .then_some(Some((i + len, true)))
                .ok_or(FileSkipReason::ParseError);
        }
        if op == "##" {
            let tmp = expect_operand
                && next
                    .is_some_and(|n| slice[i + len - 1].end == n.start && n.kind == TokKind::Word);
            return tmp
                .then_some(Some((i + len, true)))
                .ok_or(FileSkipReason::ParseError);
        }
        if is_multi_binary_op(op) {
            if expect_operand || is_bad_after_op_or_kw(source, next) {
                return Err(FileSkipReason::ParseError);
            }
            return Ok(Some((i + len, true)));
        }
    }
    Ok(None)
}

fn is_multi_binary_op(op: &str) -> bool {
    matches!(
        op,
        "!=" | "<>"
            | "<="
            | ">="
            | "=="
            | ":="
            | "=>"
            | "::"
            | "||"
            | "&&"
            | "<<"
            | ">>"
            | "->"
            | "->>"
            | "#>"
            | "#>>"
            | "@>"
            | "<@"
            | "?&"
            | "?|"
            | "!~"
            | "~*"
            | "!~*"
            | "~~"
            | "!~~"
            | "~~*"
            | "!~~*"
            | "<->"
            | "<=>"
            | "+="
            | "-="
            | "*="
            | "/="
            | "%="
            | "&="
            | "|="
            | "^="
    )
}

fn step_star_op(
    source: &str,
    slice: &[Tok],
    i: usize,
    expect_operand: bool,
    allow_wildcard: bool,
) -> Result<(usize, bool), FileSkipReason> {
    let next = slice.get(i + 1);
    if !expect_operand {
        return (!is_bad_after_mul(source, next))
            .then_some((i + 1, true))
            .ok_or(FileSkipReason::ParseError);
    }
    if !allow_wildcard {
        return Err(FileSkipReason::ParseError);
    }
    let prev = i.checked_sub(1).map(|p| slice[p]);
    let valid_prev = match prev {
        None => true,
        Some(p) if p.kind == TokKind::Comma => true,
        Some(p) if p.kind == TokKind::Dot => {
            i >= 2 && matches!(slice[i - 2].kind, TokKind::Word | TokKind::QuotedIdent)
        }
        _ => false,
    };
    let valid_next = next.is_none_or(|n| n.kind == TokKind::Comma);
    (valid_prev && valid_next)
        .then_some((i + 1, false))
        .ok_or(FileSkipReason::ParseError)
}

fn step_colon_op(
    source: &str,
    slice: &[Tok],
    i: usize,
    expect_operand: bool,
    bdepth: usize,
) -> Result<(usize, bool), FileSkipReason> {
    let next = slice.get(i + 1);
    if bdepth > 0 {
        if next.is_some_and(|n| n.kind == TokKind::Other && &source[n.start..n.end] == "]") {
            return Ok((i + 1, false));
        }
        if is_bad_after_op_or_kw(source, next) {
            return Err(FileSkipReason::ParseError);
        }
        return Ok((i + 1, true));
    }
    let bind = expect_operand
        && next.is_some_and(|n| {
            slice[i].end == n.start && matches!(n.kind, TokKind::Word | TokKind::QuotedIdent)
        });
    bind.then_some((i + 1, true))
        .ok_or(FileSkipReason::ParseError)
}

fn is_bad_after_mul(source: &str, next: Option<&Tok>) -> bool {
    const BAD: &[&str] = &["AND", "OR", "WHEN", "THEN", "ELSE", "END", "AS"];
    next.is_none_or(|n| {
        n.kind == TokKind::Comma
            || (n.kind == TokKind::Other
                && matches!(
                    &source[n.start..n.end],
                    "*" | "/" | "%" | "=" | "<" | ">" | "|" | "&" | "^" | "]"
                ))
            || BAD.iter().any(|kw| is_word_ci(source, *n, kw))
    })
}

pub(super) fn is_bad_after_op_or_kw(source: &str, next: Option<&Tok>) -> bool {
    const BAD_NEXT: &[&str] = &["AND", "OR", "WHEN", "THEN", "ELSE", "END"];
    next.is_none_or(|n| {
        n.kind == TokKind::Comma || BAD_NEXT.iter().any(|kw| is_word_ci(source, *n, kw))
    })
}

pub(super) fn is_dangling_expr_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const KWS: &[&str] = &[
        "AND", "OR", "NOT", "IS", "IN", "BETWEEN", "LIKE", "ILIKE", "AS", "WHEN", "THEN", "ELSE",
        "CASE", "OVER", "FILTER", "PARTITION", "COLLATE", "FROM",
    ];
    KWS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

/// Steps a word token inside `validate_expr_slice`, updating `case_stack` and returning
/// the updated `expect_operand` flag.
pub(super) fn step_expr_word(
    source: &str,
    w: &str,
    next: Option<&Tok>,
    case_stack: &mut Vec<CaseStage>,
    expect_operand: bool,
) -> Result<bool, FileSkipReason> {
    if let Some(is_end) = step_case_kw(w, case_stack, !expect_operand, false)? {
        return Ok(!is_end);
    }
    if (w.eq_ignore_ascii_case("AND") || w.eq_ignore_ascii_case("OR")) && expect_operand {
        return Err(FileSkipReason::ParseError);
    }
    mark_case_head(case_stack);
    if is_dangling_expr_kw(w) {
        if is_bad_after_op_or_kw(source, next) {
            return Err(FileSkipReason::ParseError);
        }
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn is_reserved_decl_name(word: &str) -> bool {
    #[rustfmt::skip]
    const RESERVED: &[&str] = &[
        "AS", "BEGIN", "CREATE", "DELETE", "DROP", "ELSE", "END", "EXISTS", "FROM", "FUNCTION",
        "IF", "IN", "INDEX", "INSERT", "INTO", "NOT", "ON", "OR", "SELECT", "SET", "TABLE", "THEN",
        "TRIGGER", "TYPE", "UPDATE", "VALUES", "VIEW", "WHEN", "WHERE", "WITH",
    ];
    RESERVED.iter().any(|kw| word.eq_ignore_ascii_case(kw))
}

pub(super) fn is_non_callable_before_empty_parens(w: &str) -> bool {
    #[rustfmt::skip]
    const NON_CALL: &[&str] = &[
        "AND", "AS", "BETWEEN", "CHECK", "DEFAULT", "DISTINCT", "ELSE", "EXISTS", "FROM", "HAVING",
        "IN", "IS", "JOIN", "LIKE", "NOT", "ON", "OR", "SELECT", "THEN", "USING", "VALUES", "WHEN",
        "WHERE", "WITH",
    ];
    NON_CALL.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}
