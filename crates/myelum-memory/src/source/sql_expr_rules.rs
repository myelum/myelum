//! Shared strict SQL `CASE` state machine, `*` wildcard/multiplication rules, and procedural
//! control-flow validation helpers.

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::validate_expr_slice;

const MAX_CASE_DEPTH: usize = 64;
const MAX_CF_DEPTH: usize = 64;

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

/// Validates a `*` token inside `validate_expr_slice`: allows binary multiplication (`a * b`)
/// everywhere, and allows standalone/qualified wildcards (`*`, `t.*`) only when `allow_wildcard`
/// is true and the wildcard is not combined with trailing operators (e.g. rejects `* + 1`).
pub(super) fn validate_star_token(
    source: &str,
    slice: &[Tok],
    i: usize,
    allow_wildcard: bool,
) -> Result<(), FileSkipReason> {
    let prev = i.checked_sub(1).map(|p| slice[p]);
    let next = slice.get(i + 1);
    if prev.is_some_and(|p| can_precede_mul(source, p)) {
        return (!is_bad_after_mul(source, next))
            .then_some(())
            .ok_or(FileSkipReason::ParseError);
    }
    if !allow_wildcard {
        return Err(FileSkipReason::ParseError);
    }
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
        .then_some(())
        .ok_or(FileSkipReason::ParseError)
}

fn can_precede_mul(source: &str, tok: Tok) -> bool {
    match tok.kind {
        TokKind::Number | TokKind::StringLit | TokKind::QuotedIdent | TokKind::RParen => true,
        TokKind::Other => &source[tok.start..tok.end] == "]",
        TokKind::Word => !is_non_operand_kw(&source[tok.start..tok.end]),
        _ => false,
    }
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

pub(super) fn is_dangling_op(op: &str) -> bool {
    matches!(
        op,
        "+" | "-" | "/" | "%" | "=" | "<" | ">" | "!" | "|" | "&" | "^"
    )
}

pub(super) fn is_dangling_expr_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const KWS: &[&str] = &[
        "AND", "OR", "NOT", "IS", "IN", "BETWEEN", "LIKE", "ILIKE", "AS", "WHEN", "THEN", "ELSE",
        "CASE", "OVER", "FILTER", "PARTITION", "COLLATE", "FROM",
    ];
    KWS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

pub(super) fn step_expr_word(
    source: &str,
    w: &str,
    next: Option<&Tok>,
    case_stack: &mut Vec<CaseStage>,
    has_case_tok: bool,
) -> Result<bool, FileSkipReason> {
    if let Some(is_end) = step_case_kw(w, case_stack, has_case_tok, false)? {
        return Ok(is_end);
    }
    mark_case_head(case_stack);
    if is_dangling_expr_kw(w) && is_bad_after_op_or_kw(source, next) {
        return Err(FileSkipReason::ParseError);
    }
    Ok(true)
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

fn is_non_operand_kw(w: &str) -> bool {
    #[rustfmt::skip]
    const NON_OP: &[&str] = &[
        "ALL", "AND", "AS", "BETWEEN", "BY", "CASE", "COLLATE", "DISTINCT", "DO", "ELSE",
        "ELSEIF", "ELSIF", "EXCEPT", "EXISTS", "FETCH", "FILTER", "FOR", "FROM", "GROUP",
        "HAVING", "IF", "ILIKE", "IN", "INTERSECT", "INTO", "IS", "JOIN", "LIKE", "LIMIT", "NOT",
        "OFFSET", "ON", "OR", "ORDER", "OVER", "PARTITION", "RETURN", "RETURNING", "SELECT",
        "SET", "THEN", "TO", "UNION", "USING", "VALUES", "WHEN", "WHERE", "WHILE",
    ];
    NON_OP.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum CfKind {
    If { saw_else: bool },
    While,
    Loop,
    Repeat,
    For,
}

/// Handles closing `END <KW>` and `UNTIL <cond> [END REPEAT]` statements in procedural blocks.
/// Returns `Ok(true)` if the statement was fully consumed as a control-flow terminator.
pub(super) fn try_consume_cf_terminator(
    source: &str,
    stmt: &[Tok],
    cf_stack: &mut Vec<CfKind>,
    deadline: Option<Instant>,
) -> Result<bool, FileSkipReason> {
    let Some(first) = stmt.first() else {
        return Ok(false);
    };
    if first.kind != TokKind::Word {
        return Ok(false);
    }
    if is_word_ci(source, *first, "END") {
        let kind_tok = stmt.get(1).ok_or(FileSkipReason::ParseError)?;
        if kind_tok.kind != TokKind::Word {
            return Err(FileSkipReason::ParseError);
        }
        let kw = &source[kind_tok.start..kind_tok.end];
        if kw.eq_ignore_ascii_case("IF") {
            if stmt.len() != 2 || !matches!(cf_stack.pop(), Some(CfKind::If { .. })) {
                return Err(FileSkipReason::ParseError);
            }
            return Ok(true);
        }
        if stmt.len() > 3 || (stmt.len() == 3 && stmt[2].kind != TokKind::Word) {
            return Err(FileSkipReason::ParseError);
        }
        let ok = if kw.eq_ignore_ascii_case("WHILE") {
            matches!(cf_stack.pop(), Some(CfKind::While))
        } else if kw.eq_ignore_ascii_case("LOOP") {
            matches!(cf_stack.pop(), Some(CfKind::Loop | CfKind::For))
        } else if kw.eq_ignore_ascii_case("FOR") {
            matches!(cf_stack.pop(), Some(CfKind::For | CfKind::Loop))
        } else if kw.eq_ignore_ascii_case("REPEAT") {
            matches!(cf_stack.pop(), Some(CfKind::Repeat))
        } else {
            false
        };
        return ok.then_some(true).ok_or(FileSkipReason::ParseError);
    }
    if is_word_ci(source, *first, "UNTIL") {
        if cf_stack.last() != Some(&CfKind::Repeat) {
            return Err(FileSkipReason::ParseError);
        }
        let has_end_repeat = stmt.len() >= 3
            && is_word_ci(source, stmt[stmt.len() - 2], "END")
            && is_word_ci(source, stmt[stmt.len() - 1], "REPEAT");
        let cond = if has_end_repeat {
            &stmt[1..stmt.len() - 2]
        } else {
            &stmt[1..]
        };
        validate_expr_slice(source, cond, deadline)?;
        if has_end_repeat {
            cf_stack.pop();
        }
        return Ok(true);
    }
    Ok(false)
}

/// Validates and strips procedural control-flow prefixes (`IF`/`ELSIF`/`ELSE`/`WHILE`/`FOR`/
/// `REPEAT`/`LOOP`), rejecting empty or malformed conditions and unbalanced clauses.
pub(super) fn strip_control_flow_prefix<'a>(
    source: &str,
    mut stmt: &'a [Tok],
    cf_stack: &mut Vec<CfKind>,
    deadline: Option<Instant>,
) -> Result<&'a [Tok], FileSkipReason> {
    let mut outer_steps = 0usize;
    loop {
        outer_steps += 1;
        if outer_steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        if cf_stack.len() > MAX_CF_DEPTH {
            return Err(FileSkipReason::ParseError);
        }
        let Some(first) = stmt.first() else {
            return Ok(stmt);
        };
        if first.kind != TokKind::Word {
            return Ok(stmt);
        }
        let w = &source[first.start..first.end];
        if w.eq_ignore_ascii_case("ELSE") {
            match cf_stack.last_mut() {
                Some(CfKind::If { saw_else }) if !*saw_else => *saw_else = true,
                _ => return Err(FileSkipReason::ParseError),
            }
            stmt = require_non_empty(&stmt[1..])?;
            continue;
        }
        if w.eq_ignore_ascii_case("REPEAT") || w.eq_ignore_ascii_case("LOOP") {
            cf_stack.push(if w.eq_ignore_ascii_case("REPEAT") {
                CfKind::Repeat
            } else {
                CfKind::Loop
            });
            stmt = require_non_empty(&stmt[1..])?;
            continue;
        }
        let (d1, d2) = if w.eq_ignore_ascii_case("IF")
            || w.eq_ignore_ascii_case("ELSIF")
            || w.eq_ignore_ascii_case("ELSEIF")
        {
            ("THEN", None)
        } else if w.eq_ignore_ascii_case("WHILE") {
            ("DO", Some("LOOP"))
        } else if w.eq_ignore_ascii_case("FOR") {
            ("LOOP", None)
        } else {
            return Ok(stmt);
        };
        let delim_idx = find_cf_delim(source, stmt, d1, d2, deadline)?;
        let header = &stmt[1..delim_idx];
        let rest = require_non_empty(&stmt[delim_idx + 1..])?;
        validate_cf_header(source, w, header, stmt[delim_idx], cf_stack, deadline)?;
        stmt = rest;
    }
}

fn validate_cf_header(
    source: &str,
    w: &str,
    header: &[Tok],
    delim_tok: Tok,
    cf_stack: &mut Vec<CfKind>,
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    if w.eq_ignore_ascii_case("FOR") {
        require_non_empty(header)?;
        cf_stack.push(CfKind::For);
        return Ok(());
    }
    validate_expr_slice(source, header, deadline)?;
    if w.eq_ignore_ascii_case("IF") {
        cf_stack.push(CfKind::If { saw_else: false });
    } else if w.eq_ignore_ascii_case("WHILE") {
        let kind = if is_word_ci(source, delim_tok, "DO") {
            CfKind::While
        } else {
            CfKind::Loop
        };
        cf_stack.push(kind);
    } else if !matches!(cf_stack.last(), Some(CfKind::If { saw_else: false })) {
        return Err(FileSkipReason::ParseError);
    }
    Ok(())
}

fn require_non_empty(s: &[Tok]) -> Result<&[Tok], FileSkipReason> {
    (!s.is_empty())
        .then_some(s)
        .ok_or(FileSkipReason::ParseError)
}

fn find_cf_delim(
    source: &str,
    stmt: &[Tok],
    d1: &str,
    d2: Option<&str>,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let (mut depth, mut cdepth) = (0usize, 0usize);
    for (i, tok) in stmt.iter().enumerate().skip(1) {
        if i.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 && is_word_ci(source, *tok, "CASE") => cdepth += 1,
            TokKind::Word if depth == 0 && cdepth > 0 && is_word_ci(source, *tok, "END") => {
                cdepth -= 1;
            }
            TokKind::Word
                if depth == 0
                    && cdepth == 0
                    && (is_word_ci(source, *tok, d1)
                        || d2.is_some_and(|alt| is_word_ci(source, *tok, alt))) =>
            {
                return Ok(i);
            }
            _ => {}
        }
    }
    Err(FileSkipReason::ParseError)
}
