//! Procedural SQL control-flow prefix and terminator validation (`IF`, `WHILE`, `FOR`, `LOOP`,
//! `REPEAT`..`UNTIL`..`END REPEAT`).

use std::time::Instant;

use crate::source::paths::FileSkipReason;
use crate::source::sql_expr_rules::is_reserved_decl_name;
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_stmt::{
    find_matching_rparen, read_object_name, validate_non_create_statement,
    validate_strict_expr_list, validate_strict_expr_slice,
};

const MAX_CF_DEPTH: usize = 64;

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum CfKind {
    If { saw_else: bool },
    While,
    Loop,
    Repeat { saw_until: bool },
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
        return consume_end_cf(source, stmt, cf_stack);
    }
    if is_word_ci(source, *first, "UNTIL") {
        return consume_until_cf(source, stmt, cf_stack, deadline);
    }
    Ok(false)
}

fn consume_end_cf(
    source: &str,
    stmt: &[Tok],
    cf_stack: &mut Vec<CfKind>,
) -> Result<bool, FileSkipReason> {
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
        matches!(cf_stack.pop(), Some(CfKind::Loop))
    } else if kw.eq_ignore_ascii_case("FOR") {
        matches!(cf_stack.pop(), Some(CfKind::For))
    } else if kw.eq_ignore_ascii_case("REPEAT") {
        matches!(cf_stack.pop(), Some(CfKind::Repeat { saw_until: true }))
    } else {
        false
    };
    ok.then_some(true).ok_or(FileSkipReason::ParseError)
}

fn consume_until_cf(
    source: &str,
    stmt: &[Tok],
    cf_stack: &mut Vec<CfKind>,
    deadline: Option<Instant>,
) -> Result<bool, FileSkipReason> {
    if !matches!(cf_stack.last(), Some(CfKind::Repeat { saw_until: false })) {
        return Err(FileSkipReason::ParseError);
    }
    let (has_end_repeat, cond_end) = if stmt.len() >= 4
        && is_word_ci(source, stmt[stmt.len() - 3], "END")
        && is_word_ci(source, stmt[stmt.len() - 2], "REPEAT")
        && stmt[stmt.len() - 1].kind == TokKind::Word
    {
        (true, stmt.len() - 3)
    } else if stmt.len() >= 3
        && is_word_ci(source, stmt[stmt.len() - 2], "END")
        && is_word_ci(source, stmt[stmt.len() - 1], "REPEAT")
    {
        (true, stmt.len() - 2)
    } else {
        (false, stmt.len())
    };
    validate_strict_expr_slice(source, &stmt[1..cond_end], deadline)?;
    if has_end_repeat {
        cf_stack.pop();
    } else if let Some(CfKind::Repeat { saw_until }) = cf_stack.last_mut() {
        *saw_until = true;
    }
    Ok(true)
}

/// Validates and strips procedural control-flow prefixes (`IF`/`ELSIF`/`ELSE`/`WHILE`/`FOR`/
/// `REPEAT`/`LOOP`), rejecting empty or malformed conditions/headers and unbalanced clauses.
pub(super) fn strip_control_flow_prefix<'a>(
    source: &str,
    mut stmt: &'a [Tok],
    cf_stack: &mut Vec<CfKind>,
    deadline: Option<Instant>,
) -> Result<&'a [Tok], FileSkipReason> {
    if matches!(cf_stack.last(), Some(CfKind::Repeat { saw_until: true })) {
        return Err(FileSkipReason::ParseError);
    }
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
                CfKind::Repeat { saw_until: false }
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
            ("LOOP", Some("DO"))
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
        validate_for_header(source, header, deadline)?;
        let kind = if is_word_ci(source, delim_tok, "DO") {
            CfKind::For
        } else {
            CfKind::Loop
        };
        cf_stack.push(kind);
        return Ok(());
    }
    validate_strict_expr_slice(source, header, deadline)?;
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

/// Validates PL/pgSQL, PL/SQL, and SQL/PSM `FOR` headers:
/// - `FOR <ident>[, <ident>...] IN [REVERSE] <expr> .. <expr> [BY <expr>]`
/// - `FOR <ident>[, <ident>...] IN (SELECT|WITH|VALUES ...) | EXECUTE <expr> [USING ...] | <cursor>`
/// - `FOR <ident> AS [<ident> CURSOR FOR] <SELECT|WITH|VALUES ...>`
fn validate_for_header(
    source: &str,
    header: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    let mut pos = parse_for_targets(source, header, deadline)?;
    let kw = header.get(pos).ok_or(FileSkipReason::ParseError)?;
    if is_word_ci(source, *kw, "AS") {
        pos += 1;
        if header.get(pos).is_some_and(|t| is_valid_ident(source, *t))
            && header
                .get(pos + 1)
                .is_some_and(|t| is_word_ci(source, *t, "CURSOR"))
            && header
                .get(pos + 2)
                .is_some_and(|t| is_word_ci(source, *t, "FOR"))
        {
            pos += 3;
        }
        let query = require_non_empty(&header[pos..])?;
        if !is_query_start(source, query[0]) {
            return Err(FileSkipReason::ParseError);
        }
        return validate_non_create_statement(source, query, deadline);
    }
    if !is_word_ci(source, *kw, "IN") {
        return Err(FileSkipReason::ParseError);
    }
    let rest = require_non_empty(&header[pos + 1..])?;
    if is_query_start(source, rest[0]) {
        return validate_non_create_statement(source, rest, deadline);
    }
    if is_word_ci(source, rest[0], "EXECUTE") {
        return validate_for_execute(source, &rest[1..], deadline);
    }
    let (reverse, body) = if is_word_ci(source, rest[0], "REVERSE") {
        (true, require_non_empty(&rest[1..])?)
    } else {
        (false, rest)
    };
    if let Some(dots) = find_top_level_range_dots(body, deadline)? {
        validate_strict_expr_slice(source, &body[..dots], deadline)?;
        let upper = require_non_empty(&body[dots + 2..])?;
        if let Some(by_idx) = find_top_level_kw(source, upper, "BY", deadline)? {
            validate_strict_expr_slice(source, &upper[..by_idx], deadline)?;
            return validate_strict_expr_slice(source, &upper[by_idx + 1..], deadline);
        }
        return validate_strict_expr_slice(source, upper, deadline);
    }
    if reverse {
        return Err(FileSkipReason::ParseError);
    }
    if body[0].kind == TokKind::LParen {
        let close = find_matching_rparen(body, 0, deadline)?;
        if close + 1 != body.len() {
            return Err(FileSkipReason::ParseError);
        }
        let inner = require_non_empty(&body[1..close])?;
        if !is_query_start(source, inner[0]) {
            return Err(FileSkipReason::ParseError);
        }
        return validate_non_create_statement(source, inner, deadline);
    }
    let (_, name_end) =
        read_object_name(source, body, 0, deadline)?.ok_or(FileSkipReason::ParseError)?;
    if name_end + 1 == body.len() {
        return Ok(());
    }
    if body.get(name_end + 1).map(|t| t.kind) == Some(TokKind::LParen) {
        let close = find_matching_rparen(body, name_end + 1, deadline)?;
        if close + 1 != body.len() {
            return Err(FileSkipReason::ParseError);
        }
        if close > name_end + 2 {
            validate_strict_expr_list(source, &body[name_end + 2..close], deadline)?;
        }
        return Ok(());
    }
    Err(FileSkipReason::ParseError)
}

fn parse_for_targets(
    source: &str,
    header: &[Tok],
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut i = 0usize;
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let tok = header.get(i).ok_or(FileSkipReason::ParseError)?;
        if !is_valid_ident(source, *tok) {
            return Err(FileSkipReason::ParseError);
        }
        i += 1;
        if header.get(i).is_some_and(|t| t.kind == TokKind::Comma) {
            i += 1;
            continue;
        }
        return Ok(i);
    }
}

pub(super) fn validate_for_execute(
    source: &str,
    rest: &[Tok],
    deadline: Option<Instant>,
) -> Result<(), FileSkipReason> {
    require_non_empty(rest)?;
    if let Some(u_idx) = find_top_level_kw(source, rest, "USING", deadline)? {
        validate_strict_expr_slice(source, &rest[..u_idx], deadline)?;
        return validate_strict_expr_list(source, &rest[u_idx + 1..], deadline);
    }
    validate_strict_expr_slice(source, rest, deadline)
}

fn is_valid_ident(source: &str, tok: Tok) -> bool {
    tok.kind == TokKind::QuotedIdent
        || (tok.kind == TokKind::Word && !is_reserved_decl_name(&source[tok.start..tok.end]))
}

pub(super) fn is_query_start(source: &str, tok: Tok) -> bool {
    is_word_ci(source, tok, "SELECT")
        || is_word_ci(source, tok, "WITH")
        || is_word_ci(source, tok, "VALUES")
        || is_word_ci(source, tok, "TABLE")
}

fn find_top_level_range_dots(
    tokens: &[Tok],
    deadline: Option<Instant>,
) -> Result<Option<usize>, FileSkipReason> {
    let mut depth = 0usize;
    for i in 0..tokens.len() {
        if i > 0 && i.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tokens[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Dot
                if depth == 0
                    && i + 1 < tokens.len()
                    && tokens[i + 1].kind == TokKind::Dot
                    && tokens[i].end == tokens[i + 1].start =>
            {
                return Ok(Some(i));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn find_top_level_kw(
    source: &str,
    tokens: &[Tok],
    kw: &str,
    deadline: Option<Instant>,
) -> Result<Option<usize>, FileSkipReason> {
    let mut depth = 0usize;
    for (i, tok) in tokens.iter().enumerate() {
        if i > 0 && i.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 && is_word_ci(source, *tok, kw) => return Ok(Some(i)),
            _ => {}
        }
    }
    Ok(None)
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
