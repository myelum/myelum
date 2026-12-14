//! SQL call-site extraction, quoted identifier unescaping, and DDL/keyword exclusion.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::contract::{detect_secret, limits};
use crate::source::parser::ExtractedSymbol;
use crate::source::paths::{FileSkipReason, SourceLanguage};
use crate::source::signature::sanitize_signature;
use crate::source::sql_expr_kw::{classify_infix_kw, is_strict_prefix_kw};
use crate::source::sql_lexer::{DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci};
use crate::source::sql_lexer_num::is_ident_begin;
use crate::source::sql_lexer_num::{is_sql_ident_cont, is_sql_ident_start};
use crate::source::sql_parser::{next_ordinal, validate_symbol_fields};

const MAX_CALL_SIG_BYTES: usize = 128;

pub(super) struct CallCtx<'a> {
    pub(super) source: &'a str,
    pub(super) enclosing: Option<&'a str>,
    pub(super) skip_calls: [Option<usize>; 2],
    pub(super) deadline: Option<Instant>,
}

/// Extracts syntactic SQL function/procedure calls from a single validated statement.
pub(super) fn extract_sql_calls(
    ctx: &CallCtx<'_>,
    stmt: &[Tok],
    ordinals: &mut BTreeMap<(String, String, u32), u32>,
    out: &mut Vec<ExtractedSymbol>,
) -> Result<(), FileSkipReason> {
    let source = ctx.source;
    for i in 0..stmt.len().saturating_sub(1) {
        if i > 0 && i.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(ctx.deadline)?;
        }
        if stmt[i + 1].kind != TokKind::LParen {
            continue;
        }
        if ctx.skip_calls.contains(&Some(i))
            || !matches!(stmt[i].kind, TokKind::Word | TokKind::QuotedIdent)
        {
            continue;
        }
        if is_non_call_prefix(source, stmt, i, ctx.deadline)?
            || is_postfix_clause_call(source, stmt, i)
        {
            continue;
        }
        let Some(callee) = extract_callee_name(source, stmt[i])? else {
            continue;
        };
        let sig = build_call_signature(source, stmt, i, &callee)?;
        validate_symbol_fields(&callee, &sig, ctx.enclosing)?;
        let ord = next_ordinal(ordinals, "call", &callee, stmt[i].line);
        out.push(ExtractedSymbol {
            kind: "call".to_owned(),
            is_call: true,
            name: callee,
            enclosing_symbol: ctx.enclosing.map(str::to_owned),
            signature: sig,
            first_line: stmt[i].line,
            last_line: stmt[i].line,
            ordinal: ord,
        });
    }
    check_deadline(ctx.deadline)?;
    Ok(())
}

fn extract_callee_name(source: &str, tok: Tok) -> Result<Option<String>, FileSkipReason> {
    let raw = &source[tok.start..tok.end];
    if tok.kind == TokKind::Word {
        if is_sql_non_call_keyword(raw) {
            return Ok(None);
        }
        return Ok(clean_sql_word_callee(raw).map(str::to_owned));
    }
    let Some(unescaped) = unescape_quoted_ident(raw) else {
        return Ok(None);
    };
    if detect_secret(&unescaped).is_some() {
        return Err(FileSkipReason::Secret);
    }
    if unescaped.trim().is_empty()
        || unescaped.len() > limits::SYMBOL_NAME
        || unescaped.chars().any(char::is_control)
    {
        return Ok(None);
    }
    Ok(Some(unescaped))
}

fn clean_sql_word_callee(raw: &str) -> Option<&str> {
    let mut chars = raw.chars();
    let first = chars.next()?;
    (is_sql_ident_start(first) && chars.all(is_sql_ident_cont)).then_some(raw)
}

fn unescape_quoted_ident(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let q = bytes[0];
    if (q != b'"' && q != b'`') || bytes[bytes.len() - 1] != q {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    let unescaped = if q == b'"' {
        inner.replace("\"\"", "\"")
    } else {
        inner.replace("``", "`")
    };
    (!unescaped.is_empty()).then_some(unescaped)
}

fn build_call_signature(
    source: &str,
    stmt: &[Tok],
    i: usize,
    callee: &str,
) -> Result<String, FileSkipReason> {
    let has_qual = i >= 2
        && stmt[i - 1].kind == TokKind::Dot
        && matches!(stmt[i - 2].kind, TokKind::Word | TokKind::QuotedIdent);
    if stmt[i].kind == TokKind::Word {
        let call_start = if has_qual {
            stmt[i - 2].start
        } else {
            stmt[i].start
        };
        let raw_end = stmt[i]
            .end
            .min(call_start.saturating_add(MAX_CALL_SIG_BYTES));
        let call_end = source.floor_char_boundary(raw_end);
        let raw_call = source
            .get(call_start..call_end)
            .ok_or(FileSkipReason::ParseError)?;
        return Ok(sanitize_signature(raw_call, SourceLanguage::Sql, true)?.text);
    }
    if has_qual {
        let qtok = stmt[i - 2];
        let qraw = &source[qtok.start..qtok.end];
        if detect_secret(qraw).is_some() {
            return Err(FileSkipReason::Secret);
        }
        let qual = if qtok.kind == TokKind::QuotedIdent {
            unescape_quoted_ident(qraw)
                .filter(|u| !u.trim().is_empty() && !u.chars().any(char::is_control))
                .unwrap_or_else(|| "...".to_owned())
        } else {
            qraw.to_owned()
        };
        let joined = format!("{qual}.{callee}");
        let end = joined.floor_char_boundary(joined.len().min(MAX_CALL_SIG_BYTES));
        return Ok(sanitize_signature(&joined[..end], SourceLanguage::Sql, true)?.text);
    }
    let end = callee.floor_char_boundary(callee.len().min(MAX_CALL_SIG_BYTES));
    Ok(sanitize_signature(&callee[..end], SourceLanguage::Sql, true)?.text)
}

/// Returns `true` when the identifier at `i` (possibly schema-qualified) is preceded by a DDL or
/// clause keyword indicating a target/declaration rather than a function call.
pub(super) fn is_non_call_prefix(
    source: &str,
    stmt: &[Tok],
    i: usize,
    deadline: Option<Instant>,
) -> Result<bool, FileSkipReason> {
    let mut qual_start = i;
    let mut steps = 0usize;
    while qual_start >= 2
        && stmt[qual_start - 1].kind == TokKind::Dot
        && matches!(
            stmt[qual_start - 2].kind,
            TokKind::Word | TokKind::QuotedIdent
        )
    {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        qual_start -= 2;
    }
    let Some(prev_idx) = qual_start.checked_sub(1) else {
        return Ok(false);
    };
    if stmt[prev_idx].kind != TokKind::Word {
        return Ok(false);
    }
    if is_word_ci(source, stmt[prev_idx], "FUNCTION")
        || is_word_ci(source, stmt[prev_idx], "PROCEDURE")
    {
        // PostgreSQL `EXECUTE FUNCTION audit_fn()` / `EXECUTE PROCEDURE audit_proc()` is a call;
        // `CREATE`/`DROP`/`ALTER FUNCTION/PROCEDURE name(...)` is a declaration/admin header.
        let is_exec_call = prev_idx
            .checked_sub(1)
            .is_some_and(|p2| is_word_ci(source, stmt[p2], "EXECUTE"));
        return Ok(!is_exec_call);
    }
    if is_word_ci(source, stmt[prev_idx], "USING") {
        return is_using_access_method(source, stmt, prev_idx, deadline);
    }
    const PREFIXES: &[&str] = &["INTO", "TABLE", "VIEW", "REFERENCES", "WITH", "RECURSIVE"];
    Ok(PREFIXES
        .iter()
        .any(|kw| is_word_ci(source, stmt[prev_idx], kw)))
}

/// Returns `true` when `USING` at `using_idx` introduces an index/exclusion access method
/// (`CREATE INDEX ... USING btree (...)`, `EXCLUDE USING gist (...)`, `KEY/INDEX ... USING hash (...)`)
/// rather than a procedural `EXECUTE ... USING expr`, `ALTER COLUMN ... TYPE ... USING expr`,
/// or `DELETE`/`MERGE ... USING tvf(...)` call expression.
fn is_using_access_method(
    source: &str,
    stmt: &[Tok],
    using_idx: usize,
    deadline: Option<Instant>,
) -> Result<bool, FileSkipReason> {
    let seg_start = find_inner_stmt_start(source, stmt, using_idx, deadline)?;
    if is_word_ci(source, stmt[seg_start], "CREATE")
        && is_create_header_using(source, &stmt[seg_start + 1..using_idx], deadline)?
    {
        return Ok(true);
    }
    if !(is_word_ci(source, stmt[seg_start], "CREATE")
        || is_word_ci(source, stmt[seg_start], "ALTER"))
    {
        return Ok(false);
    }
    let is_unqualified_non_type = |idx: usize| {
        idx == seg_start
            || (stmt[idx - 1].kind != TokKind::Dot && !is_word_ci(source, stmt[idx - 1], "TYPE"))
    };
    let is_idx_kw = |idx: usize| {
        stmt[idx].kind == TokKind::Word
            && ["INDEX", "KEY", "UNIQUE"]
                .iter()
                .any(|kw| is_word_ci(source, stmt[idx], kw))
            && is_unqualified_non_type(idx)
    };
    let Some(p1) = using_idx.checked_sub(1).filter(|&p| p >= seg_start) else {
        return Ok(false);
    };
    if is_idx_kw(p1)
        || (stmt[p1].kind == TokKind::Word
            && is_word_ci(source, stmt[p1], "EXCLUDE")
            && is_unqualified_non_type(p1))
    {
        return Ok(true);
    }
    Ok(
        matches!(stmt[p1].kind, TokKind::Word | TokKind::QuotedIdent)
            && p1 > seg_start
            && is_idx_kw(p1 - 1),
    )
}

fn find_inner_stmt_start(
    source: &str,
    stmt: &[Tok],
    using_idx: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    #[rustfmt::skip]
    const BLOCK_DELIMS: &[&str] = &["BEGIN", "THEN", "ELSE", "LOOP", "DO", "ALSO", "INSTEAD"];
    #[rustfmt::skip]
    const STMT_STARTS: &[&str] = &[
        "ALTER", "BEGIN", "CALL", "CASE", "CREATE", "DECLARE", "DELETE", "DROP", "EXECUTE",
        "FOR", "IF", "INSERT", "LOOP", "MERGE", "OPEN", "PERFORM", "RAISE", "REPEAT", "RETURN",
        "SELECT", "SET", "TABLE", "UPDATE", "VALUES", "WHILE", "WITH",
    ];
    let (mut seg_start, mut steps) = (using_idx, 0usize);
    while seg_start > 0 {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let prev = stmt[seg_start - 1];
        if prev.kind == TokKind::Semi {
            break;
        }
        let prev_is_delim = prev.kind == TokKind::Word
            && BLOCK_DELIMS.iter().any(|kw| is_word_ci(source, prev, kw));
        let cur_is_stmt_start = stmt[seg_start].kind == TokKind::Word
            && STMT_STARTS
                .iter()
                .any(|kw| is_word_ci(source, stmt[seg_start], kw));
        if prev_is_delim && cur_is_stmt_start {
            break;
        }
        seg_start -= 1;
    }
    Ok(seg_start)
}

fn is_create_header_using(
    source: &str,
    prefix: &[Tok],
    deadline: Option<Instant>,
) -> Result<bool, FileSkipReason> {
    let (mut depth, mut seen_header_using_kind, mut seen_where) = (0usize, false, false);
    for (idx, tok) in prefix.iter().enumerate() {
        if idx > 0 && idx.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match tok.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word
                if depth == 0
                    && (is_word_ci(source, *tok, "INDEX")
                        || is_word_ci(source, *tok, "VIRTUAL")) =>
            {
                seen_header_using_kind = true;
            }
            TokKind::Word if depth == 0 && is_word_ci(source, *tok, "WHERE") => seen_where = true,
            _ => {}
        }
    }
    Ok(seen_header_using_kind && !seen_where && depth == 0)
}

/// Returns `true` when `stmt[i]` is a postfix `FILTER (WHERE ...)` or `OVER (...)` clause rather
/// than an ordinary prefix or schema-qualified function call (`filter()`, `s.over(1)`).
fn is_postfix_clause_call(source: &str, stmt: &[Tok], i: usize) -> bool {
    if stmt[i].kind != TokKind::Word || i == 0 || stmt[i - 1].kind == TokKind::Dot {
        return false;
    }
    let w = &source[stmt[i].start..stmt[i].end];
    if w.eq_ignore_ascii_case("FILTER") {
        return stmt
            .get(i + 2)
            .is_some_and(|t| is_word_ci(source, *t, "WHERE"));
    }
    if !w.eq_ignore_ascii_case("OVER") {
        return false;
    }
    let prev = stmt[i - 1];
    match prev.kind {
        TokKind::RParen | TokKind::Number | TokKind::StringLit | TokKind::QuotedIdent => true,
        TokKind::Other => &source[prev.start..prev.end] == "]",
        TokKind::Word => !is_expr_intro_kw(&source[prev.start..prev.end]),
        _ => false,
    }
}

fn is_expr_intro_kw(w: &str) -> bool {
    if classify_infix_kw(w).is_some() || is_strict_prefix_kw(w) {
        return true;
    }
    #[rustfmt::skip]
    const CLAUSE_INTRO: &[&str] = &[
        "AS", "ASYMMETRIC", "BEGIN", "BOTH", "BY", "CALL", "CASE", "CHECK", "DEFAULT", "DISTINCT",
        "DO", "ELSE", "ELSEIF", "ELSIF", "EXECUTE", "FIRST", "FOR", "FROM", "HAVING", "IF", "INTO",
        "KEY", "LEADING", "LIMIT", "LOOP", "NEXT", "OF", "OFFSET", "ON", "PERFORM", "PLACING",
        "RAISE", "RETURN", "RETURNING", "SELECT", "SEPARATOR", "SET", "SYMMETRIC", "THEN", "TO",
        "TRAILING", "UNTIL", "USING", "VALUE", "VALUES", "WHEN", "WHERE", "WHILE", "ZONE",
    ];
    CLAUSE_INTRO.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

#[rustfmt::skip]
const SQL_NON_CALLS: &[&str] = &[
    "ALL", "AND", "ANY", "ARRAY", "AS", "BETWEEN", "BIGINT", "BINARY", "BIT", "BOOL", "BOOLEAN",
    "CASE", "CAST", "CHAR", "CHARACTER", "CHECK", "CONFLICT", "CONSTRAINT", "CREATE", "DECIMAL",
    "DEFAULT", "DELETE", "DISTINCT", "DOUBLE", "DROP", "ELSE", "ENUM", "EXCEPT", "EXISTS",
    "FLOAT", "FOREIGN", "FROM", "GENERATED", "GROUP", "HAVING", "IF", "ILIKE", "IN",
    "INDEX", "INNER", "INSERT", "INT", "INTEGER", "INTERSECT", "INTERVAL", "INTO", "IS", "JOIN",
    "KEY", "LATERAL", "LEFT", "LIKE", "LIMIT", "NOT", "NULL", "NUMERIC", "OFFSET", "ON", "ONLY",
    "OR", "ORDER", "OUTER", "PARTITION", "PRIMARY", "REFERENCES", "RETURNING", "RIGHT",
    "ROW", "SELECT", "SET", "SMALLINT", "SOME", "TABLE", "THEN", "TIME", "TIMESTAMP",
    "TIMESTAMPTZ", "TINYINT", "TRIGGER", "TYPE", "UNION", "UNIQUE", "UPDATE", "USING", "VALUES",
    "VARBINARY", "VARBIT", "VARCHAR", "NVARCHAR", "VIEW", "WHEN", "WHERE", "WINDOW", "WITH",
    "WITHOUT",
];

fn is_sql_non_call_keyword(word: &str) -> bool {
    SQL_NON_CALLS.iter().any(|k| word.eq_ignore_ascii_case(k))
}

pub(super) fn is_trigger_event(w: &str) -> bool {
    const EVENTS: &[&str] = &["INSERT", "UPDATE", "DELETE", "TRUNCATE"];
    EVENTS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
}

/// Advances trigger `WHEN` scanning at `stmt[i]`, updating nested `CASE` depth and returning
/// `true` when `stmt[i]` starts the trigger body outside any nested `CASE`.
pub(super) fn step_trigger_when(
    source: &str,
    stmt: &[Tok],
    i: usize,
    seen_event: bool,
    case_depth: &mut usize,
) -> bool {
    let w = &source[stmt[i].start..stmt[i].end];
    if w.eq_ignore_ascii_case("CASE") && !(i > 0 && is_word_ci(source, stmt[i - 1], "END")) {
        *case_depth += 1;
        return false;
    }
    if *case_depth > 0 && w.eq_ignore_ascii_case("END") {
        *case_depth -= 1;
        return false;
    }
    *case_depth == 0 && is_trigger_body_start_at(source, stmt, i, seen_event, true)
}

pub(super) fn is_trigger_body_start_at(
    source: &str,
    stmt: &[Tok],
    i: usize,
    seen_event: bool,
    in_when: bool,
) -> bool {
    let w = &source[stmt[i].start..stmt[i].end];
    if w.eq_ignore_ascii_case("BEGIN") {
        return !is_ident_begin(source, stmt, i, 0, 0, None);
    }
    if in_when && (i == 0 || stmt[i - 1].kind != TokKind::RParen) {
        return false;
    }
    #[rustfmt::skip]
    const ALWAYS: &[&str] = &[
        "BEGIN", "EXECUTE", "SET", "CALL", "DO", "RETURN", "DECLARE", "IF", "SELECT", "WITH", "AS",
    ];
    const POST_EVENT: &[&str] = &["INSERT", "UPDATE", "DELETE"];
    ALWAYS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
        || (seen_event && POST_EVENT.iter().any(|kw| w.eq_ignore_ascii_case(kw)))
}
