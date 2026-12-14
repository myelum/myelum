//! Lean, zero-`unsafe` SQL outline and call-site parser replacing the 12.5 MiB `tree-sitter-sequel`
//! C parse tables while preserving exact declaration kinds, line spans, deadline enforcement,
//! syntax error rejection, and secret screening.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::contract::{detect_secret, limits};
use crate::source::parser::{ExtractedSymbol, clean_callee};
use crate::source::paths::{FileSkipReason, SourceLanguage};
use crate::source::signature::sanitize_signature;
use crate::source::sql_lexer::{
    Tok, TokKind, find_statement_end, is_sql_non_call_keyword, is_word_ci, lex_sql,
};

const MAX_CALL_SIG_BYTES: usize = 128;

/// Extracts SQL declarations (`table`, `view`, `fn`, `index`, `trigger`, `type`) and syntactic
/// function invocations (`call`) with deadline checks and syntax validation.
pub(crate) fn extract_sql_symbols(
    source: &str,
    deadline: Option<Instant>,
) -> Result<Vec<ExtractedSymbol>, FileSkipReason> {
    let tokens = lex_sql(source, deadline)?;
    parse_sql_tokens(source, &tokens, deadline)
}

fn parse_sql_tokens(
    source: &str,
    tokens: &[Tok],
    deadline: Option<Instant>,
) -> Result<Vec<ExtractedSymbol>, FileSkipReason> {
    let mut out = Vec::new();
    let mut ordinals: BTreeMap<(String, String, u32), u32> = BTreeMap::new();
    let mut idx = 0usize;

    while idx < tokens.len() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(FileSkipReason::Raced);
        }
        if tokens[idx].kind == TokKind::Semi {
            idx += 1;
            continue;
        }
        let stmt_end = find_statement_end(source, tokens, idx);
        let stmt = &tokens[idx..stmt_end];
        extract_statement(source, stmt, &mut ordinals, &mut out)?;
        idx = stmt_end;
        if idx < tokens.len() && tokens[idx].kind == TokKind::Semi {
            idx += 1;
        }
    }
    Ok(out)
}

fn extract_statement(
    source: &str,
    stmt: &[Tok],
    ordinals: &mut BTreeMap<(String, String, u32), u32>,
    out: &mut Vec<ExtractedSymbol>,
) -> Result<(), FileSkipReason> {
    let Some(first) = stmt.first() else {
        return Ok(());
    };
    let mut enclosing: Option<String> = None;
    let mut skip_call_at: Option<usize> = None;

    if first.kind == TokKind::Word
        && source[first.start..first.end].eq_ignore_ascii_case("CREATE")
        && let Some((kind_label, name, name_end_idx)) = parse_create_header(source, stmt)?
    {
        let last = stmt.last().unwrap_or(first);
        let header_end = find_create_header_end(source, stmt, kind_label, name_end_idx);
        let rendered = render_create_header(source, &stmt[..header_end])?;
        let sig = sanitize_signature(&rendered, SourceLanguage::Sql, true)?.text;
        validate_symbol_fields(&name, &sig, None)?;

        let ord = next_ordinal(ordinals, kind_label, &name, first.line);
        out.push(ExtractedSymbol {
            kind: kind_label.to_owned(),
            is_call: false,
            name: name.clone(),
            enclosing_symbol: None,
            signature: sig,
            first_line: first.line,
            last_line: last.line,
            ordinal: ord,
        });
        enclosing = Some(name);
        skip_call_at = Some(name_end_idx);
    }

    extract_sql_calls(
        source,
        stmt,
        enclosing.as_deref(),
        skip_call_at,
        ordinals,
        out,
    )
}

fn find_create_header_end(
    source: &str,
    stmt: &[Tok],
    kind_label: &str,
    name_end_idx: usize,
) -> usize {
    let after_name = (name_end_idx + 1).min(stmt.len());
    if matches!(kind_label, "table" | "type") {
        return after_name;
    }
    let mut depth = 0usize;
    let mut seen_on = false;
    let mut i = after_name;
    while i < stmt.len() {
        match stmt[i].kind {
            TokKind::LParen => {
                if kind_label == "index" && depth == 0 {
                    return i;
                }
                depth += 1;
            }
            TokKind::RParen => depth = depth.saturating_sub(1),
            TokKind::Word if depth == 0 => {
                let w = &source[stmt[i].start..stmt[i].end];
                if kind_label == "trigger" && w.eq_ignore_ascii_case("ON") {
                    seen_on = true;
                    i += 1;
                    continue;
                }
                if kind_label == "trigger"
                    && (w.eq_ignore_ascii_case("ROW") || w.eq_ignore_ascii_case("STATEMENT"))
                    && i > after_name
                    && is_word_ci(source, stmt[i - 1], "EACH")
                {
                    return i + 1;
                }
                if is_header_stop_word(kind_label, w, seen_on) {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    stmt.len()
}

fn is_header_stop_word(kind_label: &str, w: &str, seen_on: bool) -> bool {
    #[rustfmt::skip]
    const FN_STOPS: &[&str] = &[
        "AS", "BEGIN", "RETURN", "COMMENT", "LANGUAGE", "DETERMINISTIC", "IMMUTABLE", "STABLE",
        "VOLATILE", "SECURITY", "DEFINER", "SQL", "CONTAINS", "READS", "MODIFIES", "NO",
    ];
    #[rustfmt::skip]
    const TRIGGER_ALWAYS: &[&str] = &[
        "BEGIN", "EXECUTE", "WHEN", "SET", "CALL", "DO", "RETURN", "DECLARE", "IF", "SELECT", "WITH",
    ];
    const TRIGGER_POST_ON: &[&str] = &["INSERT", "UPDATE", "DELETE"];
    const INDEX_STOPS: &[&str] = &["WHERE", "WITH", "TABLESPACE"];
    match kind_label {
        "view" => w.eq_ignore_ascii_case("AS"),
        "fn" => FN_STOPS.iter().any(|kw| w.eq_ignore_ascii_case(kw)),
        "index" => INDEX_STOPS.iter().any(|kw| w.eq_ignore_ascii_case(kw)),
        "trigger" => {
            TRIGGER_ALWAYS.iter().any(|kw| w.eq_ignore_ascii_case(kw))
                || (seen_on && TRIGGER_POST_ON.iter().any(|kw| w.eq_ignore_ascii_case(kw)))
        }
        _ => true,
    }
}

fn render_create_header(source: &str, header: &[Tok]) -> Result<String, FileSkipReason> {
    let mut out = String::with_capacity(128);
    let mut prev_kind: Option<TokKind> = None;
    let mut i = 0usize;
    while i < header.len() {
        let tok = header[i];
        let text = source
            .get(tok.start..tok.end)
            .ok_or(FileSkipReason::ParseError)?;
        if (tok.kind == TokKind::Word && text.eq_ignore_ascii_case("DEFAULT"))
            || (tok.kind == TokKind::Other && text == "=")
        {
            i = skip_header_default(header, i + 1);
            continue;
        }
        let needs_space = prev_kind.is_some_and(|pk| {
            !matches!(pk, TokKind::LParen | TokKind::Dot)
                && !matches!(tok.kind, TokKind::RParen | TokKind::Comma | TokKind::Dot)
                && !(tok.kind == TokKind::LParen
                    && matches!(pk, TokKind::Word | TokKind::QuotedIdent))
        });
        if needs_space {
            out.push(' ');
        }
        match tok.kind {
            TokKind::StringLit => out.push_str("'...'"),
            TokKind::Number => out.push_str("..."),
            _ => out.push_str(text),
        }
        if out.len() > limits::SIGNATURE {
            return Err(FileSkipReason::ParseError);
        }
        prev_kind = Some(tok.kind);
        i += 1;
    }
    Ok(out)
}

fn skip_header_default(header: &[Tok], mut i: usize) -> usize {
    let mut depth = 0usize;
    while i < header.len() {
        match header[i].kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            TokKind::Comma | TokKind::Semi if depth == 0 => break,
            _ => {}
        }
        i += 1;
    }
    i
}

fn parse_create_header(
    source: &str,
    stmt: &[Tok],
) -> Result<Option<(&'static str, String, usize)>, FileSkipReason> {
    let mut i = 1usize;
    let mut kind_label: Option<&'static str> = None;
    while i < stmt.len() {
        if stmt[i].kind != TokKind::Word {
            break;
        }
        let w = &source[stmt[i].start..stmt[i].end];
        if let Some(lbl) = match_create_object_kind(w) {
            kind_label = Some(lbl);
            i += 1;
            break;
        }
        if is_create_modifier(w) {
            i += 1;
            continue;
        }
        break;
    }
    let Some(label) = kind_label else {
        return Ok(None);
    };

    if i < stmt.len()
        && stmt[i].kind == TokKind::Word
        && source[stmt[i].start..stmt[i].end].eq_ignore_ascii_case("CONCURRENTLY")
    {
        i += 1;
    }
    if i + 2 < stmt.len()
        && is_word_ci(source, stmt[i], "IF")
        && is_word_ci(source, stmt[i + 1], "NOT")
        && is_word_ci(source, stmt[i + 2], "EXISTS")
    {
        i += 3;
    }

    let Some((name, end_idx)) = read_object_name(source, stmt, i) else {
        return Err(FileSkipReason::ParseError);
    };
    Ok(Some((label, name, end_idx)))
}

fn match_create_object_kind(word: &str) -> Option<&'static str> {
    if word.eq_ignore_ascii_case("TABLE") {
        Some("table")
    } else if word.eq_ignore_ascii_case("VIEW") {
        Some("view")
    } else if word.eq_ignore_ascii_case("FUNCTION") {
        Some("fn")
    } else if word.eq_ignore_ascii_case("INDEX") {
        Some("index")
    } else if word.eq_ignore_ascii_case("TRIGGER") {
        Some("trigger")
    } else if word.eq_ignore_ascii_case("TYPE") {
        Some("type")
    } else {
        None
    }
}

fn is_create_modifier(word: &str) -> bool {
    const MODS: &[&str] = &[
        "OR",
        "REPLACE",
        "TEMP",
        "TEMPORARY",
        "UNLOGGED",
        "UNIQUE",
        "VIRTUAL",
        "MATERIALIZED",
        "CONSTRAINT",
        "GLOBAL",
        "LOCAL",
    ];
    MODS.iter().any(|m| word.eq_ignore_ascii_case(m))
}

fn read_object_name(source: &str, stmt: &[Tok], start: usize) -> Option<(String, usize)> {
    let tok = *stmt.get(start)?;
    if !matches!(tok.kind, TokKind::Word | TokKind::QuotedIdent) {
        return None;
    }
    let mut end_idx = start;
    while end_idx + 2 < stmt.len()
        && stmt[end_idx + 1].kind == TokKind::Dot
        && matches!(stmt[end_idx + 2].kind, TokKind::Word | TokKind::QuotedIdent)
    {
        end_idx += 2;
    }
    let raw = source[stmt[start].start..stmt[end_idx].end].trim();
    if raw.is_empty() {
        None
    } else {
        Some((raw.to_owned(), end_idx))
    }
}

fn extract_sql_calls(
    source: &str,
    stmt: &[Tok],
    enclosing: Option<&str>,
    skip_call_at: Option<usize>,
    ordinals: &mut BTreeMap<(String, String, u32), u32>,
    out: &mut Vec<ExtractedSymbol>,
) -> Result<(), FileSkipReason> {
    for i in 0..stmt.len().saturating_sub(1) {
        if stmt[i + 1].kind != TokKind::LParen {
            continue;
        }
        if skip_call_at == Some(i) || stmt[i].kind != TokKind::Word {
            continue;
        }
        if is_non_call_prefix(source, stmt, i) {
            continue;
        }
        let word = &source[stmt[i].start..stmt[i].end];
        if is_sql_non_call_keyword(word) {
            continue;
        }
        let Some(callee) = clean_callee(word) else {
            continue;
        };
        let call_start = if i >= 2
            && stmt[i - 1].kind == TokKind::Dot
            && matches!(stmt[i - 2].kind, TokKind::Word | TokKind::QuotedIdent)
        {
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
        let sig = sanitize_signature(raw_call, SourceLanguage::Sql, true)?.text;
        validate_symbol_fields(callee, &sig, enclosing)?;
        let ord = next_ordinal(ordinals, "call", callee, stmt[i].line);
        out.push(ExtractedSymbol {
            kind: "call".to_owned(),
            is_call: true,
            name: callee.to_owned(),
            enclosing_symbol: enclosing.map(str::to_owned),
            signature: sig,
            first_line: stmt[i].line,
            last_line: stmt[i].line,
            ordinal: ord,
        });
    }
    Ok(())
}

fn is_non_call_prefix(source: &str, stmt: &[Tok], i: usize) -> bool {
    let prev_idx = if i >= 2 && stmt[i - 1].kind == TokKind::Dot {
        if i >= 3 { i - 3 } else { return false }
    } else if i >= 1 {
        i - 1
    } else {
        return false;
    };
    #[rustfmt::skip]
    const PREFIXES: &[&str] = &["ON", "INTO", "TABLE", "VIEW", "REFERENCES", "FUNCTION", "PROCEDURE", "USING"];
    stmt[prev_idx].kind == TokKind::Word
        && PREFIXES
            .iter()
            .any(|kw| is_word_ci(source, stmt[prev_idx], kw))
}

fn validate_symbol_fields(
    name: &str,
    sig: &str,
    enclosing: Option<&str>,
) -> Result<(), FileSkipReason> {
    if detect_secret(name).is_some()
        || detect_secret(sig).is_some()
        || enclosing.is_some_and(|e| detect_secret(e).is_some())
    {
        return Err(FileSkipReason::Secret);
    }
    if name.is_empty()
        || name.len() > limits::SYMBOL_NAME
        || enclosing.is_some_and(|e| e.len() > limits::SYMBOL_NAME)
    {
        return Err(FileSkipReason::ParseError);
    }
    Ok(())
}

fn next_ordinal(
    ordinals: &mut BTreeMap<(String, String, u32), u32>,
    kind: &str,
    name: &str,
    first_line: u32,
) -> u32 {
    let entry = ordinals
        .entry((kind.to_owned(), name.to_owned(), first_line))
        .or_insert(0);
    let current = *entry;
    *entry += 1;
    current
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn extracts_sql_ddl_declarations_and_calls_and_rejects_errors() {
        let sql = r#"
-- schema migration
CREATE TABLE IF NOT EXISTS public.users (
    id INTEGER PRIMARY KEY,
    email VARCHAR(255) NOT NULL CHECK (length(email) > 3)
);
CREATE UNIQUE INDEX idx_users_email ON public.users (lower(email));
CREATE OR REPLACE VIEW active_users AS SELECT id FROM public.users;
CREATE FUNCTION compute_score(x INT) RETURNS INT AS $$
BEGIN
    RETURN coalesce(x, 0) + 1;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_users AFTER INSERT ON public.users BEGIN
    SELECT now();
END;
CREATE TYPE status_kind AS ENUM ('open', 'closed');
"#;
        let syms = extract_sql_symbols(sql, None).expect("extract sql");
        let decls: Vec<(&str, &str)> = syms
            .iter()
            .filter(|s| !s.is_call)
            .map(|s| (s.kind.as_str(), s.name.as_str()))
            .collect();
        assert_eq!(
            decls,
            vec![
                ("table", "public.users"),
                ("index", "idx_users_email"),
                ("view", "active_users"),
                ("fn", "compute_score"),
                ("trigger", "trg_users"),
                ("type", "status_kind"),
            ]
        );
        let calls: Vec<&str> = syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert!(calls.contains(&"length"));
        assert!(calls.contains(&"lower"));
        assert!(calls.contains(&"now"));
        assert!(!calls.contains(&"users"));
        assert!(!calls.contains(&"VARCHAR"));

        assert_eq!(
            extract_sql_symbols("CREATE TABLE broken (id INT;", None).expect_err("unclosed"),
            FileSkipReason::ParseError
        );
        assert_eq!(
            extract_sql_symbols("SELECT 'unterminated", None).expect_err("unterminated"),
            FileSkipReason::ParseError
        );
        assert_eq!(
            extract_sql_symbols("CREATE TABLE (", None).expect_err("empty create"),
            FileSkipReason::ParseError
        );
        let deep_parens = format!("{}1{}", "(".repeat(300), ")".repeat(300));
        assert_eq!(
            extract_sql_symbols(&deep_parens, None).expect_err("deep parens"),
            FileSkipReason::ParseError
        );
    }

    #[test]
    fn sql_signatures_extract_headers_only_and_redact_all_literals() {
        let sql = r#"
CREATE VIEW secret_view AS SELECT $$private payload$$, $tag$tagged secret$tag$;
CREATE TABLE secret_tbl (
    id INT DEFAULT 987654,
    tok TEXT DEFAULT $$table secret$$
);
CREATE FUNCTION secret_fn(
    a TEXT DEFAULT $sec$fn default secret$sec$,
    b TEXT = E'escaped\'secret',
    c INT DEFAULT 424242
) RETURNS TEXT AS $$
BEGIN
    RETURN 'body secret';
END;
$$ LANGUAGE plpgsql;
CREATE UNIQUE INDEX idx_secret ON public.secret_tbl (
    coalesce(tok, $$dollar_idx$$, $t1$tagged_idx$t1$, 'single''idx', E'backslash\'idx', X'deadbeef', 13579)
) WHERE tok = $$where_secret$$;
CREATE TRIGGER trg_secret AFTER INSERT ON public.secret_tbl
    WHEN (NEW.tok = $$when_secret$$)
    BEGIN SELECT $$trigger_body_secret$$; END;
CREATE TYPE secret_enum AS ENUM ('enum_secret_a', 'enum_secret_b');
"#;
        let syms = extract_sql_symbols(sql, None).expect("extract sql");
        let decls: Vec<&ExtractedSymbol> = syms.iter().filter(|s| !s.is_call).collect();
        assert_eq!(decls.len(), 6);

        let forbidden = [
            "private payload",
            "tagged secret",
            "987654",
            "table secret",
            "fn default secret",
            "escaped",
            "424242",
            "body secret",
            "dollar_idx",
            "tagged_idx",
            "single",
            "backslash",
            "deadbeef",
            "13579",
            "where_secret",
            "when_secret",
            "trigger_body_secret",
            "enum_secret",
            "SELECT",
        ];
        for decl in &decls {
            for leak in forbidden {
                assert!(
                    !decl.signature.contains(leak),
                    "signature for {} leaked `{leak}`: {}",
                    decl.name,
                    decl.signature
                );
            }
        }
        assert_eq!(decls[0].signature, "CREATE VIEW secret_view");
        assert_eq!(decls[1].signature, "CREATE TABLE secret_tbl");
        assert_eq!(
            decls[2].signature,
            "CREATE FUNCTION secret_fn(a TEXT, b TEXT, c INT) RETURNS TEXT"
        );
        assert_eq!(
            decls[3].signature,
            "CREATE UNIQUE INDEX idx_secret ON public.secret_tbl"
        );
        assert_eq!(
            decls[4].signature,
            "CREATE TRIGGER trg_secret AFTER INSERT ON public.secret_tbl"
        );
        assert_eq!(decls[5].signature, "CREATE TYPE secret_enum");
    }

    #[test]
    fn ansi_and_sqlserver_literals_transactions_and_try_catch() {
        let sql = r#"
BEGIN TRAN;
CREATE TABLE tran_tbl (id INT);
COMMIT;
CREATE TABLE ansi_bs_a (v TEXT DEFAULT '\');
CREATE TABLE ansi_bs_b (v TEXT DEFAULT 'x');
SELECT '\' || '\';
SELECT safe_call();
BEGIN TRY
    SELECT 1;
END TRY
BEGIN CATCH
    SELECT 2;
END CATCH;
CREATE TABLE after_try_tbl (id INT);
"#;
        let syms = extract_sql_symbols(sql, None).expect("extract ansi sql");
        let decls: Vec<&ExtractedSymbol> = syms.iter().filter(|s| !s.is_call).collect();
        let names: Vec<&str> = decls.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["tran_tbl", "ansi_bs_a", "ansi_bs_b", "after_try_tbl"]
        );
        assert!(
            syms.iter().any(|s| s.is_call && s.name == "safe_call"),
            "ANSI concat lost safe_call: {syms:?}"
        );
    }

    #[test]
    fn mysql_escapes_while_blocks_and_single_stmt_triggers() {
        let sql = r#"
CREATE INDEX idx_mysql ON tran_tbl ((coalesce(note, 'a\'private_payload\'b', N'a\'national_secret\'b')));
SELECT 'a\',hidden_comma_call()\'b', N'a\',hidden_nat_call()\'b';
CREATE TRIGGER trg_mysql BEFORE INSERT ON tran_tbl FOR EACH ROW SET NEW.note = 'secret';
CREATE FUNCTION loop_fn(n INT) RETURNS INT COMMENT 'a\'confidentialword\'b' BEGIN
    SELECT N'a\'hidden_call()\'b', 'a\' spaced_hidden() \'b';
    WHILE n > 0 DO
        SET n = n - 1;
    END WHILE;
    REPEAT
        SET n = n + 1;
    UNTIL n > 1 END REPEAT;
    SELECT after_loop_call(n);
    RETURN n;
END;
"#;
        let syms = extract_sql_symbols(sql, None).expect("extract mysql sql");
        let decls: Vec<&ExtractedSymbol> = syms.iter().filter(|s| !s.is_call).collect();
        let names: Vec<&str> = decls.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["idx_mysql", "trg_mysql", "loop_fn"]);
        assert_eq!(decls[0].signature, "CREATE INDEX idx_mysql ON tran_tbl");
        assert!(
            !decls[0].signature.contains("private_payload")
                && !decls[0].signature.contains("national_secret"),
            "index expression literal leaked: {}",
            decls[0].signature
        );
        assert_eq!(
            decls[1].signature,
            "CREATE TRIGGER trg_mysql BEFORE INSERT ON tran_tbl FOR EACH ROW"
        );
        assert!(
            !decls[1].signature.contains("SET") && !decls[1].signature.contains("NEW.note"),
            "trigger body leaked: {}",
            decls[1].signature
        );
        let after_call = syms
            .iter()
            .find(|s| s.is_call && s.name == "after_loop_call")
            .expect("call after END WHILE / END REPEAT");
        assert_eq!(after_call.enclosing_symbol.as_deref(), Some("loop_fn"));
        assert_eq!(
            decls[2].signature,
            "CREATE FUNCTION loop_fn(n INT) RETURNS INT"
        );
        assert!(
            !decls[2].signature.contains("confidentialword"),
            "mysql comment leaked: {}",
            decls[2].signature
        );
        assert!(
            !syms.iter().any(|s| s.is_call
                && matches!(
                    s.name.as_str(),
                    "hidden_call" | "spaced_hidden" | "hidden_comma_call" | "hidden_nat_call"
                )),
            "escaped literal call leaked: {syms:?}"
        );
        assert_eq!(
            extract_sql_symbols("SELECT '\\' || '\\'; SELECT 'a\\',evil()\\'b';", None)
                .expect_err("contradictory"),
            FileSkipReason::ParseError
        );
        assert_eq!(
            extract_sql_symbols("SELECT 'a\\',hidden_call() -- \\'';", None)
                .expect_err("ambiguous"),
            FileSkipReason::ParseError
        );
    }

    #[test]
    fn sanitize_signature_directly_redacts_sql_dollar_and_escaped_quotes() {
        let direct = sanitize_signature(
            "CREATE VIEW v AS SELECT $$private payload$$, $tag$tagged$tag$, 'a''b'",
            SourceLanguage::Sql,
            true,
        )
        .expect("sanitize sql")
        .text;
        assert!(!direct.contains("private payload"));
        assert!(!direct.contains("tagged"));
        assert!(!direct.contains("a''b"));
    }

    #[test]
    fn transaction_wrapped_sql_preserves_ddl_and_procedural_blocks() {
        let sql = r#"
BEGIN;
CREATE TABLE t1 (id INT);
COMMIT;

BEGIN TRANSACTION;
CREATE VIEW v1 AS SELECT 1;
COMMIT;

BEGIN WORK;
CREATE INDEX idx1 ON t1 (id);
COMMIT;

BEGIN DEFERRED;
CREATE TYPE ty1 AS ENUM ('a');
COMMIT;

BEGIN IMMEDIATE;
CREATE TABLE t2 (id INT);
COMMIT;

BEGIN EXCLUSIVE;
CREATE TABLE t3 (id INT);
COMMIT;

BEGIN ISOLATION LEVEL SERIALIZABLE;
CREATE TABLE t4 (id INT);
COMMIT;

BEGIN READ WRITE;
CREATE TRIGGER trg1 AFTER INSERT ON t4 BEGIN
    SELECT CASE WHEN 1 > 0 THEN 1 ELSE 0 END;
    SELECT now();
END;
CREATE TABLE t5 (id INT);
COMMIT;
"#;
        let syms = extract_sql_symbols(sql, None).expect("extract tx sql");
        let decls: Vec<(&str, &str)> = syms
            .iter()
            .filter(|s| !s.is_call)
            .map(|s| (s.kind.as_str(), s.name.as_str()))
            .collect();
        assert_eq!(
            decls,
            vec![
                ("table", "t1"),
                ("view", "v1"),
                ("index", "idx1"),
                ("type", "ty1"),
                ("table", "t2"),
                ("table", "t3"),
                ("table", "t4"),
                ("trigger", "trg1"),
                ("table", "t5"),
            ]
        );
        assert!(syms.iter().any(|s| {
            s.is_call && s.name == "now" && s.enclosing_symbol.as_deref() == Some("trg1")
        }));
    }

    #[test]
    fn multibyte_quoted_schema_crossing_call_cap_never_panics() {
        let schema = format!("\"{}\"", "é".repeat(70));
        let sql = format!("SELECT {schema}.compute_metric(1);");
        let syms = extract_sql_symbols(&sql, None).expect("multibyte schema");
        assert!(syms.iter().any(|s| s.is_call && s.name == "compute_metric"));
    }
}
