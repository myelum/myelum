//! Lean, zero-`unsafe` SQL outline and call-site parser replacing the 12.5 MiB `tree-sitter-sequel`
//! C parse tables while preserving exact declaration kinds, line spans, deadline enforcement,
//! syntax error rejection, and secret screening.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::contract::{detect_secret, limits};
use crate::source::parser::ExtractedSymbol;
use crate::source::paths::{FileSkipReason, SourceLanguage};
use crate::source::signature::sanitize_signature;
use crate::source::sql_calls::{CallCtx, extract_sql_calls};
use crate::source::sql_lexer::{
    DEADLINE_CHECK_STRIDE, Tok, TokKind, check_deadline, is_word_ci, lex_sql,
};
use crate::source::sql_lexer_num::is_ident_begin;
use crate::source::sql_stmt::{find_statement_end, validate_non_create_statement};
use crate::source::sql_validate::{CreateParseOutcome, parse_and_validate_create};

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
        check_deadline(deadline)?;
        if tokens[idx].kind == TokKind::Semi {
            idx += 1;
            continue;
        }
        let stmt_end = find_statement_end(source, tokens, idx, deadline)?;
        let stmt = &tokens[idx..stmt_end];
        extract_statement(source, stmt, deadline, &mut ordinals, &mut out)?;
        idx = stmt_end;
        if idx < tokens.len() && tokens[idx].kind == TokKind::Semi {
            idx += 1;
        }
    }
    check_deadline(deadline)?;
    Ok(out)
}

fn extract_statement(
    source: &str,
    stmt: &[Tok],
    deadline: Option<Instant>,
    ordinals: &mut BTreeMap<(String, String, u32), u32>,
    out: &mut Vec<ExtractedSymbol>,
) -> Result<(), FileSkipReason> {
    let Some(first) = stmt.first() else {
        return Ok(());
    };
    let mut enclosing: Option<String> = None;
    let mut skip_calls: [Option<usize>; 2] = [None, None];

    if is_word_ci(source, *first, "CREATE") {
        match parse_and_validate_create(source, stmt, deadline)? {
            CreateParseOutcome::Declared {
                kind_label,
                name,
                name_end_idx,
                ddl_target_end_idx,
            } => {
                let last = stmt.last().unwrap_or(first);
                let header_end = find_create_header_end(
                    source,
                    stmt,
                    kind_label,
                    name_end_idx,
                    ddl_target_end_idx,
                    deadline,
                )?;
                let rendered = render_create_header(source, &stmt[..header_end], deadline)?;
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
                skip_calls = [Some(name_end_idx), ddl_target_end_idx];
            }
            CreateParseOutcome::Anonymous { ddl_target_end_idx } => {
                skip_calls = [None, ddl_target_end_idx];
            }
        }
    } else {
        validate_non_create_statement(source, stmt, deadline)?;
    }

    let call_ctx = CallCtx {
        source,
        enclosing: enclosing.as_deref(),
        skip_calls,
        deadline,
    };
    extract_sql_calls(&call_ctx, stmt, ordinals, out)
}

fn find_create_header_end(
    source: &str,
    stmt: &[Tok],
    kind_label: &str,
    name_end_idx: usize,
    ddl_target_end_idx: Option<usize>,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let after_name = (name_end_idx + 1).min(stmt.len());
    if matches!(kind_label, "table" | "type") {
        return Ok(after_name);
    }
    let mut depth = 0usize;
    let mut seen_on = ddl_target_end_idx.is_some();
    let mut i = ddl_target_end_idx
        .map_or(after_name, |t| (t + 1).min(stmt.len()))
        .max(after_name);
    let mut steps = 0usize;
    while i < stmt.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        match stmt[i].kind {
            TokKind::LParen => {
                if kind_label == "index" && depth == 0 {
                    return Ok(i);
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
                    return Ok(i + 1);
                }
                if kind_label == "fn"
                    && w.eq_ignore_ascii_case("BEGIN")
                    && is_ident_begin(source, stmt, i, 0, 0, None)
                {
                    i += 1;
                    continue;
                }
                if is_header_stop_word(kind_label, w, seen_on) {
                    return Ok(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Ok(stmt.len())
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

fn render_create_header(
    source: &str,
    header: &[Tok],
    deadline: Option<Instant>,
) -> Result<String, FileSkipReason> {
    let mut out = String::with_capacity(128);
    let mut prev_kind: Option<TokKind> = None;
    let mut i = 0usize;
    let mut steps = 0usize;
    while i < header.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
        let tok = header[i];
        let text = source
            .get(tok.start..tok.end)
            .ok_or(FileSkipReason::ParseError)?;
        if (tok.kind == TokKind::Word && text.eq_ignore_ascii_case("DEFAULT"))
            || (tok.kind == TokKind::Other && text == "=")
        {
            i = skip_header_default(header, i + 1, deadline)?;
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

fn skip_header_default(
    header: &[Tok],
    mut i: usize,
    deadline: Option<Instant>,
) -> Result<usize, FileSkipReason> {
    let mut depth = 0usize;
    let mut steps = 0usize;
    while i < header.len() {
        steps += 1;
        if steps.is_multiple_of(DEADLINE_CHECK_STRIDE) {
            check_deadline(deadline)?;
        }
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
    Ok(i)
}

pub(super) fn validate_symbol_fields(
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

pub(super) fn next_ordinal(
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

    #[test]
    fn rejects_malformed_create_and_unvalidatable_sql_statements() {
        let malformed = [
            "CREATE TABLE broken;",
            "CREATE TABLE broken ();",
            "CREATE TABLE broken (,);",
            "CREATE TABLE broken (id INT,);",
            "CREATE TABLE broken (123);",
            "CREATE TABLE broken foo;",
            "CREATE TABLE broken AS;",
            "CREATE TABLE broken AS SELECT;",
            "CREATE TABLE broken (id INT) GARBAGE;",
            "CREATE OR TABLE broken (id INT);",
            "CREATE VIEW broken;",
            "CREATE VIEW broken AS;",
            "CREATE VIEW broken AS SELECT;",
            "CREATE VIEW broken foo bar;",
            "CREATE VIEW broken ??? AS SELECT 1;",
            "CREATE INDEX idx_broken;",
            "CREATE INDEX idx_broken ON;",
            "CREATE INDEX idx_broken ON users;",
            "CREATE INDEX idx_broken ON users ();",
            "CREATE INDEX idx_broken ON users (id,);",
            "CREATE INDEX idx_broken ON users (id) WHERE;",
            "CREATE INDEX ON;",
            "CREATE INDEX ON users;",
            "CREATE TRIGGER trg_broken;",
            "CREATE TRIGGER trg_broken AFTER INSERT;",
            "CREATE TRIGGER trg_broken ON users;",
            "CREATE TRIGGER trg_broken AFTER INSERT ON users;",
            "CREATE TRIGGER trg_broken AFTER INSERT ON users FOR EACH ROW;",
            "CREATE TRIGGER trg_broken AFTER INSERT ON users BEGIN SELECT now();",
            "CREATE TRIGGER trg_broken AFTER INSERT ON users EXECUTE FUNCTION broken;",
            "CREATE FUNCTION fn_broken;",
            "CREATE FUNCTION fn_broken();",
            "CREATE FUNCTION fn_broken() RETURNS INT;",
            "CREATE FUNCTION fn_broken() RETURNS INT AS;",
            "CREATE FUNCTION fn_broken(a INT,) RETURNS INT RETURN a;",
            "CREATE TYPE ty_broken;",
            "CREATE TYPE ty_broken AS;",
            "CREATE TYPE ty_broken AS ENUM;",
            "CREATE TYPE ty_broken AS ENUM ();",
            "CREATE;",
            "CREATE WIDGET bogus;",
            "NOT VALID SQL AT ALL;",
            "SELECT;",
            "SELECT FROM users;",
            "INSERT INTO users;",
            "UPDATE users;",
            "DELETE;",
            "BEGIN TRY SELECT 1;",
        ];
        for sql in malformed {
            assert_eq!(
                extract_sql_symbols(sql, None),
                Err(FileSkipReason::ParseError),
                "malformed SQL must fail closed: {sql}"
            );
        }
    }

    #[test]
    fn accepts_valid_extended_create_ddl_forms() {
        let valid = r#"
CREATE TABLE ctas_tbl AS SELECT 1 AS x;
CREATE TABLE opt_tbl (id INT) WITHOUT ROWID;
CREATE VIEW v_cols (x) AS SELECT 1;
CREATE INDEX ON ctas_tbl (lower(x));
CREATE TRIGGER trg_exec AFTER INSERT ON ctas_tbl FOR EACH ROW EXECUTE FUNCTION audit_fn();
CREATE TYPE comp_ty AS (a INT, b TEXT);
"#;
        let syms = extract_sql_symbols(valid, None).expect("valid DDL");
        let decls: Vec<(&str, &str)> = syms
            .iter()
            .filter(|s| !s.is_call)
            .map(|s| (s.kind.as_str(), s.name.as_str()))
            .collect();
        assert_eq!(
            decls,
            vec![
                ("table", "ctas_tbl"),
                ("table", "opt_tbl"),
                ("view", "v_cols"),
                ("trigger", "trg_exec"),
                ("type", "comp_ty"),
            ]
        );
        assert!(syms.iter().any(|s| s.is_call && s.name == "lower"));
        assert!(!syms.iter().any(|s| s.is_call && s.name == "ctas_tbl"));
    }

    #[test]
    fn extracts_join_on_predicate_calls_while_excluding_ddl_on_target_tables() {
        let sql = r#"
SELECT o.id
FROM orders o
JOIN accounts a ON is_allowed(a.id)
LEFT JOIN tenants t ON auth.check_tenant(t.id);

CREATE VIEW v_allowed AS
SELECT o.id FROM orders o JOIN accounts a ON is_allowed(a.id);

CREATE UNIQUE INDEX idx_users_email ON public.users (lower(email))
WHERE EXISTS (SELECT 1 FROM accounts a JOIN roles r ON role_ok(a.id));

CREATE INDEX idx_only_users ON ONLY public.users (upper(email));

CREATE TRIGGER trg_audit AFTER INSERT ON public.users BEGIN
    SELECT * FROM orders o JOIN accounts a ON trg_allowed(a.id);
END;
"#;
        let syms = extract_sql_symbols(sql, None).expect("extract join ON calls");
        let calls: Vec<(&str, Option<&str>, &str)> = syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| {
                (
                    s.name.as_str(),
                    s.enclosing_symbol.as_deref(),
                    s.signature.as_str(),
                )
            })
            .collect();
        assert!(
            calls.contains(&("is_allowed", None, "is_allowed")),
            "bare JOIN ON call missing: {calls:?}"
        );
        assert!(
            calls.contains(&("check_tenant", None, "auth.check_tenant")),
            "qualified JOIN ON call missing: {calls:?}"
        );
        assert!(
            calls.contains(&("is_allowed", Some("v_allowed"), "is_allowed")),
            "view JOIN ON call missing: {calls:?}"
        );
        assert!(
            calls.contains(&("lower", Some("idx_users_email"), "lower")),
            "index expr call missing: {calls:?}"
        );
        assert!(
            calls.contains(&("role_ok", Some("idx_users_email"), "role_ok")),
            "index WHERE JOIN ON call missing: {calls:?}"
        );
        assert!(
            calls.contains(&("upper", Some("idx_only_users"), "upper")),
            "ON ONLY index call missing: {calls:?}"
        );
        assert!(
            calls.contains(&("trg_allowed", Some("trg_audit"), "trg_allowed")),
            "trigger JOIN ON call missing: {calls:?}"
        );
        assert!(
            !calls.iter().any(|(name, _, _)| *name == "users"),
            "DDL ON target table must not be emitted as a call: {calls:?}"
        );
    }

    #[test]
    fn cancels_mid_scan_on_long_comments_literals_statements_and_blocks_publish() {
        use std::time::Duration;

        use crate::contract::SkippedCounts;
        use crate::source::discovery::{PublishFileInput, RefreshOutcome};
        use crate::source::paths::VerifiedFileRead;
        use crate::source::refresh::publish_verified_read_with_deadline;
        use crate::source::sql_lexer::{
            skip_block_comment, skip_dollar_quoted, skip_escape_quoted, skip_line_comment,
            skip_quoted,
        };
        use crate::store::cache::WorktreeCache;
        use tempfile::TempDir;

        let expired = Some(
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .expect("past instant"),
        );

        // Unclosed >512-byte comments/literals prove cancellation occurs INSIDE the inner loop
        // (returning `Raced`, rather than scanning to EOF and returning `ParseError`).
        let long_body = "x".repeat(1024);
        let mut line = 1u32;
        assert_eq!(
            skip_line_comment(format!("--{long_body}").as_bytes(), 2, expired),
            Err(FileSkipReason::Raced)
        );
        assert_eq!(
            skip_block_comment(format!("/*{long_body}").as_bytes(), 2, &mut line, expired),
            Err(FileSkipReason::Raced)
        );
        assert_eq!(
            skip_quoted(
                format!("'{long_body}").as_bytes(),
                1,
                b'\'',
                &mut line,
                expired
            ),
            Err(FileSkipReason::Raced)
        );
        assert_eq!(
            skip_quoted(
                format!("\"{long_body}").as_bytes(),
                1,
                b'"',
                &mut line,
                expired
            ),
            Err(FileSkipReason::Raced)
        );
        assert_eq!(
            skip_escape_quoted(format!("E'{long_body}").as_bytes(), 2, &mut line, expired),
            Err(FileSkipReason::Raced)
        );
        assert_eq!(
            skip_dollar_quoted(
                format!("$${long_body}").as_bytes(),
                2,
                b"$$",
                &mut line,
                expired
            ),
            Err(FileSkipReason::Raced)
        );

        // Long single statement (>512 tokens): `find_statement_end` & `extract_sql_calls` cancel mid-loop.
        let mut long_stmt = String::from("SELECT ");
        for idx in 0..400usize {
            if idx > 0 {
                long_stmt.push_str(" + ");
            }
            long_stmt.push_str("f(1)");
        }
        long_stmt.push(';');
        let toks = lex_sql(&long_stmt, None).expect("lex without deadline");
        assert_eq!(
            find_statement_end(&long_stmt, &toks, 0, expired),
            Err(FileSkipReason::Raced)
        );
        let mut ordinals = BTreeMap::new();
        let mut out = Vec::new();
        let call_ctx = CallCtx {
            source: &long_stmt,
            enclosing: None,
            skip_calls: [None, None],
            deadline: expired,
        };
        assert_eq!(
            extract_sql_calls(&call_ctx, &toks, &mut ordinals, &mut out),
            Err(FileSkipReason::Raced)
        );
        assert_eq!(
            extract_sql_symbols(&long_stmt, expired),
            Err(FileSkipReason::Raced)
        );

        // Outer publish path must NOT publish into `cache.db` when deadline is exceeded.
        let dir = TempDir::new().expect("tempdir");
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let cache_db = cache_dir.join("cache.db");
        let crate::store::cache::CacheOpenResult::Ready(mut cache) =
            WorktreeCache::open_or_rebuild_quiesced(&cache_db, "proj-1", "root-1")
                .expect("open cache")
        else {
            panic!("expected ready cache");
        };
        let bytes = b"CREATE TABLE should_not_publish (id INT);\n".to_vec();
        let read = VerifiedFileRead {
            path_key: "db/schema.sql".to_owned(),
            handle_identity: "unix:1:1".to_owned(),
            size: bytes.len() as u64,
            mtime_ns: 1_700_000_000_000_000_000,
            bytes,
        };
        let mut skipped = SkippedCounts::default();
        let outcome = publish_verified_read_with_deadline(
            PublishFileInput {
                read: &read,
                blob_id: "blob-expired",
                lang: SourceLanguage::Sql,
                index_oid: None,
                expected_file_gen: None,
                now_secs: 1_700_000_001,
            },
            &mut cache,
            expired,
            &mut skipped,
        )
        .expect("publish check");
        assert_eq!(outcome, RefreshOutcome::Skipped);
        assert_eq!(skipped.busy, 1);
        assert!(
            cache.get_file("db/schema.sql").expect("get file").is_none(),
            "expired outline refresh must not publish into cache.db"
        );
    }

    #[test]
    fn rejects_dangling_clauses_and_malformed_query_dml_ddl_bodies() {
        let malformed = [
            "CREATE VIEW v AS SELECT 1 FROM;",
            "CREATE VIEW v AS SELECT 1 WHERE;",
            "CREATE TABLE t AS SELECT * FROM a JOIN;",
            "CREATE VIEW v AS SELECT 1 FROM a GROUP BY;",
            "CREATE VIEW v AS SELECT 1 FROM a ORDER BY;",
            "CREATE VIEW v AS SELECT 1 FROM a GROUP;",
            "CREATE VIEW v AS SELECT 1 FROM a ORDER;",
            "CREATE VIEW v AS SELECT 1 FROM a LIMIT;",
            "CREATE VIEW v AS SELECT 1 FROM a OFFSET;",
            "CREATE VIEW v AS SELECT 1 FROM a GROUP BY id HAVING;",
            "CREATE VIEW v AS SELECT 1 UNION;",
            "CREATE VIEW v AS SELECT 1 INTERSECT;",
            "CREATE VIEW v AS SELECT 1 EXCEPT;",
            "CREATE VIEW v AS SELECT * FROM a JOIN b ON;",
            "CREATE VIEW v AS SELECT * FROM a JOIN b USING;",
            "CREATE VIEW v AS SELECT * FROM a JOIN b USING ();",
            "CREATE VIEW v AS SELECT * FROM a LEFT;",
            "CREATE VIEW v AS SELECT 1, FROM a;",
            "CREATE VIEW v AS SELECT 1 AS;",
            "CREATE VIEW v AS SELECT 1 +;",
            "CREATE VIEW v AS SELECT 1 WHERE a =;",
            "CREATE VIEW v AS SELECT 1 WHERE a = 1 AND;",
            "CREATE VIEW v AS SELECT 1 WHERE AND a = 1;",
            "CREATE VIEW v AS SELECT 1 WHERE a = 1 AND OR b = 2;",
            "CREATE VIEW v AS SELECT CASE WHEN 1 = 1 THEN 1;",
            "CREATE VIEW v AS SELECT ();",
            "SELECT * FROM (SELECT 1 FROM) sub;",
            "WITH c AS (SELECT 1 FROM) SELECT * FROM c;",
            "WITH c AS () SELECT * FROM c;",
            "WITH c AS (SELECT 1);",
            "INSERT INTO t VALUES ();",
            "INSERT INTO t SELECT 1 FROM;",
            "UPDATE t SET;",
            "UPDATE t SET a = 1 WHERE;",
            "UPDATE t SET a = 1, WHERE id = 1;",
            "DELETE FROM;",
            "DELETE FROM t WHERE;",
            "DROP TABLE;",
            "DROP TABLE IF EXISTS;",
            "ALTER TABLE users;",
            "ALTER TABLE users ADD;",
            "CREATE TABLE bad (id INT DEFAULT);",
            "CREATE TABLE bad (id INT CHECK ());",
            "CREATE TABLE bad (id INT REFERENCES);",
            "CREATE TABLE bad (id INT PRIMARY);",
            "CREATE INDEX idx ON tbl (a) WHERE a =;",
            "CREATE TRIGGER trg AFTER INSERT ON tbl BEGIN SELECT 1 FROM; END;",
            "CREATE TRIGGER trg AFTER INSERT ON tbl BEGIN END;",
            "CREATE TRIGGER trg AFTER INSERT ON tbl WHEN () BEGIN SELECT now(); END;",
            "CREATE VIEW v AS SELECT 1 ORDER BY a WHERE b = 1;",
            "CREATE VIEW v AS SELECT 1 WHERE a = 1 FROM t;",
            "CREATE TABLE bad_opt (id INT) WITH ();",
            "CREATE FUNCTION bad_lang(x INT) RETURNS INT AS $$ SELECT x $$ LANGUAGE;",
        ];
        for sql in malformed {
            assert_eq!(
                extract_sql_symbols(sql, None),
                Err(FileSkipReason::ParseError),
                "malformed clause/body SQL must fail closed: {sql}"
            );
        }
    }

    #[test]
    fn extracts_execute_function_and_procedure_trigger_calls_but_not_declarations() {
        let sql = r#"
CREATE FUNCTION foo(x INT) RETURNS INT RETURN x + 1;
DROP FUNCTION foo(INT);
ALTER FUNCTION foo(INT) IMMUTABLE;
CREATE TRIGGER trg_fn AFTER INSERT ON public.users FOR EACH ROW EXECUTE FUNCTION audit_fn();
CREATE TRIGGER trg_fn_q AFTER UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION auth.audit_qualified();
CREATE TRIGGER trg_proc AFTER DELETE ON public.users FOR EACH ROW EXECUTE PROCEDURE audit_proc();
"#;
        let syms = extract_sql_symbols(sql, None).expect("extract execute fn/proc");
        let calls: Vec<(&str, Option<&str>, &str)> = syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| {
                (
                    s.name.as_str(),
                    s.enclosing_symbol.as_deref(),
                    s.signature.as_str(),
                )
            })
            .collect();
        assert!(
            calls.contains(&("audit_fn", Some("trg_fn"), "audit_fn")),
            "EXECUTE FUNCTION call missing: {calls:?}"
        );
        assert!(
            calls.contains(&("audit_qualified", Some("trg_fn_q"), "auth.audit_qualified")),
            "qualified EXECUTE FUNCTION call missing: {calls:?}"
        );
        assert!(
            calls.contains(&("audit_proc", Some("trg_proc"), "audit_proc")),
            "EXECUTE PROCEDURE call missing: {calls:?}"
        );
        assert!(
            !calls.iter().any(|(name, _, _)| *name == "foo"),
            "CREATE/DROP/ALTER FUNCTION name must not be emitted as a call: {calls:?}"
        );
    }

    #[test]
    fn cancels_mid_scan_on_long_dotted_identifier_chain() {
        use std::time::Duration;

        use crate::source::sql_calls::is_non_call_prefix;
        use crate::source::sql_stmt::read_object_name;

        let expired = Some(
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .expect("past instant"),
        );
        let chain = (0..600usize)
            .map(|i| format!("seg{i}"))
            .collect::<Vec<_>>()
            .join(".");
        let sql = format!("CREATE TABLE {chain} (id INT);");
        let toks = lex_sql(&sql, None).expect("lex dotted chain");
        assert_eq!(
            read_object_name(&sql, &toks, 2, expired),
            Err(FileSkipReason::Raced)
        );
        let call_sql = format!("SELECT {chain}(1);");
        let call_toks = lex_sql(&call_sql, None).expect("lex dotted call");
        let last_seg = call_toks.len() - 5;
        assert_eq!(
            is_non_call_prefix(&call_sql, &call_toks, last_seg, expired),
            Err(FileSkipReason::Raced)
        );
    }

    #[test]
    fn validates_set_assignments_dml_distinct_from_and_data_modifying_ctes() {
        let malformed = [
            "UPDATE t SET a;",
            "UPDATE t SET a =;",
            "UPDATE t SET = 1;",
            "UPDATE t SET a = 1, b;",
            "UPDATE t SET a = 1,;",
            "UPDATE t SET () = 1;",
            "UPDATE t SET 123 = 1;",
            "UPDATE OR 123 t SET a = 1;",
            "INSERT INTO t;",
            "INSERT INTO t (a);",
            "INSERT INTO t SET a;",
            "INSERT INTO t DEFAULT VALUES RETURNING;",
            "INSERT INTO t DEFAULT VALUES GARBAGE;",
            "INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO;",
            "INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a;",
            "INSERT INTO t (a) VALUES (1) ON CONFLICT (a) WHERE active = true DO UPDATE SET a;",
            "INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a;",
            "DELETE FROM;",
            "MERGE INTO t USING s;",
            "MERGE INTO t USING s ON t.id = s.id;",
            "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED;",
            "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN;",
            "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a;",
            "SELECT * FROM t WHERE a IS DISTINCT FROM;",
            "SELECT DISTINCT FROM t;",
            "WITH x AS (UPDATE t SET a) SELECT * FROM x;",
            "WITH x AS (DELETE FROM) SELECT * FROM x;",
            "WITH x AS (INSERT INTO t) SELECT * FROM x;",
        ];
        for sql in malformed {
            assert_eq!(
                extract_sql_symbols(sql, None),
                Err(FileSkipReason::ParseError),
                "malformed DML/CTE must fail closed: {sql}"
            );
        }

        let valid = r#"
SELECT * FROM t WHERE a IS DISTINCT FROM b;
SELECT * FROM t WHERE a IS NOT DISTINCT FROM b;
SELECT a IS DISTINCT FROM b FROM t;
SELECT a IS NOT DISTINCT FROM b FROM t;
SELECT * FROM t JOIN s ON t.a IS DISTINCT FROM s.a;
SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY x) FROM t;
UPDATE t SET a = 1, b = compute_val(a) WHERE id = 2;
UPDATE t SET (a, b) = (1, 2) WHERE id = 3;
INSERT INTO dest SELECT a.id FROM a JOIN b ON match_fn(a.id, b.id) ON CONFLICT (id) DO NOTHING;
INSERT INTO dest (a, b) VALUES (1, 2) ON CONFLICT (a) WHERE active = true DO UPDATE SET b = EXCLUDED.b WHERE dest.b IS DISTINCT FROM EXCLUDED.b RETURNING *;
INSERT INTO dest (a, b) VALUES (1, 2) ON DUPLICATE KEY UPDATE b = VALUES(b);
WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x;
WITH x AS (INSERT INTO t(a) VALUES (1) RETURNING a) SELECT * FROM x;
WITH x AS (UPDATE t SET a = 1 RETURNING a) SELECT * FROM x;
MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a WHEN NOT MATCHED THEN INSERT (id, a) VALUES (s.id, s.a);
"#;
        let syms = extract_sql_symbols(valid, None).expect("valid PG DML/CTE/DISTINCT FROM");
        let calls: Vec<&str> = syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert!(calls.contains(&"percentile_cont"));
        assert!(calls.contains(&"compute_val"));
        assert!(calls.contains(&"match_fn"));
    }

    #[test]
    fn extracts_quoted_identifier_calls_while_excluding_quoted_declarations() {
        let sql = r#"
CREATE TABLE "quoted_tbl" (id INT);
CREATE INDEX "quoted_idx" ON "public"."quoted_tbl" (lower(id));
CREATE FUNCTION "decl_only"(x INT) RETURNS INT RETURN x + 1;
DROP FUNCTION "decl_only"(INT);
ALTER FUNCTION "public"."decl_only"(INT) IMMUTABLE;
WITH "cte_only"(a) AS (SELECT 1) SELECT * FROM "cte_only";
CREATE TRIGGER trg_q1 AFTER INSERT ON "public"."quoted_tbl" FOR EACH ROW EXECUTE FUNCTION "audit_fn"();
CREATE TRIGGER trg_q2 AFTER UPDATE ON "public"."quoted_tbl" FOR EACH ROW EXECUTE FUNCTION "public"."audit_qualified"();
CREATE TRIGGER trg_q3 AFTER DELETE ON "public"."quoted_tbl" FOR EACH ROW EXECUTE FUNCTION "audit""escaped"();
SELECT `backtick_fn`(1);
"#;
        let syms = extract_sql_symbols(sql, None).expect("extract quoted ident calls");
        let calls: Vec<(&str, Option<&str>, &str)> = syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| {
                (
                    s.name.as_str(),
                    s.enclosing_symbol.as_deref(),
                    s.signature.as_str(),
                )
            })
            .collect();
        assert!(
            calls.contains(&("audit_fn", Some("trg_q1"), "audit_fn")),
            "quoted EXECUTE FUNCTION missing: {calls:?}"
        );
        assert!(
            calls.contains(&("audit_qualified", Some("trg_q2"), "public.audit_qualified")),
            "qualified quoted EXECUTE FUNCTION missing: {calls:?}"
        );
        assert!(
            calls
                .iter()
                .any(|(n, enc, _)| *n == "audit\"escaped" && *enc == Some("trg_q3")),
            "escaped-quote EXECUTE FUNCTION missing: {calls:?}"
        );
        assert!(
            calls.contains(&("backtick_fn", None, "backtick_fn")),
            "backtick quoted call missing: {calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|(n, _, _)| matches!(*n, "decl_only" | "quoted_tbl" | "cte_only")),
            "quoted declarations/DDL targets/CTEs must not be emitted as calls: {calls:?}"
        );
    }

    #[test]
    fn rejects_malformed_assignments_and_procedural_set_while_accepting_arrays_and_merge_case() {
        for bad in [
            "UPDATE t SET a = 1 b = 2;",
            "UPDATE t SET a = 'x' b = 2;",
            "UPDATE t SET a = (1 + 2) b = 2;",
            "UPDATE t SET a = ARRAY[1, 2] b = 2;",
            "UPDATE t SET a = ARRAY[1 2];",
            "UPDATE t SET a = x::int b = 2;",
            "UPDATE t SET a = CASE WHEN c THEN 1 END b = 2;",
            "UPDATE t SET a = 1 (2);",
            "UPDATE t SET a = (1 b = 2);",
            "UPDATE t SET a = f(1 b = 2);",
            "UPDATE t SET a = f(1 ORDER BY 1 b = 2);",
            "UPDATE t SET a = GROUP_CONCAT(name SEPARATOR ',' b = 2);",
            "UPDATE t SET a = COALESCE(x, g(1 b = 2));",
            "UPDATE t SET a = INTERVAL 1 b = 2;",
            "UPDATE t SET a = INTERVAL ABS(1) b = 2;",
            "INSERT INTO t (id, a) VALUES (1, 2) ON CONFLICT (id) DO UPDATE SET a = 1 b = 2;",
            "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = 1 b = 2;",
            "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.a; END;",
            "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN IF NEW.x > 0 THEN SET NEW.a; END IF; END;",
            "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN IF NEW.x > 0 THEN IF NEW.y > 0 THEN SET NEW.a; END IF; END IF; END;",
            "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN IF 1 THEN BEGIN SET NEW.a; END; END IF; END;",
            "CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.a = 1 NEW.b = 2; END;",
            "SET NEW.a;",
            "SET x TO 1 y = 2;",
            "SET x TO 1, y = 2;",
            "SET search_path = public pg_temp;",
        ] {
            assert_eq!(
                extract_sql_symbols(bad, None).expect_err(bad),
                FileSkipReason::ParseError,
                "malformed assignment/SET must fail closed: {bad}"
            );
        }

        let valid = r#"
CREATE TABLE arr_tbl (id INT);
UPDATE arr_tbl SET a = ARRAY[1, 2], b = ARRAY[ARRAY[3, 4]], c = x::double precision, d = NOW() AT TIME ZONE 'UTC', e = INTERVAL '5' DAY, f = arr[1:3], g = ARRAY[]::int[];
UPDATE arr_tbl SET ts = CURRENT_TIMESTAMP + INTERVAL 1 DAY, ts2 = CURRENT_TIMESTAMP + INTERVAL -2 HOUR, ts3 = CURRENT_TIMESTAMP + INTERVAL n MINUTE, ts4 = CURRENT_TIMESTAMP + INTERVAL ABS(1) DAY_SECOND, s = CAST(x AS DOUBLE PRECISION), agg = string_agg(DISTINCT name, ',' ORDER BY name DESC NULLS LAST), gc = GROUP_CONCAT(DISTINCT name ORDER BY id ASC SEPARATOR ',');
UPDATE arr_tbl SET arr[1][2] = 9, flag = a = b;
SET search_path TO public, pg_temp;
SET search_path = public, pg_temp;
SET LOCAL work_mem = '64MB';
SET TIME ZONE 'UTC';
SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;
SET NOCOUNT ON;
CREATE TRIGGER tr_ok BEFORE INSERT ON arr_tbl FOR EACH ROW BEGIN
    IF NEW.id > 0 THEN
        BEGIN
            IF NEW.id < 10 THEN
                SET NEW.a = 1, @cnt := @cnt + 1;
            END IF;
        END;
    END IF;
    SET NEW.b = ARRAY[1, 2];
END;
MERGE INTO arr_tbl USING src ON arr_tbl.id = src.id
WHEN MATCHED AND CASE WHEN src.flag THEN true ELSE false END THEN
    UPDATE SET a = CASE WHEN src.flag THEN 1 ELSE 0 END, b = ARRAY[1, 2]
WHEN NOT MATCHED THEN
    INSERT (id) VALUES (src.id);
"#;
        let syms = extract_sql_symbols(valid, None).expect("valid arrays, MERGE CASE, and SET");
        let decls: Vec<&str> = syms
            .iter()
            .filter(|s| !s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(decls, vec!["arr_tbl", "tr_ok"]);
    }

    #[test]
    fn rejects_malformed_special_forms_and_accepts_separator_ident() {
        for bad in [
            "UPDATE t SET a = GROUP_CONCAT(name SEPARATOR);",
            "UPDATE t SET a = CAST(1 b = 2 AS INT);",
            "UPDATE t SET a = CAST(1 AS INT b = 2);",
            "UPDATE t SET a = CAST(TABLE b = 2);",
            "UPDATE t SET a = CAST(1 + AS INT);",
            "UPDATE t SET a = CAST();",
            "UPDATE t SET a = CONVERT(1 b = 2, INT);",
            "UPDATE t SET a = CONVERT(INT, 1 b = 2);",
            "UPDATE t SET a = CONVERT(x USING utf8mb4 b = 2);",
            "UPDATE t SET a = EXTRACT(YEAR FROM 1 b = 2);",
            "UPDATE t SET a = SUBSTRING(1 b = 2 FROM 1 FOR 3);",
            "UPDATE t SET a = TRIM(BOTH 'x' FROM 1 b = 2);",
            "UPDATE t SET a = OVERLAY(1 b = 2 PLACING 'x' FROM 1);",
            "UPDATE t SET a = count(*) FILTER (WHERE 1 b = 2);",
            "UPDATE t SET a = count(*) OVER (PARTITION BY 1 b = 2);",
            "UPDATE t SET a = count(*) OVER (ORDER BY 1 b = 2);",
            "UPDATE t SET a = count(*) OVER (ROWS 1 b = 2 PRECEDING);",
            "UPDATE t SET a = percentile_cont(0.5) WITHIN GROUP (ORDER BY 1 b = 2);",
            "UPDATE t SET a = JSON_OBJECT(KEY 'a' VALUE 1 b = 2);",
            "UPDATE t SET a = JSON_ARRAY(1 b = 2);",
            "UPDATE t SET a = JSON_VALUE(1 b = 2, '$.a');",
            "UPDATE t SET a = JSON_VALUE(doc, '$.a' DEFAULT 1 b = 2 ON EMPTY);",
            "UPDATE t SET a = XMLELEMENT(NAME foo, 1 b = 2);",
            "UPDATE t SET a = XMLFOREST(1 b = 2 AS x);",
            "UPDATE t SET a = COALESCE(values, 1 b = 2);",
            "UPDATE t SET a = *;",
            "UPDATE t SET a = t.*;",
            "UPDATE t SET a = CAST(* AS INT);",
            "UPDATE t SET a = (*);",
            "UPDATE t SET a = 1 + *;",
            "UPDATE t SET a = * + 1;",
            "UPDATE t SET a = t.* + 1;",
            "UPDATE t SET a = 1 + * 2;",
            "UPDATE t SET a = ARRAY[*];",
            "UPDATE t SET a = GROUP_CONCAT(x ORDER BY *);",
            "UPDATE t SET a = count(DISTINCT *);",
        ] {
            assert_eq!(
                extract_sql_symbols(bad, None).expect_err(bad),
                FileSkipReason::ParseError,
                "malformed special form must fail closed: {bad}"
            );
        }

        let valid = r#"
CREATE TABLE sp_tbl (id INT);
UPDATE sp_tbl SET sep1 = coalesce(separator, char(121)), sep2 = GROUP_CONCAT(separator SEPARATOR ','), sep3 = GROUP_CONCAT(a, separator), c1 = CAST(x AS VARCHAR(20)), c2 = CAST(x AS TIMESTAMP(6) WITH TIME ZONE), c3 = CONVERT(VARCHAR(50), x, 120), c4 = CONVERT(x, CHAR(10) CHARACTER SET utf8mb4), c5 = CONVERT(x USING utf8mb4), ex = EXTRACT(YEAR FROM ts), sb = SUBSTRING(s FROM 1 FOR 3), tr = TRIM(BOTH ' ' FROM s), ov = OVERLAY(s PLACING 'y' FROM 1 FOR 2), ps = POSITION('a' IN s), jo = JSON_OBJECT(KEY 'a' VALUE 1, 'b' VALUE 2 NULL ON NULL RETURNING JSONB), ja = JSON_ARRAY(1, 2 ABSENT ON NULL), jv = JSON_VALUE(doc, '$.a' RETURNING INT DEFAULT 0 ON EMPTY NULL ON ERROR), xe = XMLELEMENT(NAME item, XMLATTRIBUTES(id AS attr), name), xf = XMLFOREST(a AS x, b AS y);
UPDATE sp_tbl SET w1 = count(*) FILTER (WHERE x > 0) OVER (PARTITION BY y ORDER BY z DESC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW), w2 = percentile_cont(0.5) WITHIN GROUP (ORDER BY x DESC NULLS LAST);
UPDATE sp_tbl SET g1 = GROUP_CONCAT(x ORDER BY separator DESC), g2 = GROUP_CONCAT(key SEPARATOR ','), j1 = JSON_OBJECT('a', value), j2 = JSON_OBJECT(KEY value VALUE 1), j3 = JSON_ARRAY(doc FORMAT JSON, 1), w3 = SUM(x) OVER (ORDER BY rows), n1 = CAST(x AS NUMERIC(10, -2)), sl = arr[1:], sl2 = arr[:3], c_star = count(*), q_star = count(sp_tbl.*);
"#;
        let syms =
            extract_sql_symbols(valid, None).expect("valid separator ident and special forms");
        let decls: Vec<&str> = syms
            .iter()
            .filter(|s| !s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(decls, vec!["sp_tbl"]);
    }

    #[test]
    fn rejects_subquery_wildcard_malformed_case_and_empty_control_flow() {
        for bad in [
            "UPDATE t SET a = (SELECT * + 1);",
            "UPDATE t SET a = (SELECT t.* + 1);",
            "SELECT * + 1 FROM t;",
            "SELECT 1 + * 2 FROM t;",
            "SELECT a * FROM t;",
            "SELECT a * * b FROM t;",
            "SELECT (*) FROM t;",
            "SELECT 1 FROM t WHERE *;",
            "SELECT a * / 2 FROM t;",
            "UPDATE t SET a = CASE WHEN 1 THEN 1 ELSE 2 ELSE 3 END;",
            "SELECT CASE WHEN 1 THEN 1 ELSE 2 ELSE 3 END;",
            "SELECT CASE WHEN 1 THEN 2, 3 END;",
            "UPDATE t SET a = CASE END;",
            "UPDATE t SET a = CASE WHEN 1 END;",
            "UPDATE t SET a = CASE THEN 1 END;",
            "UPDATE t SET a = CASE ELSE 1 END;",
            "UPDATE t SET a = CASE WHEN THEN 1 END;",
            "UPDATE t SET a = CASE WHEN 1 THEN 1 ELSE 2 WHEN 3 THEN 4 END;",
            "BEGIN IF THEN UPDATE t SET a = 1; END IF; END;",
            "BEGIN IF 1 = 1 THEN UPDATE t SET a = 1; END;",
            "BEGIN END IF; END;",
            "BEGIN IF 1 = 1 THEN END IF; END IF; END;",
            "BEGIN IF 1 = 1 THEN UPDATE t SET a = 1; ELSE UPDATE t SET a = 2; ELSE UPDATE t SET a = 3; END IF; END;",
            "BEGIN WHILE DO UPDATE t SET a = 1; END WHILE; END;",
            "BEGIN FOR LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN REPEAT UPDATE t SET a = 1; UNTIL END REPEAT; END;",
        ] {
            assert_eq!(
                extract_sql_symbols(bad, None).expect_err(bad),
                FileSkipReason::ParseError,
                "malformed subquery wildcard, CASE, or control flow must fail closed: {bad}"
            );
        }

        let valid = r#"
CREATE TABLE cf_tbl (id INT);
UPDATE cf_tbl SET id = CASE id WHEN 1 THEN 10 WHEN 2 THEN 20 ELSE 30 END;
SELECT *, cf_tbl.*, id * 2, (id + 1) * -2 FROM cf_tbl WHERE id * 2 > 0;
INSERT INTO cf_tbl VALUES (1) RETURNING *;
BEGIN IF 1 = 1 THEN UPDATE cf_tbl SET id = 1; ELSIF 2 = 2 THEN UPDATE cf_tbl SET id = 2; ELSE UPDATE cf_tbl SET id = 3; END IF; END;
"#;
        let syms =
            extract_sql_symbols(valid, None).expect("valid CASE, wildcard, and control flow");
        assert!(syms.iter().any(|s| !s.is_call && s.name == "cf_tbl"));
    }

    #[test]
    fn supports_unicode_idents_and_rejects_bad_ops_for_headers_and_unterminated_repeat() {
        for bad in [
            "SELECT 1 + / 2;",
            "SELECT / 1;",
            "SELECT 1 = = 2;",
            "SELECT 1 / / 2;",
            "SELECT CASE WHEN / 1 THEN 2 END;",
            "SELECT CASE WHEN 1 + THEN 2 END;",
            "SELECT 1 AND OR 2;",
            "UPDATE t SET a = 1 + / 2;",
            "UPDATE t SET a = / 1;",
            "BEGIN IF / 1 THEN UPDATE t SET a = 1; END IF; END;",
            "BEGIN FOR / LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN 1 .. / LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN 1 .. 10 BY / LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN REVERSE cur_items LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR rec IN SELECT * + 1 FROM t LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i = 1 LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN REPEAT UPDATE t SET a = 1; END REPEAT; END;",
            "BEGIN REPEAT UPDATE t SET a = 1; UNTIL x > 0; UPDATE t SET a = 2; END REPEAT; END;",
            "BEGIN REPEAT UPDATE t SET a = 1; UNTIL / END REPEAT; END;",
            "BEGIN REPEAT UPDATE t SET a = 1; UNTIL x > 0; UNTIL y > 0 END REPEAT; END;",
        ] {
            assert_eq!(
                extract_sql_symbols(bad, None).expect_err(bad),
                FileSkipReason::ParseError,
                "malformed operator, FOR header, or REPEAT must fail closed: {bad}"
            );
        }

        let valid = r#"
CREATE TABLE café (id INT, имя TEXT);
CREATE VIEW 日本語_v AS SELECT id, имя FROM café WHERE id != 0 AND id == 1;
BEGIN
    FOR i IN 1..10 LOOP
        UPDATE café SET id = i + -1;
    END LOOP;
    FOR i IN REVERSE 10 .. 1 BY 2 LOOP
        UPDATE café SET id = i;
    END LOOP;
    FOR rec IN SELECT id FROM café LOOP
        UPDATE café SET id = rec.id;
    END LOOP;
    FOR r AS c CURSOR FOR SELECT id FROM café DO
        UPDATE café SET id = r.id;
    END FOR;
    REPEAT
        UPDATE café SET id = id + 1;
    UNTIL id > 5 END REPEAT;
    REPEAT
        UPDATE café SET id = id + 1;
    UNTIL id > 10;
    END REPEAT;
END;
"#;
        let syms = extract_sql_symbols(valid, None)
            .expect("valid Unicode identifiers, FOR headers, and REPEAT..UNTIL");
        let decls: Vec<&str> = syms
            .iter()
            .filter(|s| !s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(decls, vec!["café", "日本語_v"]);
    }

    #[test]
    fn rejects_bad_numbers_for_cursors_and_adjacent_operands() {
        for bad in [
            "CREATE VIEW v AS SELECT 1.2.3;",
            "SELECT .5.6;",
            "SELECT 123abc;",
            "SELECT 1.2foo;",
            "SELECT 1e;",
            "SELECT 1e+;",
            "SELECT 1e2.3;",
            "SELECT 0x;",
            "SELECT 0x1g;",
            "SELECT 0b2;",
            "SELECT 0o8;",
            "SELECT 1_2_;",
            "SELECT 1__2;",
            "SELECT 1._2;",
            "SELECT 1_.2;",
            "SELECT a.5 FROM t;",
            "SELECT 'foo'.5;",
            "SELECT (a b);",
            "SELECT CAST(a b AS INT);",
            "CREATE TABLE bad_chk (a INT CHECK (a b));",
            "BEGIN FOR i IN 1..10 BY 2 BY 3 LOOP UPDATE t SET a = 1; END LOOP; END;",
            "SELECT \u{2018}curly\u{2019};",
            "SELECT ARRAY[CASE WHEN true THEN 1, 2 END];",
            "SELECT CASE WHEN true THEN ARRAY[1 END];",
            "SELECT CASE WHEN true THEN ARRAY[1 2] END;",
            "BEGIN FOR i IN cursor_name + 1 LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN cursor_name(1) + 1 LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN (1 + 2) LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN (SELECT 1) + 1 LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN cur_items(1 2) LOOP UPDATE t SET a = 1; END LOOP; END;",
            "SELECT CASE WHEN 1 2 THEN 3 END;",
            "SELECT CASE WHEN a b THEN 3 END;",
            "SELECT CASE WHEN 1 \"a\" THEN 2 END;",
            "SELECT CASE WHEN (1) (2) THEN 3 END;",
            "SELECT CASE WHEN 1 (2) THEN 3 END;",
            "SELECT 1 2;",
            "SELECT a 2 FROM t;",
            "SELECT (1) 2;",
            "SELECT 1 (2);",
            "SELECT 'a' 2;",
            "SELECT 1 'a';",
            "SELECT 1 FROM t WHERE 1 2;",
            "SELECT 1 FROM t WHERE a b;",
            "SELECT 1 FROM t HAVING a b;",
            "SELECT 1 FROM a JOIN b ON a.id b.id;",
            "BEGIN IF a b THEN UPDATE t SET a = 1; END IF; END;",
            "BEGIN WHILE 1 2 DO UPDATE t SET a = 1; END WHILE; END;",
            "BEGIN FOR i IN 1 2..10 LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN a b..10 LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN FOR i IN 1..10 BY 2 3 LOOP UPDATE t SET a = 1; END LOOP; END;",
            "BEGIN REPEAT UPDATE t SET a = 1; UNTIL x y END REPEAT; END;",
            "INSERT INTO t VALUES (1 2);",
            "INSERT INTO t VALUES (a b);",
        ] {
            assert_eq!(
                extract_sql_symbols(bad, None).expect_err(bad),
                FileSkipReason::ParseError,
                "malformed Pass 13 SQL must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn accepts_unicode_combining_marks_leading_dot_numbers_and_case_arrays() {
        let valid = "
CREATE TABLE cafe\u{0301} (id INT);
CREATE TABLE नाम (id INT);
SELECT .5, -.25, 1 + .5, (.5), 5., 1.5e-2, .5e+3, 1_000.2_5, 0xFF, 0X1a_2b, 0b1010, 0o755;
SELECT CASE WHEN true THEN ARRAY[1,2] ELSE ARRAY[3,4] END;
SELECT CASE WHEN true THEN a ELSE b END alias FROM cafe\u{0301} WHERE (a, b) IN ((1, 2), (3, 4));
SELECT CASE WHEN x > .5 THEN ARRAY[1, 2, 3] ELSE ARRAY[]::int[] END FROM cafe\u{0301};
SELECT a alias_a, 1 total FROM cafe\u{0301}
WHERE a IS NOT DISTINCT FROM b
  AND c BETWEEN SYMMETRIC 1 AND 2
  AND d = DATE '2026-01-01'
  AND e = NOW() AT TIME ZONE 'UTC'
  AND f = x::double precision
  AND g = INTERVAL 1 DAY
  AND h = INTERVAL '5' DAY TO SECOND
  AND i = CAST(x AS VARCHAR(20))
  AND EXISTS (SELECT 1 FROM नाम);
BEGIN
    FOR i IN 1..5 LOOP
        UPDATE cafe\u{0301} SET id = i;
    END LOOP;
    FOR r IN cur_items LOOP
        UPDATE cafe\u{0301} SET id = r.id;
    END LOOP;
    FOR r IN pkg.cur_items(1, x => 2) LOOP
        UPDATE cafe\u{0301} SET id = r.id;
    END LOOP;
    FOR r IN cur_items() LOOP
        UPDATE cafe\u{0301} SET id = r.id;
    END LOOP;
    FOR r IN (SELECT id FROM cafe\u{0301}) LOOP
        UPDATE cafe\u{0301} SET id = r.id;
    END LOOP;
END;
";
        let syms = extract_sql_symbols(valid, None).expect("valid Pass 13 SQL");
        let decls: Vec<&str> = syms
            .iter()
            .filter(|s| !s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(decls, vec!["cafe\u{0301}", "नाम"]);
    }

    #[test]
    fn rejects_pass14_proc_return_scalar_commas_infix_kw_and_limit_offset_bugs() {
        for bad in [
            // P2-1: procedural RETURN validation inside BEGIN..END
            "BEGIN RETURN 1 2; END;",
            "BEGIN RETURN 1, 2; END;",
            "BEGIN RETURN a b; END;",
            "BEGIN RETURN NEXT 1 2; END;",
            "BEGIN RETURN NEXT 1, 2; END;",
            "BEGIN RETURN QUERY 1 2; END;",
            "BEGIN RETURN QUERY SELECT 1 WHERE 1 2; END;",
            "BEGIN RETURN QUERY EXECUTE 'SELECT $1' USING 1 2; END;",
            // P2-2: top-level comma lists forbidden in strict scalar conditions
            "SELECT 1 WHERE 1, 2;",
            "SELECT 1 HAVING 1, 2;",
            "SELECT 1 FROM a JOIN b ON a.id = b.id, 1;",
            "CREATE INDEX idx_bad ON t (a) WHERE a > 0, b > 0;",
            "CREATE TABLE t_bad_chk (a INT CHECK (a > 0, b > 0));",
            "BEGIN IF 1, 2 THEN SELECT 1; END IF; END;",
            "BEGIN WHILE 1, 2 DO SELECT 1; END WHILE; END;",
            "BEGIN REPEAT SELECT 1; UNTIL 1, 2 END REPEAT; END;",
            "BEGIN FOR i IN 1, 2..10 LOOP SELECT 1; END LOOP; END;",
            "MERGE INTO dst USING src ON dst.id = src.id, 1 WHEN MATCHED THEN DELETE;",
            // P2-3: multi-word keyword operator grammar + forbidden AS/PARTITION/FROM in strict
            "SELECT 1 WHERE 1 NOT 2;",
            "SELECT 1 WHERE 1 NOT a;",
            "SELECT 1 WHERE 1 NOT TRUE;",
            "SELECT 1 WHERE 1 NOT (2);",
            "SELECT 1 WHERE 1 IS DISTINCT 2;",
            "SELECT 1 WHERE 1 IS NOT DISTINCT 2;",
            "SELECT 1 WHERE 1 SIMILAR 'a%';",
            "SELECT 1 WHERE 1 NOT SIMILAR 'a%';",
            "SELECT 1 WHERE 1 SOUNDS 2;",
            "SELECT 1 WHERE ts AT 1;",
            "SELECT 1 WHERE ts AT TIME 1;",
            "SELECT 1 WHERE 1 WITHIN 2;",
            "SELECT 1 WHERE 1 WITHIN GROUP 2;",
            "SELECT 1 WHERE 1 FILTER 2;",
            "SELECT 1 WHERE 1 FILTER ();",
            "SELECT 1 WHERE 1 OVER 2;",
            "SELECT 1 WHERE 1 AS 2;",
            "SELECT 1 WHERE 1 PARTITION 2;",
            "SELECT 1 WHERE 1 FROM 2;",
            "SELECT 1 WHERE IN (1, 2);",
            "SELECT 1 WHERE LIKE 'a';",
            "UPDATE t SET a = 1 NOT 2;",
            "UPDATE t SET a = 1 IS DISTINCT 2;",
            "UPDATE t SET a = 1 SIMILAR 'a%';",
            "UPDATE t SET a = 1 SOUNDS 2;",
            "UPDATE t SET a = ts AT 1;",
            "UPDATE t SET a = 1 FILTER 2;",
            "UPDATE t SET a = ARRAY 1;",
            // P2-4 & P2-5: bad leading-dot & non-ASCII punctuation/whitespace/trailing junk
            "SELECT to.5;",
            "SELECT 123\u{1F600};",
            "SELECT 1 WHERE 1\u{00A0}= 1;",
            // P2-6: postfix ISNULL/NOTNULL still rejects adjacent value after it
            "SELECT 1 WHERE 1 ISNULL 2;",
            "SELECT 1 WHERE 1 NOTNULL 2;",
            // P2-7: OFFSET / LIMIT strict validation
            "SELECT 1 OFFSET ROW;",
            "SELECT 1 OFFSET ROWS;",
            "SELECT 1 OFFSET 5 ROWS ROWS;",
            "SELECT 1 OFFSET 5, 6;",
            "SELECT 1 OFFSET 5 6 ROWS;",
            "SELECT 1 LIMIT 1, 2, 3;",
            "SELECT 1 LIMIT 1,;",
            "SELECT 1 LIMIT , 1;",
            "SELECT 1 LIMIT 1 2;",
            "SELECT 1 LIMIT 1, 2 3;",
            "DELETE FROM t LIMIT 1, 2, 3;",
            "UPDATE t SET a = 1 OFFSET ROWS;",
        ] {
            assert_eq!(
                extract_sql_symbols(bad, None).expect_err(bad),
                FileSkipReason::ParseError,
                "malformed Pass 14 SQL must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn accepts_pass14_valid_sqlite_pg_mysql_and_procedural_return_forms() {
        let stmts = [
            "CREATE TABLE \u{1F600} (id INT NOT NULL, a\u{1F600}b TEXT);",
            "CREATE TABLE \u{2764}\u{FE0F} (id INT);",
            "SELECT.5;",
            "SELECT 1 WHERE.5;",
            "SELECT 1 WHERE 1 AND.5;",
            "SELECT 1 WHERE NOT.5;",
            "SELECT CASE WHEN.5 THEN.5 ELSE.5 END;",
            "SELECT 1 ORDER BY.5 LIMIT.5 OFFSET.5;",
            "SELECT 1 WHERE 1 IS 2;",
            "SELECT 1 WHERE 1 IS NOT 2;",
            "SELECT 1 WHERE 1 IS NOT NOT 2;",
            "SELECT 1 WHERE 1 IS DISTINCT FROM 2;",
            "SELECT 1 WHERE 1 IS NOT DISTINCT FROM 2;",
            "SELECT 1 WHERE 1 ISNULL;",
            "SELECT 1 WHERE 1 NOTNULL;",
            "SELECT 1 WHERE 1 NOT NULL;",
            "SELECT 1 WHERE 1 ISNULL AND (a + b) NOTNULL;",
            "SELECT 1 WHERE a NOT IN (1, 2) AND b NOT LIKE 'x%' AND c NOT SIMILAR TO 'y%';",
            "SELECT 1 WHERE a SOUNDS LIKE b AND ts AT TIME ZONE 'UTC' = ts2 AT LOCAL;",
            "SELECT 1 WHERE MOD(10, 3) = 1 AND x NOT BETWEEN SYMMETRIC 1 AND 5;",
            "SELECT 1 WHERE ARRAY[1, 2] = ARRAY[1, 2] AND (a, b) = (1, 2);",
            "SELECT sum(x) OVER w1, avg(x) OVER w2 FROM \u{1F600} WINDOW w1 AS (ORDER BY id), w2 AS (PARTITION BY id);",
            "SELECT 1 OFFSET 5 ROW;",
            "SELECT 1 OFFSET 5 ROWS;",
            "SELECT 1 OFFSET 5 ROWS FETCH NEXT 10 ROWS ONLY;",
            "SELECT 1 LIMIT 5, 10;",
            "SELECT 1 LIMIT ALL;",
            "UPDATE \u{1F600} SET id = id ISNULL WHERE id NOTNULL LIMIT 5, 10;",
            "UPDATE \u{1F600} SET id = ts AT LOCAL WHERE id IS NOT NULL;",
            "INSERT INTO \u{1F600} VALUES (1, 'a'), (2, 'b');",
            "BEGIN RETURN; RETURN 1 + 2; RETURN NEXT; RETURN NEXT x + 1; RETURN next * 2; RETURN query + 1; RETURN QUERY SELECT id FROM \u{1F600} OFFSET 5 ROWS; RETURN QUERY EXECUTE 'SELECT $1, $2' USING 1, 2; END;",
        ];
        for sql in stmts {
            extract_sql_symbols(sql, None)
                .unwrap_or_else(|e| panic!("valid Pass 14 SQL failed ({e:?}): {sql}"));
        }
        let combined = stmts.join("\n");
        let syms = extract_sql_symbols(&combined, None).expect("combined valid Pass 14 SQL");
        let decls: Vec<&str> = syms
            .iter()
            .filter(|s| !s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(decls, vec!["\u{1F600}", "\u{2764}\u{FE0F}"]);
    }

    #[test]
    fn rejects_pass15_malformed_between_special_paren_and_empty_parens() {
        for bad in [
            // P2-1: BETWEEN without AND + 2nd bound, or broken across OR/XOR/CASE/comma/bracket
            "SELECT 1 WHERE 1 BETWEEN 2;",
            "SELECT 1 WHERE 1 NOT BETWEEN 2;",
            "SELECT 1 WHERE 1 BETWEEN SYMMETRIC 2;",
            "SELECT 1 WHERE 1 NOT BETWEEN ASYMMETRIC 2;",
            "SELECT 1 WHERE 1 BETWEEN 2 AND;",
            "SELECT 1 WHERE 1 BETWEEN AND 3;",
            "SELECT 1 WHERE 1 BETWEEN 2 OR 3 AND 4;",
            "SELECT 1 WHERE 1 BETWEEN 2 XOR 3 AND 4;",
            "SELECT 1 WHERE CASE WHEN 1 BETWEEN 2 THEN 1 ELSE 0 END;",
            "SELECT 1 WHERE CASE 1 BETWEEN 2 WHEN 1 THEN 0 END;",
            "SELECT 1 WHERE CASE WHEN 1 THEN 2 BETWEEN 3 END;",
            "SELECT 1 WHERE CASE WHEN 1 THEN 2 ELSE 3 BETWEEN 4 END;",
            "SELECT 1 BETWEEN 2;",
            "SELECT 1 BETWEEN 2, 3 AND 4;",
            "SELECT 1 BETWEEN 2 AS x AND 3;",
            "SELECT ARRAY[1 BETWEEN 2];",
            "SELECT ARRAY[1 BETWEEN 2, 3 AND 4];",
            "SELECT a[1 BETWEEN 2][3 AND 4];",
            "SELECT 1 WHERE 1 BETWEEN 2 BETWEEN 3 AND 4;",
            "UPDATE t SET a = 1 BETWEEN 2;",
            "UPDATE t SET a = 1 NOT BETWEEN 2;",
            "UPDATE t SET a = 1 BETWEEN SYMMETRIC 2;",
            "UPDATE t SET a = 1 BETWEEN 2 OR 3 AND 4;",
            "UPDATE t SET a = CASE WHEN 1 BETWEEN 2 THEN 1 ELSE 0 END;",
            "UPDATE t SET a = ARRAY[1 BETWEEN 2];",
            "UPDATE t SET a = count(*) FILTER (WHERE 1 BETWEEN 2);",
            // P2-2: special-form parens cannot bypass validation via subquery head
            "SELECT 1 WHERE 1 FILTER (SELECT 1);",
            "SELECT 1 WHERE 1 WITHIN GROUP (SELECT 1);",
            "SELECT count(*) FILTER (SELECT 1);",
            "SELECT count(*) OVER (SELECT 1);",
            "SELECT CAST(SELECT 1);",
            "SELECT EXTRACT(SELECT 1);",
            "SELECT JSON_OBJECT(SELECT 1);",
            "SELECT JSON_ARRAY(SELECT 1 WHERE 1 2);",
            "SELECT JSON_ARRAY(TABLE WHERE);",
            "SELECT (TABLE WHERE);",
            "UPDATE t SET a = (TABLE WHERE);",
            "SELECT CAST();",
            "SELECT TRY_CAST();",
            "SELECT TREAT();",
            "SELECT TRY_CONVERT();",
            "SELECT JSON_VALUE();",
            "SELECT JSON_QUERY();",
            "SELECT XMLELEMENT();",
            "SELECT XMLFOREST();",
            "SELECT XMLATTRIBUTES();",
            "UPDATE t SET a = TRY_CAST();",
            "UPDATE t SET a = TREAT();",
            "UPDATE t SET a = JSON_VALUE();",
            "UPDATE t SET a = XMLELEMENT();",
            "TABLE WHERE;",
            "WITH c AS (SELECT 1) TABLE WHERE;",
            "SELECT group();",
            "UPDATE t SET a = count(*) FILTER ();",
            "UPDATE t SET a = count(*) FILTER (SELECT 1);",
            // P2-3: malformed brackets in table column defaults still fail closed
            "CREATE TABLE t (a int[] DEFAULT ARRAY[1,2);",
            "CREATE TABLE t (a int[] DEFAULT ARRAY[1,]);",
            // P2-4: empty parens remain rejected outside callable/OVER/IN
            "SELECT 1 WHERE ();",
            "SELECT 1 WHERE NOT ();",
            "SELECT IN ();",
            "SELECT 1 WHERE 1 + ();",
            "UPDATE t SET a = ();",
            "UPDATE t SET a = 1 + ();",
        ] {
            assert_eq!(
                extract_sql_symbols(bad, None).expect_err(bad),
                FileSkipReason::ParseError,
                "malformed Pass 15 SQL must fail closed: {bad}"
            );
        }
    }

    #[test]
    fn accepts_pass15_valid_between_array_defaults_empty_in_and_unicode_calls() {
        let stmts = [
            "CREATE TABLE t_arr (a int[] DEFAULT ARRAY[1,2], b text[] DEFAULT ARRAY['x', 'y'], c int[][] DEFAULT ARRAY[ARRAY[1,2], ARRAY[3,4]]);",
            "SELECT 1 WHERE 1 BETWEEN 2 AND 3;",
            "SELECT 1 WHERE 1 NOT BETWEEN 2 AND 3;",
            "SELECT 1 WHERE 1 BETWEEN SYMMETRIC 2 AND 3;",
            "SELECT 1 WHERE 1 BETWEEN (2 OR 3) AND 4;",
            "SELECT 1 WHERE 1 BETWEEN CASE WHEN 1 AND 2 THEN 2 ELSE 3 END AND 4;",
            "SELECT 1 WHERE 1 BETWEEN ARRAY[2, 3] AND ARRAY[4, 5];",
            "SELECT 1 WHERE 1 BETWEEN 2 BETWEEN 3 AND 4 AND 5;",
            "SELECT 1 WHERE 1 BETWEEN 2 AND 3 BETWEEN 4 AND 5;",
            "SELECT 1 WHERE CASE WHEN 1 BETWEEN 2 AND 3 THEN 1 ELSE 0 END;",
            "UPDATE t_arr SET a = (1 BETWEEN 2 AND 3), b = 1 NOT BETWEEN SYMMETRIC 2 AND 3;",
            "SELECT 1 WHERE 1 IN ();",
            "SELECT 1 WHERE 1 NOT IN ();",
            "SELECT 1 WHERE (1) IN () AND 2 NOT IN ();",
            "UPDATE t_arr SET a = 1 IN (), b = 1 NOT IN ();",
            "SELECT count(*) FILTER (WHERE x IN () AND x = (SELECT 1)) OVER ();",
            "SELECT JSON_ARRAY(SELECT id FROM t_arr ORDER BY id FORMAT JSON RETURNING jsonb);",
            "SELECT JSON_ARRAY(TABLE t_arr);",
            "SELECT JSON_ARRAY(TABLE t_arr ORDER BY id LIMIT 2);",
            "TABLE t_arr;",
            "TABLE t_arr ORDER BY id LIMIT 2;",
            "WITH c AS (SELECT 1) TABLE c;",
            "INSERT INTO t_arr TABLE t_arr;",
            "SELECT (TABLE t_arr);",
            "UPDATE t_arr SET a = (TABLE t_arr);",
            "SELECT filter(), filter(1, 2), over(), over(1, 2), s.filter(), s.over(1), substring(), trim(), extract(), convert(), overlay(), json_object(), json_array();",
            "UPDATE t_arr SET a = filter(), b = filter(1, 2), c = over(), d = substring();",
            "SELECT \u{1F600}(1), \u{1F600}(), caf\u{00E9}(2), cafe\u{0301}(3), sch_\u{1F600}.fn_\u{1F600}(4);",
        ];
        for sql in stmts {
            extract_sql_symbols(sql, None)
                .unwrap_or_else(|e| panic!("valid Pass 15 SQL failed ({e:?}): {sql}"));
        }
        let syms = extract_sql_symbols(&stmts.join("\n"), None).expect("combined Pass 15 SQL");
        assert!(
            syms.iter()
                .any(|s| !s.is_call && s.kind == "table" && s.name == "t_arr"),
            "table with ARRAY[1,2] default must remain in outline"
        );
        let calls: Vec<(&str, &str)> = syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| (s.name.as_str(), s.signature.as_str()))
            .collect();
        assert!(calls.contains(&("\u{1F600}", "\u{1F600}")));
        assert!(calls.contains(&("caf\u{00E9}", "caf\u{00E9}")));
        assert!(calls.contains(&("cafe\u{0301}", "cafe\u{0301}")));
        assert!(calls.contains(&("fn_\u{1F600}", "sch_\u{1F600}.fn_\u{1F600}")));
        assert!(calls.contains(&("filter", "filter")));
        assert!(calls.contains(&("over", "over")));
        assert!(calls.contains(&("filter", "s.filter")));
        assert!(calls.contains(&("over", "s.over")));
        // Postfix FILTER (WHERE ...) and OVER (...) clauses must NOT be emitted as calls.
        let clause_syms = extract_sql_symbols(
            "SELECT count(*) FILTER (WHERE x > 0) OVER (PARTITION BY y), sum(x) OVER () FROM t;",
            None,
        )
        .expect("postfix clauses");
        let clause_calls: Vec<&str> = clause_syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(clause_calls, vec!["count", "sum"]);
        // Secret screening still blocks secret-bearing non-ASCII/qualified callees.
        assert_eq!(
            extract_sql_symbols(
                "SELECT \u{1F600}.ghp_0123456789abcdef0123456789abcdef0123(1);",
                None
            ),
            Err(FileSkipReason::Secret)
        );
        assert_eq!(
            extract_sql_symbols("SELECT ghp_0123456789abcdef0123456789abcdef0123(1);", None),
            Err(FileSkipReason::Secret)
        );
    }

    #[test]
    fn emits_prefix_over_calls_after_sql_operators() {
        let op_over_cases = [
            ("SELECT 1 WHERE 'a' LIKE 'a' ESCAPE over();", 1usize),
            (
                "SELECT 1 WHERE a REGEXP over() AND a RLIKE over() AND a GLOB over() AND a MATCH over() AND a DIV over() AND a MOD over();",
                6,
            ),
            (
                "SELECT ts AT TIME ZONE over(), 5 BETWEEN SYMMETRIC over() AND 10, SUBSTRING(s FROM over() FOR over());",
                4,
            ),
        ];
        for (sql, expected_count) in op_over_cases {
            let syms = extract_sql_symbols(sql, None)
                .unwrap_or_else(|e| panic!("valid operator-preceded over() failed ({e:?}): {sql}"));
            let over_calls: Vec<&str> = syms
                .iter()
                .filter(|s| s.is_call && s.name == "over")
                .map(|s| s.name.as_str())
                .collect();
            assert_eq!(
                over_calls.len(),
                expected_count,
                "expected {expected_count} `over` calls in `{sql}`, got {over_calls:?}"
            );
        }
    }

    #[test]
    fn emits_calls_after_expr_using_and_skips_index_access_methods() {
        let expr_using = r#"
BEGIN
    RETURN QUERY EXECUTE 'SELECT $1' USING over();
    RETURN QUERY EXECUTE 'SELECT $1, $2' USING s.over(1), helper(2);
END;
DELETE FROM t USING tvf(1);
DELETE FROM exclude USING tvf_ex(1);
MERGE INTO dst USING tvf2(1) AS src ON dst.id = src.id WHEN MATCHED THEN DELETE;
ALTER TABLE t ALTER COLUMN c TYPE int USING cast_fn(c);
ALTER TABLE t ALTER COLUMN c TYPE exclude USING cast_ex(c);
"#;
        let syms = extract_sql_symbols(expr_using, None).expect("valid expression USING calls");
        let calls: Vec<(&str, &str)> = syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| (s.name.as_str(), s.signature.as_str()))
            .collect();
        assert!(calls.contains(&("over", "over")));
        assert!(calls.contains(&("over", "s.over")));
        assert!(calls.contains(&("helper", "helper")));
        assert!(calls.contains(&("tvf", "tvf")));
        assert!(calls.contains(&("tvf_ex", "tvf_ex")));
        assert!(calls.contains(&("tvf2", "tvf2")));
        assert!(calls.contains(&("cast_fn", "cast_fn")));
        assert!(calls.contains(&("cast_ex", "cast_ex")));

        let ddl_using = r#"
CREATE INDEX idx_t ON t USING btree (lower(name));
CREATE INDEX begin ON loop USING hash (upper(name));
CREATE VIRTUAL TABLE vt USING fts5(title, body);
CREATE VIRTUAL TABLE begin USING fts5(title, body);
CREATE VIRTUAL TABLE loop USING fts5(title, body);
CREATE VIRTUAL TABLE do USING fts5(title, body);
CREATE TABLE t_idx (id INT, PRIMARY KEY USING btree (id), INDEX ix USING hash (id));
"#;
        let ddl_syms = extract_sql_symbols(ddl_using, None).expect("valid DDL USING methods");
        let ddl_calls: Vec<&str> = ddl_syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(ddl_calls, vec!["lower", "upper"]);
    }

    #[test]
    fn parses_triggers_with_begin_identifiers_and_signatures() {
        // Pass 21 & 22: triggers whose target table, WHEN condition, or body references `begin`,
        // `only`, `schema`, or qualified `new.begin` / `s.begin` (plus exact header signatures).
        let trig_sql = r#"
CREATE TRIGGER tr_only AFTER INSERT ON only BEGIN SELECT abs(1); END;
CREATE TRIGGER tr_begin AFTER INSERT ON begin BEGIN SELECT abs(2); END;
CREATE TRIGGER tr_schema AFTER INSERT ON schema BEGIN SELECT abs(3); END;
CREATE TRIGGER begin AFTER INSERT ON only BEGIN SELECT abs(4); END;
CREATE TRIGGER tr_from_begin AFTER INSERT ON t BEGIN SELECT abs(x) FROM begin; END;
CREATE TRIGGER tr_when_qual AFTER INSERT ON t WHEN new.begin > 0 BEGIN SELECT abs(5); END;
CREATE TRIGGER tr_when_unqual AFTER INSERT ON t WHEN begin > 0 BEGIN SELECT abs(6); END;
CREATE TRIGGER tr_when_bool AFTER INSERT ON t WHEN begin BEGIN SELECT abs(7); END;
CREATE TRIGGER tr_when_case AFTER INSERT ON t WHEN CASE WHEN new.begin > 0 THEN new.begin ELSE 0 END > 0 BEGIN SELECT CASE WHEN x THEN begin ELSE begin END FROM begin; END;
CREATE TRIGGER tr_upd_begin AFTER UPDATE OF begin, set ON s.begin WHEN new.set = 1 BEGIN SELECT abs(8) FROM begin WHERE begin > 0; END;
CREATE TRIGGER tr_when_returns AFTER INSERT ON t WHEN returns BEGIN SELECT abs(9); END;
CREATE TRIGGER tr_alias_begin AFTER INSERT ON t BEGIN SELECT begin begin FROM begin begin; END;
CREATE TRIGGER tr_nested_begin AFTER INSERT ON begin BEGIN BEGIN SELECT begin begin FROM begin begin; END; END;
CREATE TABLE t_as_begin AS SELECT begin FROM only;
"#;
        let trig_syms = extract_sql_symbols(trig_sql, None).expect("valid keyword-named triggers");
        let trig_calls: Vec<&str> = trig_syms
            .iter()
            .filter(|s| s.is_call)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(
            trig_calls,
            vec![
                "abs", "abs", "abs", "abs", "abs", "abs", "abs", "abs", "abs", "abs"
            ]
        );
        let sig_of = |name: &str| {
            trig_syms
                .iter()
                .find(|s| !s.is_call && s.name == name)
                .map(|s| s.signature.as_str())
        };
        assert_eq!(
            sig_of("tr_begin"),
            Some("CREATE TRIGGER tr_begin AFTER INSERT ON begin")
        );
        assert_eq!(
            sig_of("tr_upd_begin"),
            Some("CREATE TRIGGER tr_upd_begin AFTER UPDATE OF begin, set ON s.begin")
        );
        assert_eq!(
            sig_of("tr_when_qual"),
            Some("CREATE TRIGGER tr_when_qual AFTER INSERT ON t")
        );
        // Empty WHEN before BEGIN must still fail closed.
        assert_eq!(
            extract_sql_symbols(
                "CREATE TRIGGER bad AFTER INSERT ON t WHEN BEGIN SELECT 1; END;",
                None
            ),
            Err(FileSkipReason::ParseError)
        );
        // Malformed empty nested BEGIN END inside procedure must still fail closed.
        assert_eq!(
            extract_sql_symbols(
                "CREATE PROCEDURE bad_p() BEGIN SELECT 1; BEGIN END; END;",
                None
            ),
            Err(FileSkipReason::ParseError)
        );
        assert_eq!(
            extract_sql_symbols("CREATE PROCEDURE bad_p2() BEGIN BEGIN END; END;", None),
            Err(FileSkipReason::ParseError)
        );
    }
}
