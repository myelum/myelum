//! Deterministic rule matchers and Rust lexical stripper for Thymic Antibodies.

use crate::guard_antibodies::{AntibodyHit, ScanLine, ScanUnit};
use crate::guard_lexer::{is_ident, is_test_path, mark_cfg_test_lines, strip_rust_lines};

struct RustScreenCtx {
    is_reflex: bool,
    is_core_layer: bool,
    is_store_layer: bool,
    is_self_scanner: bool,
}

pub(crate) fn screen_rust_unit(unit: &ScanUnit, hits: &mut Vec<AntibodyHit>) {
    if is_test_path(&unit.path) {
        return;
    }
    screen_diff_removals(unit, hits);

    let stripped = strip_rust_lines(&unit.lines);
    let in_test_flags = mark_cfg_test_lines(&stripped);
    let ctx = RustScreenCtx {
        is_reflex: unit.path.contains("myelum-reflex/"),
        is_core_layer: unit.path.contains("/src/core/") || unit.path.starts_with("src/core/"),
        is_store_layer: unit.path.contains("/src/store/") || unit.path.starts_with("src/store/"),
        is_self_scanner: unit.path.ends_with("guard_rules.rs")
            || unit.path.ends_with("guard_lexer.rs")
            || unit.path.ends_with("guard_antibodies.rs"),
    };

    for (idx, line) in unit.lines.iter().enumerate() {
        if line.is_added && !in_test_flags[idx] {
            screen_rust_line(unit, &stripped, idx, &ctx, hits);
        }
    }
}

fn screen_diff_removals(unit: &ScanUnit, hits: &mut Vec<AntibodyHit>) {
    if !unit.is_diff {
        return;
    }
    if unit
        .removed_lines
        .iter()
        .any(|l| l.contains("forbid(unsafe_code)"))
    {
        push_hit(
            hits,
            "forbid_unsafe",
            &unit.path,
            1,
            "removed #![forbid(unsafe_code)] guard",
        );
    }
    if unit.path.ends_with("migrations.rs")
        && unit.removed_lines.iter().any(|l| {
            l.contains("CREATE TABLE")
                || l.contains("MIGRATION_V")
                || l.contains("LEDGER_V")
                || l.contains("PRAGMA user_version")
        })
    {
        push_hit(
            hits,
            "frozen_migration_edit",
            &unit.path,
            1,
            "mutated frozen historical SQLite migration",
        );
    }
}

fn screen_rust_line(
    unit: &ScanUnit,
    stripped: &[String],
    idx: usize,
    ctx: &RustScreenCtx,
    hits: &mut Vec<AntibodyHit>,
) {
    let line = &unit.lines[idx];
    let code = &stripped[idx];
    let raw = &line.raw;

    if has_unsafe_keyword(code)
        && !has_documented_unsafe_justification(&unit.lines, idx, unit.is_diff)
    {
        push_hit(
            hits,
            "forbid_unsafe",
            &unit.path,
            line.line_no,
            "unsafe block/item introduced in safe Rust module",
        );
    }
    if ctx.is_self_scanner {
        return;
    }
    if has_prod_unwrap(code, &unit.lines, idx, ctx.is_store_layer) {
        push_hit(
            hits,
            "store_unwrap",
            &unit.path,
            line.line_no,
            "unchecked .unwrap() or store panic in production Rust code",
        );
    }
    if has_unscrubbed_git_command(raw, &unit.lines, idx) {
        push_hit(
            hits,
            "git_env_leak",
            &unit.path,
            line.line_no,
            "Command::new(\"git\") without GIT_DIR/GIT_WORK_TREE env scrubbing",
        );
    }
    if has_unconfined_fs_read(code, &unit.lines, stripped, idx) {
        push_hit(
            hits,
            "unconfined_fs_read",
            &unit.path,
            line.line_no,
            "unconfined std::fs read on joined path without canonicalize/openat guard",
        );
    }
    if has_unbounded_read_to_end(code, stripped, idx) {
        push_hit(
            hits,
            "unbounded_read_to_end",
            &unit.path,
            line.line_no,
            "unbounded read_to_end/read_to_string without .take() cap",
        );
    }
    if !ctx.is_reflex && has_airgap_http_breach(code) {
        push_hit(
            hits,
            "ureq_firewall_breach",
            &unit.path,
            line.line_no,
            "outbound HTTP/network client introduced inside air-gapped crate",
        );
    }
    if has_wildcard_bind(raw, code) {
        push_hit(
            hits,
            "wildcard_bind",
            &unit.path,
            line.line_no,
            "wildcard network bind (0.0.0.0 / [::]) violates loopback-only invariant",
        );
    }
    screen_rust_extended(unit, stripped, idx, ctx, hits);
}

fn screen_rust_extended(
    unit: &ScanUnit,
    stripped: &[String],
    idx: usize,
    ctx: &RustScreenCtx,
    hits: &mut Vec<AntibodyHit>,
) {
    let line = &unit.lines[idx];
    let code = &stripped[idx];
    let raw = &line.raw;

    if has_sqlite_attach(raw, code) {
        push_hit(
            hits,
            "sqlite_attach_database",
            &unit.path,
            line.line_no,
            "SQLite ATTACH DATABASE violates separate ledger/cache connection boundary",
        );
    }
    if has_unsafe_sqlite_pragma(raw, code) {
        push_hit(
            hits,
            "sqlite_unsafe_pragma",
            &unit.path,
            line.line_no,
            "unsafe SQLite PRAGMA disables durability or integrity checks",
        );
    }
    if ctx.is_core_layer && has_core_purity_breach(code) {
        push_hit(
            hits,
            "core_purity_breach",
            &unit.path,
            line.line_no,
            "src/core/ must stay pure: zero SQL, filesystem, subprocess, or system clock access",
        );
    }
    if has_sql_format_injection(raw, code) {
        push_hit(
            hits,
            "sql_format_injection",
            &unit.path,
            line.line_no,
            "dynamic string interpolation inside SQL query string",
        );
    }
    if has_tls_verify_disabled(code) {
        push_hit(
            hits,
            "tls_verify_disabled",
            &unit.path,
            line.line_no,
            "TLS certificate or hostname verification disabled",
        );
    }
    if code.contains(".follow_links(true)") {
        push_hit(
            hits,
            "symlink_follow_escape",
            &unit.path,
            line.line_no,
            "directory walker enables symlink following across root boundary",
        );
    }
    if has_shell_command_injection(raw, &unit.lines, idx) {
        push_hit(
            hits,
            "shell_command_injection",
            &unit.path,
            line.line_no,
            "shell invocation with interpolated command string",
        );
    }
}

fn push_hit(
    hits: &mut Vec<AntibodyHit>,
    rule: &'static str,
    path: &str,
    line: usize,
    detail: &'static str,
) {
    hits.push(AntibodyHit {
        rule,
        path: path.to_owned(),
        line,
        detail,
    });
}

fn has_prod_unwrap(code: &str, lines: &[ScanLine], idx: usize, is_store: bool) -> bool {
    let bad_call = code.contains(".unwrap()")
        || (is_store
            && (code.contains(".expect(")
                || code.contains("panic!(")
                || code.contains("todo!(")
                || code.contains("unimplemented!(")));
    if !bad_call {
        return false;
    }
    let start = idx.saturating_sub(12);
    !lines[start..=idx].iter().any(|l| {
        l.raw.contains("allow(clippy::unwrap_used")
            || l.raw.contains("allow(clippy::expect_used")
            || l.raw.contains("#[test]")
    })
}

fn has_unsafe_keyword(code: &str) -> bool {
    let bytes = code.as_bytes();
    let needle = b"unsafe";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle && is_unsafe_item_at(code, i) {
            return true;
        }
        i += 1;
    }
    false
}

fn is_unsafe_item_at(code: &str, pos: usize) -> bool {
    let bytes = code.as_bytes();
    let left_ok = pos == 0 || !is_ident(bytes[pos - 1]);
    let right_pos = pos + 6;
    let right_ok = right_pos == bytes.len() || !is_ident(bytes[right_pos]);
    if !left_ok || !right_ok {
        return false;
    }
    let after = code[right_pos..].trim_start();
    after.starts_with('{')
        || after.starts_with("fn ")
        || after.starts_with("impl ")
        || after.starts_with("trait ")
        || after.starts_with("extern ")
}

fn has_documented_unsafe_justification(lines: &[ScanLine], idx: usize, is_diff: bool) -> bool {
    if is_diff {
        return false;
    }
    let start = idx.saturating_sub(6);
    lines[start..=idx].iter().any(|l| {
        l.raw.contains("SAFETY:")
            || (lines[idx].raw.contains("unsafe extern \"C\" fn")
                && l.raw.trim_start().starts_with("///"))
    })
}

fn has_unscrubbed_git_command(raw: &str, lines: &[ScanLine], idx: usize) -> bool {
    if raw.trim_start().starts_with("//") || !raw.contains("Command::new(\"git\")") {
        return false;
    }
    let start = idx.saturating_sub(2);
    let end = (idx + 36).min(lines.len());
    let window = &lines[start..end];
    let has_git_dir = window
        .iter()
        .any(|l| l.raw.contains("env_remove(\"GIT_DIR\")"));
    let has_git_wt = window
        .iter()
        .any(|l| l.raw.contains("env_remove(\"GIT_WORK_TREE\")"));
    let has_git_loop = window.iter().any(|l| {
        l.raw.contains("starts_with(\"GIT_\")")
            || l.raw.contains("GIT_ENV_KEYS")
            || l.raw.contains("GIT_DIR")
    }) && window.iter().any(|l| l.raw.contains("env_remove"));
    let has_clear = window.iter().any(|l| l.raw.contains("env_clear()"));
    !(has_clear || has_git_loop || (has_git_dir && has_git_wt))
}

fn has_unconfined_fs_read(code: &str, lines: &[ScanLine], stripped: &[String], idx: usize) -> bool {
    let calls_fs = code.contains("std::fs::read(")
        || code.contains("std::fs::read_to_string(")
        || code.contains("fs::read(")
        || code.contains("fs::read_to_string(");
    if !calls_fs {
        return false;
    }
    let start = idx.saturating_sub(8);
    let end = (idx + 2).min(stripped.len());
    let has_dynamic_join = lines[start..end]
        .iter()
        .any(|l| has_dynamic_path_join(&l.raw));
    if !has_dynamic_join {
        return false;
    }
    let win = &stripped[start..end];
    let has_canon = win.iter().any(|l| l.contains("canonicalize"));
    let has_starts = win.iter().any(|l| l.contains("starts_with"));
    let has_confined = win.iter().any(|l| {
        l.contains("openat")
            || l.contains("NOFOLLOW")
            || l.contains("read_confined")
            || l.contains("verify_private_path")
    });
    !(has_confined || (has_canon && has_starts))
}

fn has_dynamic_path_join(raw: &str) -> bool {
    let Some(pos) = raw.find(".join(") else {
        return false;
    };
    let arg = raw[pos + 6..].trim_start();
    !arg.starts_with('"')
}

fn has_unbounded_read_to_end(code: &str, stripped: &[String], idx: usize) -> bool {
    if !code.contains(".read_to_end(") && !code.contains(".read_to_string(") {
        return false;
    }
    let start = idx.saturating_sub(8);
    let win = &stripped[start..=idx];
    if win.iter().any(|l| l.contains(".take(")) {
        return false;
    }
    win.iter().any(|l| {
        l.contains("stdin(")
            || l.contains("TcpStream")
            || l.contains("into_reader(")
            || l.contains(".stdout")
            || l.contains(".stderr")
    })
}

fn has_airgap_http_breach(code: &str) -> bool {
    code.contains("use ureq")
        || code.contains("ureq::")
        || code.contains("use reqwest")
        || code.contains("reqwest::")
        || code.contains("use hyper")
        || code.contains("hyper::")
        || code.contains("TcpStream::connect")
}

fn has_core_purity_breach(code: &str) -> bool {
    code.contains("use rusqlite")
        || code.contains("rusqlite::")
        || code.contains("use std::fs")
        || code.contains("std::fs::")
        || code.contains("std::process::Command")
        || code.contains("SystemTime::now(")
        || code.contains("Instant::now(")
}

fn has_wildcard_bind(raw: &str, code: &str) -> bool {
    if raw.trim_start().starts_with("//") {
        return false;
    }
    let has_bind = code.contains("bind(")
        || code.contains("TcpListener")
        || code.contains("UdpSocket")
        || code.contains("SocketAddr");
    has_bind
        && (raw.contains("\"0.0.0.0:")
            || raw.contains("\"[::]:")
            || code.contains("Ipv4Addr::UNSPECIFIED")
            || code.contains("Ipv6Addr::UNSPECIFIED"))
}

fn has_sqlite_attach(raw: &str, code: &str) -> bool {
    if raw.trim_start().starts_with("//") || code.trim().is_empty() {
        return false;
    }
    let upper = raw.to_ascii_uppercase();
    upper.contains("ATTACH DATABASE ") || upper.contains("ATTACH '")
}

fn has_unsafe_sqlite_pragma(raw: &str, code: &str) -> bool {
    if raw.trim_start().starts_with("//") || code.trim().is_empty() {
        return false;
    }
    let upper = raw.to_ascii_uppercase();
    upper.contains("PRAGMA SYNCHRONOUS = OFF")
        || upper.contains("PRAGMA SYNCHRONOUS=OFF")
        || upper.contains("PRAGMA FOREIGN_KEYS = OFF")
        || upper.contains("PRAGMA FOREIGN_KEYS=OFF")
        || upper.contains("PRAGMA JOURNAL_MODE = OFF")
        || upper.contains("PRAGMA IGNORE_CHECK_CONSTRAINTS = ON")
}

fn has_sql_format_injection(raw: &str, code: &str) -> bool {
    if !code.contains("format!(") {
        return false;
    }
    let upper = raw.to_ascii_uppercase();
    let is_sql = upper.contains("SELECT ")
        || upper.contains("INSERT INTO ")
        || upper.contains("UPDATE ")
        || upper.contains("DELETE FROM ");
    is_sql && (raw.contains("'{}'") || raw.contains("'{") || raw.contains("LIKE '%{"))
}

fn has_tls_verify_disabled(code: &str) -> bool {
    code.contains("danger_accept_invalid_certs(true)")
        || code.contains("danger_accept_invalid_hostnames(true)")
        || code.contains("disable_verification(true)")
}

fn has_shell_command_injection(raw: &str, lines: &[ScanLine], idx: usize) -> bool {
    if !raw.contains("Command::new(\"sh\")") && !raw.contains("Command::new(\"bash\")") {
        return false;
    }
    let end = (idx + 6).min(lines.len());
    let win = &lines[idx..end];
    win.iter().any(|l| l.raw.contains("\"-c\"")) && win.iter().any(|l| l.raw.contains("format!("))
}
