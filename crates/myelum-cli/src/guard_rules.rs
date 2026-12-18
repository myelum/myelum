//! Deterministic rule matchers and Rust lexical stripper for Thymic Antibodies.

use std::borrow::Cow;

use crate::guard_antibodies::{AntibodyHit, ScanLine, ScanUnit};
use crate::guard_diff_parse::contains_ascii_ci;
use crate::guard_lexer::is_ident;

struct RustScreenCtx {
    is_reflex: bool,
    is_core_layer: bool,
    is_store_layer: bool,
    is_bench_or_example: bool,
    is_self_scanner: bool,
}

pub(crate) fn screen_rust_flagged_lines(
    unit: &ScanUnit<'_>,
    stripped: &[Cow<'_, str>],
    in_test_flags: &[bool],
    flagged_indices: &[usize],
    hits: &mut Vec<AntibodyHit>,
) {
    let ctx = RustScreenCtx {
        is_reflex: unit.path.contains("myelum-reflex/"),
        is_core_layer: unit.path.contains("/src/core/") || unit.path.starts_with("src/core/"),
        is_store_layer: unit.path.contains("/src/store/") || unit.path.starts_with("src/store/"),
        is_bench_or_example: crate::guard_lexer::is_bench_or_example_path(&unit.path),
        is_self_scanner: unit.path.ends_with("guard_rules.rs")
            || unit.path.ends_with("guard_lexer.rs")
            || unit.path.ends_with("guard_antibodies.rs")
            || ["guard_rules/", "guard_lexer/", "guard_antibodies/"]
                .iter()
                .any(|d| unit.path.starts_with(d) || unit.path.contains(&format!("/{d}"))),
    };

    for &idx in flagged_indices {
        if unit.lines[idx].is_added && !in_test_flags[idx] {
            screen_rust_line(unit, stripped, idx, &ctx, hits);
        }
    }
}

struct HitSink<'a> {
    hits: &'a mut Vec<AntibodyHit>,
    path: &'a str,
    line: usize,
}

impl HitSink<'_> {
    fn add(&mut self, rule: &'static str, detail: &'static str) {
        self.hits.push(AntibodyHit {
            rule,
            path: self.path.to_owned(),
            line: self.line,
            detail,
        });
    }
}

pub(crate) fn screen_diff_removals(unit: &ScanUnit<'_>, hits: &mut Vec<AntibodyHit>) {
    if !unit.is_diff {
        return;
    }
    let mut sink = HitSink {
        hits,
        path: &unit.path,
        line: 1,
    };
    if unit
        .removed_lines
        .iter()
        .any(|l| l.contains("forbid(unsafe_code)"))
    {
        sink.add("forbid_unsafe", "removed #![forbid(unsafe_code)] guard");
    }
    if unit.path.ends_with("migrations.rs")
        && unit.removed_lines.iter().any(|l| {
            l.contains("CREATE TABLE")
                || l.contains("MIGRATION_V")
                || l.contains("LEDGER_V")
                || l.contains("PRAGMA user_version")
        })
    {
        sink.add(
            "frozen_migration_edit",
            "mutated frozen historical SQLite migration",
        );
    }
}

fn screen_rust_line(
    unit: &ScanUnit<'_>,
    stripped: &[Cow<'_, str>],
    idx: usize,
    ctx: &RustScreenCtx,
    hits: &mut Vec<AntibodyHit>,
) {
    let line = &unit.lines[idx];
    let (code, raw) = (stripped[idx].as_ref(), line.raw);
    let mut sink = HitSink {
        hits,
        path: &unit.path,
        line: line.line_no,
    };

    if has_unsafe_keyword(code)
        && !has_documented_unsafe_justification(&unit.lines, idx, unit.is_diff)
    {
        sink.add(
            "forbid_unsafe",
            "unsafe block/item introduced in safe Rust module",
        );
    }
    if ctx.is_self_scanner {
        return;
    }
    if !ctx.is_bench_or_example
        && has_prod_unwrap(code, &unit.lines, idx, ctx.is_store_layer, unit.is_diff)
    {
        sink.add(
            "store_unwrap",
            "unchecked .unwrap() or store panic in production Rust code",
        );
    }
    if has_unscrubbed_git_command(raw, &unit.lines, idx) {
        sink.add(
            "git_env_leak",
            "Command::new(\"git\") without GIT_DIR/GIT_WORK_TREE env scrubbing",
        );
    }
    if has_unconfined_fs_read(code, &unit.lines, stripped, idx) {
        sink.add(
            "unconfined_fs_read",
            "unconfined std::fs read on joined path without canonicalize/openat guard",
        );
    }
    if has_unbounded_read_to_end(code, stripped, idx) {
        sink.add(
            "unbounded_read_to_end",
            "unbounded read_to_end/read_to_string without .take() cap",
        );
    }
    if !ctx.is_reflex && has_airgap_http_breach(code) {
        sink.add(
            "ureq_firewall_breach",
            "outbound HTTP/network client introduced inside air-gapped crate",
        );
    }
    if has_wildcard_bind(raw, code) {
        sink.add(
            "wildcard_bind",
            "wildcard network bind (0.0.0.0 / [::]) violates loopback-only invariant",
        );
    }
    screen_rust_extended(unit, stripped, idx, ctx, &mut sink);
}

fn screen_rust_extended(
    unit: &ScanUnit<'_>,
    stripped: &[Cow<'_, str>],
    idx: usize,
    ctx: &RustScreenCtx,
    sink: &mut HitSink<'_>,
) {
    let (code, raw) = (stripped[idx].as_ref(), unit.lines[idx].raw);

    if has_sqlite_attach(raw, code) {
        sink.add(
            "sqlite_attach_database",
            "SQLite ATTACH DATABASE violates separate ledger/cache connection boundary",
        );
    }
    if has_unsafe_sqlite_pragma(raw, code) {
        sink.add(
            "sqlite_unsafe_pragma",
            "unsafe SQLite PRAGMA disables durability or integrity checks",
        );
    }
    if ctx.is_core_layer && has_core_purity_breach(code) {
        sink.add(
            "core_purity_breach",
            "src/core/ must stay pure: zero SQL, filesystem, subprocess, or system clock access",
        );
    }
    if has_sql_format_injection(code, &unit.lines, idx) {
        sink.add(
            "sql_format_injection",
            "dynamic string interpolation inside SQL query string",
        );
    }
    if has_tls_verify_disabled(code) {
        sink.add(
            "tls_verify_disabled",
            "TLS certificate or hostname verification disabled",
        );
    }
    if code.contains(".follow_links(true)") {
        sink.add(
            "symlink_follow_escape",
            "directory walker enables symlink following across root boundary",
        );
    }
    if has_shell_command_injection(raw, &unit.lines, idx) {
        sink.add(
            "shell_command_injection",
            "shell invocation with interpolated command string",
        );
    }
}

fn has_prod_unwrap(
    code: &str,
    lines: &[ScanLine<'_>],
    idx: usize,
    is_store: bool,
    is_diff: bool,
) -> bool {
    let bad_call = code.contains(".unwrap()")
        || ((is_store || is_diff) && (code.contains("todo!(") || code.contains("unimplemented!(")))
        || (is_store && (code.contains(".expect(") || code.contains("panic!(")));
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

fn has_documented_unsafe_justification(lines: &[ScanLine<'_>], idx: usize, is_diff: bool) -> bool {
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

fn has_unscrubbed_git_command(raw: &str, lines: &[ScanLine<'_>], idx: usize) -> bool {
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

fn has_unconfined_fs_read(
    code: &str,
    lines: &[ScanLine<'_>],
    stripped: &[Cow<'_, str>],
    idx: usize,
) -> bool {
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
        .any(|l| has_dynamic_path_join(l.raw));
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

fn has_unbounded_read_to_end(code: &str, stripped: &[Cow<'_, str>], idx: usize) -> bool {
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
    contains_ascii_ci(raw, "ATTACH DATABASE ") || contains_ascii_ci(raw, "ATTACH '")
}

fn has_unsafe_sqlite_pragma(raw: &str, code: &str) -> bool {
    if raw.trim_start().starts_with("//")
        || code.trim().is_empty()
        || !contains_ascii_ci(raw, "PRAGMA ")
    {
        return false;
    }
    contains_ascii_ci(raw, "PRAGMA SYNCHRONOUS = OFF")
        || contains_ascii_ci(raw, "PRAGMA SYNCHRONOUS=OFF")
        || contains_ascii_ci(raw, "PRAGMA FOREIGN_KEYS = OFF")
        || contains_ascii_ci(raw, "PRAGMA FOREIGN_KEYS=OFF")
        || contains_ascii_ci(raw, "PRAGMA JOURNAL_MODE = OFF")
        || contains_ascii_ci(raw, "PRAGMA IGNORE_CHECK_CONSTRAINTS = ON")
}

fn has_sql_format_injection(code: &str, lines: &[ScanLine<'_>], idx: usize) -> bool {
    if !code.contains("format!(") {
        return false;
    }
    let end = (idx + 4).min(lines.len());
    let mut win = String::new();
    for l in &lines[idx..end] {
        let trimmed = l.raw.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        win.push_str(l.raw);
        win.push(' ');
        if trimmed.ends_with(';') {
            break;
        }
    }
    let is_sql = contains_ascii_ci(&win, "SELECT ")
        || contains_ascii_ci(&win, "INSERT INTO ")
        || contains_ascii_ci(&win, "UPDATE ")
        || contains_ascii_ci(&win, "DELETE FROM ");
    is_sql && (win.contains("'{}'") || win.contains("'{") || win.contains("LIKE '%{"))
}

fn has_tls_verify_disabled(code: &str) -> bool {
    code.contains("danger_accept_invalid_certs(true)")
        || code.contains("danger_accept_invalid_hostnames(true)")
        || code.contains("disable_verification(true)")
}

fn has_shell_command_injection(raw: &str, lines: &[ScanLine<'_>], idx: usize) -> bool {
    let mut rest = raw;
    let mut found = false;
    while let Some(pos) = rest.find("Command::new(\"") {
        let after = &rest[pos + 14..];
        let Some(end) = after.find('"') else {
            break;
        };
        let base = after[..end].rsplit('/').next().unwrap_or(&after[..end]);
        if matches!(base, "sh" | "bash" | "zsh") {
            found = true;
            break;
        }
        rest = &after[end + 1..];
    }
    if !found {
        return false;
    }
    let win = &lines[idx..(idx + 6).min(lines.len())];
    win.iter().any(|l| l.raw.contains("\"-c\"")) && win.iter().any(|l| l.raw.contains("format!("))
}
