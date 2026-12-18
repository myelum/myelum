#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
//! End-to-end CLI tests for severity-aware `myelum guard antibodies` (`--root`, `--stdin`, `--strict`).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

fn run_guard_antibodies(args: &[&str], stdin_bytes: Option<&[u8]>) -> Value {
    let bin = env!("CARGO_BIN_EXE_myelum");
    let mut cmd = Command::new(bin);
    cmd.arg("guard").arg("antibodies").args(args);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn myelum guard antibodies");
    if let Some(bytes) = stdin_bytes {
        child
            .stdin
            .as_mut()
            .expect("stdin handle")
            .write_all(bytes)
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait myelum");
    assert!(
        out.status.success(),
        "guard antibodies exited {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON stdout")
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&p, content).expect("write fixture file");
}

#[test]
fn clean_gin_like_repo_head_with_unpinned_actions_is_not_blocked_without_strict() {
    let tmp = TempDir::new().expect("tempdir");
    let mut workflow = String::from(
        "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n",
    );
    for idx in 1..=17 {
        workflow.push_str(&format!("      - uses: actions/checkout@v{idx}\n"));
    }
    write_file(tmp.path(), ".github/workflows/ci.yml", &workflow);
    write_file(tmp.path(), "gin.go", &"func route() {}\n".repeat(861));

    let root_str = tmp.path().to_str().expect("utf-8 tempdir");
    let resp = run_guard_antibodies(&["--root", root_str, "--json"], None);
    let data = &resp["data"];
    assert_eq!(data["blocked"], false, "clean HEAD must not block: {resp}");
    assert_eq!(data["blockerCount"], 0, "resp={resp}");
    assert_eq!(data["warningCount"], 17, "resp={resp}");
    assert_eq!(data["infoCount"], 0, "resp={resp}");
    let hits = data["hits"].as_array().expect("hits array");
    assert_eq!(hits.len(), 17);
    assert!(
        hits.iter()
            .all(|h| h["rule"] == "gha_unpinned_action" && h["severity"] == "warning"),
        "expected warning severity for pre-existing HEAD unpinned actions: {resp}"
    );

    let strict_resp = run_guard_antibodies(&["--root", root_str, "--strict", "--json"], None);
    let strict_data = &strict_resp["data"];
    assert_eq!(
        strict_data["blocked"], true,
        "strict must block: {strict_resp}"
    );
    assert_eq!(strict_data["blockerCount"], 17, "strict_resp={strict_resp}");
    assert_eq!(strict_data["warningCount"], 0, "strict_resp={strict_resp}");
    let strict_hits = strict_data["hits"].as_array().expect("strict hits");
    assert!(
        strict_hits.iter().all(|h| h["severity"] == "blocker"),
        "strict must promote warnings to blocker: {strict_resp}"
    );
}

#[test]
fn newly_introduced_unpinned_gha_in_diff_remains_blocking() {
    let unpinned_diff = concat!(
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n",
        "--- a/.github/workflows/ci.yml\n",
        "+++ b/.github/workflows/ci.yml\n",
        "@@ -1,2 +1,3 @@\n",
        "     steps:\n",
        "+      - uses: actions/checkout@v4\n",
    );
    let resp = run_guard_antibodies(&["--stdin", "--json"], Some(unpinned_diff.as_bytes()));
    let data = &resp["data"];
    assert_eq!(
        data["blocked"], true,
        "new unpinned GHA diff must block: {resp}"
    );
    assert_eq!(data["blockerCount"], 1, "resp={resp}");
    assert_eq!(data["warningCount"], 0, "resp={resp}");
    assert_eq!(data["hits"][0]["rule"], "gha_unpinned_action");
    assert_eq!(data["hits"][0]["severity"], "blocker");

    let pinned_diff = concat!(
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n",
        "--- a/.github/workflows/ci.yml\n",
        "+++ b/.github/workflows/ci.yml\n",
        "@@ -1,2 +1,3 @@\n",
        "     steps:\n",
        "+      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
    );
    let clean = run_guard_antibodies(&["--stdin", "--json"], Some(pinned_diff.as_bytes()));
    assert_eq!(
        clean["data"]["blocked"], false,
        "pinned GHA must pass: {clean}"
    );
    assert_eq!(clean["data"]["blockerCount"], 0);
    assert_eq!(clean["data"]["warningCount"], 0);

    // Git diff.mnemonicPrefix=true (`c/` / `i/` / `w/`) must not bypass workflow screening.
    let mnemonic_diff = concat!(
        "diff --git c/.github/workflows/ci.yml i/.github/workflows/ci.yml\n",
        "index 72dcf07..fe724b1 100644\n",
        "--- c/.github/workflows/ci.yml\n",
        "+++ i/.github/workflows/ci.yml\n",
        "@@ -4,4 +4,4 @@ jobs:\n",
        "   test:\n",
        "     runs-on: ubuntu-latest\n",
        "     steps:\n",
        "-      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
        "+      - uses: actions/checkout@v4\n",
    );
    let mnemonic = run_guard_antibodies(&["--stdin", "--json"], Some(mnemonic_diff.as_bytes()));
    assert_eq!(
        mnemonic["data"]["blocked"], true,
        "mnemonic GHA diff must block: {mnemonic}"
    );
    assert_eq!(mnemonic["data"]["hits"][0]["rule"], "gha_unpinned_action");
    assert_eq!(
        mnemonic["data"]["hits"][0]["path"],
        ".github/workflows/ci.yml"
    );
    assert_eq!(mnemonic["data"]["hits"][0]["severity"], "blocker");
}

#[test]
fn rust_style_vs_security_severities_across_modes_and_strict() {
    let mut unwrap_diff = String::from(
        "+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n+pub fn parse(x: Option<i32>) -> i32 { x.",
    );
    unwrap_diff.push_str("unwrap");
    unwrap_diff.push_str("() }\n");

    let advisory = run_guard_antibodies(&["--stdin", "--json"], Some(unwrap_diff.as_bytes()));
    assert_eq!(advisory["data"]["blocked"], false, "advisory={advisory}");
    assert_eq!(advisory["data"]["blockerCount"], 0);
    assert_eq!(advisory["data"]["warningCount"], 1);
    assert_eq!(advisory["data"]["hits"][0]["rule"], "store_unwrap");
    assert_eq!(advisory["data"]["hits"][0]["severity"], "warning");

    let strict = run_guard_antibodies(
        &["--stdin", "--strict", "--json"],
        Some(unwrap_diff.as_bytes()),
    );
    assert_eq!(strict["data"]["blocked"], true, "strict={strict}");
    assert_eq!(strict["data"]["blockerCount"], 1);
    assert_eq!(strict["data"]["warningCount"], 0);
    assert_eq!(strict["data"]["hits"][0]["severity"], "blocker");

    let mut unsafe_body = String::from("pub fn danger() { ");
    unsafe_body.push_str("unsa");
    unsafe_body.push_str("fe { core::hint::unreachable_unchecked(); } }\n");

    let tmp = TempDir::new().expect("tempdir");
    write_file(tmp.path(), "src/lib.rs", &unsafe_body);
    let root_str = tmp.path().to_str().expect("utf-8 root");
    let root_unsafe = run_guard_antibodies(&["--root", root_str, "--json"], None);
    assert_eq!(root_unsafe["data"]["blocked"], false, "root={root_unsafe}");
    assert_eq!(root_unsafe["data"]["warningCount"], 1);
    assert_eq!(root_unsafe["data"]["hits"][0]["severity"], "warning");

    let diff_unsafe = format!("+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n+{unsafe_body}");
    let diff_resp = run_guard_antibodies(&["--stdin", "--json"], Some(diff_unsafe.as_bytes()));
    assert_eq!(diff_resp["data"]["blocked"], true, "diff={diff_resp}");
    assert_eq!(diff_resp["data"]["blockerCount"], 1);
    assert_eq!(diff_resp["data"]["hits"][0]["severity"], "error");

    let diff_strict = run_guard_antibodies(
        &["--stdin", "--strict", "--json"],
        Some(diff_unsafe.as_bytes()),
    );
    assert_eq!(diff_strict["data"]["blocked"], true, "strict={diff_strict}");
    assert_eq!(diff_strict["data"]["hits"][0]["severity"], "blocker");

    // Hardcoded secret blocks unconditionally on BOTH --root and --stdin.
    let mut secret_tok = String::from("ghp");
    secret_tok.push('_');
    for _ in 0..4 {
        secret_tok.push_str("a1b2c3d4");
    }
    let secret_src = format!("pub const TOKEN: &str = \"{secret_tok}\";\n");
    write_file(tmp.path(), "src/secret.rs", &secret_src);
    let root_secret = run_guard_antibodies(&["--root", root_str, "--json"], None);
    assert_eq!(
        root_secret["data"]["blocked"], true,
        "root_secret={root_secret}"
    );
    assert_eq!(root_secret["data"]["blockerCount"], 1);
    assert_eq!(root_secret["data"]["warningCount"], 1);

    let diff_secret = format!("+++ b/src/secret.rs\n@@ -1,1 +1,2 @@\n+{secret_src}");
    let diff_secret_resp =
        run_guard_antibodies(&["--stdin", "--json"], Some(diff_secret.as_bytes()));
    assert_eq!(diff_secret_resp["data"]["blocked"], true);
    assert_eq!(
        diff_secret_resp["data"]["hits"][0]["rule"],
        "hardcoded_secret"
    );
    assert_eq!(diff_secret_resp["data"]["hits"][0]["severity"], "blocker");
}

#[test]
fn cfg_test_array_signature_with_semicolon_emits_zero_hits() {
    let mut diff = String::from(
        "+++ b/src/crypto.rs\n@@ -1,1 +1,4 @@\n+#[cfg(test)]\n+fn helper(a: &[u8; 32]) {\n+    let _ = a.first().",
    );
    diff.push_str("unwrap");
    diff.push_str("();\n+}\n");
    let resp = run_guard_antibodies(&["--stdin", "--json"], Some(diff.as_bytes()));
    assert_eq!(resp["data"]["blockerCount"], 0, "resp={resp}");
    assert_eq!(resp["data"]["warningCount"], 0, "resp={resp}");
}

#[test]
fn expanded_secrets_multiline_sql_shell_todo_and_rustls_firewall() {
    // Build synthetic fixtures at runtime so static secret scanners never false-match the test file.
    let pkcs8 = format!("{}BEGIN PRIVATE {}{}", "-----", "KEY", "-----");
    let sk_ant = format!("{}{}{}", "sk-", "ant-", "0123456789abcdef0123456789");
    let sql_diff = format!(
        "+++ b/src/db.rs\n@@ -1,1 +1,4 @@\n+let q = {}(\n+    \"SELECT id FROM items\n+     WHERE id = '{{x}}'\"\n+);\n",
        "format!"
    );
    let shell_diff = format!(
        "+++ b/src/sh.rs\n@@ -1,1 +1,4 @@\n+let mut c = Command::new(\"/bin/sh\");\n+c.arg(\"-c\");\n+c.arg({}(\"echo {{x}}\"));\n",
        "format!"
    );
    let todo_diff = format!(
        "+++ b/src/app.rs\n@@ -1,1 +1,2 @@\n+pub fn pending() {{ {}(); }}\n",
        "todo!"
    );
    let rustls_diff = "+++ b/crates/myelum-core/Cargo.toml\n@@ -1,1 +1,2 @@\n+rustls = \"0.23\"\n";

    for (diff, rule) in [
        (
            format!("+++ b/src/k1.rs\n@@ -1,1 +1,2 @@\n+const K: &str = \"{pkcs8}\";\n"),
            "hardcoded_secret",
        ),
        (
            format!("+++ b/src/k2.rs\n@@ -1,1 +1,2 @@\n+const K: &str = \"{sk_ant}\";\n"),
            "hardcoded_secret",
        ),
        (sql_diff, "sql_format_injection"),
        (shell_diff, "shell_command_injection"),
        (todo_diff, "store_unwrap"),
        (rustls_diff.to_owned(), "ureq_firewall_breach"),
    ] {
        let resp = run_guard_antibodies(&["--stdin", "--json"], Some(diff.as_bytes()));
        let hits = resp["data"]["hits"].as_array().expect("hits");
        assert!(
            hits.iter().any(|h| h["rule"] == rule),
            "expected rule {rule} for diff:\n{diff}\ngot: {resp}"
        );
    }
}

#[test]
fn adapters_allow_canonical_myelum_brief_and_resume_while_blocking_engram_resume() {
    let ok_diff =
        "+++ b/adapters/codex/hook.sh\n@@ -1,1 +1,3 @@\n+myelum brief --engine\n+myelum resume\n";
    let ok = run_guard_antibodies(&["--stdin", "--json"], Some(ok_diff.as_bytes()));
    assert_eq!(ok["data"]["blocked"], false, "ok={ok}");
    assert_eq!(ok["data"]["warningCount"], 0, "ok={ok}");

    let bad_diff = "+++ b/adapters/codex/hook.sh\n@@ -1,1 +1,2 @@\n+engram resume\n";
    let bad = run_guard_antibodies(&["--stdin", "--json"], Some(bad_diff.as_bytes()));
    assert_eq!(bad["data"]["blocked"], true, "bad={bad}");
    assert_eq!(bad["data"]["hits"][0]["rule"], "removed_cli_adapter");
}

#[test]
fn repo_root_skips_pycache_and_bench_unwrap_while_diff_keeps_bench_security() {
    let tmp = TempDir::new().expect("tempdir");
    let pyc = tmp.path().join("adapters/__pycache__/mod.pyc");
    fs::create_dir_all(pyc.parent().expect("parent")).expect("mkdir");
    fs::write(&pyc, [0xff, 0xfe, 0x00, 0x80]).expect("write invalid utf8 pyc");
    write_file(
        tmp.path(),
        "tools/bench/noci.rs",
        &format!("fn main() {{ let _ = Some(1).{}(); }}\n", "unwrap"),
    );
    write_file(
        tmp.path(),
        "src/clean.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );

    let root_str = tmp.path().to_str().expect("utf-8 root");
    let root_resp = run_guard_antibodies(&["--root", root_str, "--json"], None);
    assert_eq!(root_resp["data"]["incomplete"], false, "{root_resp}");
    assert_eq!(root_resp["data"]["blockerCount"], 0, "{root_resp}");
    assert_eq!(root_resp["data"]["warningCount"], 0, "{root_resp}");

    let bench_unwrap = format!(
        "+++ b/tools/bench/noci.rs\n@@ -1,1 +1,2 @@\n+let _ = Some(1).{}();\n",
        "unwrap"
    );
    let bu = run_guard_antibodies(&["--stdin", "--json"], Some(bench_unwrap.as_bytes()));
    assert_eq!(bu["data"]["warningCount"], 0, "{bu}");

    let bench_sec = format!(
        "+++ b/tools/bench/noci.rs\n@@ -1,1 +1,2 @@\n+const K: &str = \"{}{}{}\";\n",
        "sk-", "ant-", "0123456789abcdef0123456789"
    );
    let bs = run_guard_antibodies(&["--stdin", "--json"], Some(bench_sec.as_bytes()));
    assert_eq!(bs["data"]["blocked"], true, "{bs}");
    assert_eq!(bs["data"]["hits"][0]["rule"], "hardcoded_secret");
}
