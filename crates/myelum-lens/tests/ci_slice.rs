//! End-to-end CLI tests for `engram-lens ci-slice` (ELR v2.0 Stage-0 log pre-filter).

use serde_json::Value;
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

fn engram_lens() -> Command {
    Command::new(env!("CARGO_BIN_EXE_engram-lens"))
}

fn run_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = engram_lens()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn parse_json(json: &str) -> Value {
    serde_json::from_str(json).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{json}"))
}

fn json_field(json: &str, path: &str) -> String {
    let v = parse_json(json);
    if path == ".anchors | length" {
        return v["anchors"].as_array().unwrap().len().to_string();
    }
    if path == ".stats.truncation_reasons | join(\",\")" {
        return v["stats"]["truncation_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(",");
    }
    let mut cur = &v;
    for part in path.trim_start_matches('.').split('.') {
        if let Some((key, rest)) = part.split_once('[') {
            let idx: usize = rest.trim_end_matches(']').parse().unwrap();
            cur = &cur[key][idx];
        } else {
            cur = &cur[part];
        }
    }
    match cur {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[test]
fn ci_slice_archetype_1_noisy_ansi_cargo_e0308() {
    let mut log = String::new();
    for i in 0..60 {
        log.push_str(&format!(
            "\x1b[1;32m   Compiling\x1b[0m dep_crate_{i} v0.{i}.0 (/workspace/deps/dep_{i})\n"
        ));
    }
    log.push_str(
        "\x1b[1;31merror[E0308]\x1b[0m: mismatched types\n\
         \x1b[1;34m  --> \x1b[0mcrates/navo-fs/src/durable_replace_unix.rs:142:21\n\
         \x1b[1;34m   |\x1b[0m\n\
         \x1b[1;34m140 |\x1b[0m     #[test]\n\
         \x1b[1;34m141 |\x1b[0m     fn unix_stage_dir_cleanup() {\n\
         \x1b[1;34m142 |\x1b[0m         let fd: i32 = \"not_an_fd\";\n\
         \x1b[1;34m    |\x1b[0m                       \x1b[1;31m^^^^^^^^^^^ expected `i32`, found `&str`\x1b[0m\n\
         \n\
         \x1b[1;31merror\x1b[0m: could not compile `navo-fs` (lib test) due to 1 previous error\n",
    );

    let out = run_stdin(&["ci-slice", "--format", "ir"], log.as_bytes());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        !stdout.contains('\x1b'),
        "ANSI escapes must be stripped from ir output"
    );
    assert_eq!(json_field(&stdout, ".schema"), "ir.v1");
    assert_eq!(json_field(&stdout, ".stage0_resolved"), "false");
    assert_eq!(json_field(&stdout, ".outcome"), "failure");
    assert_eq!(json_field(&stdout, ".failure.error_code"), "E0308");
    assert_eq!(
        json_field(&stdout, ".failure.primary_file"),
        "crates/navo-fs/src/durable_replace_unix.rs"
    );
    assert_eq!(json_field(&stdout, ".failure.line_number"), "142");
    assert_eq!(json_field(&stdout, ".failure.failing_test"), "null");
    assert_eq!(json_field(&stdout, ".stats.ansi_stripped"), "true");
    let window = json_field(&stdout, ".window");
    assert!(window.contains("error[E0308]: mismatched types"));
    assert!(
        !window.contains("Compiling dep_crate_0"),
        "build noise should be filtered out"
    );
}

#[test]
fn ci_slice_archetype_2_winvm_error_sharing_violation() {
    let mut log = String::new();
    for i in 0..40 {
        log.push_str(&format!(
            "2026-12-06T18:10:{i:02}.1234567Z     PASS [   0.012s] navo-store::drafts test_ok_{i}\r\n"
        ));
    }
    log.push_str(
        "2026-12-06T18:10:45.0012345Z     FAIL [   0.044s] navo-store::drafts windows_draft_guard_substitution\r\n\
         2026-12-06T18:10:45.0012346Z --- STDERR: navo-store::drafts windows_draft_guard_substitution ---\r\n\
         2026-12-06T18:10:45.0012347Z thread 'drafts::tests::windows_draft_guard_substitution' panicked at crates/navo-store/src/drafts/mod.rs:442:9:\r\n\
         2026-12-06T18:10:45.0012348Z called `Result::unwrap()` on an `Err` value: Os { code: 32, kind: Uncategorized, message: \"ERROR_SHARING_VIOLATION (os error 32)\" }\r\n\
         2026-12-06T18:10:45.0012349Z Summary [   1.420s] 41 tests run: 40 passed, 1 failed, 0 skipped\r\n",
    );

    let out = run_stdin(&["ci-slice", "--format", "json"], log.as_bytes());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(json_field(&stdout, ".schema"), "ir.v1");
    assert_eq!(json_field(&stdout, ".stage0_resolved"), "false");
    assert_eq!(json_field(&stdout, ".outcome"), "failure");
    assert_eq!(
        json_field(&stdout, ".failure.error_code"),
        "ERROR_SHARING_VIOLATION"
    );
    assert_eq!(
        json_field(&stdout, ".failure.primary_file"),
        "crates/navo-store/src/drafts/mod.rs"
    );
    assert_eq!(json_field(&stdout, ".failure.line_number"), "442");
    assert_eq!(
        json_field(&stdout, ".failure.failing_test"),
        "windows_draft_guard_substitution"
    );
    let window = json_field(&stdout, ".window");
    assert!(window.contains("ERROR_SHARING_VIOLATION"));
    assert!(!window.contains("test_ok_0"));
}

#[test]
fn ci_slice_archetype_3_warning_defers_to_stage1_and_warning_free_green_is_clean() {
    let warn_log = "\
\x1b[1;32m   Compiling\x1b[0m engram-lens v0.4.0 (/workspace/engram-lens)\n\
\x1b[1;33mwarning\x1b[0m: unused variable: `error_count`\n\
  --> src/read.rs:88:9\n\
   |\n\
88 |     let error_count = 0;\n\
   |         ^^^^^^^^^^^ help: if this is intentional, prefix it with an underscore: `_error_count`\n\
   |\n\
   = note: `#[warn(unused_variables)]` on by default\n\
\n\
warning: `engram-lens` (bin \"engram-lens\") generated 1 warning\n\
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.24s\n\
     Running unittests src/main.rs\n\
running 12 tests\n\
test capture::tests::prefix_ok ... ok\n\
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s\n\
     Summary [   0.250s] 80 tests run: 80 passed, 0 failed, 0 skipped\n";

    let out = run_stdin(&["ci-slice", "--format", "ir"], warn_log.as_bytes());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(json_field(&stdout, ".stage0_resolved"), "false");
    assert_eq!(json_field(&stdout, ".outcome"), "unknown");
    assert_eq!(json_field(&stdout, ".failure.error_code"), "null");
    assert_eq!(json_field(&stdout, ".failure.primary_file"), "null");
    assert_eq!(json_field(&stdout, ".failure.line_number"), "null");
    assert_eq!(json_field(&stdout, ".failure.failing_test"), "null");
    assert!(json_field(&stdout, ".window").contains("unused variable"));

    let clean_log = "\
\x1b[1;32m   Compiling\x1b[0m engram-lens v0.4.0 (/workspace/engram-lens)\n\
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.24s\n\
     Running unittests src/main.rs\n\
running 12 tests\n\
test capture::tests::prefix_ok ... ok\n\
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s\n\
     Summary [   0.250s] 80 tests run: 80 passed, 0 failed, 0 skipped\n";
    let clean_out = run_stdin(&["ci-slice", "--format", "ir"], clean_log.as_bytes());
    assert!(clean_out.status.success());
    let clean_s = String::from_utf8(clean_out.stdout).unwrap();
    assert_eq!(json_field(&clean_s, ".stage0_resolved"), "true");
    assert_eq!(json_field(&clean_s, ".outcome"), "clean");
    assert_eq!(json_field(&clean_s, ".failure.error_code"), "null");
    assert_eq!(json_field(&clean_s, ".failure.primary_file"), "null");
    assert_eq!(json_field(&clean_s, ".failure.line_number"), "null");
    assert_eq!(json_field(&clean_s, ".failure.failing_test"), "null");
}

#[test]
fn ci_slice_huge_10k_line_log_shrinks_within_cap_and_is_deterministic() {
    let mut log = String::with_capacity(700_000);
    for i in 0..9_950 {
        log.push_str(&format!(
            "   Compiling workspace-dep-{i:04} v0.1.0 (/workspace/crates/dep-{i:04})\n"
        ));
    }
    for i in 0..40 {
        log.push_str(&format!(
            "        PASS [   0.004s] core::unit_tests case_{i:03}\n"
        ));
    }
    log.push_str(
        "        FAIL [   0.019s] core::ledger verify_budget_packing\n\
         thread 'ledger::tests::verify_budget_packing' panicked at src/core/ledger.rs:219:5:\n\
         assertion `left == right` failed\n\
           left: 1024\n\
          right: 512\n\
         Summary [   4.112s] 41 tests run: 40 passed, 1 failed, 0 skipped\n",
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("huge.log");
    fs::write(&path, &log).unwrap();

    let from_file = engram_lens()
        .args(["ci-slice", "--format", "ir"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        from_file.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&from_file.stderr)
    );
    let from_stdin = run_stdin(&["ci-slice", "--format", "ir", "-"], log.as_bytes());
    assert!(from_stdin.status.success());
    assert_eq!(
        from_file.stdout, from_stdin.stdout,
        "file and stdin runs must be byte-for-byte identical"
    );

    let stdout = String::from_utf8(from_file.stdout).unwrap();
    let kept_lines: usize = json_field(&stdout, ".stats.kept_lines").parse().unwrap();
    let input_lines: usize = json_field(&stdout, ".stats.input_lines").parse().unwrap();
    let raw_tok: usize = json_field(&stdout, ".stats.approx_raw_tokens")
        .parse()
        .unwrap();
    let emit_tok: usize = json_field(&stdout, ".stats.approx_emitted_tokens")
        .parse()
        .unwrap();
    assert!(input_lines >= 9_990);
    assert!(kept_lines <= 250, "kept_lines={kept_lines} exceeded 250");
    assert!(
        emit_tok * 100 <= raw_tok * 15,
        "expected >=85% token reduction: raw={raw_tok}, emitted={emit_tok}"
    );
    assert_eq!(
        json_field(&stdout, ".failure.primary_file"),
        "src/core/ledger.rs"
    );
    assert_eq!(json_field(&stdout, ".failure.line_number"), "219");
    assert_eq!(
        json_field(&stdout, ".failure.failing_test"),
        "verify_budget_packing"
    );
    let sha = json_field(&stdout, ".stats.input_sha256");
    assert_eq!(sha.len(), 64);
}

#[test]
fn ci_slice_handles_empty_input_and_text_format_and_utf8_boundaries() {
    let empty = run_stdin(&["ci-slice", "--format", "ir"], b"");
    assert!(empty.status.success());
    let empty_out = String::from_utf8(empty.stdout).unwrap();
    assert_eq!(json_field(&empty_out, ".stage0_resolved"), "true");
    assert_eq!(json_field(&empty_out, ".outcome"), "empty");
    assert_eq!(json_field(&empty_out, ".failure.error_code"), "null");

    let utf8_log = "error: café 🚀 日本語 — failure in src/lib.rs:10:1 with lots of trailing 🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀\n";
    let capped = run_stdin(
        &["--max-bytes", "35", "ci-slice", "--format", "text"],
        utf8_log.as_bytes(),
    );
    assert!(
        capped.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&capped.stderr)
    );
    let text = String::from_utf8(capped.stdout).expect("output must be valid UTF-8");
    assert!(text.len() <= 35, "text format must obey --max-bytes");
}

#[test]
fn ci_slice_extracts_ts_python_and_gha_anchors() {
    let ts_log = "\
bun install v1.2.0\n\
Saved lockfile\n\
src/routes/auth.ts(77,12): error TS2322: Type 'number' is not assignable to type 'string'.\n\
Found 1 error in src/routes/auth.ts:77\n";
    let ts = run_stdin(&["ci-slice", "--format", "ir"], ts_log.as_bytes());
    assert!(ts.status.success());
    let ts_out = String::from_utf8(ts.stdout).unwrap();
    assert_eq!(json_field(&ts_out, ".outcome"), "failure");
    assert_eq!(json_field(&ts_out, ".failure.error_code"), "TS2322");
    assert_eq!(
        json_field(&ts_out, ".failure.primary_file"),
        "src/routes/auth.ts"
    );
    assert_eq!(json_field(&ts_out, ".failure.line_number"), "77");

    let py_log = "\
tests/test_ok.py::test_one PASSED [ 50%]\n\
tests/test_auth.py::test_token_expiry FAILED [100%]\n\
=== FAILURES ===\n\
Traceback (most recent call last):\n\
  File \"app/auth.py\", line 93, in verify_token\n\
    assert exp > now\n\
AssertionError: token expired\n\
=== 1 failed, 1 passed in 0.12s ===\n";
    let py = run_stdin(&["ci-slice", "--format", "ir"], py_log.as_bytes());
    assert!(py.status.success());
    let py_out = String::from_utf8(py.stdout).unwrap();
    assert_eq!(json_field(&py_out, ".outcome"), "failure");
    assert_eq!(json_field(&py_out, ".failure.error_code"), "AssertionError");
    assert_eq!(json_field(&py_out, ".failure.primary_file"), "app/auth.py");
    assert_eq!(json_field(&py_out, ".failure.line_number"), "93");
    assert_eq!(
        json_field(&py_out, ".failure.failing_test"),
        "test_token_expiry"
    );

    let gha_log = "\
2026-12-06T18:00:01.0000000Z ##[group]Run checks\n\
2026-12-06T18:00:02.0000000Z ##[endgroup]\n\
2026-12-06T18:00:03.0000000Z ::error file=src/cli.rs,line=54::unexpected exit code\n\
2026-12-06T18:00:04.0000000Z ##[error]Process completed with exit code 1.\n";
    let gha = run_stdin(&["ci-slice", "--format", "ir"], gha_log.as_bytes());
    assert!(gha.status.success());
    let gha_out = String::from_utf8(gha.stdout).unwrap();
    assert_eq!(json_field(&gha_out, ".outcome"), "failure");
    assert_eq!(json_field(&gha_out, ".failure.primary_file"), "src/cli.rs");
    assert_eq!(json_field(&gha_out, ".failure.line_number"), "54");
}

#[test]
fn ci_slice_caps_max_lines_at_250_and_rejects_missing_or_directory_paths() {
    let mut big_errors = String::new();
    for i in 1..=600 {
        big_errors.push_str(&format!("error[E0001]: synthetic failure line {i}\n"));
    }
    let out = run_stdin(
        &["ci-slice", "--max-lines", "500", "--format", "ir"],
        big_errors.as_bytes(),
    );
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let kept: usize = json_field(&stdout, ".stats.kept_lines").parse().unwrap();
    assert!(kept <= 250, "kept_lines={kept} must be hard-capped at 250");
    assert_eq!(json_field(&stdout, ".stats.truncated"), "true");

    let dir = tempfile::tempdir().unwrap();
    let missing = engram_lens()
        .args(["ci-slice"])
        .arg(dir.path().join("nope.log"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let is_dir = engram_lens()
        .args(["ci-slice"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(is_dir.status.code(), Some(2));
}

#[test]
fn ci_slice_fail_closed_warnings_partial_green_and_libtest_name() {
    for sample in [
        "warning: harmless\nSIGSEGV\n",
        "Finished `dev` profile in 0.2s\nDiff in src/lib.rs:\n",
        "test result: ok. 5 passed; 0 failed\nexit status: 1\n",
        "Finished `dev` profile in 0.2s\ncompletely custom unrecognized failure line\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            json_field(&s, ".stage0_resolved"),
            "false",
            "sample={sample:?}"
        );
        assert_ne!(json_field(&s, ".outcome"), "clean", "sample={sample:?}");
    }

    let libtest = "---- core::tests::check_lease stdout ----\nthread 'main' panicked at src/core.rs:11:1:\nassertion failed\n";
    let out = run_stdin(&["ci-slice", "--format", "ir"], libtest.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(json_field(&s, ".failure.failing_test"), "check_lease");
}

#[test]
fn ci_slice_full_envelope_max_bytes_and_anchor_first_window() {
    let big_msg = "x".repeat(10_000);
    let payload = format!("error[E0308]: {big_msg}\n  --> src/lib.rs:5:1\n");
    let out_512 = run_stdin(
        &["--max-bytes", "512", "ci-slice", "--format", "ir"],
        payload.as_bytes(),
    );
    assert!(out_512.status.success());
    assert!(
        out_512.stdout.len() <= 512,
        "envelope exceeded --max-bytes 512: {} bytes",
        out_512.stdout.len()
    );
    let s512 = String::from_utf8(out_512.stdout).unwrap();
    assert_eq!(json_field(&s512, ".stats.truncated"), "true");
    let emitted_tok: usize = json_field(&s512, ".stats.approx_emitted_tokens")
        .parse()
        .unwrap();
    assert_eq!(emitted_tok, s512.len().div_ceil(4));

    // Tiny --max-bytes 10 hits minimum valid JSON floor (never 10KB, always valid JSON).
    let out_10 = run_stdin(
        &["--max-bytes", "10", "ci-slice", "--format", "ir"],
        payload.as_bytes(),
    );
    assert!(out_10.status.success());
    let s10 = String::from_utf8(out_10.stdout).unwrap();
    assert!(
        s10.len() < 520,
        "tiny cap emitted bloated JSON: {} bytes",
        s10.len()
    );
    assert_eq!(json_field(&s10, ".stats.truncated"), "true");

    // Wide 256B error_code + 256B primary_file under `--max-bytes 500` stays strictly <= 500B.
    let big_code = "E".repeat(256);
    let big_file = format!("src/{}.rs", "f".repeat(248));
    let wide_err = format!("error[{big_code}]: boom\n  --> {big_file}:1:1\n");
    let out500 = run_stdin(
        &["--max-bytes", "500", "ci-slice", "--format", "ir"],
        wide_err.as_bytes(),
    );
    assert!(out500.status.success());
    assert!(
        out500.stdout.len() <= 500,
        "envelope exceeded --max-bytes 500: {} bytes",
        out500.stdout.len()
    );
    let s500 = String::from_utf8(out500.stdout).unwrap();
    assert!(json_field(&s500, ".stats.truncation_reasons | join(\",\")").contains("envelope"));

    // 80-byte context line followed by `error: bad` under `--max-bytes 20 --format text`
    // must keep `error: bad` instead of 20 bytes of preceding context.
    let ctx_plus_err = format!("{}\nerror: bad\n", "c".repeat(80));
    let out_txt = run_stdin(
        &["--max-bytes", "20", "ci-slice", "--format", "text"],
        ctx_plus_err.as_bytes(),
    );
    assert!(out_txt.status.success());
    let txt = String::from_utf8(out_txt.stdout).unwrap();
    assert!(txt.len() <= 20);
    assert!(txt.contains("error: bad"), "anchor was lost: {txt:?}");
}

#[test]
fn ci_slice_oversized_line_caps_safely_and_preserves_anchor_priority_and_cr() {
    // Contradictory test summary, suspicious progress suffix, post-Finished work.
    for sample in [
        "test result: ok. 1 passed; 1 failed\n",
        "Finished `dev` profile in 0.1s\nCompiling database migration failed\n",
        "Finished `dev` profile in 0.1s\nCompiling another_crate v0.1.0 (/w/a)\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            json_field(&s, ".stage0_resolved"),
            "false",
            "sample={sample:?}"
        );
        assert_ne!(json_field(&s, ".outcome"), "clean", "sample={sample:?}");
    }

    // Oversized >16 KiB line sets `line` truncation reason and NEVER resolves clean.
    let mut long_line = String::from("Finished `dev` profile in 0.1s\n");
    long_line.push_str(&"x".repeat(20_000));
    long_line.push_str(" tail\n");
    let out = run_stdin(&["ci-slice", "--format", "ir"], long_line.as_bytes());
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(json_field(&s, ".stage0_resolved"), "false");
    assert_ne!(json_field(&s, ".outcome"), "clean");
    assert_eq!(json_field(&s, ".stats.truncated"), "true");
    assert!(json_field(&s, ".stats.truncation_reasons | join(\",\")").contains("line"));

    // `--max-lines 1` keeps anchor in BOTH ir and text; oversized anchor beats short context.
    let ctx_err = b"context 1\ncontext 2\nerror: bad\n";
    let ir1 = run_stdin(&["--max-lines", "1", "ci-slice", "--format", "ir"], ctx_err);
    assert_eq!(
        json_field(&String::from_utf8(ir1.stdout).unwrap(), ".window"),
        "error: bad"
    );
    let txt1 = run_stdin(
        &["--max-lines", "1", "ci-slice", "--format", "text"],
        ctx_err,
    );
    assert_eq!(String::from_utf8(txt1.stdout).unwrap().trim(), "error: bad");

    let big_err_short_ctx = format!("error: {}\nshort context\n", "z".repeat(60));
    let txt20 = run_stdin(
        &["--max-bytes", "20", "ci-slice", "--format", "text"],
        big_err_short_ctx.as_bytes(),
    );
    let t20 = String::from_utf8(txt20.stdout).unwrap();
    assert!(t20.len() <= 20);
    assert!(
        t20.starts_with("error: "),
        "oversized anchor dropped for context: {t20:?}"
    );

    // `thread 'background_worker'` must yield failing_test: null.
    let worker_panic = b"thread 'background_worker' panicked at src/w.rs:7:1:\nboom\n";
    let wp = run_stdin(&["ci-slice", "--format", "ir"], worker_panic);
    assert_eq!(
        json_field(
            &String::from_utf8(wp.stdout).unwrap(),
            ".failure.failing_test"
        ),
        "null"
    );

    // Multiple anchor-bearing CR segments retain ALL anchors.
    let multi_cr = b"error: first\rerror: second\n";
    let mcr = run_stdin(&["ci-slice", "--format", "ir"], multi_cr);
    let smcr = String::from_utf8(mcr.stdout).unwrap();
    let mwin = json_field(&smcr, ".window");
    assert!(
        mwin.contains("error: first") && mwin.contains("error: second"),
        "win={mwin:?}"
    );
}

#[cfg(unix)]
#[test]
fn ci_slice_blocked_stdout_pipe_exits_124_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let mut big = String::with_capacity(260_000);
    for i in 0..240 {
        big.push_str(&format!("error[E0001]: {} line {i}\n", "a".repeat(950)));
    }
    let path = dir.path().join("big_err.log");
    fs::write(&path, &big).unwrap();

    let started = std::time::Instant::now();
    let mut child = engram_lens()
        .args([
            "--timeout-ms",
            "80",
            "--max-bytes",
            "260000",
            "ci-slice",
            "--format",
            "text",
        ])
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _keep_stdout_unread = child.stdout.take().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(124));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "blocked stdout stalled past deadline: {:?}",
        started.elapsed()
    );
}

#[test]
fn ci_slice_strict_green_noise_and_tight_budget_regressions() {
    let long_suffix = format!(
        "Compiling foo v1.0.0 ({}) disk crashed\nFinished `dev` profile in 1s\n",
        "a".repeat(1200)
    );
    for sample in [
        "test result: ok. 1 passed; 1 FAILED\n",
        "test result: ok. 1 passed;\n",
        "test result: ok. 1 passed; 999999999999999999999999999 failed\n",
        "Compiling foo v1 disk crashed\nFinished `dev` profile in 1s\n",
        long_suffix.as_str(),
        "test result: ok. 1 passed; 0 failed; disk crashed\n",
        "Summary [1s] 1 tests run: 1 passed; disk crashed\n",
        "=== 1 passed, disk crashed in 0.2s ===\n",
        "test result: ok. 1 passed; 0 failed; finished in 1..2s\n",
        "test result: ok. 1 passed; 2 passed; 0 failed\n",
        "Summary [1s] 999 tests run: 1 passed\n",
        "=== 1 passed, 999 passed in 1s ===\n",
        "Finished dev profile [unoptimized] target(s) in 1s disk crashed 2s\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], sample.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            json_field(&s, ".stage0_resolved"),
            "false",
            "sample must not resolve clean: {sample:?}"
        );
        assert_ne!(
            json_field(&s, ".outcome"),
            "clean",
            "sample must not be clean: {sample:?}"
        );
    }

    // `context before\nerror: bad\n` preserves anchor under tight text & JSON budgets.
    let ctx_before = b"context before\nerror: bad\n";
    let txt_out = run_stdin(
        &[
            "--max-lines",
            "2",
            "--max-bytes",
            "130",
            "ci-slice",
            "--format",
            "text",
        ],
        ctx_before,
    );
    let txt = String::from_utf8(txt_out.stdout).unwrap();
    assert!(txt.len() <= 130);
    assert!(txt.lines().count() <= 2);
    assert!(
        txt.contains("error: bad"),
        "text output dropped anchor for context: {txt:?}"
    );

    let json_540 = run_stdin(
        &["--max-bytes", "540", "ci-slice", "--format", "ir"],
        ctx_before,
    );
    let s540 = String::from_utf8(json_540.stdout).unwrap();
    assert!(s540.len() <= 540, "len={}", s540.len());
    assert!(
        json_field(&s540, ".window").contains("error: bad"),
        "JSON window dropped anchor for context: {s540}"
    );

    // Text mode omits header when including it would clip the primary anchor.
    let long_err = format!("error: {} END\n", "x".repeat(70));
    let out_txt = run_stdin(
        &[
            "--max-lines",
            "2",
            "--max-bytes",
            "130",
            "ci-slice",
            "--format",
            "text",
        ],
        long_err.as_bytes(),
    );
    let stxt = String::from_utf8(out_txt.stdout).unwrap();
    assert!(stxt.len() <= 130);
    assert!(
        stxt.contains("END"),
        "header clipped anchor that fit without header: {stxt:?}"
    );

    // 2 KiB retained line clipping (below 16 KiB raw cap) sets truncated: true ("window").
    let mut clipped = b"error: ".to_vec();
    clipped.extend_from_slice(&vec![b'x'; 2000]);
    clipped.extend_from_slice(b" UNIQUE_SUFFIX\n");
    let out = run_stdin(&["ci-slice", "--format", "ir"], &clipped);
    let s = String::from_utf8(out.stdout).unwrap();
    assert_eq!(json_field(&s, ".stats.truncated"), "true");
    assert!(json_field(&s, ".stats.truncation_reasons | join(\",\")").contains("window"));

    // GHA `line=0` and `--> src/lib.rs:0:7` normalize line_number to null.
    let gha_zero = b"::error file=src/cli.rs,line=0::zero line annotation\n";
    let out_gz = run_stdin(&["ci-slice", "--format", "ir"], gha_zero);
    let sgz = String::from_utf8(out_gz.stdout).unwrap();
    assert_eq!(json_field(&sgz, ".failure.primary_file"), "src/cli.rs");
    assert_eq!(json_field(&sgz, ".failure.line_number"), "null");

    let zero_col = b"error[E0308]: bad\n  --> src/lib.rs:0:7\n";
    let out_zc = run_stdin(&["ci-slice", "--format", "ir"], zero_col);
    let szc = String::from_utf8(out_zc.stdout).unwrap();
    assert_eq!(json_field(&szc, ".failure.primary_file"), "src/lib.rs");
    assert_eq!(json_field(&szc, ".failure.line_number"), "null");
}

#[test]
fn ci_slice_streaming_timeout_newlines_and_escapes() {
    // >16 MiB log with failure at the very end must NOT be hidden as clean.
    let mut big = Vec::with_capacity(17 * 1024 * 1024 + 256);
    big.extend_from_slice(b"Finished `dev` profile in 0.1s\n");
    let pad_line = b"   Compiling filler_crate v0.1.0 (/workspace/filler)\n";
    while big.len() < 16 * 1024 * 1024 + 128 * 1024 {
        big.extend_from_slice(pad_line);
    }
    big.extend_from_slice(b"error: failure at end\n");
    let dir = tempfile::tempdir().unwrap();
    let big_path = dir.path().join("over16m.log");
    fs::write(&big_path, &big).unwrap();
    let out_big = engram_lens()
        .args(["ci-slice", "--format", "ir"])
        .arg(&big_path)
        .output()
        .unwrap();
    assert!(out_big.status.success());
    let sbig = String::from_utf8(out_big.stdout).unwrap();
    assert_eq!(json_field(&sbig, ".outcome"), "failure");
    assert_eq!(json_field(&sbig, ".stage0_resolved"), "false");
    assert!(json_field(&sbig, ".window").contains("failure at end"));
    let seen_bytes: usize = json_field(&sbig, ".stats.input_bytes").parse().unwrap();
    assert_eq!(seen_bytes, big.len());

    // Idle open stdin pipe with `--timeout-ms 50` must exit 124 promptly.
    let started = std::time::Instant::now();
    let mut child = engram_lens()
        .args(["--timeout-ms", "50", "ci-slice", "--format", "ir"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _keep_stdin_open = child.stdin.take().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(124));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "blocked stdin took too long: {:?}",
        started.elapsed()
    );

    // 2 MiB of newline bytes streams in bounded memory without amplification.
    let newlines = vec![b'\n'; 2 * 1024 * 1024];
    let nl_path = dir.path().join("newlines.log");
    fs::write(&nl_path, &newlines).unwrap();
    let out_nl = engram_lens()
        .args(["ci-slice", "--format", "ir"])
        .arg(&nl_path)
        .output()
        .unwrap();
    assert!(out_nl.status.success());
    let snl = String::from_utf8(out_nl.stdout).unwrap();
    assert_eq!(json_field(&snl, ".outcome"), "empty");
    assert_eq!(json_field(&snl, ".stats.input_lines"), "2097152");

    // CR overwrite preserves failure diagnostics.
    let cr_log = b"error: boom\r   Compiling ok v0.1.0\n";
    let out_cr = run_stdin(&["ci-slice", "--format", "ir"], cr_log);
    let scr = String::from_utf8(out_cr.stdout).unwrap();
    assert_eq!(json_field(&scr, ".outcome"), "failure");
    assert!(json_field(&scr, ".window").contains("error: boom"));
}

#[test]
fn ci_slice_grammar_cr_controls_and_timestamps() {
    // Cargo bracketed options validation.
    for bad_opts in [
        "Finished dev profile [unoptimized disk crashed] target(s) in 1s\n",
        "Finished dev profile [unoptimized + optimized] target(s) in 1s\n",
        "Finished dev profile [] target(s) in 1s\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_opts.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".stage0_resolved"), "false", "{bad_opts:?}");
        assert_ne!(json_field(&s, ".outcome"), "clean", "{bad_opts:?}");
    }
    for ok_opts in [
        "Finished dev profile [unoptimized] target(s) in 1s\n",
        "Finished dev profile [unoptimized + debuginfo] target(s) in 1s\n",
        "Finished release profile [optimized] target(s) in 1s\n",
        "Finished release profile [optimized + debuginfo] target(s) in 1s\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], ok_opts.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".stage0_resolved"), "true", "{ok_opts:?}");
        assert_eq!(json_field(&s, ".outcome"), "clean", "{ok_opts:?}");
    }

    // Nextest counts and singular/plural noun validation.
    for bad_nx in [
        "Summary [1s] 2 tests run: 1 passed, 1 skipped\n",
        "Summary [1s] 2 test run: 2 passed\n",
        "Summary [1s] 1 tests run: 1 passed\n",
        "Summary [1s] 0 test run: 0 passed\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_nx.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".stage0_resolved"), "false", "{bad_nx:?}");
        assert_ne!(json_field(&s, ".outcome"), "clean", "{bad_nx:?}");
    }
    for ok_nx in [
        "Summary [1s] 0 tests run: 0 passed\n",
        "Summary [1s] 1 test run: 1 passed\n",
        "Summary [1s] 1 test run: 1 passed, 1 skipped\n",
        "Summary [1s] 2 tests run: 2 passed\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], ok_nx.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".stage0_resolved"), "true", "{ok_nx:?}");
        assert_eq!(json_field(&s, ".outcome"), "clean", "{ok_nx:?}");
    }

    // Strict progress-line grammar and parenthesized path validation.
    for bad_progress in [
        "Starting disk crashed\nEXIT_CODE=0\n",
        "PASS [1s] disk crashed\nEXIT_CODE=0\n",
        "Running unittests disk crashed\nEXIT_CODE=0\n",
        "Doc-tests foo disk crashed\nEXIT_CODE=0\n",
        "test disk crashed ... ok\nEXIT_CODE=0\n",
        "running disk crashed tests\nEXIT_CODE=0\n",
        "disk crashed PASSED\nEXIT_CODE=0\n",
        "Compiling foo v1.0.0 (disk crashed)\nEXIT_CODE=0\n",
        "##[group]disk crashed\nEXIT_CODE=0\n",
        "✓ disk crashed\nEXIT_CODE=0\n",
        "Compiling foo v1.2.3 (/tmp disk crashed)\nEXIT_CODE=0\n",
        "Compiling foo v1.2.3 (https://example.com/repo disk crashed)\nEXIT_CODE=0\n",
        "Compiling foo v1.2.3 (C:\\work\\repo disk crashed)\nEXIT_CODE=0\n",
        "Compiling foo v1.2.3 (./rel disk crashed)\nEXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], bad_progress.as_bytes());
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            json_field(&s, ".stage0_resolved"),
            "false",
            "bad progress resolved clean: {bad_progress:?}"
        );
        assert_ne!(
            json_field(&s, ".outcome"),
            "clean",
            "bad progress marked clean: {bad_progress:?}"
        );
    }

    let valid_progress = concat!(
        "Starting 1 test across 1 binary (1 skipped)\n",
        "Compiling a v1.2.3 (/tmp/repo)\n",
        "Compiling b v1.2.3 (https://github.com/org/repo#abc123)\n",
        "Compiling c v1.2.3 (C:\\work\\repo)\n",
        "PASS [   0.010s] my_crate::unit test_ok\n",
        "Summary [   0.015s] 1 test run: 1 passed, 1 skipped\n"
    );
    let out_vp = run_stdin(&["ci-slice", "--format", "ir"], valid_progress.as_bytes());
    let svp = String::from_utf8(out_vp.stdout).unwrap();
    assert_eq!(json_field(&svp, ".stage0_resolved"), "true");
    assert_eq!(json_field(&svp, ".outcome"), "clean");

    // CR normalization preserves unexplained & duplicate segments; benign progress stays clean.
    let cr_hidden = b"disk crashed\rEXIT_CODE=0\n";
    let out_cr = run_stdin(&["ci-slice", "--format", "ir"], cr_hidden);
    let scr = String::from_utf8(out_cr.stdout).unwrap();
    assert_eq!(json_field(&scr, ".stage0_resolved"), "false");
    assert_ne!(json_field(&scr, ".outcome"), "clean");
    assert!(json_field(&scr, ".window").contains("disk crashed"));

    let cr_progress =
        b"Building [==>  ] 1/5\rBuilding [====>] 5/5\rFinished dev profile [unoptimized] target(s) in 1s\n";
    let out_cp = run_stdin(&["ci-slice", "--format", "ir"], cr_progress);
    let scp = String::from_utf8(out_cp.stdout).unwrap();
    assert_eq!(json_field(&scp, ".stage0_resolved"), "true");
    assert_eq!(json_field(&scp, ".outcome"), "clean");

    let nine_cr = (1..=9)
        .map(|i| format!("error: diagnostic-{i}"))
        .collect::<Vec<_>>()
        .join("\r")
        + "\n";
    let out_9 = run_stdin(&["ci-slice", "--format", "ir"], nine_cr.as_bytes());
    let s9 = String::from_utf8(out_9.stdout).unwrap();
    assert_eq!(json_field(&s9, ".outcome"), "failure");
    assert_eq!(json_field(&s9, ".stats.truncated"), "true");
    assert!(json_field(&s9, ".stats.truncation_reasons | join(\",\")").contains("window"));

    let dup_unexp = b"first unexpected\rfirst unexpected\rerror: final\n";
    let out_du = run_stdin(&["ci-slice", "--format", "ir"], dup_unexp);
    let sdu = String::from_utf8(out_du.stdout).unwrap();
    assert_eq!(
        json_field(&sdu, ".window"),
        "first unexpected\nfirst unexpected\nerror: final"
    );
    assert_eq!(json_field(&sdu, ".stats.truncated"), "false");

    let dup_err = b"error: same\rerror: same\n";
    let out_de = run_stdin(&["ci-slice", "--format", "ir"], dup_err);
    let sde = String::from_utf8(out_de.stdout).unwrap();
    assert_eq!(json_field(&sde, ".anchors | length"), "2");
    assert_eq!(json_field(&sde, ".window"), "error: same\nerror: same");

    let five_unexp = b"u1\ru2\ru3\ru4\ru5\rerror: final\n";
    let out_5u = run_stdin(&["ci-slice", "--format", "ir"], five_unexp);
    let s5u = String::from_utf8(out_5u.stdout).unwrap();
    assert_eq!(json_field(&s5u, ".stats.truncated"), "true");
    assert!(json_field(&s5u, ".stats.truncation_reasons | join(\",\")").contains("window"));

    // Warning gutters and control bytes block clean/empty resolution.
    for warn_sample in [
        "warning: benign\n  --> src/lib.rs:1:1\n1 | disk crashed\nEXIT_CODE=0\n",
        "warning: benign\n  --> src/lib.rs:1:1\n  | ^ disk crashed\nEXIT_CODE=0\n",
        "warning: disk crashed\nEXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], warn_sample.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".stage0_resolved"), "false");
        assert_ne!(json_field(&s, ".outcome"), "clean");
        assert!(json_field(&s, ".window").contains("disk crashed"));
    }
    for ctrl_sample in [
        b"Compiling foo v1.2.3 (/tmp\x00disk)\nEXIT_CODE=0\n".as_slice(),
        b"Compiling foo v1.2.3 (/tmp\x00disk)\rEXIT_CODE=0\n".as_slice(),
        b"Compiling foo v1.2.3 (/tmp\x7fdisk)\nEXIT_CODE=0\n".as_slice(),
        b"Compiling foo v1.2.3 (/tmp\x07disk)\nEXIT_CODE=0\n".as_slice(),
        "\u{0085}EXIT_CODE=0\n".as_bytes(),
        "\u{009b}EXIT_CODE=0\n".as_bytes(),
        "\x1b]0;title\u{0085}\x07EXIT_CODE=0\n".as_bytes(),
        "\u{0085}\n".as_bytes(),
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], ctrl_sample);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".stage0_resolved"), "false");
        assert_ne!(json_field(&s, ".outcome"), "clean");
        assert_ne!(json_field(&s, ".outcome"), "empty");
    }

    // Strict RFC 3339 timestamp validation (including leap-year & 00..=59 seconds).
    for valid_ts in [
        "2026-12-06T12:34:56Z EXIT_CODE=0\n",
        "2026-12-06T12:34:56.1234567Z EXIT_CODE=0\n",
        "2024-02-29T12:34:56Z EXIT_CODE=0\n",
        "2000-02-29T12:34:56Z EXIT_CODE=0\n",
        "2024-02-29T23:59:59.123456789Z EXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], valid_ts.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".outcome"), "clean", "{valid_ts} -> {s}");
        assert_eq!(json_field(&s, ".stage0_resolved"), "true");
    }
    for invalid_ts in [
        "disk-cr-asThh:mm:ssZ EXIT_CODE=0\n",
        "2026-13-01T00:00:00Z EXIT_CODE=0\n",
        "2026-02-30T00:00:00Z EXIT_CODE=0\n",
        "2026-12-06T24:00:00Z EXIT_CODE=0\n",
        "2026-12-06T12:34:56.badZ EXIT_CODE=0\n",
        "2023-02-29T12:34:56Z EXIT_CODE=0\n",
        "1900-02-29T12:34:56Z EXIT_CODE=0\n",
        "2024-01-01T12:34:60Z EXIT_CODE=0\n",
        "2024-04-31T12:34:56Z EXIT_CODE=0\n",
        "2024-02-29T12:34:56+00:00 EXIT_CODE=0\n",
        "2024-02-29T12:34:56.1234567890Z EXIT_CODE=0\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], invalid_ts.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".outcome"), "unknown", "{invalid_ts} -> {s}");
        assert_eq!(json_field(&s, ".stage0_resolved"), "false");
    }

    // Plain-text exit-code validation and anchor text 200-byte truncation marker.
    for bad_code in ["-0.", "0.", "+0.", "-000", "1BAD", "1foo", "1.BAD", "1.2"] {
        let plain = format!("Process completed with exit code {bad_code}\n");
        let out = run_stdin(&["ci-slice", "--format", "ir"], plain.as_bytes());
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".anchors | length"), "0", "{bad_code}: {s}");
        assert_ne!(json_field(&s, ".outcome"), "failure", "{bad_code}: {s}");
    }
    let plain_lz = "Process completed with exit code 0000000000000000000000001.\n";
    let out_plz = run_stdin(&["ci-slice", "--format", "ir"], plain_lz.as_bytes());
    let splz = String::from_utf8(out_plz.stdout).unwrap();
    assert_eq!(json_field(&splz, ".outcome"), "failure");
    assert_eq!(json_field(&splz, ".anchors[0].kind"), "gha_error");

    for plain in [
        b" FAILED [100%] tests/a.py::case\n".as_slice(),
        b"xxxx FAILED [100%] tests/a.py::case\n",
        b"test ... FAILED\n",
        b"Summary [0 failed\n",
        b"Summary [   failed\n",
    ] {
        let out = run_stdin(&["ci-slice", "--format", "ir"], plain);
        let s = String::from_utf8(out.stdout).unwrap();
        assert_eq!(json_field(&s, ".outcome"), "unknown", "{plain:?}: {s}");
        assert_eq!(json_field(&s, ".anchors | length"), "0");
    }

    let mut short_300 = b"Summary [".to_vec();
    short_300.extend_from_slice(&vec![b'1'; 300]);
    short_300.extend_from_slice(b" failed\n");
    let out_300 = run_stdin(&["ci-slice", "--format", "ir"], &short_300);
    let s300 = String::from_utf8(out_300.stdout).unwrap();
    let text300 = json_field(&s300, ".anchors[0].text");
    assert!(
        text300.len() <= 200 && text300.ends_with(" ... (truncated)"),
        "text={text300:?}"
    );
    let out_short = run_stdin(&["ci-slice", "--format", "ir"], b"Summary [12345 failed\n");
    let ss = String::from_utf8(out_short.stdout).unwrap();
    assert_eq!(json_field(&ss, ".anchors[0].text"), "Summary [12345 failed");
}
