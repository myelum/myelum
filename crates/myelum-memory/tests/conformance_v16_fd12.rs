//! Conformance tests for FD12: v1.6 operation wire decoding and validation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

fn run_cli(root: &Path, data: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> (Value, i32) {
    let mut cmd = Command::new(engram_bin());
    cmd.env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin_bytes {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "CLI did not emit valid JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, code)
}

#[test]
fn v16_review_limit_is_validated_before_dispatch() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();

    let (init_val, init_code) = run_cli(&root, &data, &["init"], None);
    assert_eq!(init_code, 0, "init failed: {init_val}");

    // Invalid review input is rejected at the wire boundary before dispatch (AW7 implemented it).
    let bad_review = json!({ "v": 1, "op": "review", "args": { "limit": 201 } }).to_string();
    let (bad_resp, bad_code) = run_cli(&root, &data, &["request"], Some(bad_review.as_bytes()));
    assert_eq!(bad_code, 2);
    assert_eq!(bad_resp["error"]["code"], "invalid_input");
    assert_eq!(bad_resp["error"]["message"], "limit must be in 1..=200");
}
