//! Conformance tests for AW2b: hidden admin operator CLI, the `admin` prefix gate,
//! and non-TTY refusal of confirmed operator commands (D4). The TTY path stays UNTESTED.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use engram::contract::ErrorCode;
use serde_json::Value;
use tempfile::TempDir;

fn engram_bin() -> &'static str {
    env!("CARGO_BIN_EXE_engram")
}

/// Runs the CLI with piped (non-TTY) stdin/stderr and parses the JSON envelope on stdout.
fn run_cli(root: &Path, data: &Path, args: &[&str]) -> (Value, i32) {
    let out = Command::new(engram_bin())
        .env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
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

fn setup() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (init, code) = run_cli(&root, &data, &["init"]);
    assert_eq!(code, 0, "init failed: {init}");
    (tmp, root, data)
}

#[test]
fn v16_admin_confirmed_ops_refuse_non_tty_and_read_only() {
    let (_tmp, root, data) = setup();
    let denied = ErrorCode::PermissionDenied.exit_code() as i32;

    // Confirmed operator commands refuse non-TTY stdin/stderr.
    for args in [
        vec!["admin", "pin", "F1"],
        vec!["admin", "pin", "F1", "--off"],
        vec!["admin", "promote", "F1"],
        vec!["admin", "reject", "F1"],
    ] {
        let (resp, code) = run_cli(&root, &data, &args);
        assert_eq!(code, denied, "{args:?}: {resp}");
        assert_eq!(resp["ok"], false, "{args:?}: {resp}");
        assert_eq!(
            resp["error"]["code"], "permission_denied",
            "{args:?}: {resp}"
        );
    }

    // --read-only refuses confirmed writes before any confirmation prompt.
    let (resp, code) = run_cli(&root, &data, &["--read-only", "admin", "pin", "F1"]);
    assert_eq!(code, denied, "{resp}");
    assert_eq!(
        resp["error"]["message"], "mutating operator command is disabled under --read-only",
        "{resp}"
    );
}

#[test]
fn v16_operator_cmds_need_admin_prefix() {
    let (_tmp, root, data) = setup();
    for args in [
        vec!["pin", "F1"],
        vec!["promote", "F1"],
        vec!["reject", "F1"],
    ] {
        let (resp, code) = run_cli(&root, &data, &args);
        assert_eq!(
            code,
            ErrorCode::InvalidInput.exit_code() as i32,
            "{args:?}: {resp}"
        );
        assert_eq!(resp["error"]["code"], "invalid_input", "{args:?}: {resp}");
        assert_eq!(
            resp["error"]["message"], "use engram admin <cmd>",
            "{args:?}: {resp}"
        );
    }

    // Hidden operator verbs stay absent from top-level help and admin listing.
    for args in [vec!["--help"], vec!["admin"]] {
        let out = Command::new(engram_bin())
            .env("ENGRAM_DATA_DIR", &data)
            .args(["--root", root.to_str().unwrap()])
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        for verb in ["pin", "promote", "reject"] {
            assert!(
                !text
                    .lines()
                    .any(|l| l.split_whitespace().next() == Some(verb)),
                "{args:?} must not list hidden verb {verb}: {text}"
            );
        }
    }
}
