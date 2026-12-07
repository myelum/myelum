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
fn v16_admin_policy_set_refuses_non_tty() {
    let (_tmp, root, data) = setup();
    let denied = ErrorCode::PermissionDenied.exit_code() as i32;

    // Non-TTY stdin/stderr: the confirmation cannot run, so the write is denied.
    let (resp, code) = run_cli(
        &root,
        &data,
        &["admin", "policy", "set", "pinPolicy", "owner"],
    );
    assert_eq!(code, denied, "{resp}");
    assert_eq!(resp["ok"], false, "{resp}");
    assert_eq!(resp["error"]["code"], "permission_denied", "{resp}");

    // The denied set must not change the effective policy.
    let (settings, code) = run_cli(&root, &data, &["admin", "policy", "show"]);
    assert_eq!(code, 0, "{settings}");
    assert_eq!(
        settings["data"]["settings"]["pinPolicy"], "open",
        "{settings}"
    );

    // Every other confirmed operator command refuses non-TTY the same way.
    for args in [
        vec!["admin", "pin", "F1"],
        vec!["admin", "pin", "F1", "--off"],
        vec!["admin", "promote", "F1"],
        vec!["admin", "reject", "F1"],
        vec!["admin", "quirk", "add", "zsh eats unquoted globs"],
        vec!["admin", "quirk", "remove", "Q-01234567"],
    ] {
        let (resp, code) = run_cli(&root, &data, &args);
        assert_eq!(code, denied, "{args:?}: {resp}");
        assert_eq!(
            resp["error"]["code"], "permission_denied",
            "{args:?}: {resp}"
        );
    }

    // --read-only refuses confirmed writes before any confirmation prompt.
    let (resp, code) = run_cli(
        &root,
        &data,
        &[
            "--read-only",
            "admin",
            "policy",
            "set",
            "pinPolicy",
            "owner",
        ],
    );
    assert_eq!(code, denied, "{resp}");
    assert_eq!(
        resp["error"]["message"], "mutating operator command is disabled under --read-only",
        "{resp}"
    );

    // Reads need no confirmation: policy show and quirk list succeed non-TTY.
    let (quirks, code) = run_cli(&root, &data, &["admin", "quirk", "list"]);
    assert_eq!(code, 0, "{quirks}");
    // `items` is skipped when empty (additive wire rule).
    assert!(
        quirks["data"].as_object().is_some_and(|m| m.is_empty()),
        "{quirks}"
    );

    // review and capture read without a confirmation gate (AW7, AW8a).
    let (resp, code) = run_cli(&root, &data, &["admin", "review", "--limit", "5"]);
    assert_eq!(code, 0, "{resp}");
    assert!(
        resp["data"].as_object().is_some_and(|m| m.is_empty()),
        "{resp}"
    );
    // capture is implemented (RT9a) and runs on the agent channel, so no confirmation gate.
    let (resp, code) = run_cli(&root, &data, &["admin", "capture", "--commits", "1"]);
    assert_eq!(code, 0, "{resp}");
    assert_eq!(resp["ok"], true, "{resp}");
    assert!(resp["data"]["head"].is_string(), "{resp}");

    // capture with neither commits nor test flags fails validation, not confirmation.
    let (resp, code) = run_cli(&root, &data, &["admin", "capture"]);
    assert_eq!(code, ErrorCode::InvalidInput.exit_code() as i32, "{resp}");
    assert_eq!(
        resp["error"]["message"], "capture requires at least one of commits or test",
        "{resp}"
    );

    // An unknown policy key fails validation before any confirmation.
    let (resp, code) = run_cli(&root, &data, &["admin", "policy", "set", "bogusKey", "x"]);
    assert_eq!(code, ErrorCode::InvalidInput.exit_code() as i32, "{resp}");
    assert_eq!(resp["error"]["message"], "unknown setting key", "{resp}");
}

#[test]
fn v16_operator_cmds_need_admin_prefix() {
    let (_tmp, root, data) = setup();
    for args in [
        vec!["policy", "show"],
        vec!["policy", "set", "pinPolicy", "owner"],
        vec!["pin", "F1"],
        vec!["review"],
        vec!["promote", "F1"],
        vec!["reject", "F1"],
        vec!["capture", "--commits", "1"],
        vec!["quirk", "list"],
        vec!["quirk", "add", "text"],
        vec!["quirk", "remove", "Q-01234567"],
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

    // The new verbs stay hidden: neither top-level help nor the admin listing names them.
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
        for verb in [
            "policy", "pin", "review", "promote", "reject", "capture", "quirk",
        ] {
            assert!(
                !text
                    .lines()
                    .any(|l| l.split_whitespace().next() == Some(verb)),
                "{args:?} must not list hidden verb {verb}: {text}"
            );
        }
    }
}
