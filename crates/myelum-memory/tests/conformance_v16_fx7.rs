//! v1.6 FX7 conformance: a root that secret screening rejects never reaches the command log.

#![cfg(test)]

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

/// A synthetic value with the shape of a GitHub token; used only as a directory name.
const TOKEN: &str = "ghp_zqx0123456789abcdefghijklmnopqrstuvwx";

/// Runs `engram` with logging on in `cwd`; returns the envelope and the log text it appended.
fn logged(data: &Path, cwd: &Path, args: &[&str]) -> (Value, String) {
    let log = data.join("logs").join("commands.jsonl");
    let before = fs::read_to_string(&log).unwrap_or_default();
    let out = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_CMDLOG", "on")
        .env_remove("ENGRAM_HARNESS")
        .env_remove("ENGRAM_SESSION")
        .env("ENGRAM_DATA_DIR", data)
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("engram spawn");
    let envelope = serde_json::from_slice(&out.stdout).expect("envelope");
    let after = fs::read_to_string(&log).expect("command log");
    (envelope, after[before.len()..].to_owned())
}

/// Asserts the one appended line names no `root` and holds no part of the token.
fn assert_root_omitted(appended: &str, case: &str) {
    assert!(!appended.contains(TOKEN), "{case}: {appended}");
    let line: Value = serde_json::from_str(appended.trim_end()).expect("one log line");
    assert!(line.get("root").is_none(), "{case}: {appended}");
}

#[test]
fn v16_cmdlog_omits_a_root_holding_a_credential() {
    let tmp = TempDir::new().expect("temp dir");
    let data = tmp.path().join("data");
    let plain = tmp.path().join("plain");
    let secret = tmp.path().join(TOKEN);
    fs::create_dir(&plain).expect("plain dir");
    fs::create_dir(&secret).expect("secret dir");
    let secret_arg = secret.to_str().expect("utf-8 temp path");

    // An ordinary root is still recorded, canonical.
    let (envelope, appended) = logged(&data, &plain, &["init"]);
    assert_eq!(envelope["ok"], true, "{envelope}");
    let line: Value = serde_json::from_str(appended.trim_end()).expect("one log line");
    let canonical = fs::canonicalize(&plain).expect("canonical");
    assert_eq!(line["root"], canonical.to_string_lossy().as_ref());

    let (envelope, appended) = logged(&data, &plain, &["--root", secret_arg, "init"]);
    assert_eq!(envelope["error"]["code"], "secret_blocked", "{envelope}");
    assert_root_omitted(&appended, "--root");

    let (envelope, appended) = logged(&data, &secret, &["init"]);
    assert_eq!(envelope["error"]["code"], "secret_blocked", "{envelope}");
    assert_root_omitted(&appended, "working directory");

    // A rejected command line is filed under its root through the same check.
    let (_, appended) = logged(&data, &plain, &["--root", secret_arg, "zqxbadcommand"]);
    assert_root_omitted(&appended, "cli_parse");
}

/// The detector sees the canonical target, not the innocent name of a link to it.
#[cfg(unix)]
#[test]
fn v16_cmdlog_screens_the_target_of_a_linked_root() {
    let tmp = TempDir::new().expect("temp dir");
    let data = tmp.path().join("data");
    let plain = tmp.path().join("plain");
    let secret = tmp.path().join(TOKEN);
    let link = tmp.path().join("link");
    fs::create_dir(&plain).expect("plain dir");
    fs::create_dir(&secret).expect("secret dir");
    std::os::unix::fs::symlink(&secret, &link).expect("dir symlink");
    logged(&data, &plain, &["init"]);

    let link_arg = link.to_str().expect("utf-8 temp path");
    let (envelope, appended) = logged(&data, &plain, &["--root", link_arg, "status"]);
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert_root_omitted(&appended, "linked root");
}
