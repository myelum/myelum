//! GM8: a private-storage refusal names the offending path, through the CLI.
//! Unix only: the cases use owner-only modes, symlinks and file ownership.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use engram::contract::ErrorCode;
use serde_json::Value;
use tempfile::TempDir;

const PERMISSIVE: &str =
    "storage path permissions are too permissive; require owner-only 0700/0600";
const FOREIGN: &str = "storage path is not owned by the current user";
const SYMLINK: &str = "refusing symlink in private storage directory";
const WRONG_TYPE: &str = "unexpected filesystem entry type in storage directory";

struct Sandbox {
    _tmp: TempDir,
    base: PathBuf,
    root: PathBuf,
}

fn sandbox() -> Sandbox {
    let tmp = TempDir::new().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("repo");
    fs::create_dir(&root).unwrap();
    Sandbox {
        _tmp: tmp,
        base,
        root,
    }
}

fn run_cli(root: &Path, data: &Path, command: &str) -> (Value, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", data)
        .env_remove("ENGRAM_CMDLOG")
        .args(["--root", root.to_str().unwrap(), command])
        .output()
        .unwrap();
    let parsed = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "non-JSON stdout for {command}: {e}: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    (parsed, out.status.code().unwrap_or(-1))
}

fn make_dir(path: &Path, mode: u32) {
    fs::create_dir_all(path).unwrap();
    set_mode(path, mode);
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Asserts the error code and exit code, and returns the message.
fn refusal(outcome: (Value, i32), code: ErrorCode, wire_code: &str) -> String {
    let (envelope, exit) = outcome;
    assert_eq!(envelope["error"]["code"], wire_code, "{envelope}");
    assert_eq!(exit, i32::from(code.exit_code()), "{envelope}");
    envelope["error"]["message"].as_str().unwrap().to_owned()
}

fn denied(outcome: (Value, i32)) -> String {
    refusal(outcome, ErrorCode::PermissionDenied, "permission_denied")
}

#[test]
fn v16_init_names_the_too_permissive_data_dir() {
    let sb = sandbox();
    let data = sb.base.join("data");
    make_dir(&data, 0o755);

    let message = denied(run_cli(&sb.root, &data, "init"));

    assert_eq!(message, format!("{PERMISSIVE}: {}", data.display()));
    assert_eq!(fs::read_dir(&data).unwrap().count(), 0);
}

#[test]
fn v16_boot_names_the_too_permissive_ledger_file_in_full() {
    let sb = sandbox();
    let data = sb.base.join("data");
    let (envelope, exit) = run_cli(&sb.root, &data, "init");
    assert_eq!(exit, 0, "{envelope}");
    let project = fs::read_dir(data.join("projects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let ledger = project.path().join("engram.db");
    set_mode(&ledger, 0o644);

    let message = denied(run_cli(&sb.root, &data, "boot"));

    assert_eq!(message, format!("{PERMISSIVE}: {}", ledger.display()));
}

#[test]
fn v16_init_names_a_symlinked_data_dir() {
    let sb = sandbox();
    let real = sb.base.join("real");
    make_dir(&real, 0o700);
    let link = sb.base.join("link");
    symlink(&real, &link).unwrap();

    let message = denied(run_cli(&sb.root, &link, "init"));

    assert_eq!(message, format!("{SYMLINK}: {}", link.display()));
}

#[test]
fn v16_init_names_a_data_dir_owned_by_another_user() {
    let sb = sandbox();
    // `/usr` belongs to root and the check refuses it before any write. Root owns it itself.
    let foreign = Path::new("/usr");
    if fs::metadata(foreign).unwrap().uid() == fs::metadata(&sb.base).unwrap().uid() {
        return;
    }

    let message = denied(run_cli(&sb.root, foreign, "init"));

    assert_eq!(message, format!("{FOREIGN}: /usr"));
}

#[test]
fn v16_init_names_a_storage_entry_of_the_wrong_type() {
    let sb = sandbox();
    let data = sb.base.join("data");
    make_dir(&data, 0o700);
    let projects = data.join("projects");
    fs::write(&projects, "file contents stay private").unwrap();
    set_mode(&projects, 0o600);

    let message = refusal(
        run_cli(&sb.root, &data, "init"),
        ErrorCode::Corrupt,
        "corrupt",
    );

    assert_eq!(message, format!("{WRONG_TYPE}: {}", projects.display()));
}

#[test]
fn v16_long_storage_path_keeps_the_sentence_and_the_path_tail() {
    let sb = sandbox();
    let mut data = sb.base.clone();
    for part in ["a", "b", "c", "d"] {
        data.push(part.repeat(200));
    }
    data.push("data-tail");
    make_dir(&data, 0o755);

    let message = denied(run_cli(&sb.root, &data, "init"));

    let shown = message
        .strip_prefix(&format!("{PERMISSIVE}: …"))
        .unwrap_or_else(|| panic!("sentence or elided path missing: {message}"));
    assert!(shown.ends_with("/data-tail"), "{message}");
    assert!(data.to_str().unwrap().ends_with(shown), "{message}");
}

/// `ENGRAM_DATA_DIR` must be UTF-8, so the platform data directory carries the raw byte.
#[cfg(target_os = "linux")]
#[test]
fn v16_non_utf8_storage_path_is_named_in_lossy_form() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let sb = sandbox();
    let xdg = sb.base.join(OsStr::from_bytes(b"raw-\xff"));
    let data = xdg.join("engram");
    make_dir(&data, 0o755);

    let out = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env_remove("ENGRAM_DATA_DIR")
        .env_remove("ENGRAM_CMDLOG")
        .env("HOME", &sb.base)
        .env("XDG_DATA_HOME", &xdg)
        .args(["--root", sb.root.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    let envelope = serde_json::from_slice(&out.stdout).unwrap();
    let message = denied((envelope, out.status.code().unwrap()));

    assert_eq!(
        message,
        format!("{PERMISSIVE}: {}/raw-\u{FFFD}/engram", sb.base.display())
    );
}
