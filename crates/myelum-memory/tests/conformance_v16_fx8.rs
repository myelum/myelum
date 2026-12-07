//! FX8 conformance: `handoff save --auto` replays its receipt on retry, a relaxed recall retry
//! never drops an unfinished literal page that can be followed, and `init` refuses a root that is
//! not valid UTF-8.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

/// An isolated HOME, data directory and project root for one CLI scenario.
struct Sandbox {
    _dir: TempDir,
    base: PathBuf,
    root: PathBuf,
    data: PathBuf,
}

impl Sandbox {
    /// Lives under the cargo temp directory, because `init --auto` skips `/tmp`.
    fn new(root_name: impl AsRef<Path>) -> Self {
        let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let root = base.join(root_name);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        fs::create_dir_all(base.join("fake-tmp")).unwrap();
        let data = base.join("data");
        Self {
            _dir: dir,
            base,
            root,
            data,
        }
    }

    fn isolate(&self, cmd: &mut Command) {
        cmd.env("HOME", self.base.join("home"))
            .env("TMPDIR", self.base.join("fake-tmp"))
            .env("ENGRAM_DATA_DIR", &self.data)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("ENGRAM_AUTO_INIT")
            .env_remove("ENGRAM_SESSION")
            .stdin(Stdio::null());
    }

    /// Runs engram against the sandbox root and returns raw stdout.
    fn raw(&self, args: &[&str]) -> String {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
        self.isolate(&mut cmd);
        cmd.arg("--root").arg(&self.root).args(args);
        String::from_utf8(cmd.output().unwrap().stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let raw = self.raw(args);
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("bad JSON ({e}): {raw:?}"))
    }

    fn ok(&self, args: &[&str]) -> Value {
        let value = self.json(args);
        assert_eq!(value["ok"], true, "{args:?}: {value}");
        value["data"].clone()
    }

    fn git(&self, args: &[&str]) {
        let mut cmd = Command::new("git");
        self.isolate(&mut cmd);
        cmd.current_dir(&self.root)
            .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        assert!(cmd.status().unwrap().success(), "git {args:?} failed");
    }

    fn write(&self, rel: &str, text: &str) {
        fs::write(self.root.join(rel), text).unwrap();
    }
}

const SEED: &str = "pub fn seed() {}\n";
const ID_FIRST: &str = "f8000000-0000-4000-8000-000000000001";
const ID_SAME_TREE: &str = "f8000000-0000-4000-8000-000000000002";
const ID_RICH: &str = "f8000000-0000-4000-8000-000000000003";

fn committed_repo() -> Sandbox {
    let sb = Sandbox::new("proj");
    sb.git(&["init", "-q"]);
    sb.write("src/a.rs", SEED);
    sb.git(&["add", "src/a.rs"]);
    sb.git(&["commit", "-q", "-m", "seed"]);
    sb.ok(&["init"]);
    sb
}

fn auto_save(sb: &Sandbox, request_id: &str, extra: &[&str]) -> String {
    let mut args = vec!["handoff", "save", "--auto", "--request-id", request_id];
    args.extend_from_slice(extra);
    sb.raw(&args)
}

#[test]
fn v16_fx8_auto_save_retry_on_a_clean_tree_replays_the_receipt() {
    let sb = committed_repo();
    sb.write("src/a.rs", "pub fn changed() {}\n");
    let first = auto_save(&sb, ID_FIRST, &["--session", "s1"]);
    assert!(first.contains("\"handoffId\""), "{first}");
    let unchanged = auto_save(&sb, ID_SAME_TREE, &["--session", "s1"]);
    assert!(unchanged.contains("\"unchanged\""), "{unchanged}");

    sb.write("src/a.rs", SEED);
    assert_eq!(auto_save(&sb, ID_FIRST, &["--session", "s1"]), first);
    assert_eq!(
        auto_save(&sb, ID_SAME_TREE, &["--session", "s1"]),
        unchanged
    );

    sb.write("src/new.rs", "pub fn more() {}\n");
    assert_eq!(auto_save(&sb, ID_FIRST, &["--session", "s1"]), first);
}

#[test]
fn v16_fx8_auto_save_replay_requires_the_same_caller_arguments() {
    let sb = committed_repo();
    sb.ok(&[
        "handoff",
        "save",
        "--summary",
        "rich",
        "--request-id",
        ID_RICH,
    ]);
    sb.write("src/a.rs", "pub fn changed() {}\n");
    let first = auto_save(&sb, ID_FIRST, &["--session", "s1"]);
    assert!(first.contains("\"handoffId\""), "{first}");

    // Another session or a rich save's id is not this request: nothing is replayed.
    let other = auto_save(&sb, ID_FIRST, &["--session", "s2"]);
    assert!(other.contains("idempotency_mismatch"), "{other}");
    sb.write("src/a.rs", SEED);
    let other = auto_save(&sb, ID_FIRST, &["--session", "s2"]);
    assert!(other.contains("\"skipped\":\"clean\""), "{other}");
    let rich = auto_save(&sb, ID_RICH, &[]);
    assert!(rich.contains("\"skipped\":\"clean\""), "{rich}");
}

/// `count` functions whose names all carry the two query words and the same token count.
fn alpha_beta_functions(first: usize, count: usize) -> String {
    (first..first + count).fold(String::new(), |mut text, n| {
        writeln!(text, "pub fn alpha_beta_{n:02}() {{}}").unwrap();
        text
    })
}

#[test]
fn v16_fx8_relaxed_recall_keeps_the_cursor_of_an_all_stale_literal_page() {
    let sb = Sandbox::new("proj");
    // 70 hits exceed the 64-candidate page, and `a.rs` ranks before `b.rs`.
    sb.write("src/a.rs", &alpha_beta_functions(10, 70));
    sb.write("src/b.rs", &alpha_beta_functions(90, 2));
    sb.ok(&["init"]);
    sb.ok(&["admin", "index", "--all"]);
    let stale = alpha_beta_functions(10, 70) + "// edited after indexing\n";
    sb.write("src/a.rs", &stale);

    let first = sb.json(&["--read-only", "recall", "alpha beta"]);
    assert_eq!(first["data"]["items"], serde_json::json!([]), "{first}");
    let cursor = first["data"]["nextCursor"]
        .as_str()
        .unwrap_or_else(|| panic!("literal continuation lost: {first}"));
    assert!(first["data"]["relaxed"].is_null(), "{first}");

    let second = sb.ok(&["--read-only", "recall", "alpha beta", "--cursor", cursor]);
    let names: Vec<&str> = second["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| hit["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["alpha_beta_90", "alpha_beta_91"], "{second}");
}

/// `brief TASK` never follows a cursor, so an all-stale literal page must not end its search.
#[test]
fn v16_fx8_task_brief_retries_past_an_all_stale_literal_page() {
    let sb = Sandbox::new("proj");
    // "the" is a literal term but a relaxed stop word: only `a.rs` matches literally.
    let the_functions = alpha_beta_functions(10, 70).replace("alpha_beta", "the_alpha_beta");
    sb.write("src/a.rs", &the_functions);
    sb.write("src/b.rs", &alpha_beta_functions(90, 2));
    sb.ok(&["init"]);
    sb.ok(&["admin", "index", "--all"]);
    sb.write("src/a.rs", &(the_functions + "// edited after indexing\n"));
    let literal = sb.ok(&["--read-only", "recall", "the alpha beta"]);
    assert_eq!(literal["items"], serde_json::json!([]), "{literal}");
    assert!(literal["nextCursor"].is_string(), "{literal}");

    let brief = sb.ok(&["--read-only", "brief", "the alpha beta"]);

    let names: Vec<&str> = brief["symbols"]
        .as_array()
        .unwrap_or_else(|| panic!("no symbols: {brief}"))
        .iter()
        .map(|hit| hit["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["alpha_beta_90", "alpha_beta_91"], "{brief}");
    assert_eq!(brief["relaxed"], true, "{brief}");
}

#[cfg(target_os = "linux")]
mod non_utf8_root {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use super::*;

    fn assert_refused(sb: &Sandbox, args: &[&str]) {
        let value = sb.json(args);
        assert_eq!(value["ok"], false, "{args:?} accepted the root: {value}");
        assert_eq!(value["error"]["code"], "invalid_input", "{value}");
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains("UTF-8"), "{value}");
        assert!(!sb.data.join("projects").exists(), "ledger dir created");
        assert!(!sb.data.join("roots.json").exists(), "root registered");
    }

    #[test]
    fn v16_fx8_init_refuses_a_non_utf8_root_before_writing() {
        let sb = Sandbox::new(OsStr::from_bytes(b"repo-\xff"));
        assert_refused(&sb, &["init"]);
    }

    #[test]
    fn v16_fx8_init_auto_refuses_a_non_utf8_root_before_writing() {
        let sb = Sandbox::new(OsStr::from_bytes(b"repo-\xff"));
        sb.git(&["init", "-q"]);
        assert_refused(&sb, &["init", "--auto"]);
    }
}
