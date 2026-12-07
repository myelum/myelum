//! v1.6 OP4 conformance: the opt-in command log (`ENGRAM_CMDLOG=on`) is off by default, content-free
//! and never changes stdout, stderr or the exit code.

#![allow(
    clippy::expect_used,
    reason = "integration test helpers may panic on failure"
)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const AS_OF: &str = "2030-01-01T00:00:00Z";
const ALLOWED_KEYS: [&str; 13] = [
    "t",
    "v",
    "op",
    "ok",
    "code",
    "ms",
    "bytes",
    "truncated",
    "results",
    "root",
    "harness",
    "session",
    "ids",
];

#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

struct Project {
    repo: TempDir,
    data: TempDir,
}

impl Project {
    /// A registered repository holding one pinned memory `M-1`.
    fn new() -> Self {
        let repo = TempDir::new().expect("repo dir");
        let data = TempDir::new().expect("data dir");
        git(repo.path(), &["init", "-b", "main"]);
        git(repo.path(), &["config", "user.email", "admin@localhost"]);
        git(repo.path(), &["config", "user.name", "admin"]);
        fs::write(repo.path().join("lib.rs"), "pub fn answer() {}\n").expect("lib.rs");
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", "initial"]);
        let project = Self { repo, data };
        project.succeed(&[], &["init"]);
        project.succeed(
            &[],
            &[
                "remember",
                "--kind",
                "finding",
                "--id",
                "M-1",
                "--pin",
                "--title",
                "answer",
                "--text",
                "The answer is forty two.",
            ],
        );
        project
    }

    fn data_dir(&self) -> PathBuf {
        self.data.path().join("engram-data")
    }

    fn logs_dir(&self) -> PathBuf {
        self.data_dir().join("logs")
    }

    fn log_text(&self) -> String {
        fs::read_to_string(self.logs_dir().join("commands.jsonl")).unwrap_or_default()
    }

    fn lines(&self) -> Vec<Value> {
        self.log_text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("log line is json"))
            .collect()
    }

    /// Runs `engram` with exactly the given arguments and only the listed logging variables.
    fn exec(&self, env: &[(&str, &str)], args: &[&str], stdin: &str) -> Run {
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env_remove("ENGRAM_CMDLOG")
            .env_remove("ENGRAM_HARNESS")
            .env_remove("ENGRAM_SESSION")
            .env("ENGRAM_DATA_DIR", self.data_dir())
            .envs(env.iter().copied())
            .current_dir(self.repo.path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("engram spawn");
        // A command that never reads stdin may exit first; that broken pipe is not a failure.
        let _ = child
            .stdin
            .take()
            .expect("stdin pipe")
            .write_all(stdin.as_bytes());
        let out = child.wait_with_output().expect("engram wait");
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn succeed(&self, env: &[(&str, &str)], args: &[&str]) -> Run {
        let run = self.exec(env, args, "");
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        run
    }

    /// Runs with logging on and returns the result plus the single line it appended.
    fn logged(&self, env: &[(&str, &str)], args: &[&str], stdin: &str) -> (Run, Value) {
        let before = self.lines().len();
        let mut all = vec![("ENGRAM_CMDLOG", "on")];
        all.extend_from_slice(env);
        let run = self.exec(&all, args, stdin);
        let mut lines = self.lines();
        assert_eq!(lines.len(), before + 1, "{args:?} must append one line");
        let line = lines.pop().expect("appended line");
        for key in line.as_object().expect("line object").keys() {
            assert!(ALLOWED_KEYS.contains(&key.as_str()), "unexpected key {key}");
        }
        (run, line)
    }
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .expect("git spawn");
    assert!(out.status.success(), "git {args:?} failed");
}

fn canonical(path: &Path) -> String {
    fs::canonicalize(path)
        .expect("canonical path")
        .to_string_lossy()
        .into_owned()
}

fn keys(line: &Value) -> BTreeSet<&str> {
    line.as_object()
        .expect("line object")
        .keys()
        .map(String::as_str)
        .collect()
}

#[test]
fn v16_cmdlog_off_by_default_and_fields() {
    let project = Project::new();
    for env in [
        &[][..],
        &[("ENGRAM_CMDLOG", "off")],
        &[("ENGRAM_CMDLOG", "1")],
        &[("ENGRAM_CMDLOG", "")],
    ] {
        project.succeed(env, &["boot"]);
        assert!(!project.logs_dir().exists(), "{env:?} must not log");
    }

    let (run, line) = project.logged(&[], &["boot"], "");
    let envelope: Value = serde_json::from_str(run.stdout.trim()).expect("envelope");
    let t = line["t"].as_str().expect("t");
    assert!(t.len() == 20 && t.ends_with('Z'), "{t}");
    assert_eq!(line["v"], env!("CARGO_PKG_VERSION"));
    assert_eq!(line["op"], "boot");
    assert_eq!(line["ok"], true);
    assert!(line["ms"].is_u64(), "{line}");
    assert_eq!(line["bytes"], run.stdout.len());
    assert_eq!(line["truncated"], envelope["truncated"]);
    assert_eq!(
        line["results"],
        envelope["data"]["hot"].as_array().expect("hot").len()
    );
    assert_eq!(line["root"], canonical(project.repo.path()));
    assert_eq!(line["ids"], json!(["M-1"]));
    assert_eq!(
        keys(&line),
        BTreeSet::from([
            "t",
            "v",
            "op",
            "ok",
            "ms",
            "bytes",
            "truncated",
            "results",
            "root",
            "ids"
        ])
    );

    let who = [
        ("ENGRAM_HARNESS", "claude-code"),
        ("ENGRAM_SESSION", "sess-1"),
    ];
    let (_, line) = project.logged(&who, &["recall", "--memories", "zqxquerymarker"], "");
    assert_eq!(line["op"], "recall");
    assert_eq!(line["harness"], "claude-code");
    assert_eq!(line["session"], "sess-1");
    assert_eq!(line["results"], 0);
    assert!(line.get("ids").is_none(), "ids are boot only: {line}");

    let remember = [
        "remember",
        "--kind",
        "finding",
        "--title",
        "zqxtitlemarker",
        "--text",
        "zqxbodymarker",
    ];
    let (run, line) = project.logged(&[], &remember, "");
    assert_eq!(run.code, Some(0), "{run:?}");
    assert_eq!(line["op"], "remember");
    let log = project.log_text();
    for marker in ["zqxquerymarker", "zqxtitlemarker", "zqxbodymarker"] {
        assert!(!log.contains(marker), "log leaked {marker}: {log}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |path: PathBuf| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(project.logs_dir()), 0o700);
        assert_eq!(mode(project.logs_dir().join("commands.jsonl")), 0o600);
    }
}

#[test]
fn v16_cmdlog_names_commands_and_errors() {
    let project = Project::new();
    let (_, line) = project.logged(&[], &["memory_search", "answer"], "");
    assert_eq!(line["op"], "memory-search", "aliases log the command name");
    let (_, line) = project.logged(&[], &["admin", "status"], "");
    assert_eq!(line["op"], "status");

    let request = json!({"v": 1, "op": "boot", "args": {}}).to_string();
    let (run, line) = project.logged(&[], &["request"], &request);
    assert_eq!(run.code, Some(0), "{run:?}");
    assert_eq!(line["op"], "request");
    assert!(line.get("ids").is_none(), "request stays request: {line}");

    let (run, line) = project.logged(&[], &["zqxbadcommand"], "");
    assert_eq!(run.code, Some(2));
    assert_eq!(line["op"], "cli_parse");
    assert_eq!(line["ok"], false);
    assert_eq!(line["code"], "invalid_input");
    assert_eq!(line["bytes"], run.stdout.len());

    let outside = TempDir::new().expect("unregistered dir");
    let outside_path = outside.path().to_str().expect("utf-8 temp path");
    let (_, line) = project.logged(&[], &["--root", outside_path, "status"], "");
    assert_eq!(line["ok"], false);
    assert_eq!(line["code"], "unregistered_root");
    assert_eq!(line["root"], canonical(outside.path()));

    // A command line clap rejects is still filed under the root it named.
    for args in [
        &["--root", outside_path, "zqxbadcommand"][..],
        &["--root", outside_path, "admin"],
    ] {
        let (_, line) = project.logged(&[], args, "");
        assert_eq!(line["root"], canonical(outside.path()), "{args:?}");
    }

    // A root that does not resolve is only an argument string, so it is never stored.
    let (_, line) = project.logged(&[], &["--root", "/zqxnowhere", "status"], "");
    assert_eq!(line["root"], Value::Null);

    // Values that are not plain labels (free text, credentials) are dropped.
    let unsafe_who = [
        ("ENGRAM_HARNESS", "zqx free text"),
        (
            "ENGRAM_SESSION",
            "ghp_zqx0123456789abcdefghijklmnopqrstuvwx",
        ),
    ];
    let (_, line) = project.logged(&unsafe_who, &["status"], "");
    assert!(line.get("harness").is_none() && line.get("session").is_none());
    let log = project.log_text();
    for marker in ["zqxbadcommand", "zqxnowhere", "zqx free text", "ghp_zqx"] {
        assert!(!log.contains(marker), "log leaked {marker}: {log}");
    }

    let before = project.lines().len();
    let on = [("ENGRAM_CMDLOG", "on")];
    for args in [
        &["--help"][..],
        &["--version"],
        &["boot", "--help"],
        &["mcp"],
    ] {
        project.succeed(&on, args);
    }
    assert_eq!(project.lines().len(), before, "help and mcp are not logged");
}

#[test]
fn v16_cmdlog_failure_keeps_result() {
    let project = Project::new();
    let boot = ["boot", "--as-of", AS_OF];
    let cases: [&[&str]; 4] = [
        &boot,
        &["inspect", "no-such-id"],
        &["zqxbadcommand"],
        &["admin"],
    ];
    let on = [("ENGRAM_CMDLOG", "on")];

    // A working log changes nothing either (positive control: it did write).
    for args in cases {
        assert_eq!(project.exec(&[], args, ""), project.exec(&on, args, ""));
    }
    assert_eq!(project.lines().len(), cases.len());

    fs::remove_dir_all(project.logs_dir()).expect("drop logs dir");
    fs::write(project.logs_dir(), "not a directory").expect("logs path is a file");
    for args in cases {
        assert_eq!(project.exec(&[], args, ""), project.exec(&on, args, ""));
    }
    assert_eq!(
        fs::read_to_string(project.logs_dir()).expect("logs file"),
        "not a directory"
    );

    // A stdout that refuses the response keeps its exit code, and the line says not ok.
    #[cfg(target_os = "linux")]
    {
        fs::remove_file(project.logs_dir()).expect("drop logs file");
        let to_full_disk = |cmdlog: &str| {
            let full = fs::File::options()
                .write(true)
                .open("/dev/full")
                .expect("/dev/full");
            Command::new(env!("CARGO_BIN_EXE_engram"))
                .env("ENGRAM_DATA_DIR", project.data_dir())
                .env("ENGRAM_CMDLOG", cmdlog)
                .current_dir(project.repo.path())
                .args(boot)
                .stdout(Stdio::from(full))
                .status()
                .expect("engram status")
                .code()
        };
        assert_eq!(to_full_disk("on"), to_full_disk("off"));
        let line = project.lines().pop().expect("line");
        assert_eq!((&line["ok"], &line["bytes"]), (&json!(false), &json!(0)));
        fs::remove_dir_all(project.logs_dir()).expect("drop logs dir");
        fs::write(project.logs_dir(), "not a directory").expect("logs path is a file");
    }

    // The log file path itself is unusable.
    fs::remove_file(project.logs_dir()).expect("drop logs file");
    project.succeed(&on, &boot);
    let file = project.logs_dir().join("commands.jsonl");
    fs::remove_file(&file).expect("drop log");
    fs::create_dir(&file).expect("log path is a directory");
    assert_eq!(project.exec(&[], &boot, ""), project.exec(&on, &boot, ""));
}
