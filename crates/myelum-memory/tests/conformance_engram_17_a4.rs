//! Engram 1.7 A4: actionable budget retry hints stay wire-legal in both dimensions.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "end-to-end CLI conformance tests"
)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use engram::contract::{MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS, count_tokens};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Cli {
    _tmp: TempDir,
    root: std::path::PathBuf,
    data: std::path::PathBuf,
}

impl Cli {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let data = tmp.path().join("data");
        let cli = Self {
            _tmp: tmp,
            root,
            data,
        };
        let (env, rc) = cli.run(&["init"]);
        assert_eq!(rc, 0, "{env}");
        cli
    }

    fn run_raw(&self, args: &[&str], stdin: Option<&[u8]>) -> (String, i32) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_engram"));
        command
            .env("ENGRAM_DATA_DIR", &self.data)
            .arg("--root")
            .arg(&self.root)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command.spawn().expect("engram spawn");
        if let Some(bytes) = stdin {
            child.stdin.take().unwrap().write_all(bytes).unwrap();
        }
        let out = child.wait_with_output().expect("engram wait");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.is_empty() || out.status.success(),
            "engram stderr: {stderr}"
        );
        (stdout, out.status.code().unwrap_or(-1))
    }

    fn run(&self, args: &[&str]) -> (Value, i32) {
        let (stdout, rc) = self.run_raw(args, None);
        let env = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("invalid JSON stdout ({e}): {stdout:?}"));
        (env, rc)
    }

    fn request(&self, request: &Value) -> (Value, i32) {
        let raw = serde_json::to_vec(request).unwrap();
        let (stdout, rc) = self.run_raw(&["request"], Some(&raw));
        let env = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("invalid JSON stdout ({e}): {stdout:?}"));
        (env, rc)
    }

    fn head(&self) -> String {
        let (env, rc) = self.run(&["status"]);
        assert_eq!(rc, 0, "{env}");
        env["data"]["head"].as_str().unwrap().to_owned()
    }

    fn commit(&self, request_id: &str, changes: Value) -> String {
        let request = json!({"v": 1, "op": "commit", "args": {
            "expectHead": self.head(), "requestId": request_id,
            "message": "A4 read-family fixture", "changes": changes
        }});
        let (env, rc) = self.request(&request);
        assert_eq!(rc, 0, "seed commit failed: {env}");
        env["data"]["snapshot"].as_str().unwrap().to_owned()
    }
}

/// Runs one over-budget read, then retries it once at the hint's exact pair.
///
/// `exact` asserts the hinted pair is the actual page measurement (both dimensions above their
/// wire floors). Families whose packer measures a discarded cursor only promise an upper bound.
fn assert_floor_retry(cli: &Cli, args: &[&str], env: &Value, rc: i32, exact: bool) -> Value {
    assert_eq!(rc, 2, "{env}");
    assert_eq!(env["error"]["code"], "budget_too_small", "{env}");
    let details = &env["error"]["details"];
    let tokens = details["neededTokens"].as_u64().unwrap() as usize;
    let bytes = details["neededBytes"].as_u64().unwrap() as usize;
    assert!(
        tokens >= MIN_BUDGET_TOKENS,
        "sub-floor neededTokens={tokens}: {env}"
    );
    assert!(
        bytes >= MIN_BUDGET_BYTES,
        "sub-floor neededBytes={bytes}: {env}"
    );

    let (tokens_arg, bytes_arg) = (tokens.to_string(), bytes.to_string());
    let mut retry = vec![
        "--budget",
        tokens_arg.as_str(),
        "--budget-bytes",
        bytes_arg.as_str(),
    ];
    retry.extend_from_slice(args);
    let (raw, rc) = cli.run_raw(&retry, None);
    let page: Value = serde_json::from_str(raw.trim())
        .unwrap_or_else(|e| panic!("retry produced invalid JSON ({e}): {raw:?}"));
    assert_eq!(
        rc, 0,
        "retry at the offered pair ({tokens} tokens, {bytes} bytes) failed: {page}; original: {env}"
    );
    assert_eq!(page["ok"], true, "{page}");
    let actual_tokens = count_tokens(&raw);
    assert!(
        actual_tokens <= tokens,
        "retry used {actual_tokens} tokens of {tokens}: {page}"
    );
    assert!(
        raw.len() <= bytes,
        "retry used {} bytes of {bytes}: {page}",
        raw.len()
    );
    if exact {
        if tokens > MIN_BUDGET_TOKENS {
            assert_eq!(actual_tokens, tokens, "hint token boundary: {page}");
        }
        if bytes > MIN_BUDGET_BYTES {
            assert_eq!(raw.len(), bytes, "hint byte boundary: {page}");
        }
    }
    page
}

/// Seeds a project whose every read family has a single reachable "budget too small" page.
fn seed_read_families(cli: &Cli) -> String {
    let long_path = format!(
        "{}/{}/{}/{}",
        "a".repeat(170),
        "b".repeat(170),
        "c".repeat(170),
        "retry_hint_target.rs"
    );
    let long_file = cli.root.join(&long_path);
    fs::create_dir_all(long_file.parent().unwrap()).unwrap();
    fs::write(&long_file, "pub fn retry_hint_target() {}\n").unwrap();
    fs::write(
        cli.root.join("Cargo.toml"),
        "[package]\nname = \"a4-fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\n",
    )
    .unwrap();

    // Memory long enough that inspect cannot fit the 128/512 floor.
    cli.commit(
        "17000000-0000-4000-8000-0000000000a1",
        json!([
            {"type": "memory.put", "id": "M-LONG", "kind": "finding",
             "text": "m".repeat(3_000)}
        ]),
    );

    // A second commit supplies three long-ID diff rows so neither all rows nor 1 row + cursor fit 512 bytes.
    cli.commit(
        "17000000-0000-4000-8000-0000000000a4",
        json!([
            {"type": "memory.put", "id": format!("D{}", "a".repeat(63)),
             "kind": "finding", "text": "diff row one"},
            {"type": "memory.put", "id": format!("D{}", "b".repeat(63)),
             "kind": "finding", "text": "diff row two"},
            {"type": "memory.put", "id": format!("D{}", "c".repeat(63)),
             "kind": "finding", "text": "diff row three"}
        ]),
    );
    long_path
}

#[test]
fn read_family_retry_hints_converge_at_the_offered_pair() {
    let cli = Cli::new();
    let long_path = seed_read_families(&cli);

    let (history, rc) = cli.run(&["history", "--limit", "3"]);
    assert_eq!(rc, 0, "{history}");
    let snapshots: Vec<&str> = history["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["snapshot"].as_str())
        .collect();
    let from = snapshots[1].to_owned();
    let to = snapshots[0].to_owned();

    // `exact` is false where the packer measures a cursor the final payload may discard.
    let cases: Vec<(&str, Vec<String>, bool)> = vec![
        (
            "inspect",
            vec![
                "inspect".into(),
                "--kind".into(),
                "memory".into(),
                "--id".into(),
                "M-LONG".into(),
            ],
            true,
        ),
        ("outline", vec!["outline".into(), long_path.clone()], false),
        ("impact", vec!["impact".into(), long_path.clone()], true),
        (
            "diff",
            vec![
                "diff".into(),
                "--from".into(),
                from,
                "--to".into(),
                to,
                "--limit".into(),
                "10".into(),
            ],
            false,
        ),
    ];

    for (family, tail, exact) in cases {
        run_family_case(&cli, family, tail, exact);
    }
}

/// Runs one family over the 128/512 wire floor, then retries it once at the offered hint.
fn run_family_case(cli: &Cli, family: &str, tail: Vec<String>, exact: bool) -> Value {
    let mut initial = std::vec![
        "--budget".to_string(),
        "128".to_string(),
        "--budget-bytes".to_string(),
        "512".to_string(),
    ];
    initial.extend(tail.clone());
    let initial_refs: Vec<&str> = initial.iter().map(String::as_str).collect();
    let retry_refs: Vec<&str> = tail.iter().map(String::as_str).collect();
    let (env, rc) = cli.run(&initial_refs);
    let page = assert_floor_retry(cli, &retry_refs, &env, rc, exact);
    if family == "activity" || family == "diff" {
        let first = page["data"]["items"]
            .as_array()
            .and_then(|items| items.first());
        assert!(
            first.is_some(),
            "{family} must keep a nonempty first row: {page}"
        );
    }
    page
}
