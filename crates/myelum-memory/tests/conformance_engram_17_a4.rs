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

#[test]
fn task_brief_retry_hints_respect_both_floors() {
    let cli = Cli::new();

    // Byte-only overflow: the exact page is 525 bytes but only 79 tokens.
    let wide = "x".repeat(470);
    let (env, rc) = cli.run(&["--budget-bytes", "512", "brief", &wide, "--format", "json"]);
    assert_floor_retry(&cli, &["brief", &wide, "--format", "json"], &env, rc, true);

    // Token-only overflow: dense punctuation exceeds 128 tokens in under 512 bytes.
    let dense = "!@#$%^&*()".repeat(30);
    let (env, rc) = cli.run(&["--budget", "128", "brief", &dense, "--format", "json"]);
    assert_floor_retry(&cli, &["brief", &dense, "--format", "json"], &env, rc, true);
}

#[test]
fn dirty_brief_retry_hint_respects_both_floors() {
    let cli = Cli::new();
    let dir = format!(
        "{}/{}/{}/{}",
        "a".repeat(180),
        "b".repeat(180),
        "c".repeat(180),
        "d".repeat(180)
    );
    fs::create_dir_all(cli.root.join(&dir)).unwrap();
    for n in 0..4 {
        fs::write(cli.root.join(&dir).join(format!("file-{n}.txt")), "new\n").unwrap();
    }
    let (env, rc) = cli.run(&["--budget-bytes", "512", "brief"]);
    assert_floor_retry(&cli, &["brief"], &env, rc, true);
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

    // Story data long enough that story brief and resume cannot fit the 128/512 floor.
    cli.commit(
        "17000000-0000-4000-8000-0000000000a1",
        json!([
            {"type": "ticket.put", "id": "E-1", "kind": "epic", "title": "A4 epic"},
            {"type": "ticket.put", "id": "S-1", "kind": "story", "epic": "E-1",
             "title": format!("A4 {}", "t".repeat(150)),
             "status": "todo", "priority": 1,
             "acceptance": "a".repeat(3_000)},
            {"type": "memory.put", "id": "M-LONG", "kind": "finding", "story": "S-1",
             "text": "m".repeat(3_000)}
        ]),
    );

    // The first activity row after the seed commit is a claim event with long optional fields.
    let claim = json!({"v": 1, "op": "claim", "args": {
        "story": "S-1",
        "requestId": "17000000-0000-4000-8000-0000000000a2",
        "run": "17000000-0000-4000-8000-0000000000a3",
        "turn": "t".repeat(120), "session": "s".repeat(128),
        "harness": "h".repeat(64), "model": "m".repeat(128)
    }});
    let (claim_env, rc) = cli.request(&claim);
    assert_eq!(rc, 0, "claim seed failed: {claim_env}");

    // A second commit supplies two long-ID diff rows (one row plus its cursor exceeds 512 bytes).
    cli.commit(
        "17000000-0000-4000-8000-0000000000a4",
        json!([
            {"type": "memory.put", "id": format!("D{}", "a".repeat(63)),
             "kind": "finding", "text": "diff row one"},
            {"type": "memory.put", "id": format!("D{}", "b".repeat(63)),
             "kind": "finding", "text": "diff row two"}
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

    let (activity, rc) = cli.run(&["activity", "--limit", "100"]);
    assert_eq!(rc, 0, "{activity}");
    let events = activity["data"]["items"].as_array().unwrap();
    let claim_at = events
        .iter()
        .position(|event| event["kind"] == "claimed")
        .expect("seeded claim activity event");
    assert!(claim_at > 0, "{activity}");
    let after_claim = events[claim_at - 1]["eventId"].as_str().unwrap().to_owned();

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
        (
            "recall",
            vec!["recall".into(), "retry_hint_target".into()],
            false,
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
        (
            "activity",
            vec!["activity".into(), "--after-event-id".into(), after_claim],
            true,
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

#[test]
fn story_brief_retry_hint_converges_at_the_offered_pair() {
    let cli = Cli::new();
    seed_read_families(&cli);
    run_family_case(
        &cli,
        "story_brief",
        vec!["brief".into(), "--story".into(), "S-1".into()],
        true,
    );
}

#[test]
fn story_resume_retry_hint_converges_at_the_offered_pair() {
    let cli = Cli::new();
    seed_read_families(&cli);
    run_family_case(
        &cli,
        "story_resume",
        vec!["resume".into(), "--story".into(), "S-1".into()],
        true,
    );
}
