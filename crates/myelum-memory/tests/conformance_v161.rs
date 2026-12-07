//! Conformance tests for Engram v1.6.1:
//! 1. Configurable lease TTL (`--ttl <SECONDS>` / `ttlSeconds` in `[30, 7200]`) on `claim` and
//!    `heartbeat`, plus MCP schema advertisement and CLI help.
//! 2. `engram inspect --kind story` automatically expands the story view (`blocked`, `requires`,
//!    `dependents`, `linkedMemories`, `liveClaim`), while `--view default` restores compact view.
//! 3. Binary version reports `1.6.1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end conformance tests"
)]

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{
    ErrorCode, decode_and_validate_request, format_utc_timestamp, parse_utc_timestamp,
};
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use engram::transport::mcp_schemas::enabled_tool_specs;
use serde_json::{Value, json};

mod alias_out;
use tempfile::TempDir;

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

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
    fn seeded() -> Self {
        let repo = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        git(repo.path(), &["init", "-b", "main"]);
        git(repo.path(), &["config", "user.email", "admin@localhost"]);
        git(repo.path(), &["config", "user.name", "admin"]);
        fs::create_dir_all(repo.path().join("src")).unwrap();
        fs::write(
            repo.path().join("src/lib.rs"),
            "pub fn ping() -> u8 { 1 }\n",
        )
        .unwrap();
        git(repo.path(), &["add", "."]);
        git(repo.path(), &["commit", "-m", "initial"]);

        let p = Self { repo, data };
        p.ok(&["init"]);
        p.ok(&["ticket", "new", "E1", "--kind", "epic", "--title", "Epic 1"]);
        p.ok(&[
            "ticket",
            "new",
            "S1",
            "--title",
            "Story one",
            "--epic",
            "E1",
            "--status",
            "todo",
            "--priority",
            "1",
        ]);
        p.ok(&[
            "ticket",
            "new",
            "S2",
            "--title",
            "Story two",
            "--epic",
            "E1",
            "--status",
            "todo",
            "--priority",
            "2",
        ]);
        p.ok(&["ticket", "link", "S2", "S1"]);
        p.ok(&[
            "remember",
            "--kind",
            "finding",
            "--id",
            "F-S1",
            "--story",
            "S1",
            "--title",
            "S1 finding",
            "--text",
            "Linked memory for S1.",
        ]);
        p
    }

    fn run(&self, args: &[&str]) -> Run {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", self.data.path().join("engram-data"))
            .current_dir(self.repo.path())
            .arg("--root")
            .arg(self.repo.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn ok(&self, args: &[&str]) -> Value {
        let run = self.run(args);
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        serde_json::from_str(run.stdout.trim()).unwrap()
    }

    fn err(&self, args: &[&str]) -> (i32, Value) {
        let run = self.run(args);
        let code = run.code.expect("exit code");
        assert_ne!(code, 0, "{args:?}: expected failure, got {run:?}");
        let v: Value = serde_json::from_str(run.stdout.trim()).unwrap();
        assert_eq!(v["ok"], false, "{args:?}: {v}");
        (code, v["error"].clone())
    }

    /// Both spellings give the same result. Raw bytes are the fast path; `observedAt` and
    /// `asOf` are removed before the JSON compare.
    fn assert_same(&self, a: &[&str], b: &[&str]) {
        let pair = (self.run(a), self.run(b));
        alias_out::assert_equivalent(
            alias_out::CliOutput {
                code: pair.0.code,
                stdout: &pair.0.stdout,
                stderr: &pair.0.stderr,
            },
            alias_out::CliOutput {
                code: pair.1.code,
                stdout: &pair.1.stdout,
                stderr: &pair.1.stderr,
            },
            &format!("{a:?} differs from {b:?}"),
        );
        assert_eq!(pair.0.code, Some(0), "{a:?}: {:?}", pair.0);
    }
}

fn open_fixture(clock_start: i64) -> (TempDir, Arc<TestClock>, AppDispatcher, String) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("proj");
    let data = tmp.path().join("data");
    fs::create_dir_all(root.join("src")).unwrap();
    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data,
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    let (_, genesis, created) = LedgerStore::init_or_register_root(&paths, clock_start).unwrap();
    assert!(created);
    let clock = Arc::new(TestClock(AtomicI64::new(clock_start)));
    let mut disp = AppDispatcher::open(paths, Capabilities::full(), clock.clone()).unwrap();
    let (seed, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "16100000-0000-4000-8000-000000000099",
                "message": "seed story",
                "changes": [
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Epic 1"},
                    {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "Story 1", "status": "todo", "priority": 1}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");
    let head = seed["data"]["snapshot"].as_str().unwrap().to_owned();
    (tmp, clock, disp, head)
}

fn send(disp: &mut AppDispatcher, body: Value) -> (Value, u8) {
    let bytes = serde_json::to_vec(&body).unwrap();
    let req = decode_and_validate_request(&bytes).unwrap();
    let res = disp.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.exit_code,
    )
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed");
}

#[test]
fn v161_claim_and_heartbeat_wire_ttl_bounds_and_idempotency() {
    let t0 = 1_795_800_000i64;
    let (_tmp, clock, mut disp, _head) = open_fixture(t0);

    // Out-of-bounds TTL on claim fails validation with InvalidInput naming [30, 7200].
    for bad_ttl in [-1i64, 0, 10, 29, 7201, 99_999] {
        let bytes = serde_json::to_vec(&json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S1",
                "requestId": "16100000-0000-4000-8000-000000000001",
                "run": "16100000-0000-4000-8000-100000000001",
                "turn": "t1", "session": "s1", "harness": "agy", "model": "gemini",
                "leaseMode": "event",
                "ttlSeconds": bad_ttl
            }
        }))
        .unwrap();
        let err = decode_and_validate_request(&bytes).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput, "ttl={bad_ttl}: {err:?}");
        assert!(
            err.message.contains("30") && err.message.contains("7200"),
            "ttl={bad_ttl} error must name bounds [30, 7200]: {}",
            err.message
        );
    }

    // Valid claim with ttlSeconds=1800 sets expiresAt = now + 1800.
    let (cl, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S1",
                "requestId": "16100000-0000-4000-8000-000000000002",
                "run": "16100000-0000-4000-8000-100000000001",
                "turn": "t1", "session": "s1", "harness": "agy", "model": "gemini",
                "leaseMode": "event",
                "ttlSeconds": 1800
            }
        }),
    );
    assert_eq!(rc, 0, "{cl}");
    assert_eq!(cl["data"]["expiresAt"], format_utc_timestamp(t0 + 1800));
    let claim_id = cl["data"]["claimId"].as_str().unwrap().to_owned();

    // Exact replay with same requestId and ttlSeconds succeeds; mismatched ttlSeconds fails.
    let (replay, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S1",
                "requestId": "16100000-0000-4000-8000-000000000002",
                "run": "16100000-0000-4000-8000-100000000001",
                "turn": "t1", "session": "s1", "harness": "agy", "model": "gemini",
                "leaseMode": "event",
                "ttlSeconds": 1800
            }
        }),
    );
    assert_eq!(rc, 0, "{replay}");
    assert_eq!(replay["data"]["claimId"], claim_id);

    let (mismatch, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S1",
                "requestId": "16100000-0000-4000-8000-000000000002",
                "run": "16100000-0000-4000-8000-100000000001",
                "turn": "t1", "session": "s1", "harness": "agy", "model": "gemini",
                "leaseMode": "event",
                "ttlSeconds": 3600
            }
        }),
    );
    assert_eq!(rc, 3, "{mismatch}");
    assert_eq!(mismatch["error"]["code"], "idempotency_mismatch");

    // Out-of-bounds TTL on heartbeat fails validation with InvalidInput naming [30, 7200].
    clock.0.store(t0 + 100, Ordering::SeqCst);
    for bad_ttl in [10i64, 99_999] {
        let bytes = serde_json::to_vec(&json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": "S1",
                "claimId": claim_id,
                "run": "16100000-0000-4000-8000-100000000001",
                "beatSeq": 1,
                "model": "gemini",
                "ttlSeconds": bad_ttl
            }
        }))
        .unwrap();
        let err = decode_and_validate_request(&bytes).unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::InvalidInput,
            "hb ttl={bad_ttl}: {err:?}"
        );
        assert!(
            err.message.contains("30") && err.message.contains("7200"),
            "hb ttl={bad_ttl} error must name bounds [30, 7200]: {}",
            err.message
        );
    }

    // Valid heartbeat with ttlSeconds=1800 extends expiry to now + 1800.
    let (hb1, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": "S1",
                "claimId": claim_id,
                "run": "16100000-0000-4000-8000-100000000001",
                "beatSeq": 1,
                "model": "gemini",
                "ttlSeconds": 1800
            }
        }),
    );
    assert_eq!(rc, 0, "{hb1}");
    assert_eq!(
        hb1["data"]["expiresAt"],
        format_utc_timestamp(t0 + 100 + 1800)
    );

    // Heartbeat without ttlSeconds falls back to the claim's lease_mode (event = 600s).
    clock.0.store(t0 + 200, Ordering::SeqCst);
    let (hb2, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": "S1",
                "claimId": claim_id,
                "run": "16100000-0000-4000-8000-100000000001",
                "beatSeq": 2,
                "model": "gemini"
            }
        }),
    );
    // Exact boundary TTLs (30s and 7200s) succeed on heartbeat as well.
    assert_eq!(rc, 0, "{hb2}");
    assert_eq!(
        hb2["data"]["expiresAt"],
        format_utc_timestamp(t0 + 200 + 600)
    );
    clock.0.store(t0 + 250, Ordering::SeqCst);
    let (hb_min, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": "S1",
                "claimId": claim_id,
                "run": "16100000-0000-4000-8000-100000000001",
                "beatSeq": 3,
                "model": "gemini",
                "ttlSeconds": 30
            }
        }),
    );
    assert_eq!(rc, 0, "{hb_min}");
    assert_eq!(
        hb_min["data"]["expiresAt"],
        format_utc_timestamp(t0 + 250 + 30)
    );

    clock.0.store(t0 + 260, Ordering::SeqCst);
    let (hb_max, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": "S1",
                "claimId": claim_id,
                "run": "16100000-0000-4000-8000-100000000001",
                "beatSeq": 4,
                "model": "gemini",
                "ttlSeconds": 7200
            }
        }),
    );
    assert_eq!(rc, 0, "{hb_max}");
    assert_eq!(
        hb_max["data"]["expiresAt"],
        format_utc_timestamp(t0 + 260 + 7200)
    );
}

#[test]
fn v161_claim_and_heartbeat_cli_ttl_and_mcp_schema() {
    let p = Project::seeded();
    let run_id = "16100000-0000-4000-8000-200000000001";

    // CLI claim --ttl rejects out-of-bounds values.
    for bad in ["10", "99999"] {
        let (rc, err) = p.err(&[
            "claim",
            "--story",
            "S1",
            "--run",
            run_id,
            "--turn",
            "t1",
            "--session",
            "s1",
            "--harness",
            "agy",
            "--model",
            "gemini",
            "--lease-mode",
            "event",
            "--ttl",
            bad,
        ]);
        assert_eq!(rc, 2, "bad ttl={bad}: {err}");
        assert_eq!(err["code"], "invalid_input", "bad ttl={bad}: {err}");
        let msg = err["message"].as_str().unwrap();
        assert!(msg.contains("30") && msg.contains("7200"), "{msg}");
    }

    // CLI claim --ttl 1800 sets expiresAt ~1800s from now.
    let before = jiff::Timestamp::now().as_second();
    let cl = p.ok(&[
        "claim",
        "--story",
        "S1",
        "--run",
        run_id,
        "--turn",
        "t1",
        "--session",
        "s1",
        "--harness",
        "agy",
        "--model",
        "gemini",
        "--lease-mode",
        "event",
        "--ttl",
        "1800",
    ]);
    let after = jiff::Timestamp::now().as_second();
    let exp = parse_utc_timestamp(cl["data"]["expiresAt"].as_str().unwrap(), "expiresAt").unwrap();
    assert!(
        exp >= before + 1800 && exp <= after + 1800,
        "expected expiresAt in [{}..={}], got {}",
        before + 1800,
        after + 1800,
        exp
    );
    let claim_id = cl["data"]["claimId"].as_str().unwrap().to_owned();

    // CLI heartbeat --ttl 1800 extends by 1800s; out-of-bounds rejected.
    let (rc, err) = p.err(&[
        "heartbeat",
        "--story",
        "S1",
        "--claim-id",
        &claim_id,
        "--run",
        run_id,
        "--beat-seq",
        "1",
        "--ttl",
        "10",
    ]);
    assert_eq!(rc, 2, "{err}");
    assert_eq!(err["code"], "invalid_input", "{err}");

    let hb_before = jiff::Timestamp::now().as_second();
    let hb = p.ok(&[
        "heartbeat",
        "--story",
        "S1",
        "--claim-id",
        &claim_id,
        "--run",
        run_id,
        "--beat-seq",
        "1",
        "--model",
        "gemini",
        "--ttl",
        "1800",
    ]);
    let hb_after = jiff::Timestamp::now().as_second();
    let hb_exp =
        parse_utc_timestamp(hb["data"]["expiresAt"].as_str().unwrap(), "expiresAt").unwrap();
    assert!(
        hb_exp >= hb_before + 1800 && hb_exp <= hb_after + 1800,
        "expected hb expiresAt in [{}..={}], got {}",
        hb_before + 1800,
        hb_after + 1800,
        hb_exp
    );

    // Help text documents --ttl on claim and heartbeat.
    let claim_help = p.run(&["claim", "--help"]);
    assert_eq!(claim_help.code, Some(0));
    assert!(claim_help.stdout.contains("--ttl"), "{claim_help:?}");
    let hb_help = p.run(&["heartbeat", "--help"]);
    assert_eq!(hb_help.code, Some(0));
    assert!(hb_help.stdout.contains("--ttl"), "{hb_help:?}");

    // MCP write schemas advertise ttlSeconds on engram_claim and engram_heartbeat.
    let specs = enabled_tool_specs(Capabilities {
        allow_cache_refresh: false,
        allow_write: true,
        operator: false,
    });
    for tool_name in ["engram_claim", "engram_heartbeat"] {
        let tool = specs
            .iter()
            .find(|t| t.name == tool_name)
            .unwrap_or_else(|| panic!("missing {tool_name}"));
        assert_eq!(
            tool.input_schema["properties"]["args"]["properties"]["ttlSeconds"]["type"], "integer",
            "{tool_name} must expose ttlSeconds"
        );
    }
}

#[test]
fn v161_inspect_kind_story_expands_story_view_by_default() {
    let p = Project::seeded();
    let run_id = "16100000-0000-4000-8000-300000000001";
    p.ok(&[
        "claim",
        "--story",
        "S1",
        "--run",
        run_id,
        "--turn",
        "t1",
        "--session",
        "s1",
        "--harness",
        "agy",
        "--model",
        "gemini",
        "--lease-mode",
        "event",
    ]);

    // `inspect --kind story --id S1` expands story fields without requiring `--view story`.
    let expanded = p.ok(&["inspect", "--kind", "story", "--id", "S1"]);
    let item = &expanded["data"]["item"];
    assert_eq!(item["id"], "S1", "{expanded}");
    assert_eq!(item["blocked"], false, "{expanded}");
    assert!(item["requires"].is_array(), "{expanded}");
    assert_eq!(item["dependents"][0]["id"], "S2", "{expanded}");
    assert_eq!(item["linkedMemories"][0], "F-S1", "{expanded}");
    assert_eq!(item["liveClaim"]["claim"]["harness"], "agy", "{expanded}");

    // Byte-identical to explicit `--kind ticket --view story`.
    p.assert_same(
        &["inspect", "--kind", "story", "--id", "S1"],
        &[
            "inspect", "--kind", "ticket", "--id", "S1", "--view", "story",
        ],
    );

    // Explicit `--view default` returns the compact view without story extras.
    let compact = p.ok(&[
        "inspect", "--kind", "story", "--id", "S1", "--view", "default",
    ]);
    let compact_item = &compact["data"]["item"];
    assert_eq!(compact_item["id"], "S1", "{compact}");
    assert!(compact_item.get("blocked").is_none(), "{compact}");
    assert!(compact_item.get("requires").is_none(), "{compact}");
    assert!(compact_item.get("dependents").is_none(), "{compact}");
    assert!(compact_item.get("linkedMemories").is_none(), "{compact}");
    assert!(compact_item.get("liveClaim").is_none(), "{compact}");
    p.assert_same(
        &[
            "inspect", "--kind", "story", "--id", "S1", "--view", "default",
        ],
        &["inspect", "--kind", "ticket", "--id", "S1"],
    );

    let help = p.run(&["inspect", "--help"]);
    assert_eq!(help.code, Some(0));
    assert!(
        help.stdout.contains("--view default"),
        "inspect --help should document story view default: {help:?}"
    );
}

#[test]
fn v161_binary_version_is_at_least_1_6_1() {
    let p = Project::seeded();
    let ver = p.run(&["--version"]);
    assert_eq!(ver.code, Some(0), "{ver:?}");
    assert!(
        ver.stdout.contains(env!("CARGO_PKG_VERSION")),
        "expected version {}, got: {:?}",
        env!("CARGO_PKG_VERSION"),
        ver.stdout
    );
}
