//! Engram v1.2 conformance tests: rich budgets (4k/8k/32k), independent dimension clamps,
//! over-16 KiB outlines & MCP escaped frames, 5-ready-story boot ordering, rich `latestHandoff`
//! with graceful degradation, 1,536-token pin admission & read-time retry hints, expanded write
//! limits & 256-change commits, `handoff.notes` + end-of-field secret screening + unreadable-row
//! guard, and real SQLite v2 -> v3 migration with rollback and pre-migration receipt replay.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end v1.2 conformance tests run multi-step workflows and may panic on failure"
)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::budget::{
    BudgetProfile, DEFAULT_BOOT_BYTES, DEFAULT_BOOT_TOKENS, DEFAULT_OP_BYTES, DEFAULT_OP_TOKENS,
    DEFAULT_OUTLINE_BYTES, DEFAULT_OUTLINE_TOKENS, EffectiveBudget, MAX_BUDGET_BYTES,
    MAX_BUDGET_TOKENS, MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS, PIN_ADMISSION_MAX_BYTES,
    PIN_ADMISSION_MAX_TOKENS, count_tokens, resolve_budget,
};
use engram::contract::{ErrorCode, decode_and_validate_request};
use engram::store::ledger::LedgerStore;
use engram::store::migrations::{
    LEDGER_APPLICATION_ID, LEDGER_MIGRATIONS, LEDGER_USER_VERSION, migration_checksum,
};
use engram::store::{build_project_paths, compute_project_key, compute_root_id};

struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(secs: i64) -> Self {
        Self(AtomicI64::new(secs))
    }
}

impl Clock for ManualClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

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
            "CLI non-JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, code)
}

fn open_fixture(
    clock_start: i64,
) -> (
    TempDir,
    engram::store::ProjectPaths,
    Arc<ManualClock>,
    AppDispatcher,
    String,
) {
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
    let clock = Arc::new(ManualClock::new(clock_start));
    let disp = AppDispatcher::open(paths.clone(), Capabilities::full(), clock.clone()).unwrap();
    (tmp, paths, clock, disp, genesis)
}

fn send_raw(disp: &mut AppDispatcher, body: Value) -> (String, Value, u8) {
    let bytes = serde_json::to_vec(&body).unwrap();
    let req = decode_and_validate_request(&bytes).unwrap();
    let res = disp.dispatch(req);
    let parsed = serde_json::from_str(&res.json_with_lf).unwrap();
    (res.json_with_lf, parsed, res.exit_code)
}

fn send(disp: &mut AppDispatcher, body: Value) -> (Value, u8) {
    let (_, val, rc) = send_raw(disp, body);
    (val, rc)
}

fn send_mcp(
    stdin: &mut std::process::ChildStdin,
    stdout: &mut BufReader<std::process::ChildStdout>,
    msg: Value,
) -> Value {
    let mut line = serde_json::to_string(&msg).unwrap();
    line.push('\n');
    stdin.write_all(line.as_bytes()).unwrap();
    stdin.flush().unwrap();
    let mut resp = String::new();
    stdout.read_line(&mut resp).unwrap();
    serde_json::from_str(&resp).unwrap()
}

#[test]
fn v12_budget_defaults_independent_clamps_and_floor() {
    assert_eq!(DEFAULT_BOOT_TOKENS, 4_096);
    assert_eq!(DEFAULT_BOOT_BYTES, 32_768);
    assert_eq!(PIN_ADMISSION_MAX_TOKENS, 1_536);
    assert_eq!(PIN_ADMISSION_MAX_BYTES, 12_288);
    assert_eq!(DEFAULT_OP_TOKENS, 4_096);
    assert_eq!(DEFAULT_OP_BYTES, 32_768);
    assert_eq!(DEFAULT_OUTLINE_TOKENS, 8_192);
    assert_eq!(DEFAULT_OUTLINE_BYTES, 65_536);
    assert_eq!(MAX_BUDGET_TOKENS, 32_768);
    assert_eq!(MAX_BUDGET_BYTES, 262_144);
    assert_eq!(MIN_BUDGET_TOKENS, 128);
    assert_eq!(MIN_BUDGET_BYTES, 512);

    assert_eq!(
        resolve_budget(None, None, BudgetProfile::BootOrDecay).unwrap(),
        EffectiveBudget {
            tokens: 4_096,
            bytes: 32_768
        }
    );
    assert_eq!(
        resolve_budget(None, None, BudgetProfile::Standard).unwrap(),
        EffectiveBudget {
            tokens: 4_096,
            bytes: 32_768
        }
    );
    assert_eq!(
        resolve_budget(None, None, BudgetProfile::Outline).unwrap(),
        EffectiveBudget {
            tokens: 8_192,
            bytes: 65_536
        }
    );

    // Independent dimensions: raising only tokens keeps the operation's default byte cap!
    assert_eq!(
        resolve_budget(Some(12_000), None, BudgetProfile::BootOrDecay).unwrap(),
        EffectiveBudget {
            tokens: 12_000,
            bytes: 32_768
        }
    );
    assert_eq!(
        resolve_budget(Some(99_999), None, BudgetProfile::Standard).unwrap(),
        EffectiveBudget {
            tokens: 32_768,
            bytes: 32_768
        }
    );
    assert_eq!(
        resolve_budget(None, Some(999_999), BudgetProfile::BootOrDecay).unwrap(),
        EffectiveBudget {
            tokens: 4_096,
            bytes: 262_144
        }
    );
    assert_eq!(
        resolve_budget(Some(99_999), Some(999_999), BudgetProfile::Outline).unwrap(),
        EffectiveBudget {
            tokens: 32_768,
            bytes: 262_144
        }
    );

    // Below-floor rejected independently even when the other dimension is huge.
    assert!(resolve_budget(Some(127), Some(262_144), BudgetProfile::Standard).is_err());
    assert!(resolve_budget(Some(32_768), Some(511), BudgetProfile::Standard).is_err());
    assert_eq!(
        resolve_budget(Some(128), Some(512), BudgetProfile::BootOrDecay).unwrap(),
        EffectiveBudget {
            tokens: 128,
            bytes: 512
        }
    );
}

/// True when `outline` missed the 50 ms interactive deadline and returned an empty partial.
/// `skipped.busy` is also set when a live blob changes before the reply, so the rest of the
/// shape has to match the deadline path: `ok`, not truncated, `coverage` partial, no items.
fn outline_needs_deadline_retry(out: &Value) -> bool {
    let items_empty = out["data"]["items"]
        .as_array()
        .is_some_and(|items| items.is_empty());
    let skipped = &out["data"]["skipped"];
    let deadline = skipped["busy"].as_u64().unwrap_or(0) > 0
        || skipped["discoveryLimit"].as_u64().unwrap_or(0) > 0;
    out["ok"] == true
        && out["truncated"] == false
        && out["data"]["coverage"] == "partial"
        && items_empty
        && deadline
}

#[test]
fn v12_outline_over_16kib_payload_and_mcp_escaped_outer_frame() {
    let (_tmp, paths, _clock, mut disp, _genesis) = open_fixture(1_795_700_000);

    // Generate a 60-function Rust file whose single-page outline exceeds 18 KiB (> v1.1 16 KiB max)
    // and fits comfortably inside the v1.2 default outline budget (8,192 tokens / 65,536 bytes).
    let mut src = String::from("//! Large module for v1.2 outline budget check.\n\n");
    for i in 0..60 {
        src.push_str(&format!(
            "pub fn transform_pipeline_stage_record_entry_{i:03}(\n\
                 primary_payload_buffer: &[u8],\n\
                 secondary_context_label: &str,\n\
                 checkpoint_generation_index: u64,\n\
             ) -> Result<Vec<String>, std::io::Error> {{\n\
                 let _ = (primary_payload_buffer, secondary_context_label, checkpoint_generation_index);\n\
                 Ok(Vec::new())\n\
             }}\n\n"
        ));
    }
    fs::write(paths.root_path.join("src/big_outline.rs"), &src).unwrap();

    // A saturated runner can spend the 50 ms outline deadline before tree-sitter finishes.
    // Retry that partial only; any other empty result still fails the assertions below.
    let outline_req = json!({"v": 1, "op": "outline", "args": {"path": "src/big_outline.rs"}});
    let mut attempt = send_raw(&mut disp, outline_req.clone());
    for _ in 0..7 {
        if attempt.2 != 0 || !outline_needs_deadline_retry(&attempt.1) {
            break;
        }
        attempt = send_raw(&mut disp, outline_req.clone());
    }
    let (raw, out, rc) = attempt;
    assert_eq!(rc, 0, "{out}");
    assert_eq!(
        out["truncated"], false,
        "60-symbol >16 KiB outline must not truncate under v1.2 default outline budget"
    );
    assert_eq!(out["data"]["items"].as_array().unwrap().len(), 60, "{out}");
    assert!(
        raw.len() > 16_384,
        "expected >16 KiB payload, got {} bytes",
        raw.len()
    );
    assert!(raw.len() <= 65_536);

    // Exercise real stdio MCP with the same >16 KiB payload (and fully escaped JSON-RPC outer frame).
    drop(disp);
    let mut child = Command::new(engram_bin())
        .env("ENGRAM_DATA_DIR", &paths.data_dir)
        .args(["--root", paths.root_path.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let init_r = send_mcp(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"v12-test","version":"1"}}}),
    );
    assert_eq!(
        init_r["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .unwrap();
    stdin.flush().unwrap();

    let mcp_req = json!({
        "jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"engram_outline","arguments":{"args":{"path":"src/big_outline.rs"}}}
    });
    let mut mcp_out = send_mcp(&mut stdin, &mut stdout, mcp_req.clone());
    for _ in 0..7 {
        let text = mcp_out["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        if text == raw.trim_end_matches('\n') {
            break;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(text) else {
            break;
        };
        if !outline_needs_deadline_retry(&parsed) {
            break;
        }
        mcp_out = send_mcp(&mut stdin, &mut stdout, mcp_req.clone());
    }
    assert!(
        mcp_out["error"].is_null(),
        "MCP frame must carry >16 KiB escaped outline cleanly: {mcp_out}"
    );
    assert_eq!(mcp_out["result"]["isError"], false);
    assert_eq!(
        mcp_out["result"]["content"][0]["text"].as_str().unwrap(),
        raw.trim_end_matches('\n')
    );

    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn v12_boot_five_ready_stories_ordering_packing_priority_and_snapshot_purity() {
    let (_tmp, _paths, _clock, mut disp, genesis) = open_fixture(1_795_700_000);

    let (seed, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "12000000-0000-4000-8000-000000000001",
                "message": "seed 7 ready stories across 2 epics",
                "changes": [
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Epic One"},
                    {"type": "ticket.put", "id": "E2", "kind": "epic", "title": "Epic Two"},
                    {"type": "ticket.put", "id": "S_P3_B", "kind": "story", "epic": "E1", "title": "P3 B story", "status": "todo", "priority": 3},
                    {"type": "ticket.put", "id": "S_P3_A", "kind": "story", "epic": "E1", "title": "P3 A story", "status": "todo", "priority": 3},
                    {"type": "ticket.put", "id": "S_P2_A", "kind": "story", "epic": "E2", "title": "P2 A story", "status": "todo", "priority": 2},
                    {"type": "ticket.put", "id": "S_P1_B", "kind": "story", "epic": "E1", "title": "P1 B story", "status": "todo", "priority": 1},
                    {"type": "ticket.put", "id": "S_P1_A", "kind": "story", "epic": "E2", "title": "P1 A story", "status": "todo", "priority": 1},
                    {"type": "ticket.put", "id": "S_P0_A", "kind": "story", "epic": "E1", "title": "P0 A story", "status": "todo", "priority": 0},
                    {"type": "ticket.put", "id": "S_P0_B", "kind": "story", "epic": "E2", "title": "P0 B story", "status": "todo", "priority": 0},
                    {"type": "ticket.put", "id": "S_BLK", "kind": "story", "epic": "E1", "title": "Blocked story", "status": "todo", "priority": 3},
                    {"type": "edge.add", "story": "S_BLK", "requires": "S_P3_A"},
                    {"type": "memory.put", "id": "M_HOT_1", "kind": "decision", "text": "Hot decision alpha for packing priority checks."}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");
    let head1 = seed["data"]["snapshot"].as_str().unwrap().to_owned();

    // Acquire live claim on S_P3_A -> must NOT hide S_P3_A from snapshot-pure ready queue in boot!
    let (cl, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S_P3_A",
                "requestId": "12000000-0000-4000-8000-000000000002",
                "run": "12000000-0000-4000-8000-100000000001",
                "turn": "t1", "session": "s1", "harness": "codex", "model": "gpt-6.2-astra"
            }
        }),
    );
    assert_eq!(rc, 0, "{cl}");

    // Save an open handoff so we verify live vs explicit snapshot purity and packing order.
    let (hs, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "handoff_save",
            "args": {
                "requestId": "12000000-0000-4000-8000-000000000003",
                "story": "S_P3_A",
                "summary": "Live handoff for priority ordering test",
                "nextSteps": ["Step one"]
            }
        }),
    );
    assert_eq!(rc, 0, "{hs}");

    // Global live boot: offers 5 ready stories ordered priority DESC, id ASC + latestHandoff.
    let (boot_g, rc) = send(&mut disp, json!({"v": 1, "op": "boot", "args": {}}));
    assert_eq!(rc, 0, "{boot_g}");
    let ready_ids: Vec<&str> = boot_g["data"]["ready"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ready_ids,
        vec!["S_P3_A", "S_P3_B", "S_P2_A", "S_P1_A", "S_P1_B"]
    );
    assert_eq!(boot_g["data"]["latestHandoff"]["id"], "1");
    assert_eq!(boot_g["truncated"], false);

    // Epic E1 scope: only E1's ready stories in order.
    let (boot_e1, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {"epic": "E1"}}),
    );
    assert_eq!(rc, 0, "{boot_e1}");
    let e1_ids: Vec<&str> = boot_e1["data"]["ready"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(e1_ids, vec!["S_P3_A", "S_P3_B", "S_P1_B", "S_P0_A"]);
    assert_eq!(boot_e1["data"]["focus"]["id"], "E1");
    assert_eq!(boot_e1["data"]["latestHandoff"]["id"], "1");

    // Story scope on ready S_P3_B: ONLY S_P3_B in ready (never siblings).
    let (boot_s, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {"story": "S_P3_B"}}),
    );
    assert_eq!(rc, 0, "{boot_s}");
    let s_ids: Vec<&str> = boot_s["data"]["ready"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(s_ids, vec!["S_P3_B"]);

    // Explicit snapshot boot: NEVER includes live `latestHandoff`, still returns 5 ready stories!
    let (boot_snap, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {"snapshot": head1}}),
    );
    assert_eq!(rc, 0, "{boot_snap}");
    assert!(boot_snap["data"].get("latestHandoff").is_none());
    assert_eq!(boot_snap["data"]["ready"].as_array().unwrap().len(), 5);

    // Packing priority order: pins -> focus -> 1st ready story -> latestHandoff -> remaining ready -> hot.
    // Pick a tight byte budget just large enough for envelope + 1st ready story + latestHandoff,
    // not enough for all 5 ready stories + hot memory.
    let (boot_tight, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": 4096, "bytes": 512}}),
    );
    assert_eq!(rc, 0, "{boot_tight}");
    assert_eq!(boot_tight["truncated"], true);
    let tight_ready: Vec<&str> = boot_tight["data"]["ready"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(
        tight_ready.first() == Some(&"S_P3_A"),
        "first ready story must pack ahead of remaining stories: {boot_tight}"
    );
    assert_eq!(
        boot_tight["data"]["latestHandoff"]["id"], "1",
        "latestHandoff must pack right after first ready story and ahead of remaining ready/hot: {boot_tight}"
    );
}

#[test]
fn v12_boot_rich_handoff_hint_and_graceful_degradation_500_512_600() {
    let (_tmp, paths, _clock, mut disp, genesis) = open_fixture(1_795_700_000);

    let (seed, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "12000000-0000-4000-8000-000000000010",
                "message": "seed story",
                "changes": [
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Rich Handoff"},
                    {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "Checkpoint work", "status": "doing", "priority": 2, "owner": "dev"}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");

    // Multibyte summary (~2,200 B) with UTF-8 emoji/CJK straddling 120 B and 1,024 B boundaries,
    // 5 nextSteps, 800 B multiline verification with multibyte chars straddling 512 B, and 4 KiB notes.
    let mut summary = "A".repeat(118);
    summary.push_str("🚀日本語"); // crosses byte 120
    summary.push_str(&"B".repeat(1024 - summary.len() - 2));
    summary.push_str("🚀日本語"); // crosses byte 1024
    summary.push_str(&"C".repeat(1_200));

    let mut verification = "cargo nextest run\n".to_owned();
    verification.push_str(&"V".repeat(510 - verification.len()));
    verification.push_str("🚀日本語\nsecond verification line");
    verification.push_str(&"W".repeat(300));

    let notes = format!("# Debug Notes\n\n```text\n{}\n```", "N".repeat(3_500));

    let (hs, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "handoff_save",
            "args": {
                "requestId": "12000000-0000-4000-8000-000000000011",
                "story": "S1",
                "branch": "feat/v1.2-rich-budgets",
                "summary": summary,
                "nextSteps": ["Step 1", "Step 2", "Step 3", "Step 4", "Step 5"],
                "verification": verification,
                "notes": notes
            }
        }),
    );
    assert_eq!(rc, 0, "{hs}");

    // 1. Default live boot -> rich hint: full summary, first 3 nextSteps, <=512 B verification, NO notes.
    let (boot_full, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {"story": "S1"}}),
    );
    assert_eq!(rc, 0, "{boot_full}");
    assert_eq!(boot_full["truncated"], false);
    let hint = &boot_full["data"]["latestHandoff"];
    assert_eq!(hint["id"], "1");
    assert_eq!(hint["summary"], summary);
    assert_eq!(hint["nextSteps"], json!(["Step 1", "Step 2", "Step 3"]));
    let hint_ver = hint["verification"].as_str().unwrap();
    assert!(
        hint_ver.len() <= 512 && hint_ver.len() >= 505,
        "verification must be UTF-8 scalar-capped at <=512 bytes, got {}",
        hint_ver.len()
    );
    assert!(verification.starts_with(hint_ver));
    assert!(
        hint.get("notes").is_none(),
        "boot hint must never inline notes"
    );

    // 2. Tight caller budgets (500, 512, 600 tokens) degrade gracefully without failing boot!
    for tok_cap in [600usize, 512, 500] {
        let (raw, b_tight, rc) = send_raw(
            &mut disp,
            json!({"v": 1, "op": "boot", "args": {"story": "S1"}, "budget": {"tokens": tok_cap}}),
        );
        assert_eq!(rc, 0, "boot must succeed at {tok_cap} tokens: {b_tight}");
        assert!(count_tokens(&raw) <= tok_cap);
        assert_eq!(b_tight["truncated"], true);
        let h = &b_tight["data"]["latestHandoff"];
        assert!(
            h.is_object(),
            "degraded hint should still fit at {tok_cap} tokens: {b_tight}"
        );
        let s = h["summary"].as_str().unwrap();
        assert!(
            s.len() <= 1_024,
            "degraded summary exceeded 1024 B: {}",
            s.len()
        );
        assert!(summary.starts_with(s));
        assert!(h.get("nextSteps").is_none());
        assert!(h.get("verification").is_none());
    }

    // 3. Even tighter budget where 1,024 B summary doesn't fit -> degrades to <=120 B summary!
    let (raw_120, b_120, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {"story": "S1"}, "budget": {"tokens": 200, "bytes": 512}}),
    );
    assert_eq!(rc, 0, "{b_120}");
    assert!(count_tokens(&raw_120) <= 200 && raw_120.len() <= 512);
    assert_eq!(b_120["truncated"], true);
    let h_120 = &b_120["data"]["latestHandoff"];
    assert!(h_120.is_object(), "120 B hint should fit: {b_120}");
    let s_120 = h_120["summary"].as_str().unwrap();
    assert!(s_120.len() <= 120 && s_120.len() >= 115);
    assert!(summary.starts_with(s_120));

    // 4. Ultra-tight budget where even 120 B hint cannot fit -> omits hint with truncated:true, never errors!
    let (seed_pin, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": seed["data"]["snapshot"],
                "requestId": "12000000-0000-4000-8000-000000000012",
                "message": "pin filler",
                "changes": [{
                    "type": "memory.put", "id": "P_FILL", "kind": "invariant", "pinned": true,
                    "text": "P".repeat(220)
                }]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed_pin}");
    let (raw_omit, b_omit, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {"story": "S1"}, "budget": {"tokens": 260, "bytes": 512}}),
    );
    assert_eq!(
        rc, 0,
        "optional handoff must omit rather than fail: {b_omit}"
    );
    assert!(count_tokens(&raw_omit) <= 260 && raw_omit.len() <= 512);
    assert_eq!(b_omit["truncated"], true);
    assert!(b_omit["data"].get("latestHandoff").is_none());

    // 5. CLI `--max-tokens 500` alias works end-to-end!
    drop(disp);
    let (cli_b, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &["boot", "--story", "S1", "--max-tokens", "500"],
        None,
    );
    assert_eq!(rc, 0, "{cli_b}");
    assert_eq!(cli_b["ok"], true);
}

#[test]
fn v12_pins_admission_1536_and_read_time_pins_over_budget_retry_hints() {
    let (_tmp, _paths, _clock, mut disp, genesis) = open_fixture(1_795_700_000);

    // Seed ~950 tokens of active pins (impossible in v1.1's 350-token limit, valid in v1.2's 1,536-token limit).
    let mut changes = Vec::new();
    for i in 0..8 {
        let words: Vec<String> = (0..25).map(|j| format!("inv{i}rule{j:02}")).collect();
        changes.push(json!({
            "type": "memory.put",
            "id": format!("INV_{i}"),
            "kind": "invariant",
            "pinned": true,
            "text": words.join(" ")
        }));
    }
    let (c_ok, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "12000000-0000-4000-8000-000000000020",
                "message": "seed ~850-token pin set",
                "changes": changes
            }
        }),
    );
    assert_eq!(rc, 0, "pins under 1,536 tokens must admit: {c_ok}");
    let head1 = c_ok["data"]["snapshot"].as_str().unwrap().to_owned();

    // Default boot (4,096 tokens) succeeds with all 8 pins!
    let (b_def, rc) = send(&mut disp, json!({"v": 1, "op": "boot", "args": {}}));
    assert_eq!(rc, 0, "{b_def}");
    assert_eq!(b_def["data"]["hot"].as_array().unwrap().len(), 8);

    // Requesting tight 500-token boot returns `pins_over_budget` with exact actual retry hints!
    let (b_err, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": 500}}),
    );
    assert_eq!(rc, 2, "{b_err}");
    assert_eq!(b_err["error"]["code"], "pins_over_budget");
    let needed_tok = b_err["error"]["details"]["neededTokens"].as_u64().unwrap() as usize;
    let needed_bytes = b_err["error"]["details"]["neededBytes"].as_u64().unwrap() as usize;
    assert!(
        needed_tok > 500 && needed_tok <= 1_536,
        "needed_tok={needed_tok}"
    );
    assert!(
        needed_bytes > 512 && needed_bytes <= 12_288,
        "needed_bytes={needed_bytes}"
    );

    // Retrying with exact `(neededTokens, neededBytes)` succeeds!
    let (b_retry, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": needed_tok, "bytes": needed_bytes}}),
    );
    assert_eq!(
        rc, 0,
        "retrying with neededTokens/neededBytes must succeed: {b_retry}"
    );
    assert_eq!(b_retry["data"]["hot"].as_array().unwrap().len(), 8);

    // Pushing pins past 1,536 tokens / 12,288 bytes rejects entire commit with `pin_limit`!
    let mut overflow_changes = Vec::new();
    for i in 8..20 {
        let words: Vec<String> = (0..60).map(|j| format!("ovf{i}rule{j:02}")).collect();
        overflow_changes.push(json!({
            "type": "memory.put",
            "id": format!("INV_{i}"),
            "kind": "invariant",
            "pinned": true,
            "text": words.join(" ")
        }));
    }
    let (c_ovf, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head1,
                "requestId": "12000000-0000-4000-8000-000000000021",
                "message": "overflow pin admission",
                "changes": overflow_changes
            }
        }),
    );
    assert_eq!(rc, 2, "{c_ovf}");
    assert_eq!(c_ovf["error"]["code"], "pin_limit");
    assert!(c_ovf["error"]["details"]["neededTokens"].as_u64().unwrap() > 1_536);
}

#[test]
fn v12_write_limits_exact_boundaries_and_256_commit_changes() {
    let (_tmp, _paths, _clock, mut disp, genesis) = open_fixture(1_795_700_000);

    // 1. memory.text 4096 ok / 4097 rejected; acceptance (put + patch) 4096 ok / 4097 rejected;
    //    message 512 ok / 513 rejected; title 160 ok / 161 rejected.
    let (c1, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "12000000-0000-4000-8000-000000000030",
                "message": "m".repeat(512),
                "changes": [
                    {"type": "memory.put", "id": "M4K", "kind": "finding", "text": "x".repeat(4_096)},
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "t".repeat(160)},
                    {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "s".repeat(160), "status": "doing", "priority": 1, "owner": "dev", "acceptance": "a".repeat(4_096)}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{c1}");
    let head1 = c1["data"]["snapshot"].as_str().unwrap().to_owned();

    // ticket.patch acceptance at 4096 B succeeds.
    let (c2, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head1,
                "requestId": "12000000-0000-4000-8000-000000000031",
                "message": "patch 4k acceptance",
                "changes": [
                    {"type": "ticket.patch", "id": "S1", "status": "done", "acceptance": "b".repeat(4_096)}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{c2}");
    let head2 = c2["data"]["snapshot"].as_str().unwrap().to_owned();

    // Over-limit rejections at +1 byte:
    for bad in [
        json!({"v":1,"op":"commit","args":{"expectHead":head2,"requestId":"12000000-0000-4000-8000-000000000032","message":"m".repeat(513),"changes":[]}}),
        json!({"v":1,"op":"commit","args":{"expectHead":head2,"requestId":"12000000-0000-4000-8000-000000000033","message":"ok","changes":[{"type":"memory.put","id":"X","kind":"finding","text":"x".repeat(4_097)}]}}),
        json!({"v":1,"op":"commit","args":{"expectHead":head2,"requestId":"12000000-0000-4000-8000-000000000034","message":"ok","changes":[{"type":"ticket.put","id":"E2","kind":"epic","title":"t".repeat(161)}]}}),
        json!({"v":1,"op":"commit","args":{"expectHead":head2,"requestId":"12000000-0000-4000-8000-000000000035","message":"ok","changes":[{"type":"ticket.put","id":"S2","kind":"story","epic":"E1","title":"ok","status":"todo","priority":1,"acceptance":"a".repeat(4_097)}]}}),
        json!({"v":1,"op":"commit","args":{"expectHead":head2,"requestId":"12000000-0000-4000-8000-000000000036","message":"ok","changes":[{"type":"ticket.patch","id":"S1","acceptance":"a".repeat(4_097)}]}}),
    ] {
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert_eq!(
            decode_and_validate_request(&bytes).unwrap_err().code,
            ErrorCode::InvalidInput,
            "expected InvalidInput for +1 byte over limit"
        );
    }

    // 2. 256 full-size 4,096 B memories in ONE atomic commit succeeds; 257 changes rejected!
    let changes_256: Vec<Value> = (0..256)
        .map(|i| {
            json!({
                "type": "memory.put",
                "id": format!("BATCH_{i:03}"),
                "kind": "finding",
                "text": format!("batch-{i:03}-{}", "q".repeat(4_096 - 10))
            })
        })
        .collect();
    let (c256, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head2,
                "requestId": "12000000-0000-4000-8000-000000000037",
                "message": "256 full-size memories",
                "changes": changes_256
            }
        }),
    );
    assert_eq!(rc, 0, "{c256}");
    assert_eq!(c256["data"]["applied"]["memoriesPut"], 256);

    let changes_257: Vec<Value> = (0..257)
        .map(|i| json!({"type": "memory.put", "id": format!("OVF_{i:03}"), "kind": "finding", "text": "x"}))
        .collect();
    let req_257 = serde_json::to_vec(&json!({
        "v": 1, "op": "commit",
        "args": {
            "expectHead": c256["data"]["snapshot"],
            "requestId": "12000000-0000-4000-8000-000000000038",
            "message": "257 changes must fail",
            "changes": changes_257
        }
    }))
    .unwrap();
    assert_eq!(
        decode_and_validate_request(&req_257).unwrap_err().code,
        ErrorCode::InvalidInput
    );
}

#[test]
fn v12_handoff_limits_notes_secret_at_end_and_unreadable_rejection() {
    let (_tmp, paths, _clock, mut disp, _genesis) = open_fixture(1_795_700_000);

    // 1. Exact boundary handoff_save (4096 summary, 2048 multiline verification, 16384 notes,
    //    24 completed x 512, 24 nextSteps x 512, 12 openQuestions x 512, 64 files).
    let ok_args = json!({
        "requestId": "12000000-0000-4000-8000-000000000040",
        "summary": "s".repeat(4_096),
        "completed": (0..24).map(|i| format!("c{i:02}-{}", "c".repeat(508))).collect::<Vec<_>>(),
        "nextSteps": (0..24).map(|i| format!("n{i:02}-{}", "n".repeat(508))).collect::<Vec<_>>(),
        "openQuestions": (0..12).map(|i| format!("q{i:02}-{}", "q".repeat(508))).collect::<Vec<_>>(),
        "touchedFiles": (0..64).map(|i| format!("src/mod_{i:02}.rs")).collect::<Vec<_>>(),
        "verification": format!("line1\n{}", "v".repeat(2_042)),
        "notes": format!("# Heading\n\n{}", "m".repeat(16_384 - 11))
    });
    let (hs_ok, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff_save", "args": ok_args}),
    );
    assert_eq!(rc, 0, "{hs_ok}");

    // Read back via `handoff --id 1` with larger budget -> exact notes round-trip!
    let (ho, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"id": "1"}, "budget": {"tokens": 32768, "bytes": 262144}}),
    );
    assert_eq!(rc, 0, "{ho}");
    assert_eq!(
        ho["data"]["items"][0]["notes"].as_str().unwrap().len(),
        16_384
    );
    assert_eq!(
        ho["data"]["items"][0]["completed"]
            .as_array()
            .unwrap()
            .len(),
        24
    );
    assert_eq!(
        ho["data"]["items"][0]["nextSteps"]
            .as_array()
            .unwrap()
            .len(),
        24
    );
    assert_eq!(
        ho["data"]["items"][0]["openQuestions"]
            .as_array()
            .unwrap()
            .len(),
        12
    );
    assert_eq!(
        ho["data"]["items"][0]["touchedFiles"]
            .as_array()
            .unwrap()
            .len(),
        64
    );

    // 2. +1 rejections across every handoff field:
    for bad_args in [
        json!({"requestId":"12000000-0000-4000-8000-000000000041","summary":"s".repeat(4_097)}),
        json!({"requestId":"12000000-0000-4000-8000-000000000042","summary":"ok","verification":"v".repeat(2_049)}),
        json!({"requestId":"12000000-0000-4000-8000-000000000043","summary":"ok","notes":"n".repeat(16_385)}),
        json!({"requestId":"12000000-0000-4000-8000-000000000044","summary":"ok","completed":(0..25).map(|i| format!("c{i}")).collect::<Vec<_>>()}),
        json!({"requestId":"12000000-0000-4000-8000-000000000045","summary":"ok","completed":["c".repeat(513)]}),
        json!({"requestId":"12000000-0000-4000-8000-000000000046","summary":"ok","nextSteps":(0..25).map(|i| format!("n{i}")).collect::<Vec<_>>()}),
        json!({"requestId":"12000000-0000-4000-8000-000000000047","summary":"ok","openQuestions":(0..13).map(|i| format!("q{i}")).collect::<Vec<_>>()}),
        json!({"requestId":"12000000-0000-4000-8000-000000000048","summary":"ok","touchedFiles":(0..65).map(|i| format!("src/f{i}.rs")).collect::<Vec<_>>()}),
    ] {
        let raw = serde_json::to_vec(&json!({"v":1,"op":"handoff_save","args":bad_args})).unwrap();
        assert_eq!(
            decode_and_validate_request(&raw).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    // 3. Secret at the VERY END of a 16,384-byte `notes` field -> SecretBlocked!
    let secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let mut notes_with_end_secret = "a".repeat(16_384 - secret.len() - 1);
    notes_with_end_secret.push(' ');
    notes_with_end_secret.push_str(secret);
    assert_eq!(notes_with_end_secret.len(), 16_384);
    let raw_end_sec = serde_json::to_vec(&json!({
        "v": 1, "op": "handoff_save",
        "args": {
            "requestId": "12000000-0000-4000-8000-000000000049",
            "summary": "clean summary",
            "notes": notes_with_end_secret
        }
    }))
    .unwrap();
    assert_eq!(
        decode_and_validate_request(&raw_end_sec).unwrap_err().code,
        ErrorCode::SecretBlocked
    );

    // Size checked BEFORE secret screening: 16,385-byte notes containing a secret -> InvalidInput!
    let raw_over_with_sec = serde_json::to_vec(&json!({
        "v": 1, "op": "handoff_save",
        "args": {
            "requestId": "12000000-0000-4000-8000-000000000050",
            "summary": "clean summary",
            "notes": format!("{secret} {}", "x".repeat(16_385 - secret.len() - 1))
        }
    }))
    .unwrap();
    assert_eq!(
        decode_and_validate_request(&raw_over_with_sec)
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );

    // 4. Unreadable checkpoint rejected on save: every individual field is <= its byte limit,
    //    but high-token paths + items exceed MAX_BUDGET_TOKENS (32,768) for a single-item read!
    let dense_path = "a/b/".repeat(255) + "f.rs"; // 1,024 bytes (~513 tokens each x 64 = ~32,800+ tokens!)
    assert_eq!(dense_path.len(), 1_024);
    let dense_item = "x!y@".repeat(128); // 512 bytes
    let (unreadable, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "handoff_save",
            "args": {
                "requestId": "12000000-0000-4000-8000-000000000051",
                "summary": "x!y@".repeat(1_024),
                "completed": vec![dense_item.clone(); 24],
                "nextSteps": vec![dense_item.clone(); 24],
                "openQuestions": vec![dense_item; 12],
                "touchedFiles": vec![dense_path; 64],
                "verification": "x!y@".repeat(512),
                "notes": "x!y@".repeat(4_096)
            }
        }),
    );
    assert_eq!(
        rc, 2,
        "unreadable checkpoint exceeding server max must be rejected: {unreadable}"
    );
    assert!(
        unreadable["error"]["code"] == "invalid_input"
            || unreadable["error"]["code"] == "budget_too_small",
        "unexpected error code: {unreadable}"
    );

    // Prove unreadable row was NOT persisted!
    let (ho_list, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 10}, "budget": {"tokens": 32768, "bytes": 262144}}),
    );
    assert_eq!(rc, 0, "{ho_list}");
    assert_eq!(ho_list["data"]["items"].as_array().unwrap().len(), 1);

    // 5. CLI `--notes` and `--notes-file` round-trip!
    drop(disp);
    let notes_path = paths.root_path.join("notes.md");
    fs::write(&notes_path, "## From file\n- check 1\n- check 2\n").unwrap();
    let (cli_notes, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &[
            "handoff-save",
            "--request-id",
            "12000000-0000-4000-8000-000000000052",
            "--summary",
            "CLI notes flag test",
            "--notes",
            "Inline markdown note",
        ],
        None,
    );
    assert_eq!(rc, 0, "{cli_notes}");
    let (cli_file, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &[
            "handoff-save",
            "--request-id",
            "12000000-0000-4000-8000-000000000053",
            "--summary",
            "CLI notes-file test",
            "--notes-file",
            notes_path.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(rc, 0, "{cli_file}");
    let hid = cli_file["data"]["handoffId"].as_str().unwrap();
    let (cli_get, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &["handoff", "--id", hid],
        None,
    );
    assert_eq!(rc, 0, "{cli_get}");
    assert_eq!(
        cli_get["data"]["items"][0]["notes"],
        "## From file\n- check 1\n- check 2\n"
    );

    // 6. MCP `engram_handoff_save` schema advertises `notes` and round-trips cleanly!
    let specs = engram::transport::mcp_schemas::enabled_tool_specs(Capabilities {
        allow_cache_refresh: false,
        allow_write: true,
        operator: false,
    });
    let hs_tool = specs
        .iter()
        .find(|t| t.name == "engram_handoff_save")
        .expect("engram_handoff_save must be enabled under allow_write");
    assert_eq!(
        hs_tool.input_schema["properties"]["args"]["properties"]["notes"]["type"],
        "string"
    );
}

#[test]
fn v12_real_v2_to_v3_migration_and_premigration_handoff_receipt_replay() {
    assert_eq!(LEDGER_USER_VERSION, 6);
    assert_eq!(LEDGER_MIGRATIONS.len(), 6);

    // Frozen genuine v1.1 artifacts for the exact pre-migration request below (no `notes`):
    // RFC 8785 canonical preimage and SHA-256("engram.v1.request.handoff_save" || 0x00 || json),
    // computed independently of the v1.2 hashing code so any preimage drift breaks this test.
    const FROZEN_V11_CANONICAL: &str = "{\"branch\":null,\"completed\":[],\"harness\":null,\"model\":null,\"nextSteps\":[\"Migrate v2 to v3\"],\"op\":\"handoff_save\",\"openQuestions\":[],\"session\":null,\"story\":null,\"summary\":\"Pre-migration v1.1 checkpoint\",\"supersedesId\":null,\"tokenCount\":null,\"touchedFiles\":[],\"verification\":\"cargo nextest green\"}";
    const FROZEN_V11_DIGEST: &str =
        "7a595867d225aef016d32d32675ec3b72747fca3d5f0da0e539509cdb2545459";
    let mut hasher = Sha256::new();
    hasher.update(b"engram.v1.request.handoff_save");
    hasher.update([0u8]);
    hasher.update(FROZEN_V11_CANONICAL.as_bytes());
    assert_eq!(hex::encode(hasher.finalize()), FROZEN_V11_DIGEST);

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("v2proj");
    let data = tmp.path().join("v2data");
    let backup_dir = tmp.path().join("backups");
    fs::create_dir_all(&root).unwrap();

    let (init_v, rc) = run_cli(&root, &data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");

    // Save a handoff WITHOUT notes (exact v1.1 payload) so its receipt & digest are recorded!
    let pre_req_id = "12000000-0000-4000-8000-000000000060";
    let (hs_pre, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--request-id",
            pre_req_id,
            "--summary",
            "Pre-migration v1.1 checkpoint",
            "--next-step",
            "Migrate v2 to v3",
            "--verification",
            "cargo nextest green",
        ],
        None,
    );
    assert_eq!(rc, 0, "{hs_pre}");

    // Downgrade DB to genuine v2 schema (drop `notes` column, remove v3 migration row, user_version=2).
    let canon = fs::canonicalize(&root).unwrap();
    let paths = build_project_paths(
        data.clone(),
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        let v1_cs = migration_checksum(LEDGER_MIGRATIONS[0].sql);
        let v2_cs = migration_checksum(LEDGER_MIGRATIONS[1].sql);
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TABLE settings;
             DROP INDEX idx_memory_rev_session;
             ALTER TABLE memory_rev DROP COLUMN predicate_json;
             ALTER TABLE memory_rev DROP COLUMN outcomes_json;
             ALTER TABLE memory_rev DROP COLUMN session;
             ALTER TABLE memory_rev DROP COLUMN expires_at;
             ALTER TABLE memory_rev DROP COLUMN draft;
             ALTER TABLE memory_rev DROP COLUMN extra_evidence_json;
             ALTER TABLE memory_rev DROP COLUMN evidence_span_json;
             ALTER TABLE memory_rev DROP COLUMN title;
             ALTER TABLE memory_rev DROP COLUMN scope_paths_json;
             ALTER TABLE handoffs DROP COLUMN tier;
             ALTER TABLE handoffs DROP COLUMN checks_json;
             ALTER TABLE handoffs DROP COLUMN tracked_files_json;
             ALTER TABLE handoffs DROP COLUMN git_head;
             ALTER TABLE handoffs DROP COLUMN notes;
             DELETE FROM schema_migrations WHERE version > 2;",
        )
        .unwrap();
        conn.execute(
            "UPDATE schema_migrations SET checksum = ?1 WHERE version = 1",
            params![v1_cs.as_slice()],
        )
        .unwrap();
        conn.execute(
            "UPDATE schema_migrations SET checksum = ?1 WHERE version = 2",
            params![v2_cs.as_slice()],
        )
        .unwrap();
        conn.pragma_update(None, "application_id", LEDGER_APPLICATION_ID)
            .unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
        // The stored v1.1 receipt digest must equal the frozen genuine v1.1 artifact.
        let stored: Vec<u8> = conn
            .query_row(
                "SELECT request_digest FROM requests WHERE request_id = ?1",
                params![pre_req_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hex::encode(&stored), FROZEN_V11_DIGEST);
    }

    // Opening a v2 ledger directly must fail with `migration_required` (exit 2).
    let (need_mig, rc) = run_cli(&root, &data, &["status"], None);
    assert_eq!(rc, 2, "{need_mig}");
    assert_eq!(need_mig["error"]["code"], "migration_required");

    // Run real `engram migrate --backup-dir <dir>`!
    let (mig, rc) = run_cli(
        &root,
        &data,
        &["migrate", "--backup-dir", backup_dir.to_str().unwrap()],
        None,
    );
    assert_eq!(rc, 0, "{mig}");
    assert_eq!(mig["data"]["appliedMigrations"], 4);
    assert!(Path::new(mig["data"]["backupPath"].as_str().unwrap()).exists());

    // Replay the exact pre-migration v1.1 `handoff_save` request -> exact receipt match!
    let (hs_replay, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--request-id",
            pre_req_id,
            "--summary",
            "Pre-migration v1.1 checkpoint",
            "--next-step",
            "Migrate v2 to v3",
            "--verification",
            "cargo nextest green",
        ],
        None,
    );
    assert_eq!(rc, 0, "{hs_replay}");
    assert_eq!(hs_replay, hs_pre);
    // Migration must not rewrite the frozen v1.1 digest.
    {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        let stored: Vec<u8> = conn
            .query_row(
                "SELECT request_digest FROM requests WHERE request_id = ?1",
                params![pre_req_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(hex::encode(&stored), FROZEN_V11_DIGEST);
    }

    // Same requestId WITH `notes` added -> must fail with `idempotency_mismatch`!
    let (hs_mismatch, rc) = run_cli(
        &root,
        &data,
        &[
            "handoff-save",
            "--request-id",
            pre_req_id,
            "--summary",
            "Pre-migration v1.1 checkpoint",
            "--next-step",
            "Migrate v2 to v3",
            "--verification",
            "cargo nextest green",
            "--notes",
            "Sneaky post-migration notes",
        ],
        None,
    );
    assert_eq!(rc, 3, "{hs_mismatch}");
    assert_eq!(hs_mismatch["error"]["code"], "idempotency_mismatch");

    // Reading pre-migration handoff omits absent `notes` on the wire!
    let (ho_pre, rc) = run_cli(&root, &data, &["handoff", "--id", "1"], None);
    assert_eq!(rc, 0, "{ho_pre}");
    assert!(ho_pre["data"]["items"][0].get("notes").is_none());

    let (chk, rc) = run_cli(&root, &data, &["check"], None);
    assert_eq!(rc, 0, "{chk}");
    assert_eq!(chk["data"]["integrity"], "ok");

    // Verify migration rollback leaves user_version=2 intact when a v2 DB fails mid-migration
    // (e.g. pre-existing conflicting `notes` column causes MIGRATION_V3_SQL to error transactionally).
    let rb_tmp = TempDir::new().unwrap();
    let rb_root = rb_tmp.path().join("rbproj");
    let rb_data = rb_tmp.path().join("rbdata");
    let rb_backup = rb_tmp.path().join("rbbackups");
    fs::create_dir_all(&rb_root).unwrap();
    let (rb_init, rc) = run_cli(&rb_root, &rb_data, &["init"], None);
    assert_eq!(rc, 0, "{rb_init}");
    let rb_canon = fs::canonicalize(&rb_root).unwrap();
    let rb_paths = build_project_paths(
        rb_data.clone(),
        compute_project_key(None, &rb_canon),
        compute_root_id(&rb_canon),
        rb_canon,
    );
    {
        // Leave `notes` column present while rolling `user_version` back to 2 so V3 ALTER TABLE fails!
        let conn = Connection::open(&rb_paths.ledger_db).unwrap();
        conn.execute("DELETE FROM schema_migrations WHERE version > 2", [])
            .unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
    }
    let (rb_mig, rc) = run_cli(
        &rb_root,
        &rb_data,
        &["migrate", "--backup-dir", rb_backup.to_str().unwrap()],
        None,
    );
    assert_eq!(rc, 5, "failing migration must abort with corrupt: {rb_mig}");
    assert_eq!(rb_mig["error"]["code"], "corrupt");
    {
        let conn = Connection::open(&rb_paths.ledger_db).unwrap();
        let ver: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 2, "failed migration must roll back user_version to 2");
        let mig_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM schema_migrations WHERE version = 3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mig_rows, 0, "failed migration must not record v3 row");
    }

    // Real post-DDL rollback: downgrade cleanly, then inject a failure AFTER the v3
    // `ALTER TABLE handoffs ADD COLUMN notes` succeeds (trigger aborts the v3 migration-row
    // INSERT). The atomic unit must roll the ALTER back: no half-applied `notes` column.
    {
        let conn = Connection::open(&rb_paths.ledger_db).unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TABLE settings;
             DROP INDEX idx_memory_rev_session;
             ALTER TABLE memory_rev DROP COLUMN predicate_json;
             ALTER TABLE memory_rev DROP COLUMN outcomes_json;
             ALTER TABLE memory_rev DROP COLUMN session;
             ALTER TABLE memory_rev DROP COLUMN expires_at;
             ALTER TABLE memory_rev DROP COLUMN draft;
             ALTER TABLE memory_rev DROP COLUMN extra_evidence_json;
             ALTER TABLE memory_rev DROP COLUMN evidence_span_json;
             ALTER TABLE memory_rev DROP COLUMN title;
             ALTER TABLE memory_rev DROP COLUMN scope_paths_json;
             ALTER TABLE handoffs DROP COLUMN tier;
             ALTER TABLE handoffs DROP COLUMN checks_json;
             ALTER TABLE handoffs DROP COLUMN tracked_files_json;
             ALTER TABLE handoffs DROP COLUMN git_head;
             ALTER TABLE handoffs DROP COLUMN notes;
             CREATE TRIGGER fail_v3_insert BEFORE INSERT ON schema_migrations
             WHEN NEW.version = 3 BEGIN
                 SELECT RAISE(ABORT, 'injected post-DDL migration failure');
             END;",
        )
        .unwrap();
    }
    let (rb2_mig, rc) = run_cli(
        &rb_root,
        &rb_data,
        &["migrate", "--backup-dir", rb_backup.to_str().unwrap()],
        None,
    );
    assert_eq!(rc, 5, "post-DDL failure must abort: {rb2_mig}");
    assert_eq!(rb2_mig["error"]["code"], "io_error");
    {
        let conn = Connection::open(&rb_paths.ledger_db).unwrap();
        let ver: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 2, "post-DDL failure must roll back user_version to 2");
        let notes_cols: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('handoffs') WHERE name = 'notes'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            notes_cols, 0,
            "ALTER TABLE must roll back: no half-applied notes column"
        );
        let mig_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM schema_migrations WHERE version = 3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mig_rows, 0);
        // Removing the injected failure lets the same DB migrate cleanly afterwards.
        conn.execute_batch("DROP TRIGGER fail_v3_insert;").unwrap();
    }
    let (rb3_mig, rc) = run_cli(
        &rb_root,
        &rb_data,
        &["migrate", "--backup-dir", rb_backup.to_str().unwrap()],
        None,
    );
    assert_eq!(
        rc, 0,
        "migration must succeed after removing injected failure: {rb3_mig}"
    );
    assert_eq!(rb3_mig["data"]["appliedMigrations"], 4);
    {
        let conn = Connection::open(&rb_paths.ledger_db).unwrap();
        let ver: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 6);
        let notes_cols: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('handoffs') WHERE name = 'notes'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(notes_cols, 1);
    }
}

#[test]
fn v12_boot_retry_hints_respect_wire_floors_through_dispatcher() {
    // Byte-only overflow: token-cheap, byte-heavy pin overflows the 512-byte floor cap.
    let (_tmp, _p, _c, mut disp, genesis) = open_fixture(1_795_700_000);
    let (seed, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "12000000-0000-4000-8000-000000000080",
                "message": "byte-heavy pin",
                "changes": [{"type": "memory.put", "id": "P_BYTE", "kind": "invariant", "pinned": true, "text": "a".repeat(400)}]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");
    let (err, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": 32768, "bytes": 512}}),
    );
    assert_eq!(rc, 2, "{err}");
    assert_eq!(err["error"]["code"], "pins_over_budget");
    let need_tok = err["error"]["details"]["neededTokens"].as_u64().unwrap();
    let need_bytes = err["error"]["details"]["neededBytes"].as_u64().unwrap();
    assert!(
        need_tok >= MIN_BUDGET_TOKENS as u64,
        "byte-only overflow suggested sub-floor neededTokens={need_tok}: {err}"
    );
    assert!(need_bytes > 512);
    // The exact suggested retry must pass wire validation AND succeed.
    let retry = json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": need_tok, "bytes": need_bytes}});
    let req = decode_and_validate_request(&serde_json::to_vec(&retry).unwrap()).unwrap();
    let res = disp.dispatch(req);
    assert_eq!(
        res.exit_code, 0,
        "byte-only retry rejected: {}",
        res.json_with_lf
    );

    // Token-only overflow: dense punctuation pin overflows the 128-token floor cap.
    let (_tmp2, _p2, _c2, mut disp2, genesis2) = open_fixture(1_795_700_000);
    let (seed2, rc) = send(
        &mut disp2,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis2,
                "requestId": "12000000-0000-4000-8000-000000000081",
                "message": "token-heavy pin",
                "changes": [{"type": "memory.put", "id": "P_TOK", "kind": "invariant", "pinned": true, "text": "!@#$%^&*()".repeat(26)}]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed2}");
    let (err2, rc) = send(
        &mut disp2,
        json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": 128, "bytes": 2000}}),
    );
    assert_eq!(rc, 2, "{err2}");
    assert_eq!(err2["error"]["code"], "pins_over_budget");
    let need_tok2 = err2["error"]["details"]["neededTokens"].as_u64().unwrap();
    let need_bytes2 = err2["error"]["details"]["neededBytes"].as_u64().unwrap();
    assert!(need_tok2 > 128);
    assert!(
        need_bytes2 >= MIN_BUDGET_BYTES as u64,
        "token-only overflow suggested sub-floor neededBytes={need_bytes2}: {err2}"
    );
    let retry2 = json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": need_tok2, "bytes": need_bytes2}});
    let req2 = decode_and_validate_request(&serde_json::to_vec(&retry2).unwrap()).unwrap();
    let res2 = disp2.dispatch(req2);
    assert_eq!(
        res2.exit_code, 0,
        "token-only retry rejected: {}",
        res2.json_with_lf
    );
}

/// Dense near-limit handoff args (59 high-token paths + 1-token-per-byte summary knob).
fn dense_handoff_args(pad: usize, request_id: &str) -> Value {
    json!({
        "requestId": request_id,
        "summary": "x!y@".repeat(512 + pad),
        "touchedFiles": vec!["a/b/".repeat(255) + "f.rs"; 59]
    })
}

fn dense_args_struct(pad: usize) -> engram::contract::requests::HandoffSaveArgs {
    serde_json::from_value(dense_handoff_args(
        pad,
        "12000000-0000-4000-8000-000000000091",
    ))
    .unwrap()
}

#[test]
fn v12_handoff_near_limit_resolved_paginated_row_reads_within_server_max() {
    // Find the largest accepted pad via the exported readability guard.
    let (mut lo, mut hi) = (0usize, 512usize);
    assert!(
        engram::contract::validate_handoff_readable_within_server_max(&dense_args_struct(lo))
            .is_ok()
    );
    assert!(
        engram::contract::validate_handoff_readable_within_server_max(&dense_args_struct(hi))
            .is_err()
    );
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        if engram::contract::validate_handoff_readable_within_server_max(&dense_args_struct(mid))
            .is_ok()
        {
            lo = mid;
        } else {
            hi = mid;
        }
    }

    let (_tmp, _p, _c, mut disp, _genesis) = open_fixture(1_795_700_000);
    let (r1, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff_save", "args": {"requestId": "12000000-0000-4000-8000-000000000092", "summary": "small first"}}),
    );
    assert_eq!(rc, 0, "{r1}");
    let (r2, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff_save", "args": dense_handoff_args(lo, "12000000-0000-4000-8000-000000000093")}),
    );
    assert_eq!(rc, 0, "near-limit row must be accepted: {r2}");
    // Resolve the near-limit row by superseding it with a small third row.
    let (r3, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff_save", "args": {"requestId": "12000000-0000-4000-8000-000000000094", "summary": "small third", "supersedesId": "2"}}),
    );
    assert_eq!(rc, 0, "{r3}");

    // Page 1 (limit 1): newest small row + cursor.
    let (raw1, p1, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 1, "includeResolved": true}, "budget": {"tokens": MAX_BUDGET_TOKENS, "bytes": MAX_BUDGET_BYTES}}),
    );
    assert_eq!(rc, 0, "{p1}");
    assert_eq!(p1["data"]["items"][0]["handoffId"], "3");
    let cursor = p1["data"]["nextCursor"].as_str().unwrap().to_owned();
    assert!(count_tokens(&raw1) <= MAX_BUDGET_TOKENS && raw1.len() <= MAX_BUDGET_BYTES);

    // Page 2: the near-limit RESOLVED row with resolvedAt AND a paging cursor, within server max.
    let (raw2, p2, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 1, "includeResolved": true, "cursor": cursor}, "budget": {"tokens": MAX_BUDGET_TOKENS, "bytes": MAX_BUDGET_BYTES}}),
    );
    assert_eq!(
        rc, 0,
        "near-limit resolved paginated row must read at server max: {p2}"
    );
    assert_eq!(p2["data"]["items"][0]["handoffId"], "2");
    assert!(p2["data"]["items"][0]["resolvedAt"].is_string());
    assert!(p2["data"]["nextCursor"].is_string());
    assert!(
        count_tokens(&raw2) <= MAX_BUDGET_TOKENS && raw2.len() <= MAX_BUDGET_BYTES,
        "resolved paginated envelope exceeded server max: {} tokens / {} bytes",
        count_tokens(&raw2),
        raw2.len()
    );
}

#[test]
fn v12_handoff_token_count_wire_rejects_above_i64_max() {
    // Distinct u64 values above i64::MAX must be rejected before hashing/storing (they would
    // otherwise collapse to the same digest and stored INTEGER).
    for bad in [9_223_372_036_854_775_808u64, u64::MAX] {
        let raw = serde_json::to_vec(&json!({
            "v": 1, "op": "handoff_save",
            "args": {"requestId": "12000000-0000-4000-8000-000000000095", "summary": "ok", "tokenCount": bad}
        }))
        .unwrap();
        assert_eq!(
            decode_and_validate_request(&raw).unwrap_err().code,
            ErrorCode::InvalidInput,
            "tokenCount={bad} must be rejected"
        );
    }
    // The largest wire-safe integer (2^53-1) round-trips exactly through JSON.
    let (_tmp, _p, _c, mut disp, _genesis) = open_fixture(1_795_700_000);
    let (ok, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff_save", "args": {"requestId": "12000000-0000-4000-8000-000000000096", "summary": "ok", "tokenCount": 9_007_199_254_740_991u64}}),
    );
    assert_eq!(rc, 0, "{ok}");
    let (ho, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"id": "1"}, "budget": {"tokens": MAX_BUDGET_TOKENS, "bytes": MAX_BUDGET_BYTES}}),
    );
    assert_eq!(rc, 0, "{ho}");
    assert_eq!(
        ho["data"]["items"][0]["tokenCount"].as_u64().unwrap(),
        9_007_199_254_740_991u64
    );
    // The CLI parses --token-count as u64 directly (no JSON safe-integer parse guard), so the
    // validator itself must reject i64::MAX+1 before hashing/storing instead of collapsing it.
    let (cli_bad, rc) = run_cli(
        &_p.root_path,
        &_p.data_dir,
        &[
            "handoff-save",
            "--request-id",
            "12000000-0000-4000-8000-000000000098",
            "--summary",
            "cli overflow",
            "--token-count",
            "9223372036854775808",
        ],
        None,
    );
    assert_eq!(
        rc, 2,
        "CLI tokenCount above i64::MAX must be rejected: {cli_bad}"
    );
    assert_eq!(cli_bad["error"]["code"], "invalid_input");
}

#[test]
fn v12_byte_pruning_keeps_rich_list_and_boot_packing_fast() {
    let (_tmp, _p, _c, mut disp, genesis) = open_fixture(1_795_700_000);

    // 100 rich handoff rows (~1 KiB summaries) listed under a tight 6,000-byte budget must not
    // clone & retokenize ~100 shrinking full pages (O(N^2)); byte pruning must cut straight to
    // the viable prefix.
    for i in 0..100 {
        let (r, rc) = send(
            &mut disp,
            json!({"v": 1, "op": "handoff_save", "args": {
                "requestId": format!("12000000-0000-4000-8000-{:012}", 1_000 + i),
                "summary": "s".repeat(1_000)
            }}),
        );
        assert_eq!(rc, 0, "{r}");
    }
    let start = std::time::Instant::now();
    let (raw, list, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 100}, "budget": {"tokens": 32768, "bytes": 6000}}),
    );
    let list_elapsed = start.elapsed();
    assert_eq!(rc, 0, "{list}");
    assert!(raw.len() <= 6_000);
    assert!(list["data"]["nextCursor"].is_string());
    assert!(
        list_elapsed < std::time::Duration::from_millis(500),
        "100-row rich handoff packing took {list_elapsed:?} (quadratic retokenization?)"
    );

    // Nearly-full boot packet: pins fill the byte budget; 100 byte-impossible hot candidates
    // must be skipped in O(1) each instead of retokenizing the full packet per candidate.
    let mut changes = Vec::new();
    for i in 0..3 {
        changes.push(json!({"type": "memory.put", "id": format!("PIN_{i}"), "kind": "invariant", "pinned": true, "text": "a".repeat(3_400)}));
    }
    for i in 0..100 {
        changes.push(json!({"type": "memory.put", "id": format!("HOT_{i:03}"), "kind": "finding", "text": "b".repeat(500)}));
    }
    let (seed, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "commit", "args": {
            "expectHead": genesis,
            "requestId": "12000000-0000-4000-8000-000000000097",
            "message": "pins + 100 hot candidates",
            "changes": changes
        }}),
    );
    assert_eq!(rc, 0, "{seed}");
    let (perr, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": 128, "bytes": 512}}),
    );
    assert_eq!(rc, 2, "{perr}");
    assert_eq!(perr["error"]["code"], "pins_over_budget");
    let pins_bytes = perr["error"]["details"]["neededBytes"].as_u64().unwrap();
    let start = std::time::Instant::now();
    let (braw, boot, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "boot", "args": {}, "budget": {"tokens": 32768, "bytes": pins_bytes + 60}}),
    );
    let boot_elapsed = start.elapsed();
    assert_eq!(rc, 0, "{boot}");
    assert_eq!(boot["truncated"], true);
    assert_eq!(boot["data"]["hot"].as_array().unwrap().len(), 3);
    assert!(braw.len() as u64 <= pins_bytes + 60);
    assert!(
        boot_elapsed < std::time::Duration::from_millis(500),
        "nearly-full boot packing took {boot_elapsed:?} (quadratic retokenization?)"
    );
}

#[test]
fn v12_paged_list_exact_byte_boundaries_clipped_and_final_pages() {
    let (_tmp, _p, _c, mut disp, _genesis) = open_fixture(1_795_800_000);
    for i in 0..3 {
        let (r, rc) = send(
            &mut disp,
            json!({"v": 1, "op": "handoff_save", "args": {
                "requestId": format!("12000000-0000-4000-8000-{:012}", 2_000 + i),
                "summary": format!("boundary-{i}-{}", "x".repeat(400))
            }}),
        );
        assert_eq!(rc, 0, "{r}");
    }

    // 1. Clipped page (nextCursor set, truncated:true): budgetBytes == exact serialized length
    //    must succeed with that exact page; budgetBytes - 1 must return a convergent retry hint.
    let (raw_clip, clip, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 1}, "budget": {"tokens": 32768, "bytes": MAX_BUDGET_BYTES}}),
    );
    assert_eq!(rc, 0, "{clip}");
    assert_eq!(clip["data"]["items"].as_array().unwrap().len(), 1);
    assert!(clip["data"]["nextCursor"].is_string());
    assert_eq!(clip["truncated"], true);
    let b_clip = raw_clip.len();
    assert!(
        b_clip > 513,
        "clipped page must exceed the minimum budget floor"
    );
    let (raw_exact, exact, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 1}, "budget": {"tokens": 32768, "bytes": b_clip}}),
    );
    assert_eq!(rc, 0, "exact clipped byte budget must fit: {exact}");
    assert_eq!(raw_exact, raw_clip);
    let (under, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 1}, "budget": {"tokens": 32768, "bytes": b_clip - 1}}),
    );
    assert_eq!(rc, 2, "{under}");
    assert_eq!(under["error"]["code"], "budget_too_small");
    let need = under["error"]["details"]["neededBytes"].as_u64().unwrap();
    assert_eq!(
        need as usize, b_clip,
        "retry hint must equal the exact clipped page size"
    );
    let (retry, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 1}, "budget": {"tokens": 32768, "bytes": need}}),
    );
    assert_eq!(rc, 0, "neededBytes retry must converge: {retry}");

    // 2. Final page (nextCursor:null, truncated:false): budgetBytes == exact serialized length
    //    must return ALL rows without a cursor, even though pruning once assumed a cursor.
    let (raw_final, fin, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 100}, "budget": {"tokens": 32768, "bytes": MAX_BUDGET_BYTES}}),
    );
    assert_eq!(rc, 0, "{fin}");
    assert_eq!(fin["data"]["items"].as_array().unwrap().len(), 3);
    assert!(fin["data"]["nextCursor"].is_null());
    assert_eq!(fin["truncated"], false);
    let b_final = raw_final.len();
    let (raw_fexact, fexact, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 100}, "budget": {"tokens": 32768, "bytes": b_final}}),
    );
    assert_eq!(rc, 0, "exact final-page byte budget must fit: {fexact}");
    assert_eq!(raw_fexact, raw_final);
    assert_eq!(fexact["data"]["items"].as_array().unwrap().len(), 3);
    assert!(fexact["data"]["nextCursor"].is_null());
    assert_eq!(fexact["truncated"], false);
    // One byte less: either a smaller clipped page or a convergent BudgetTooSmall retry.
    let (raw_under, under, rc) = send_raw(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {"limit": 100}, "budget": {"tokens": 32768, "bytes": b_final - 1}}),
    );
    if rc == 0 {
        assert!(raw_under.len() < b_final);
        assert!(under["data"]["items"].as_array().unwrap().len() < 3);
        assert!(under["data"]["nextCursor"].is_string());
    } else {
        assert_eq!(rc, 2, "{under}");
        assert_eq!(under["error"]["code"], "budget_too_small");
        let need = under["error"]["details"]["neededBytes"].as_u64().unwrap();
        let (retry, rc) = send(
            &mut disp,
            json!({"v": 1, "op": "handoff", "args": {"limit": 100}, "budget": {"tokens": 32768, "bytes": need}}),
        );
        assert_eq!(rc, 0, "neededBytes retry must converge: {retry}");
    }

    // 3. Single-row final page is SMALLER than any cursor-carrying page: exact bytes must still
    //    return it, and one byte less must fail with a convergent hint (no smaller page exists).
    let (_tmp2, _p2, _c2, mut disp2, _) = open_fixture(1_795_800_100);
    let (r, rc) = send(
        &mut disp2,
        json!({"v": 1, "op": "handoff_save", "args": {
            "requestId": "12000000-0000-4000-8000-000000002999",
            "summary": format!("solo-{}", "y".repeat(400))
        }}),
    );
    assert_eq!(rc, 0, "{r}");
    let (raw_one, one, rc) = send_raw(
        &mut disp2,
        json!({"v": 1, "op": "handoff", "args": {}, "budget": {"tokens": 32768, "bytes": MAX_BUDGET_BYTES}}),
    );
    assert_eq!(rc, 0, "{one}");
    assert_eq!(one["data"]["items"].as_array().unwrap().len(), 1);
    assert!(one["data"]["nextCursor"].is_null());
    assert_eq!(one["truncated"], false);
    let b_one = raw_one.len();
    assert!(b_one > 513);
    let (raw_ok, ok, rc) = send_raw(
        &mut disp2,
        json!({"v": 1, "op": "handoff", "args": {}, "budget": {"tokens": 32768, "bytes": b_one}}),
    );
    assert_eq!(rc, 0, "single-row final page at exact bytes must fit: {ok}");
    assert_eq!(raw_ok, raw_one);
    let (under, rc) = send(
        &mut disp2,
        json!({"v": 1, "op": "handoff", "args": {}, "budget": {"tokens": 32768, "bytes": b_one - 1}}),
    );
    assert_eq!(rc, 2, "{under}");
    assert_eq!(under["error"]["code"], "budget_too_small");
    let need = under["error"]["details"]["neededBytes"].as_u64().unwrap();
    assert_eq!(need as usize, b_one);
    let (retry, rc) = send(
        &mut disp2,
        json!({"v": 1, "op": "handoff", "args": {}, "budget": {"tokens": 32768, "bytes": need}}),
    );
    assert_eq!(rc, 0, "neededBytes retry must converge: {retry}");
}

#[test]
fn v12_paged_list_retry_hints_respect_wire_floors_through_dispatcher() {
    // Byte-only overflow: token-cheap repetitive summary overflows the 512-byte floor cap.
    let (_tmp, _p, _c, mut disp, _) = open_fixture(1_795_800_200);
    let (r, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff_save", "args": {
            "requestId": "12000000-0000-4000-8000-000000003001",
            "summary": "a".repeat(360)
        }}),
    );
    assert_eq!(rc, 0, "{r}");
    let (err, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "handoff", "args": {}, "budget": {"tokens": 32768, "bytes": 512}}),
    );
    assert_eq!(rc, 2, "{err}");
    assert_eq!(err["error"]["code"], "budget_too_small");
    let need_tok = err["error"]["details"]["neededTokens"].as_u64().unwrap();
    let need_bytes = err["error"]["details"]["neededBytes"].as_u64().unwrap();
    assert!(
        need_tok >= MIN_BUDGET_TOKENS as u64,
        "paged-list byte-only overflow suggested sub-floor neededTokens={need_tok}: {err}"
    );
    assert!(need_bytes > 512);
    let retry = json!({"v": 1, "op": "handoff", "args": {}, "budget": {"tokens": need_tok, "bytes": need_bytes}});
    let req = decode_and_validate_request(&serde_json::to_vec(&retry).unwrap()).unwrap();
    let res = disp.dispatch(req);
    assert_eq!(
        res.exit_code, 0,
        "paged-list retry hint rejected: {}",
        res.json_with_lf
    );

    // Token-only overflow: dense punctuation summary overflows the 128-token floor cap.
    let (_tmp2, _p2, _c2, mut disp2, _) = open_fixture(1_795_800_300);
    let (r2, rc) = send(
        &mut disp2,
        json!({"v": 1, "op": "handoff_save", "args": {
            "requestId": "12000000-0000-4000-8000-000000003002",
            "summary": "!@#$%^&*()".repeat(16)
        }}),
    );
    assert_eq!(rc, 0, "{r2}");
    let (err2, rc) = send(
        &mut disp2,
        json!({"v": 1, "op": "handoff", "args": {}, "budget": {"tokens": 128, "bytes": 4096}}),
    );
    assert_eq!(rc, 2, "{err2}");
    assert_eq!(err2["error"]["code"], "budget_too_small");
    let need_tok2 = err2["error"]["details"]["neededTokens"].as_u64().unwrap();
    let need_bytes2 = err2["error"]["details"]["neededBytes"].as_u64().unwrap();
    assert!(need_tok2 > 128);
    assert!(
        need_bytes2 >= MIN_BUDGET_BYTES as u64,
        "paged-list token-only overflow suggested sub-floor neededBytes={need_bytes2}: {err2}"
    );
    let retry2 = json!({"v": 1, "op": "handoff", "args": {}, "budget": {"tokens": need_tok2, "bytes": need_bytes2}});
    let req2 = decode_and_validate_request(&serde_json::to_vec(&retry2).unwrap()).unwrap();
    let res2 = disp2.dispatch(req2);
    assert_eq!(
        res2.exit_code, 0,
        "paged-list token-only retry hint rejected: {}",
        res2.json_with_lf
    );
}
