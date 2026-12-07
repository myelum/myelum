//! Engram v1.1 conformance tests: normalized v3 cache.db + lean call_sites, `ticket.patch`,
//! `commit --dry-run` + `applied` summary, terminal lease heartbeat audit + real v1->v2 migration,
//! higher default `outline` budget/limit, and structured session handoff clean-session loop.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end v1.1 conformance traces run multi-step workflows and may panic on failure"
)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::cache::CACHE_FORMAT_VERSION;
use engram::store::ledger::LedgerStore;
use engram::store::migrations::{LEDGER_APPLICATION_ID, LEDGER_MIGRATIONS, migration_checksum};
use engram::store::{build_project_paths, compute_project_key, compute_root_id};

struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(secs: i64) -> Self {
        Self(AtomicI64::new(secs))
    }
    fn set(&self, secs: i64) {
        self.0.store(secs, Ordering::SeqCst);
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

fn send(disp: &mut AppDispatcher, body: Value) -> (Value, u8) {
    let bytes = serde_json::to_vec(&body).unwrap();
    let req = decode_and_validate_request(&bytes).unwrap();
    let res = disp.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.exit_code,
    )
}

#[test]
fn v11_cache_v3_normalized_call_sites_pagination_and_v2_auto_rebuild() {
    let (_tmp, paths, _clock, mut disp, _genesis) = open_fixture(1_795_700_000);
    for idx in 0..4 {
        let code = format!(
            "pub fn compute_token_0_{idx}(n: usize) -> usize {{\n\
                 let a = compute_token_0(n);\n\
                 let b = compute_token_helper_v2(a);\n\
                 b + {idx}\n\
             }}\n\
             pub fn compute_token_0(x: usize) -> usize {{ x + {idx} }}\n\
             fn compute_token_helper_v2(x: usize) -> usize {{ x + 1 }}\n"
        );
        fs::write(paths.root_path.join(format!("src/mod_{idx}.rs")), code).unwrap();
    }

    let (idx_v, rc) = send(&mut disp, json!({"v":1,"op":"index","args":{}}));
    assert_eq!(rc, 0, "{idx_v}");
    assert_eq!(idx_v["data"]["indexed"], 4);

    // Inspect raw cache.db: v4 schema, declarations ONLY in `symbols`/`symbol_fts`, calls ONLY in `call_sites`!
    {
        let conn = Connection::open(&paths.cache_db).unwrap();
        let ver: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(ver, CACHE_FORMAT_VERSION);
        assert_eq!(
            ver, 5,
            "v1.6 adds file_path_fts, symbols.span_hash and full_index_at (cache format 5)"
        );
        let decl_calls: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM symbols WHERE kind = 'call'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(decl_calls, 0, "symbols table must never store call sites");
        let decl_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM symbols", [], |r| r.get(0))
            .unwrap();
        let call_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM call_sites", [], |r| r.get(0))
            .unwrap();
        assert_eq!(decl_count, 12);
        assert!(call_count >= 8, "expected >=8 call_sites, got {call_count}");
    }

    // `recall` with includeCalls:false returns ONLY declarations.
    let (decl_only, rc) = send(
        &mut disp,
        json!({"v":1,"op":"recall","args":{"query":"compute_token_0","includeCalls":false}}),
    );
    assert_eq!(rc, 0, "{decl_only}");
    let decl_items = decl_only["data"]["items"].as_array().unwrap();
    assert_eq!(decl_items.len(), 4);
    assert_eq!(decl_items[0]["kind"], "fn");

    // `recall` with includeCalls:true returns exact decls + exact calls
    // and paginates deterministically with limit=2 across both tables with zero duplicates!
    let mut cursor: Option<String> = None;
    let mut seen_locs: BTreeSet<(String, String, u64)> = BTreeSet::new();
    let mut saw_decl = false;
    let mut saw_call = false;
    let mut pages = 0usize;
    loop {
        pages += 1;
        assert!(pages <= 20, "pagination loop did not terminate");
        let mut args = json!({"query":"compute_token_0","includeCalls":true,"limit":2});
        if let Some(c) = &cursor {
            args["cursor"] = json!(c);
        }
        let (page, rc) = send(&mut disp, json!({"v":1,"op":"recall","args":args}));
        assert_eq!(rc, 0, "{page}");
        for item in page["data"]["items"].as_array().unwrap() {
            let loc = (
                item["path"].as_str().unwrap().to_owned(),
                item["kind"].as_str().unwrap().to_owned(),
                item["firstLine"].as_u64().unwrap(),
            );
            assert!(
                seen_locs.insert(loc.clone()),
                "duplicate hit across pages: {loc:?}"
            );
            if item["kind"] == "call" {
                saw_call = true;
            } else {
                saw_decl = true;
            }
        }
        cursor = page["data"]["nextCursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert!(
        saw_decl && saw_call,
        "must return both declarations and call sites"
    );
    assert_eq!(
        seen_locs.len(),
        8,
        "expected 4 decls + 4 calls, got {}",
        seen_locs.len()
    );

    // Non-exact call recall (`compute_token_helper` matches `compute_token_helper_v2` calls)!
    let (nonexact_calls, rc) = send(
        &mut disp,
        json!({"v":1,"op":"recall","args":{"query":"compute_token_helper","includeCalls":true,"limit":10}}),
    );
    assert_eq!(rc, 0, "{nonexact_calls}");
    assert_eq!(nonexact_calls["data"]["items"].as_array().unwrap().len(), 4);

    // Verify query_nonexact_calls uses indexed ordered scan without TEMP B-TREE sort!
    {
        let conn = Connection::open(&paths.cache_db).unwrap();
        let mut stmt = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT cs.rowid, f.path_key, f.blob_id, f.parser_version, cs.name, cs.enclosing_symbol, cs.first_line, cs.last_line, cs.ordinal
                 FROM files f CROSS JOIN call_sites cs ON cs.file_id = f.file_id
                 WHERE cs.name != 'x' AND INSTR(LOWER(cs.name), 'helper') > 0
                 ORDER BY f.path_key ASC, cs.first_line ASC, cs.rowid ASC",
            )
            .unwrap();
        let details: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let joined = details.join(" | ");
        assert!(
            !joined.contains("TEMP B-TREE"),
            "non-exact call query must not spill to TEMP B-TREE: {joined}"
        );
    }

    // Simulate legacy v3 cache.db -> index automatically rebuilds to v4 without disturbing ledger!
    drop(disp);
    {
        let conn = Connection::open(&paths.cache_db).unwrap();
        conn.execute(
            "UPDATE cache_meta SET format_version = 3 WHERE singleton = 1",
            [],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 3).unwrap();
    }
    let mut disp2 = AppDispatcher::open(paths.clone(), Capabilities::full(), _clock).unwrap();
    let (reidx, rc) = send(&mut disp2, json!({"v":1,"op":"index","args":{}}));
    assert_eq!(rc, 0, "{reidx}");
    assert_eq!(reidx["data"]["indexed"], 4);
    let conn = Connection::open(&paths.cache_db).unwrap();
    let ver_after: i32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(ver_after, CACHE_FORMAT_VERSION);
    assert_eq!(ver_after, 5);
}

#[test]
fn v11_ticket_patch_dry_run_and_applied_summary() {
    let (_tmp, paths, _clock, mut disp, genesis) = open_fixture(1_795_700_000);

    // Seed Epic E1 + Story S1 (todo) + Story S2 (todo)
    let (seed, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "11110000-0000-4000-8000-000000000001",
                "message": "seed tickets",
                "changes": [
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Core v1.1"},
                    {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "Patch support", "status": "todo", "priority": 1},
                    {"type": "ticket.put", "id": "S2", "kind": "story", "epic": "E1", "title": "Followup", "status": "todo", "priority": 2}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");
    assert_eq!(
        seed["data"]["applied"]["tickets"].as_array().unwrap().len(),
        3
    );
    assert!(seed["data"].get("dryRun").is_none());
    let head1 = seed["data"]["snapshot"].as_str().unwrap().to_owned();

    // Acquire live claim on S1 to test dryRun with releaseClaim.
    let (cl, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S1",
                "requestId": "11110000-0000-4000-8000-000000000002",
                "run": "22220000-0000-4000-8000-000000000001",
                "turn": "t1", "session": "s1", "harness": "pi", "model": "qwen4-max"
            }
        }),
    );
    assert_eq!(rc, 0, "{cl}");
    let claim_id = cl["data"]["claimId"].as_str().unwrap().to_owned();

    // Dry-run commit (NO requestId!) with ticket.patch + memory.put + edge.add + releaseClaim.
    let (dry, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head1,
                "message": "dry run check",
                "dryRun": true,
                "releaseClaim": {
                    "story": "S1",
                    "claimId": claim_id,
                    "run": "22220000-0000-4000-8000-000000000001"
                },
                "changes": [
                    {"type": "memory.put", "id": "D1", "kind": "decision", "text": "Use ticket.patch for state flips"},
                    {"type": "ticket.patch", "id": "S1", "status": "doing", "owner": "worker-1"},
                    {"type": "edge.add", "story": "S2", "requires": "S1"}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{dry}");
    assert_eq!(dry["data"]["dryRun"], true);
    assert_eq!(dry["data"]["parent"], head1);
    assert_eq!(dry["data"]["applied"]["memoriesPut"], 1);
    assert_eq!(dry["data"]["applied"]["edgesAdded"], 1);
    assert_eq!(dry["data"]["applied"]["claimsReleased"], 1);
    assert_eq!(dry["data"]["applied"]["tickets"][0]["action"], "patch");
    assert_eq!(dry["data"]["applied"]["tickets"][0]["status"], "doing");
    assert!(dry["data"].get("releasedEventId").is_none());

    // Prove ZERO side effects after dry-run: HEAD is still head1, claim is still active, D1 does not exist!
    let (boot_v, _) = send(&mut disp, json!({"v":1,"op":"boot","args":{}}));
    assert_eq!(boot_v["data"]["snapshot"], head1);
    let (claims_v, _) = send(&mut disp, json!({"v":1,"op":"claims","args":{}}));
    assert_eq!(claims_v["data"]["items"].as_array().unwrap().len(), 1);
    let (insp_missing, rc) = send(
        &mut disp,
        json!({"v":1,"op":"inspect","args":{"kind":"memory","id":"D1"}}),
    );
    assert_eq!(rc, 2);
    assert_eq!(insp_missing["error"]["code"], "not_found");

    // Reject invalid ticket.patch cases: empty patch, epic status patch, doing without owner, done without acceptance.
    let bad_empty = serde_json::to_vec(&json!({
        "v": 1, "op": "commit",
        "args": {"expectHead": head1, "message": "bad", "dryRun": true, "changes": [{"type":"ticket.patch","id":"S1"}]}
    })).unwrap();
    assert_eq!(
        decode_and_validate_request(&bad_empty).unwrap_err().code,
        engram::contract::ErrorCode::InvalidInput
    );

    let (bad_epic, rc) = send(
        &mut disp,
        json!({"v":1,"op":"commit","args":{"expectHead":head1,"message":"bad","dryRun":true,"changes":[{"type":"ticket.patch","id":"E1","status":"doing"}]}}),
    );
    assert_eq!(rc, 2);
    assert_eq!(bad_epic["error"]["code"], "invalid_input");

    let (bad_owner, rc) = send(
        &mut disp,
        json!({"v":1,"op":"commit","args":{"expectHead":head1,"message":"bad","dryRun":true,"changes":[{"type":"ticket.patch","id":"S1","status":"doing"}]}}),
    );
    assert_eq!(rc, 3);
    assert_eq!(bad_owner["error"]["code"], "invalid_transition");

    // Real commit via ticket.patch: S1 todo -> doing -> done, plus epic title patch!
    let (c2, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head1,
                "requestId": "11110000-0000-4000-8000-000000000003",
                "message": "start S1",
                "changes": [
                    {"type": "ticket.patch", "id": "S1", "status": "doing", "owner": "worker-1"},
                    {"type": "ticket.patch", "id": "E1", "title": "Core v1.1 Shipped"}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{c2}");
    let head2 = c2["data"]["snapshot"].as_str().unwrap().to_owned();

    // Verify S1 retained epic/title/priority while updating status+owner!
    let (insp_s1, rc) = send(
        &mut disp,
        json!({"v":1,"op":"inspect","args":{"kind":"ticket","id":"S1"}}),
    );
    assert_eq!(rc, 0, "{insp_s1}");
    assert_eq!(insp_s1["data"]["item"]["epic"], "E1");
    assert_eq!(insp_s1["data"]["item"]["title"], "Patch support");
    assert_eq!(insp_s1["data"]["item"]["priority"], 1);
    assert_eq!(insp_s1["data"]["item"]["status"], "doing");
    assert_eq!(insp_s1["data"]["item"]["owner"], "worker-1");

    // Finish S1 via ticket.patch (only id + status + acceptance!).
    let (c3, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head2,
                "requestId": "11110000-0000-4000-8000-000000000004",
                "message": "finish S1",
                "changes": [{"type": "ticket.patch", "id": "S1", "status": "done", "acceptance": "all tests green"}]
            }
        }),
    );
    assert_eq!(rc, 0, "{c3}");
    assert_eq!(c3["data"]["applied"]["claimsRevoked"], 1);
    assert!(disp.ledger().unwrap().deep_check().is_ok());

    // CLI `--dry-run` works cleanly without `--request-id`!
    let cli_changes = serde_json::to_vec(&json!([
        {"type": "ticket.patch", "id": "S2", "priority": 0}
    ]))
    .unwrap();
    let head3 = c3["data"]["snapshot"].as_str().unwrap();
    let (cli_dry, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &[
            "commit",
            "--dry-run",
            "-m",
            "cli dry",
            "--expect-head",
            head3,
        ],
        Some(&cli_changes),
    );
    assert_eq!(rc, 0, "{cli_dry}");
    assert_eq!(cli_dry["data"]["dryRun"], true);
    assert_eq!(cli_dry["data"]["applied"]["tickets"][0]["id"], "S2");
}

#[test]
fn v11_terminal_lease_heartbeat_audit_and_real_v1_to_v2_migration() {
    let (_tmp, paths, clock, mut disp, genesis) = open_fixture(1_795_700_000);

    // Seed E1 + S1 + S2
    let (seed, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "33330000-0000-4000-8000-000000000001",
                "message": "seed",
                "changes": [
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Audit"},
                    {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "One", "status": "todo", "priority": 1},
                    {"type": "ticket.put", "id": "S2", "kind": "story", "epic": "E1", "title": "Two", "status": "todo", "priority": 1}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");

    // Path A: claim -> 2 heartbeats -> release => released event carries lastHeartbeatAt + beatCount=2.
    let (c1, _) = send(
        &mut disp,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S1", "requestId": "33330000-0000-4000-8000-000000000002",
                "run": "44440000-0000-4000-8000-000000000001",
                "turn": "t1", "session": "s1", "harness": "pi", "model": "qwen4-max"
            }
        }),
    );
    let cid1 = c1["data"]["claimId"].as_str().unwrap().to_owned();
    clock.set(1_795_700_030);
    let (_, rc) = send(
        &mut disp,
        json!({"v":1,"op":"heartbeat","args":{"story":"S1","claimId":cid1,"run":"44440000-0000-4000-8000-000000000001","beatSeq":1,"model":"qwen4-max"}}),
    );
    assert_eq!(rc, 0);
    clock.set(1_795_700_060);
    let (_, rc) = send(
        &mut disp,
        json!({"v":1,"op":"heartbeat","args":{"story":"S1","claimId":cid1,"run":"44440000-0000-4000-8000-000000000001","beatSeq":2,"model":"qwen4-max"}}),
    );
    assert_eq!(rc, 0);
    clock.set(1_795_700_070);
    let (_, rc) = send(
        &mut disp,
        json!({"v":1,"op":"release","args":{"story":"S1","claimId":cid1,"run":"44440000-0000-4000-8000-000000000001","requestId":"33330000-0000-4000-8000-000000000003"}}),
    );
    assert_eq!(rc, 0);

    // Path B: claim S2 -> 1 heartbeat -> expire -> takeover => expired event carries beatCount=1 + lastHeartbeatAt.
    clock.set(1_795_700_100);
    let (c2, _) = send(
        &mut disp,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S2", "requestId": "33330000-0000-4000-8000-000000000004",
                "run": "44440000-0000-4000-8000-000000000002",
                "turn": "t1", "session": "s2", "harness": "pi", "model": "qwen4-max"
            }
        }),
    );
    let cid2 = c2["data"]["claimId"].as_str().unwrap().to_owned();
    clock.set(1_795_700_120);
    let (_, rc) = send(
        &mut disp,
        json!({"v":1,"op":"heartbeat","args":{"story":"S2","claimId":cid2,"run":"44440000-0000-4000-8000-000000000002","beatSeq":1,"model":"qwen4-max"}}),
    );
    assert_eq!(rc, 0);
    clock.set(1_795_700_300); // > 120 + 90
    let (c3, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "claim",
            "args": {
                "story": "S2", "requestId": "33330000-0000-4000-8000-000000000005",
                "run": "44440000-0000-4000-8000-000000000003",
                "turn": "t2", "session": "s3", "harness": "pi", "model": "qwen4-max"
            }
        }),
    );
    assert_eq!(rc, 0, "{c3}");
    let cid3: i64 = c3["data"]["claimId"].as_str().unwrap().parse().unwrap();
    // Path C: operator revoke on c3 with 0 heartbeats => revoked event carries beatCount=0 + lastHeartbeatAt.
    disp.ledger_mut()
        .unwrap()
        .operator_revoke("S2", cid3, &|| 1_795_700_310)
        .unwrap();

    let (act, rc) = send(
        &mut disp,
        json!({"v":1,"op":"activity","args":{"limit":50}}),
    );
    assert_eq!(rc, 0, "{act}");
    let items = act["data"]["items"].as_array().unwrap();
    let rel = items.iter().find(|e| e["kind"] == "released").unwrap();
    assert_eq!(rel["beatCount"], 2);
    assert_eq!(
        rel["lastHeartbeatAt"],
        engram::contract::format_utc_timestamp(1_795_700_060)
    );
    let exp = items.iter().find(|e| e["kind"] == "expired").unwrap();
    assert_eq!(exp["beatCount"], 1);
    assert_eq!(
        exp["lastHeartbeatAt"],
        engram::contract::format_utc_timestamp(1_795_700_120)
    );
    let rev = items.iter().find(|e| e["kind"] == "revoked").unwrap();
    assert_eq!(rev["beatCount"], 0);
    assert_eq!(
        rev["lastHeartbeatAt"],
        engram::contract::format_utc_timestamp(1_795_700_300)
    );

    // Real v1.0 -> v2 migration test via CLI `engram migrate`!
    drop(disp);
    let mig_tmp = TempDir::new().unwrap();
    let mig_root = mig_tmp.path().join("v1proj");
    let mig_data = mig_tmp.path().join("v1data");
    let mig_backup = mig_tmp.path().join("backups");
    fs::create_dir_all(&mig_root).unwrap();
    let (init_v, rc) = run_cli(&mig_root, &mig_data, &["init"], None);
    assert_eq!(rc, 0, "{init_v}");
    let canon = fs::canonicalize(&mig_root).unwrap();
    let mig_paths = build_project_paths(
        mig_data.clone(),
        compute_project_key(None, &canon),
        compute_root_id(&canon),
        canon,
    );
    // Downgrade the freshly initialized DB to a genuine v1.0 schema (exact MIGRATION_V1_SQL layout)!
    {
        let conn = Connection::open(&mig_paths.ledger_db).unwrap();
        let v1_checksum = migration_checksum(LEDGER_MIGRATIONS[0].sql);
        conn.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TABLE settings;
             DROP TABLE handoffs;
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
             ALTER TABLE activity_events DROP COLUMN last_heartbeat_at;
             ALTER TABLE activity_events DROP COLUMN beat_count;
             DELETE FROM schema_migrations WHERE version > 1;",
        )
        .unwrap();
        conn.execute(
            "UPDATE schema_migrations SET checksum = ?1 WHERE version = 1",
            params![v1_checksum.as_slice()],
        )
        .unwrap();
        conn.pragma_update(None, "application_id", LEDGER_APPLICATION_ID)
            .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
    }
    // Opening a v1 ledger directly must fail with `migration_required` (exit 2).
    let (need_mig, rc) = run_cli(&mig_root, &mig_data, &["status"], None);
    assert_eq!(rc, 2, "{need_mig}");
    assert_eq!(need_mig["error"]["code"], "migration_required");

    // Run real `engram migrate --backup-dir <dir>` (upgrades v1 -> v6 = 5 migrations)!
    let (mig_out, rc) = run_cli(
        &mig_root,
        &mig_data,
        &["migrate", "--backup-dir", mig_backup.to_str().unwrap()],
        None,
    );
    assert_eq!(rc, 0, "{mig_out}");
    assert_eq!(mig_out["data"]["appliedMigrations"], 5);
    assert!(Path::new(mig_out["data"]["backupPath"].as_str().unwrap()).exists());

    let (chk, rc) = run_cli(&mig_root, &mig_data, &["check"], None);
    assert_eq!(rc, 0, "{chk}");
    assert_eq!(chk["data"]["integrity"], "ok");
    let _ = paths;
}

#[test]
fn v11_outline_default_budget_and_limit_fit_300_line_rust_file_untruncated() {
    let (_tmp, paths, _clock, mut disp, _genesis) = open_fixture(1_795_700_000);
    let mut src = String::from("//! Synthetic 300+ line module with 32 declarations.\n\n");
    for i in 0..32 {
        src.push_str(&format!(
            "/// Helper function number {i}.\n\
             pub fn process_record_{i:02}(input: &str, count: usize) -> Result<usize, String> {{\n\
                 let len = input.len();\n\
                 if len == 0 {{\n\
                     return Err(\"empty\".to_owned());\n\
                 }}\n\
                 let acc = len + count + {i};\n\
                 Ok(acc)\n\
             }}\n\n"
        ));
    }
    assert!(src.lines().count() >= 300);
    fs::write(paths.root_path.join("src/large_mod.rs"), src).unwrap();

    let (out, rc) = send(
        &mut disp,
        json!({"v": 1, "op": "outline", "args": {"path": "src/large_mod.rs"}}),
    );
    assert_eq!(rc, 0, "{out}");
    assert_eq!(
        out["truncated"], false,
        "300-line module must not truncate under default outline budget"
    );
    assert!(out["data"]["nextCursor"].is_null());
    assert_eq!(out["data"]["items"].as_array().unwrap().len(), 32);
}

#[test]
fn v11_structured_handoff_clean_session_250k_loop_and_auto_resolve() {
    let (_tmp, paths, clock, mut disp, genesis) = open_fixture(1_795_700_000);

    // Seed Epic E1 + Story S1 (doing)
    let (seed, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "55550000-0000-4000-8000-000000000001",
                "message": "seed S1",
                "changes": [
                    {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Handoff Epic"},
                    {"type": "ticket.put", "id": "S1", "kind": "story", "epic": "E1", "title": "Build feature", "status": "doing", "priority": 1, "owner": "sess-1"}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");
    let head1 = seed["data"]["snapshot"].as_str().unwrap().to_owned();

    // Save handoff #1 at ~248k tokens.
    let (hs1, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "handoff_save",
            "args": {
                "requestId": "55550000-0000-4000-8000-000000000002",
                "story": "S1",
                "branch": "feat/clean-loop",
                "session": "sess-1",
                "harness": "antigravity",
                "model": "opus-5.5-high",
                "tokenCount": 248500,
                "summary": "Core schema complete; remaining: wire CLI flags and run wincheck.",
                "completed": ["Added handoffs table", "Added unit tests"],
                "nextSteps": ["Wire CLI flags", "Run wincheck"],
                "touchedFiles": ["src/store/handoff_store.rs", "src/transport/cli.rs"],
                "openQuestions": ["Keep default handoff limit at 5?"],
                "verification": "cargo nextest 46/46 green; wincheck UNTESTED"
            }
        }),
    );
    assert_eq!(rc, 0, "{hs1}");
    assert_eq!(hs1["data"]["handoffId"], "1");
    assert_eq!(hs1["data"]["snapshot"], head1);

    // Idempotent replay returns exact same receipt; mismatched payload fails with IdempotencyMismatch!
    let (hs1_replay, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "handoff_save",
            "args": {
                "requestId": "55550000-0000-4000-8000-000000000002",
                "story": "S1",
                "branch": "feat/clean-loop",
                "session": "sess-1",
                "harness": "antigravity",
                "model": "opus-5.5-high",
                "tokenCount": 248500,
                "summary": "Core schema complete; remaining: wire CLI flags and run wincheck.",
                "completed": ["Added handoffs table", "Added unit tests"],
                "nextSteps": ["Wire CLI flags", "Run wincheck"],
                "touchedFiles": ["src/store/handoff_store.rs", "src/transport/cli.rs"],
                "openQuestions": ["Keep default handoff limit at 5?"],
                "verification": "cargo nextest 46/46 green; wincheck UNTESTED"
            }
        }),
    );
    assert_eq!(rc, 0);
    assert_eq!(hs1_replay, hs1);
    let (hs_mismatch, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "handoff_save",
            "args": {
                "requestId": "55550000-0000-4000-8000-000000000002",
                "summary": "Different summary"
            }
        }),
    );
    assert_eq!(rc, 3);
    assert_eq!(hs_mismatch["error"]["code"], "idempotency_mismatch");

    // Secret screening rejects credentials in handoff summary AND touchedFiles!
    let bad_sec = serde_json::to_vec(&json!({
        "v": 1, "op": "handoff_save",
        "args": {
            "requestId": "55550000-0000-4000-8000-000000000099",
            "summary": "token ghp_0123456789abcdef0123456789abcdef0123"
        }
    }))
    .unwrap();
    assert_eq!(
        decode_and_validate_request(&bad_sec).unwrap_err().code,
        engram::contract::ErrorCode::SecretBlocked
    );
    let bad_file_sec = serde_json::to_vec(&json!({
        "v": 1, "op": "handoff_save",
        "args": {
            "requestId": "55550000-0000-4000-8000-000000000098",
            "summary": "clean summary",
            "touchedFiles": ["src/ghp_0123456789abcdef0123456789abcdef0123.rs"]
        }
    }))
    .unwrap();
    assert_eq!(
        decode_and_validate_request(&bad_file_sec).unwrap_err().code,
        engram::contract::ErrorCode::SecretBlocked
    );

    // Reject combining `handoff.id` with list filters (`story`, `includeResolved`, `cursor`).
    let bad_combo = serde_json::to_vec(&json!({
        "v": 1, "op": "handoff",
        "args": {"id": "1", "story": "S1"}
    }))
    .unwrap();
    assert_eq!(
        decode_and_validate_request(&bad_combo).unwrap_err().code,
        engram::contract::ErrorCode::InvalidInput
    );

    // Fresh clean session runs `boot` (strictly <= 499 tokens) -> sees `latestHandoff` pointer!
    let (boot_live, rc) = send(&mut disp, json!({"v":1,"op":"boot","args":{"story":"S1"}}));
    assert_eq!(rc, 0, "{boot_live}");
    assert_eq!(boot_live["data"]["latestHandoff"]["id"], "1");
    assert_eq!(
        boot_live["data"]["latestHandoff"]["branch"],
        "feat/clean-loop"
    );

    // Historical snapshot `boot` stays snapshot-pure (no live `latestHandoff`).
    let (boot_hist, rc) = send(
        &mut disp,
        json!({"v":1,"op":"boot","args":{"snapshot":genesis}}),
    );
    assert_eq!(rc, 0, "{boot_hist}");
    assert!(boot_hist["data"].get("latestHandoff").is_none());

    // Read full handoff via `handoff` op -> snapshotDrifted:false, all arrays intact!
    let (ho, rc) = send(
        &mut disp,
        json!({"v":1,"op":"handoff","args":{"story":"S1"}}),
    );
    assert_eq!(rc, 0, "{ho}");
    let item = &ho["data"]["items"][0];
    assert_eq!(item["handoffId"], "1");
    assert_eq!(item["snapshotDrifted"], false);
    assert_eq!(item["tokenCount"], 248500);
    assert_eq!(item["nextSteps"][0], "Wire CLI flags");
    assert_eq!(item["touchedFiles"][0], "src/store/handoff_store.rs");

    // Supersede handoff #1 with handoff #2 -> #1 auto-resolved, #2 becomes active!
    clock.set(1_795_700_600);
    let (hs2, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "handoff_save",
            "args": {
                "requestId": "55550000-0000-4000-8000-000000000003",
                "story": "S1",
                "summary": "CLI flags done; only wincheck left.",
                "nextSteps": ["Run wincheck"],
                "supersedesId": "1"
            }
        }),
    );
    assert_eq!(rc, 0, "{hs2}");
    assert_eq!(hs2["data"]["handoffId"], "2");
    assert_eq!(hs2["data"]["supersededId"], "1");

    let (boot_after_sup, _) = send(&mut disp, json!({"v":1,"op":"boot","args":{"story":"S1"}}));
    assert_eq!(boot_after_sup["data"]["latestHandoff"]["id"], "2");

    // Complete S1 via ticket.patch -> handoff #2 auto-resolves, boot is clean, drift detected on old ID!
    clock.set(1_795_701_200);
    let (done_c, rc) = send(
        &mut disp,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head1,
                "requestId": "55550000-0000-4000-8000-000000000004",
                "message": "complete S1",
                "changes": [{"type":"ticket.patch","id":"S1","status":"done","acceptance":"wincheck green"}]
            }
        }),
    );
    assert_eq!(rc, 0, "{done_c}");
    assert_eq!(done_c["data"]["applied"]["handoffsResolved"], 1);

    let (boot_clean, _) = send(&mut disp, json!({"v":1,"op":"boot","args":{}}));
    assert!(boot_clean["data"].get("latestHandoff").is_none());

    let (ho_hist, _) = send(&mut disp, json!({"v":1,"op":"handoff","args":{"id":"2"}}));
    assert_eq!(ho_hist["data"]["items"][0]["snapshotDrifted"], true);
    assert!(ho_hist["data"]["items"][0]["resolvedAt"].is_string());

    // CLI handoff-save + handoff smoke test!
    let (cli_hs, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &[
            "handoff-save",
            "--request-id",
            "55550000-0000-4000-8000-000000000005",
            "--summary",
            "CLI orchestrator checkpoint at 250k tokens",
            "--token-count",
            "250000",
            "--next-step",
            "Start clean session and run engram boot",
            "--file",
            "src/lib.rs",
        ],
        None,
    );
    assert_eq!(rc, 0, "{cli_hs}");
    let (cli_read, rc) = run_cli(&paths.root_path, &paths.data_dir, &["handoff"], None);
    assert_eq!(rc, 0, "{cli_read}");
    assert_eq!(cli_read["data"]["items"][0]["tokenCount"], 250000);
    let (st, rc) = run_cli(&paths.root_path, &paths.data_dir, &["status"], None);
    assert_eq!(rc, 0, "{st}");
    assert_eq!(st["data"]["openHandoffs"], 1);

    // Cross-epoch fencing: rollback increments epoch (1 -> 2), so superseding epoch-1 handoff #3 fails!
    let cli_ho_id = cli_hs["data"]["handoffId"].as_str().unwrap().to_owned();
    let head_done = done_c["data"]["snapshot"].as_str().unwrap().to_owned();
    let (rb, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &[
            "rollback",
            "--expect-head",
            &head_done,
            "--request-id",
            "55550000-0000-4000-8000-000000000007",
            "--target",
            &genesis,
        ],
        None,
    );
    assert_eq!(rc, 0, "{rb}");
    let (cross_ep, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &[
            "handoff-save",
            "--request-id",
            "55550000-0000-4000-8000-000000000006",
            "--summary",
            "attempt cross-epoch supersede",
            "--supersedes-id",
            &cli_ho_id,
        ],
        None,
    );
    assert_eq!(rc, 2, "{cross_ep}");
    assert_eq!(cross_ep["error"]["code"], "not_found");
    // Epoch-1 handoff remains untouched (still unresolved)!
    let (old_ho, rc) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &["handoff", "--id", &cli_ho_id],
        None,
    );
    assert_eq!(rc, 0, "{old_ho}");
    assert!(old_ho["data"]["items"][0]["resolvedAt"].is_null());
}

#[test]
fn v11_index_all_sweeps_over_64_files_prunes_deleted_and_rejects_conflicts() {
    let (_tmp, paths, _clock, mut disp, _genesis) = open_fixture(1_795_700_000);
    for idx in 0..75_u32 {
        fs::write(
            paths.root_path.join(format!("src/file_{idx:03}.rs")),
            format!("pub fn sweep_fn_{idx:03}() -> u32 {{ {idx} }}\n"),
        )
        .unwrap();
    }

    // `index --all` via JSON RequestV1 indexes all 75 files (> INDEX_PAGE_SIZE=64) in ONE call!
    let (res_all, rc) = send(&mut disp, json!({"v":1,"op":"index","args":{"all":true}}));
    assert_eq!(rc, 0, "{res_all}");
    assert_eq!(res_all["data"]["checked"], 75, "{res_all}");
    assert_eq!(res_all["data"]["indexed"], 75, "{res_all}");
    assert!(res_all["data"]["nextCursor"].is_null(), "{res_all}");
    assert_eq!(res_all["truncated"], false, "{res_all}");

    // Verify last file (#74, beyond page 1) is searchable via recall immediately!
    let (rec_last, rc) = send(
        &mut disp,
        json!({"v":1,"op":"recall","args":{"query":"sweep_fn_074"}}),
    );
    assert_eq!(rc, 0, "{rec_last}");
    assert_eq!(rec_last["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(rec_last["data"]["items"][0]["name"], "sweep_fn_074");

    // Delete 3 files and run CLI `engram index --all` -> prunes deleted rows from cache.db!
    for idx in [0_u32, 35, 74] {
        fs::remove_file(paths.root_path.join(format!("src/file_{idx:03}.rs"))).unwrap();
    }
    let (cli_all, cli_rc) = run_cli(&paths.root_path, &paths.data_dir, &["index", "--all"], None);
    assert_eq!(cli_rc, 0, "{cli_all}");
    assert_eq!(cli_all["data"]["checked"], 72, "{cli_all}");
    assert!(cli_all["data"]["nextCursor"].is_null(), "{cli_all}");

    {
        let conn = Connection::open(&paths.cache_db).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 72, "deleted files must be pruned after index --all");
    }

    // Mutually exclusive: all + path and all + cursor must fail with InvalidInput!
    let err_path = decode_and_validate_request(
        br#"{"v":1,"op":"index","args":{"all":true,"path":"src/file_001.rs"}}"#,
    )
    .unwrap_err();
    assert_eq!(err_path.code, engram::contract::ErrorCode::InvalidInput);

    let err_cursor = decode_and_validate_request(
        br#"{"v":1,"op":"index","args":{"all":true,"cursor":"opaque"}}"#,
    )
    .unwrap_err();
    assert_eq!(err_cursor.code, engram::contract::ErrorCode::InvalidInput);

    let (cli_conflict_p, rc_p) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &["index", "--all", "--path", "src/file_001.rs"],
        None,
    );
    assert_eq!(rc_p, 2, "{cli_conflict_p}");
    assert_eq!(cli_conflict_p["error"]["code"], "invalid_input");

    let (cli_conflict_c, rc_c) = run_cli(
        &paths.root_path,
        &paths.data_dir,
        &["index", "--all", "--cursor", "opaque"],
        None,
    );
    assert_eq!(rc_c, 2, "{cli_conflict_c}");
    assert_eq!(cli_conflict_c["error"]["code"], "invalid_input");

    // Verify paged `index` across 2 pages (72 -> delete 1 -> 71 files: 64 + 7) keeps page 1 rows
    // intact AND prunes the deleted file on page 2 while reusing the single enumeration!
    fs::remove_file(paths.root_path.join("src/file_005.rs")).unwrap();
    let (p1, rc1) = send(&mut disp, json!({"v":1,"op":"index","args":{}}));
    assert_eq!(rc1, 0, "{p1}");
    assert_eq!(p1["data"]["checked"], 64, "{p1}");
    let next_cur = p1["data"]["nextCursor"]
        .as_str()
        .expect("71 files paged must emit nextCursor on page 1")
        .to_owned();
    let (p2, rc2) = send(
        &mut disp,
        json!({"v":1,"op":"index","args":{"cursor":next_cur}}),
    );
    assert_eq!(rc2, 0, "{p2}");
    assert_eq!(p2["data"]["checked"], 7, "{p2}");
    assert!(p2["data"]["nextCursor"].is_null(), "{p2}");
    {
        let conn = Connection::open(&paths.cache_db).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            count, 71,
            "final page prune must remove deleted file without losing page 1 rows"
        );
    }

    // Verify MCP tool schema exposes boolean `all` property on `engram_index`!
    let specs = engram::transport::mcp_schemas::enabled_tool_specs(Capabilities {
        allow_cache_refresh: true,
        allow_write: false,
        operator: false,
    });
    let idx_tool = specs
        .iter()
        .find(|t| t.name == "engram_index")
        .expect("engram_index must be listed when allow_cache_refresh=true");
    assert_eq!(
        idx_tool.input_schema["properties"]["args"]["properties"]["all"]["type"],
        "boolean"
    );
}

#[test]
fn v11_non_racy_stat_skip_and_explicit_path_always_rehashes() {
    use std::fs::File;
    use std::time::{Duration, UNIX_EPOCH};

    let now_secs = 1_800_000_000_i64;
    let (_tmp, paths, _clock, mut disp, _genesis) = open_fixture(now_secs);

    let old_path = paths.root_path.join("src/old_file.rs");
    let fresh_path = paths.root_path.join("src/fresh_file.rs");
    let old_v1 = "pub fn old_symbol_v1() -> u32 { 1 }\n";
    let old_v2 = "pub fn old_symbol_v2() -> u32 { 2 }\n";
    let fresh_v1 = "pub fn fresh_symbol_v1() -> u32 { 1 }\n";
    let fresh_v2 = "pub fn fresh_symbol_v2() -> u32 { 2 }\n";
    assert_eq!(old_v1.len(), old_v2.len());
    assert_eq!(fresh_v1.len(), fresh_v2.len());

    let old_mtime = UNIX_EPOCH + Duration::from_secs((now_secs - 60) as u64);
    let same_sec_mtime = UNIX_EPOCH + Duration::from_secs(now_secs as u64);

    fs::write(&old_path, old_v1).unwrap();
    File::options()
        .write(true)
        .open(&old_path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    fs::write(&fresh_path, fresh_v1).unwrap();
    File::options()
        .write(true)
        .open(&fresh_path)
        .unwrap()
        .set_modified(same_sec_mtime)
        .unwrap();

    // First full sweep indexes both files.
    let (idx1, rc1) = send(&mut disp, json!({"v":1,"op":"index","args":{"all":true}}));
    assert_eq!(rc1, 0, "{idx1}");
    assert_eq!(idx1["data"]["checked"], 2);
    assert_eq!(idx1["data"]["indexed"], 2);

    // Direct check of `can_stat_skip_bulk_file`: old file (< now_secs) skips, same-sec does NOT!
    {
        let root_fs_id = engram::store::path_fs_identity(&paths.root_path).unwrap();
        let root_handle =
            engram::source::paths::RootHandle::open(paths.root_path.clone(), &root_fs_id).unwrap();
        let cache = match engram::store::cache::WorktreeCache::open_existing(
            &paths.cache_db,
            disp.ledger().unwrap().project_id(),
            &paths.root_id,
            true,
        )
        .unwrap()
        {
            engram::store::cache::CacheOpenResult::Ready(c) => c,
            _ => panic!("expected ready cache"),
        };
        let old_row = cache.get_file("src/old_file.rs").unwrap().unwrap();
        let fresh_row = cache.get_file("src/fresh_file.rs").unwrap().unwrap();
        assert!(engram::source::discovery::can_stat_skip_bulk_file(
            &root_handle,
            "src/old_file.rs",
            None,
            Some(&old_row),
            now_secs,
        ));
        assert!(
            !engram::source::discovery::can_stat_skip_bulk_file(
                &root_handle,
                "src/old_file.rs",
                Some("deadbeef"),
                Some(&old_row),
                now_secs,
            ),
            "index_oid mismatch must disable stat-skip"
        );
        assert!(
            !engram::source::discovery::can_stat_skip_bulk_file(
                &root_handle,
                "src/fresh_file.rs",
                None,
                Some(&fresh_row),
                now_secs,
            ),
            "same-second mtime must NEVER stat-skip"
        );
    }

    // Same-size, same-mtime edit on BOTH files:
    // - `old_file.rs` keeps mtime = now_secs - 60 -> bulk sweep stat-skips it without hashing!
    // - `fresh_file.rs` keeps mtime = now_secs -> bulk sweep MUST re-hash and re-index it!
    fs::write(&old_path, old_v2).unwrap();
    File::options()
        .write(true)
        .open(&old_path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    fs::write(&fresh_path, fresh_v2).unwrap();
    File::options()
        .write(true)
        .open(&fresh_path)
        .unwrap()
        .set_modified(same_sec_mtime)
        .unwrap();

    let (idx2, rc2) = send(&mut disp, json!({"v":1,"op":"index","args":{"all":true}}));
    assert_eq!(rc2, 0, "{idx2}");
    assert_eq!(idx2["data"]["checked"], 2);
    assert_eq!(
        idx2["data"]["indexed"], 1,
        "only same-second fresh_file.rs must be re-indexed; old_file.rs is stat-skipped: {idx2}"
    );
    {
        let conn = Connection::open(&paths.cache_db).unwrap();
        let has_fresh_v2: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM symbols WHERE name = 'fresh_symbol_v2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let has_old_v1: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM symbols WHERE name = 'old_symbol_v1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_fresh_v2, 1, "same-second edit must be re-indexed");
        assert_eq!(
            has_old_v1, 1,
            "non-racy old file must have been stat-skipped without reading bytes"
        );
    }

    // Explicit `index --path src/old_file.rs` MUST NEVER stat-skip: always hashes live bytes!
    let (idx_path, rc_path) = send(
        &mut disp,
        json!({"v":1,"op":"index","args":{"path":"src/old_file.rs"}}),
    );
    assert_eq!(rc_path, 0, "{idx_path}");
    assert_eq!(idx_path["data"]["indexed"], 1, "{idx_path}");
    {
        let conn = Connection::open(&paths.cache_db).unwrap();
        let has_old_v2: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM symbols WHERE name = 'old_symbol_v2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            has_old_v2, 1,
            "explicit index --path must always hash live bytes"
        );
    }
}

#[test]
fn v11_batched_publish_fences_per_row_and_advances_generation_once() {
    use engram::store::cache::{CacheOpenResult, CachedFileRow, CachedSymbolRow, WorktreeCache};
    use engram::store::cache_ops::PendingFilePublish;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("cache/cache.db");
    let mut cache = match WorktreeCache::open_or_rebuild_quiesced(&db_path, "p1", "r1").unwrap() {
        CacheOpenResult::Ready(c) => c,
        _ => panic!("expected ready cache"),
    };
    let gen0 = cache.read_meta().unwrap().generation;

    let make_item =
        |path: &str, blob: &str, sym: &str, expected_gen: Option<u64>| PendingFilePublish {
            expected_file_gen: expected_gen,
            file: CachedFileRow {
                path_key: path.to_owned(),
                display_path: path.to_owned(),
                handle_identity: format!("unix:1:{}", path.len()),
                size: 32,
                mtime_ns: 1_795_700_000_000_000_000,
                index_oid: None,
                blob_id: blob.to_owned(),
                parser_version: 1,
                state: "ok".to_owned(),
                file_gen: expected_gen.unwrap_or(0),
                indexed_at: 1_795_700_000,
                payload_bytes: 128,
            },
            symbols: vec![CachedSymbolRow {
                rowid: 0,
                path_key: path.to_owned(),
                blob_id: blob.to_owned(),
                parser_version: 1,
                kind: "fn".to_owned(),
                is_call: false,
                name: sym.to_owned(),
                enclosing_symbol: None,
                signature: format!("pub fn {sym}()"),
                first_line: 1,
                last_line: 1,
                ordinal: 0,
                span_hash: None,
            }],
        };

    let batch1 = vec![
        make_item("src/a.rs", "sha256:aaa1", "fn_a1", None),
        make_item("src/b.rs", "sha256:bbb1", "fn_b1", None),
        make_item("src/c.rs", "sha256:ccc1", "fn_c1", None),
    ];
    let res1 = cache.publish_file_symbols_batch(&batch1).unwrap();
    assert_eq!(res1.published, 3);
    assert_eq!(res1.busy_or_raced, 0);
    assert_eq!(res1.root_generation, Some(gen0 + 1));
    assert_eq!(
        cache.read_meta().unwrap().generation,
        gen0 + 1,
        "batch commit must advance cache_meta.generation exactly once"
    );

    let fg_a = cache.get_file("src/a.rs").unwrap().unwrap().file_gen;
    let fg_b = cache.get_file("src/b.rs").unwrap().unwrap().file_gen;
    let fg_c = cache.get_file("src/c.rs").unwrap().unwrap().file_gen;
    assert!(fg_a < fg_b && fg_b < fg_c, "file_gen must be monotonic");

    // Batch 2: valid update on a.rs, stale/raced fence on b.rs, duplicate on a.rs, new d.rs!
    let batch2 = vec![
        make_item("src/a.rs", "sha256:aaa2", "fn_a2", Some(fg_a)),
        make_item(
            "src/b.rs",
            "sha256:bbb_stale",
            "fn_b_stale",
            Some(fg_b + 99),
        ),
        make_item("src/a.rs", "sha256:aaa_dup", "fn_a_dup", Some(fg_a)),
        make_item("src/d.rs", "sha256:ddd1", "fn_d1", None),
    ];
    let res2 = cache.publish_file_symbols_batch(&batch2).unwrap();
    assert_eq!(res2.published, 2);
    assert_eq!(res2.busy_or_raced, 2);
    assert_eq!(res2.root_generation, Some(gen0 + 2));

    assert_eq!(
        cache.get_file("src/a.rs").unwrap().unwrap().blob_id,
        "sha256:aaa2"
    );
    assert_eq!(
        cache.get_file("src/b.rs").unwrap().unwrap().blob_id,
        "sha256:bbb1",
        "raced file b.rs must retain its untouched prior blob"
    );
    assert_eq!(
        cache.get_file("src/d.rs").unwrap().unwrap().blob_id,
        "sha256:ddd1"
    );
}

#[cfg(unix)]
#[test]
fn v11_stat_skip_rejects_intermediate_symlink_swap_and_evicts() {
    use std::fs::File;
    use std::time::{Duration, UNIX_EPOCH};

    let now_secs = 1_800_000_000_i64;
    let (tmp, paths, _clock, mut disp, _genesis) = open_fixture(now_secs);

    fs::create_dir_all(paths.root_path.join("src/sub")).unwrap();
    let target_file = paths.root_path.join("src/sub/mod.rs");
    fs::write(&target_file, "pub fn confined_fn() -> u32 { 7 }\n").unwrap();
    let old_mtime = UNIX_EPOCH + Duration::from_secs((now_secs - 120) as u64);
    File::options()
        .write(true)
        .open(&target_file)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();

    let (idx1, rc1) = send(&mut disp, json!({"v":1,"op":"index","args":{"all":true}}));
    assert_eq!(rc1, 0, "{idx1}");
    assert_eq!(idx1["data"]["indexed"], 1);

    let root_fs_id = engram::store::path_fs_identity(&paths.root_path).unwrap();
    let root_handle =
        engram::source::paths::RootHandle::open(paths.root_path.clone(), &root_fs_id).unwrap();
    let cached_row = {
        let cache = match engram::store::cache::WorktreeCache::open_existing(
            &paths.cache_db,
            disp.ledger().unwrap().project_id(),
            &paths.root_id,
            true,
        )
        .unwrap()
        {
            engram::store::cache::CacheOpenResult::Ready(c) => c,
            _ => panic!("expected ready cache"),
        };
        cache.get_file("src/sub/mod.rs").unwrap().unwrap()
    };
    assert!(
        engram::source::discovery::can_stat_skip_bulk_file(
            &root_handle,
            "src/sub/mod.rs",
            None,
            Some(&cached_row),
            now_secs,
        ),
        "real directory file older than now_secs and indexed_at should fast-skip before swap"
    );

    // Swap `src/sub` to a same-FS symlink pointing outside root (exact same inode/size/mtime!).
    let outside_sub = tmp.path().join("outside_sub");
    fs::rename(paths.root_path.join("src/sub"), &outside_sub).unwrap();
    std::os::unix::fs::symlink(&outside_sub, paths.root_path.join("src/sub")).unwrap();

    assert!(
        !engram::source::discovery::can_stat_skip_bulk_file(
            &root_handle,
            "src/sub/mod.rs",
            None,
            Some(&cached_row),
            now_secs,
        ),
        "intermediate symlink swap must NEVER stat-skip even when leaf inode/mtime match"
    );

    // Explicit path index must report `denied` and evict the stale cached row!
    let (idx_denied, rc_d) = send(
        &mut disp,
        json!({"v":1,"op":"index","args":{"path":"src/sub/mod.rs"}}),
    );
    assert_eq!(rc_d, 0, "{idx_denied}");
    assert_eq!(idx_denied["data"]["skipped"]["denied"], 1, "{idx_denied}");
    let conn = Connection::open(&paths.cache_db).unwrap();
    let remaining: i64 = conn
        .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        remaining, 0,
        "symlink-swapped file must be evicted from cache.db"
    );
}

#[test]
fn v11_racy_same_second_edit_not_skipped_after_clock_advances() {
    use std::fs::File;
    use std::time::{Duration, UNIX_EPOCH};

    let t0 = 1_800_000_000_i64;
    let (_tmp, paths, clock, mut disp, _genesis) = open_fixture(t0);

    let racy_path = paths.root_path.join("src/racy.rs");
    let v1 = "pub fn racy_symbol_v1() -> u32 { 1 }\n";
    let v2 = "pub fn racy_symbol_v2() -> u32 { 2 }\n";
    assert_eq!(v1.len(), v2.len());
    let t0_mtime = UNIX_EPOCH + Duration::from_secs(t0 as u64);

    fs::write(&racy_path, v1).unwrap();
    File::options()
        .write(true)
        .open(&racy_path)
        .unwrap()
        .set_modified(t0_mtime)
        .unwrap();

    // First index runs in the SAME second `t0` -> row.indexed_at == t0, mtime_secs == t0 (racy!).
    let (idx1, rc1) = send(&mut disp, json!({"v":1,"op":"index","args":{"all":true}}));
    assert_eq!(rc1, 0, "{idx1}");
    assert_eq!(idx1["data"]["indexed"], 1);

    // Same-second in-place edit preserving exact byte length and mtime == t0.
    fs::write(&racy_path, v2).unwrap();
    File::options()
        .write(true)
        .open(&racy_path)
        .unwrap()
        .set_modified(t0_mtime)
        .unwrap();

    // Advance clock to t0 + 60: mtime_secs < now_secs is NOW true, BUT mtime_secs == row.indexed_at!
    let t1 = t0 + 60;
    clock.set(t1);

    let root_fs_id = engram::store::path_fs_identity(&paths.root_path).unwrap();
    let root_handle =
        engram::source::paths::RootHandle::open(paths.root_path.clone(), &root_fs_id).unwrap();
    let cached_row = {
        let cache = match engram::store::cache::WorktreeCache::open_existing(
            &paths.cache_db,
            disp.ledger().unwrap().project_id(),
            &paths.root_id,
            true,
        )
        .unwrap()
        {
            engram::store::cache::CacheOpenResult::Ready(c) => c,
            _ => panic!("expected ready cache"),
        };
        cache.get_file("src/racy.rs").unwrap().unwrap()
    };
    assert!(
        !engram::source::discovery::can_stat_skip_bulk_file(
            &root_handle,
            "src/racy.rs",
            None,
            Some(&cached_row),
            t1,
        ),
        "mtime_secs == row.indexed_at must NOT stat-skip even after now_secs advances"
    );

    let (idx2, rc2) = send(&mut disp, json!({"v":1,"op":"index","args":{"all":true}}));
    assert_eq!(rc2, 0, "{idx2}");
    assert_eq!(
        idx2["data"]["indexed"], 1,
        "racy same-second edit must be re-indexed after clock advances: {idx2}"
    );
    let conn = Connection::open(&paths.cache_db).unwrap();
    let has_v2: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM symbols WHERE name = 'racy_symbol_v2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(has_v2, 1, "racy_symbol_v2 must be indexed into cache.db");
}
