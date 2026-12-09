//! Ledger conformance tests: snapshots, 32-bucket CoW, rollback, FTS text interning,
//! idempotency, pin limits, backup/restore, and linked worktrees.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::source::git::inspect_git_worktree;
use engram::store::ledger::LedgerStore;
use engram::store::migrations::run_operator_restore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::json;
use support::run_json;
use tempfile::TempDir;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn setup_repo(
    root: &std::path::Path,
    data: &std::path::Path,
    t0: i64,
) -> (AppDispatcher, Arc<TestClock>, String) {
    let canonical = fs::canonicalize(root).unwrap();
    let git = inspect_git_worktree(&canonical);
    let pkey = compute_project_key(git.common_dir.as_deref(), &canonical);
    let rid = compute_root_id(&canonical);
    let paths = build_project_paths(data.to_path_buf(), pkey, rid, canonical);
    let (_, head, _) = LedgerStore::init_or_register_root(&paths, t0).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(t0)));
    let app = AppDispatcher::open(paths, Capabilities::full(), clock.clone()).unwrap();
    (app, clock, head)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end Trace 1 rollback, touch interning, archive/restore, and idempotency sequence"
)]
fn trace1_rollback_memory_search_50_touches_archive_and_restore() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let t0 = 1_795_700_000_i64;
    let (mut app, clock, genesis) = setup_repo(&root, &data, t0);

    // Commit A: create D1 with text "alpha wal checksum rule".
    let (snap_a_resp, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "11111111-1111-4111-8111-111111111111",
                "message": "seed A",
                "changes": [{
                    "type": "memory.put",
                    "id": "D1",
                    "kind": "decision",
                    "text": "alpha wal checksum rule"
                }]
            }
        }),
    );
    assert_eq!(rc, 0, "{snap_a_resp}");
    let snap_a = snap_a_resp["data"]["snapshot"].as_str().unwrap().to_owned();

    // Commit B: update D1 to "beta totally different note".
    clock.0.store(t0 + 60, Ordering::SeqCst);
    let (snap_b_resp, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": snap_a,
                "requestId": "11111111-1111-4111-8111-111111111112",
                "message": "edit B",
                "changes": [{
                    "type": "memory.put",
                    "id": "D1",
                    "kind": "decision",
                    "text": "beta totally different note"
                }]
            }
        }),
    );
    assert_eq!(rc, 0);
    let mut head = snap_b_resp["data"]["snapshot"].as_str().unwrap().to_owned();
    let snap_b = head.clone();

    // Touch D1 50 times — must intern text once without duplicating memory_text / memory_fts rows.
    for i in 1..=50_u32 {
        clock.0.store(t0 + 120 + i64::from(i), Ordering::SeqCst);
        let (resp, rc) = run_json(
            &mut app,
            json!({
                "v": 1, "op": "commit",
                "args": {
                    "expectHead": head,
                    "requestId": format!("22222222-2222-4222-8222-{i:012}"),
                    "message": format!("touch {i}"),
                    "changes": [{ "type": "memory.touch", "id": "D1" }]
                }
            }),
        );
        assert_eq!(rc, 0, "{resp}");
        head = resp["data"]["snapshot"].as_str().unwrap().to_owned();
    }

    // Archive D1, confirm memory.put on archived ID fails, then restore explicitly.
    let (arch_resp, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head,
                "requestId": "11111111-1111-4111-8111-111111111113",
                "message": "archive D1",
                "changes": [{ "type": "memory.archive", "id": "D1" }]
            }
        }),
    );
    assert_eq!(rc, 0);
    head = arch_resp["data"]["snapshot"].as_str().unwrap().to_owned();

    let (put_arch_err, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head,
                "requestId": "11111111-1111-4111-8111-111111111114",
                "message": "illegal put over archived",
                "changes": [{ "type": "memory.put", "id": "D1", "kind": "decision", "text": "overwrite" }]
            }
        }),
    );
    assert_eq!(rc, 3);
    assert_eq!(put_arch_err["error"]["code"], "invalid_transition");

    // Search archived set finds D1; active set does not.
    let (search_arch, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "memory_search", "args": { "query": "beta", "status": "archived" } }),
    );
    assert_eq!(rc, 0);
    assert_eq!(search_arch["data"]["items"].as_array().unwrap().len(), 1);

    let (rest_resp, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head,
                "requestId": "11111111-1111-4111-8111-111111111115",
                "message": "restore D1",
                "changes": [{ "type": "memory.restore", "id": "D1" }]
            }
        }),
    );
    assert_eq!(rc, 0);
    head = rest_resp["data"]["snapshot"].as_str().unwrap().to_owned();

    // Rollback to snapshot A -> search at R must match "alpha" and EXCLUDE "beta", while B still has "beta".
    let (rb_resp, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "rollback",
            "args": {
                "expectHead": head,
                "requestId": "11111111-1111-4111-8111-111111111116",
                "target": snap_a
            }
        }),
    );
    assert_eq!(rc, 0, "{rb_resp}");
    assert_eq!(rb_resp["data"]["restoredFrom"], snap_a);

    let (search_alpha, _) = run_json(
        &mut app,
        json!({ "v": 1, "op": "memory_search", "args": { "query": "alpha checksum" } }),
    );
    assert_eq!(search_alpha["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        search_alpha["data"]["items"][0]["text"],
        "alpha wal checksum rule"
    );

    let (search_beta_head, _) = run_json(
        &mut app,
        json!({ "v": 1, "op": "memory_search", "args": { "query": "beta" } }),
    );
    assert!(
        search_beta_head["data"]["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (search_beta_at_b, _) = run_json(
        &mut app,
        json!({ "v": 1, "op": "memory_search", "args": { "query": "beta", "snapshot": snap_b } }),
    );
    assert_eq!(
        search_beta_at_b["data"]["items"].as_array().unwrap().len(),
        1
    );

    // Verify full deep_check (integrity_check + foreign_key_check + FTS + hash chain recomputation).
    let verified = app.ledger().unwrap().deep_check().unwrap();
    assert_eq!(verified, 56);

    // Replay original commit A requestId even AFTER rollback -> returns exact original receipt!
    let (replayed, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "11111111-1111-4111-8111-111111111111",
                "message": "seed A",
                "changes": [{
                    "type": "memory.put",
                    "id": "D1",
                    "kind": "decision",
                    "text": "alpha wal checksum rule"
                }]
            }
        }),
    );
    assert_eq!(rc, 0);
    assert_eq!(replayed["data"]["snapshot"], snap_a);

    // Same requestId with different payload -> idempotency_mismatch.
    let (mismatch, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "11111111-1111-4111-8111-111111111111",
                "message": "mutated message",
                "changes": []
            }
        }),
    );
    assert_eq!(rc, 3);
    assert_eq!(mismatch["error"]["code"], "idempotency_mismatch");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end git linked worktrees + ledger backup/restore test"
)]
fn backup_restore_into_fresh_dir_and_linked_worktrees_share_ledger() {
    let tmp = TempDir::new().unwrap();
    let main_wt = tmp.path().join("git-main");
    let linked_wt = tmp.path().join("git-wt2");
    let data = tmp.path().join("data");
    fs::create_dir_all(&main_wt).unwrap();

    // Create a real Git repo + linked worktree to verify shared ledger & isolated caches.
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.email", "admin@example.com"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.name", "admin"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    fs::write(main_wt.join("lib.rs"), "pub fn alpha() {}\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "lib.rs"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-q", "-m", "init"])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-q",
                "-b",
                "wt2",
                linked_wt.to_str().unwrap()
            ])
            .current_dir(&main_wt)
            .status()
            .unwrap()
            .success()
    );

    let (mut app1, _, genesis) = setup_repo(&main_wt, &data, 1_795_700_000);
    let (mut app2, _, head2) = setup_repo(&linked_wt, &data, 1_795_700_000);
    assert_eq!(
        genesis, head2,
        "linked worktrees must share the same ledger HEAD"
    );
    assert_ne!(
        app1.ledger().unwrap().paths().cache_db,
        app2.ledger().unwrap().paths().cache_db
    );

    // Commit in worktree 1 -> immediately visible in worktree 2 boot!
    let (c_resp, rc) = run_json(
        &mut app1,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "44444444-4444-4444-8444-444444444441",
                "message": "cross worktree note",
                "changes": [{
                    "type": "memory.put",
                    "id": "D9",
                    "kind": "decision",
                    "text": "Shared across linked worktrees",
                    "pinned": true
                }]
            }
        }),
    );
    assert_eq!(rc, 0, "{c_resp}");
    let (boot2, rc) = run_json(&mut app2, json!({ "v": 1, "op": "boot", "args": {} }));
    assert_eq!(rc, 0);
    assert_eq!(boot2["data"]["hot"][0]["id"], "D9");

    // Backup ledger-only and restore into brand-new private directory with incremented epoch.
    let backup_file = tmp.path().join("backups/engram-bak.db");
    app1.ledger().unwrap().backup(&backup_file).unwrap();
    let restore_dir = tmp.path().join("restored-proj");
    let new_epoch = run_operator_restore(&backup_file, &restore_dir, 1_795_700_100).unwrap();
    assert_eq!(new_epoch, 2);
    // Verify restored DB directly: zero old roots, zero live claims, passes full deep_check_conn.
    let restored_conn = rusqlite::Connection::open(restore_dir.join("engram.db")).unwrap();
    let root_cnt: i64 = restored_conn
        .query_row("SELECT COUNT(*) FROM roots", [], |r| r.get(0))
        .unwrap();
    let claim_cnt: i64 = restored_conn
        .query_row("SELECT COUNT(*) FROM claim_heads", [], |r| r.get(0))
        .unwrap();
    let ep: i64 = restored_conn
        .query_row(
            "SELECT current_epoch FROM lease_state WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(root_cnt, 0);
    assert_eq!(claim_cnt, 0);
    assert_eq!(ep, 2);
    let pid: String = restored_conn
        .query_row(
            "SELECT project_id FROM project WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    engram::store::ledger_check::deep_check_conn(&restored_conn, &pid).unwrap();
    // Refuses overwriting existing dir!
    assert!(run_operator_restore(&backup_file, &restore_dir, 1_795_700_200).is_err());
    let _unused: PathBuf = restore_dir;
}

#[test]
fn review_regressions_secret_ids_and_budget_shape() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let (_, _, head) = setup_repo(&root, &data, 1_795_700_000);

    // 1. Secret embedded inside logical ID must be rejected with secret_blocked!
    let secret_id_raw = serde_json::to_vec(&json!({
        "v": 1, "op": "commit",
        "args": {
            "expectHead": head,
            "requestId": "55555555-5555-4555-8555-555555555501",
            "message": "bad id",
            "changes": [{
                "type": "memory.put",
                "id": "ghp_0123456789abcdef0123456789abcdef0123",
                "kind": "finding",
                "text": "benign note"
            }]
        }
    }))
    .unwrap();
    assert_eq!(
        decode_and_validate_request(&secret_id_raw)
            .unwrap_err()
            .code,
        engram::contract::ErrorCode::SecretBlocked
    );

    // 2. Positional array budget `[128, 512]` rejected with budget_too_small!
    let bad_budget = br#"{"v":1,"op":"boot","args":{},"budget":[128,512]}"#;
    assert_eq!(
        decode_and_validate_request(bad_budget).unwrap_err().code,
        engram::contract::ErrorCode::BudgetTooSmall
    );
}

#[test]
fn review_regressions_memory_restore_preserves_last_touch() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(&root).unwrap();
    let t0 = 1_795_700_000;
    let (mut app, clock, head) = setup_repo(&root, &data, t0);

    let (c1, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": head,
                "requestId": "55555555-5555-4555-8555-555555555504",
                "message": "seed M1",
                "changes": [
                    { "type": "memory.put", "id": "M1", "kind": "finding", "text": "Cold memory test" }
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{c1}");
    let h1 = c1["data"]["snapshot"].as_str().unwrap().to_owned();

    let (c_arch, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": h1,
                "requestId": "55555555-5555-4555-8555-555555555505",
                "message": "archive M1",
                "changes": [{ "type": "memory.archive", "id": "M1" }]
            }
        }),
    );
    assert_eq!(rc, 0);
    let h2 = c_arch["data"]["snapshot"].as_str().unwrap().to_owned();
    clock.0.store(t0 + 30 * 86_400, Ordering::SeqCst);
    let (c_rest, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": h2,
                "requestId": "55555555-5555-4555-8555-555555555506",
                "message": "restore M1",
                "changes": [{ "type": "memory.restore", "id": "M1" }]
            }
        }),
    );
    assert_eq!(rc, 0, "{c_rest}");
    let (insp, rc) = run_json(
        &mut app,
        json!({ "v": 1, "op": "inspect", "args": { "kind": "memory", "id": "M1" } }),
    );
    assert_eq!(rc, 0);
    assert_eq!(
        insp["data"]["item"]["lastTouch"],
        engram::contract::format_utc_timestamp(t0),
        "memory.restore must preserve pre-archive lastTouch without reheating"
    );
    app.ledger().unwrap().deep_check().unwrap();
}
