//! Conformance tests for AW6a: applying `memory.outcome` and `memory.promote`, the provisional
//! promotion gate, the owner pin policy, and a failed write leaving no residue.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests may panic on assertion failure"
)]

use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{VerificationStatus, decode_and_validate_request};
use engram::core::ledger::hash_memory_rev;
use engram::store::ledger::load_head_snapshot_tx;
use engram::store::ledger_commit::preimage_from_stored;
use engram::store::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_map, load_memory_rev};
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn run_cli(root: &Path, data: &Path, args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Every row of every ledger table (FTS shadow tables excluded), for "nothing was written" checks.
type Dump = Vec<(String, Vec<Vec<SqlValue>>)>;

struct Project {
    tmp: TempDir,
    paths: ProjectPaths,
    clock: Arc<TestClock>,
    requests: Cell<u32>,
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("proj");
        let data = tmp.path().join("data");
        fs::create_dir_all(&root).unwrap();
        run_cli(&root, &data, &["init"]);
        let canon = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            data,
            compute_project_key(None, &canon),
            compute_root_id(&canon),
            canon,
        );
        let now = jiff::Timestamp::now().as_second();
        Self {
            tmp,
            paths,
            clock: Arc::new(TestClock(AtomicI64::new(now))),
            requests: Cell::new(0),
        }
    }

    fn app(&self, caps: Capabilities) -> AppDispatcher {
        AppDispatcher::open(self.paths.clone(), caps, self.clock.clone()).unwrap()
    }

    fn agent(&self) -> AppDispatcher {
        self.app(Capabilities::full())
    }

    fn owner(&self) -> AppDispatcher {
        self.app(Capabilities::operator())
    }

    fn request_id(&self) -> String {
        self.requests.set(self.requests.get() + 1);
        format!("6a000000-0000-4000-8000-{:012}", self.requests.get())
    }

    fn commit_request(&self, app: &AppDispatcher, changes: &[Value]) -> Value {
        json!({"v": 1, "op": "commit", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "message": "aw6a commit", "changes": changes
        }})
    }

    fn commit(&self, app: &mut AppDispatcher, changes: &[Value]) -> Value {
        let request = self.commit_request(app, changes);
        dispatch(app, &request)
    }

    fn commit_ok(&self, app: &mut AppDispatcher, changes: &[Value]) -> Value {
        let resp = self.commit(app, changes);
        assert!(resp.get("error").is_none(), "{changes:?}: {resp}");
        resp
    }

    /// Dry-runs and then commits `changes`, expecting `code` both times.
    fn assert_rejected(&self, app: &mut AppDispatcher, changes: &[Value], code: &str) -> Value {
        let mut dry = self.commit_request(app, changes);
        dry["args"]["dryRun"] = json!(true);
        assert_code(&dispatch(app, &dry), code);
        let resp = self.commit(app, changes);
        assert_code(&resp, code);
        resp
    }

    fn rollback(&self, app: &mut AppDispatcher, target: &str) -> Value {
        let request = json!({"v": 1, "op": "rollback", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "target": target
        }});
        dispatch(app, &request)
    }

    fn assert_check_ok(&self) {
        let root = self.tmp.path().join("proj");
        let check = run_cli(&root, &self.tmp.path().join("data"), &["check"]);
        assert_eq!(check["data"]["integrity"], "ok");
    }

    fn set_policy(&self, key: &str, value: &str) {
        let request = json!({"v": 1, "op": "settings_set", "args": {
            "requestId": self.request_id(), "key": key, "value": value
        }});
        let resp = dispatch(&mut self.owner(), &request);
        assert!(resp.get("error").is_none(), "{resp}");
    }

    fn sql(&self) -> Connection {
        Connection::open(&self.paths.ledger_db).unwrap()
    }

    /// The revision the live HEAD holds for an active memory.
    fn current(&self, id: &str) -> StoredMemoryRev {
        let conn = self.sql();
        let head = load_head_snapshot_tx(&conn).unwrap();
        let (map, _) =
            load_id_set_map(&conn, IdSetKind::ActiveMemory, &head.active_memory_set).unwrap();
        load_memory_rev(&conn, &map[id]).unwrap()
    }

    fn dump(&self) -> Dump {
        let conn = self.sql();
        let tables: Vec<(String, usize)> = conn
            .prepare(
                "SELECT m.name, count(*) FROM sqlite_schema m JOIN pragma_table_info(m.name) p
                 WHERE m.type = 'table' AND m.name NOT LIKE 'memory_fts%'
                 GROUP BY m.name ORDER BY m.name",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)?)))
            .unwrap()
            .map(|row| row.map(|(name, n)| (name, usize::try_from(n).unwrap())))
            .map(Result::unwrap)
            .collect();
        tables
            .into_iter()
            .map(|(table, columns)| {
                let order: Vec<String> = (1..=columns).map(|i| i.to_string()).collect();
                let sql = format!("SELECT * FROM {table} ORDER BY {}", order.join(","));
                let rows = conn
                    .prepare(&sql)
                    .unwrap()
                    .query_map([], |r| (0..columns).map(|i| r.get(i)).collect())
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                (table, rows)
            })
            .collect()
    }
}

fn dispatch(app: &mut AppDispatcher, request: &Value) -> Value {
    let req = decode_and_validate_request(&serde_json::to_vec(request).unwrap()).unwrap();
    serde_json::from_str(&app.dispatch(req).json_with_lf).unwrap()
}

fn put(id: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "decision", "text": "AW6a memory text."})
}

fn draft(id: &str) -> Value {
    let mut change = put(id);
    change["draft"] = json!(true);
    change["expiresAt"] = json!("2099-01-01T00:00:00Z");
    change
}

fn dead_end(id: &str) -> Value {
    let mut change = draft(id);
    change["kind"] = json!("dead_end");
    change
}

fn outcome(id: &str, value: &str) -> Value {
    json!({"type": "memory.outcome", "id": id, "outcome": value})
}

fn promote(id: &str) -> Value {
    json!({"type": "memory.promote", "id": id})
}

/// The stubs also answered `invalid_input`, so the reason has to name the broken rule.
fn assert_dead_end_reason(resp: &Value) {
    let message = resp["error"]["message"].as_str().unwrap();
    assert!(message.contains("'dead_end'"), "{resp}");
}

fn assert_code(resp: &Value, code: &str) {
    assert_eq!(resp["error"]["code"], code, "{resp}");
}

#[test]
fn v16_outcome_and_promote_apply() {
    let proj = Project::init();
    let mut agent = proj.agent();
    let mut rich = put("DEC-A");
    rich["title"] = json!("Rich");
    rich["session"] = json!("s1");
    rich["verificationStatus"] = json!("verified");
    proj.commit_ok(&mut agent, &[rich, draft("DEC-D"), put("DEC-GONE")]);
    proj.commit_ok(
        &mut agent,
        &[json!({"type": "memory.archive", "id": "DEC-GONE"})],
    );
    let original = proj.current("DEC-A");
    let drafted = proj.current("DEC-D");

    let mut expected = preimage_from_stored(&original, false, original.last_touch);
    for value in ["used", "ignored", "contradicted"] {
        proj.clock.0.fetch_add(90, Ordering::SeqCst);
        let resp = proj.commit_ok(&mut agent, &[outcome("DEC-A", value)]);
        assert_eq!(resp["data"]["applied"], json!({"memoriesTouched": 1}));
        match value {
            "used" => expected.outcomes.used = 1,
            "ignored" => expected.outcomes.ignored = 1,
            _ => {
                expected.outcomes.contradicted = 1;
                expected.verification_status = VerificationStatus::Disputed;
            }
        }
        assert_eq!(
            proj.current("DEC-A").rev,
            hash_memory_rev(&expected),
            "{value}: only counters (and disputed) change, never lastTouch"
        );
    }

    let resp = proj.commit_ok(&mut agent, &[promote("DEC-D")]);
    assert_eq!(resp["data"]["applied"], json!({"memoriesTouched": 1}));
    let mut promoted = preimage_from_stored(&drafted, false, drafted.last_touch);
    promoted.draft = false;
    promoted.expires_at = None;
    assert_eq!(proj.current("DEC-D").rev, hash_memory_rev(&promoted));

    let before = proj.current("DEC-A").rev;
    let resp = proj.commit_ok(&mut agent, &[promote("DEC-A")]);
    assert_eq!(resp["data"]["applied"], json!({}));
    assert_eq!(proj.current("DEC-A").rev, before, "non-draft: no new rev");

    let request = proj.commit_request(&agent, &[outcome("DEC-A", "used")]);
    let first = dispatch(&mut agent, &request);
    assert_eq!(dispatch(&mut agent, &request), first, "receipt replay");
    assert_eq!(proj.current("DEC-A").outcomes.used, 2, "counted once");

    let mut short = draft("DEC-OLD");
    let soon = jiff::Timestamp::from_second(proj.clock.now_utc_secs() + 60).unwrap();
    short["expiresAt"] = json!(soon.to_string());
    proj.commit_ok(&mut agent, &[short]);
    proj.clock.0.fetch_add(3_600, Ordering::SeqCst);
    proj.commit_ok(&mut agent, &[promote("DEC-OLD")]);
    let revived = proj.current("DEC-OLD");
    assert_eq!((revived.draft, revived.expires_at), (false, None));

    for id in ["DEC-GONE", "DEC-NEVER"] {
        assert_code(
            &proj.commit(&mut agent, &[outcome(id, "used")]),
            "not_found",
        );
        assert_code(&proj.commit(&mut agent, &[promote(id)]), "not_found");
    }

    proj.assert_check_ok();
}

#[test]
fn v16_promote_keeps_put_rules() {
    let proj = Project::init();
    let mut agent = proj.agent();
    let evidence =
        json!({"path": "src/a.rs", "blob": "sha1:0123456789abcdef0123456789abcdef01234567"});
    let mut anchored = dead_end("DE-EV");
    anchored["evidence"] = evidence.clone();
    let mut extra = dead_end("DE-EXTRA");
    extra["extraEvidence"] = json!([evidence]);
    let mut expiring = dead_end("DE-LIVE");
    expiring["draft"] = json!(false);
    proj.commit_ok(
        &mut agent,
        &[put("DEC-A"), dead_end("DE-BARE"), anchored, extra, expiring],
    );

    // A `dead_end` needs expiresAt or evidence; promoting this one would leave it with neither.
    let before = proj.dump();
    for changes in [
        vec![promote("DE-BARE")],
        vec![outcome("DEC-A", "used"), promote("DE-BARE")],
        vec![dead_end("DE-NEW"), promote("DE-NEW")],
    ] {
        assert_dead_end_reason(&proj.assert_rejected(&mut agent, &changes, "invalid_input"));
    }
    let mut owner = proj.owner();
    let resp = proj.assert_rejected(&mut owner, &[promote("DE-BARE")], "invalid_input");
    assert_dead_end_reason(&resp);
    assert_eq!(proj.dump(), before, "a rejected promotion writes nothing");

    let live = proj.current("DE-LIVE").rev;
    proj.commit_ok(
        &mut agent,
        &[promote("DE-EV"), promote("DE-EXTRA"), promote("DE-LIVE")],
    );
    assert!(!proj.current("DE-EV").draft && !proj.current("DE-EXTRA").draft);
    assert_eq!(proj.current("DE-LIVE").rev, live, "non-draft keeps expiry");
    proj.assert_check_ok();
}

#[test]
fn v16_provisional_promote_needs_operator() {
    let proj = Project::init();
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[draft("DEC-D"), put("DEC-A")]);
    proj.set_policy("agentWrites", "provisional");

    let before = proj.dump();
    // The second case guards against checking only HEAD: the draft is created in the same commit.
    for changes in [
        vec![promote("DEC-D")],
        vec![draft("DEC-N"), promote("DEC-N")],
        vec![promote("DEC-A")],
        vec![promote("DEC-NEVER")],
        vec![outcome("DEC-A", "used"), promote("DEC-D")],
    ] {
        proj.assert_rejected(&mut agent, &changes, "permission_denied");
    }
    assert_eq!(proj.dump(), before, "denials must write nothing");

    proj.commit_ok(&mut proj.owner(), &[promote("DEC-D")]);
    assert!(!proj.current("DEC-D").draft);
}

#[test]
fn v16_outcome_and_promote_never_move_pins() {
    let proj = Project::init();
    let mut agent = proj.agent();
    let mut pinned = put("INV-PIN");
    pinned["pinned"] = json!(true);
    proj.commit_ok(&mut agent, &[pinned, draft("DEC-D")]);
    proj.set_policy("pinPolicy", "owner");
    let clean = agent.head_hash().unwrap();

    proj.commit_ok(
        &mut agent,
        &[outcome("INV-PIN", "contradicted"), promote("DEC-D")],
    );
    assert!(proj.current("INV-PIN").pinned);
    assert!(!proj.current("DEC-D").pinned);

    // An allowed outcome in front does not open the gate for a pin change behind it.
    let before = proj.dump();
    let unpin = json!({"type": "memory.pin", "id": "INV-PIN", "pinned": false});
    let resp = proj.commit(&mut agent, &[outcome("INV-PIN", "used"), unpin]);
    assert_code(&resp, "permission_denied");
    // The outcome changed pinned content, so only the owner rolls back past it (fail closed).
    assert_code(&proj.rollback(&mut agent, &clean), "permission_denied");
    assert_eq!(proj.dump(), before);
    let resp = proj.rollback(&mut proj.owner(), &clean);
    assert!(resp.get("error").is_none(), "{resp}");
    assert_eq!(proj.current("INV-PIN").outcomes.contradicted, 0);
}

#[test]
fn v16_outcome_and_promote_write_fault_leaves_no_residue() {
    let proj = Project::init();
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[put("DEC-A"), draft("DEC-D")]);
    // Fail after the new revision and buckets are written, before the snapshot lands.
    proj.sql()
        .execute_batch(
            "CREATE TRIGGER aw6a_fault BEFORE INSERT ON snapshots
             BEGIN SELECT RAISE(ABORT, 'injected fault'); END;",
        )
        .unwrap();
    let before = proj.dump();
    for change in [outcome("DEC-A", "contradicted"), promote("DEC-D")] {
        assert_code(&proj.commit(&mut agent, &[change]), "io_error");
    }
    assert_eq!(proj.dump(), before, "a failed write must leave no residue");

    proj.sql().execute_batch("DROP TRIGGER aw6a_fault").unwrap();
    proj.commit_ok(
        &mut agent,
        &[outcome("DEC-A", "contradicted"), promote("DEC-D")],
    );
    assert_eq!(proj.current("DEC-A").outcomes.contradicted, 1);
}
