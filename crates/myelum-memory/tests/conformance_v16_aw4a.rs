//! Conformance tests for AW4a: `agentWrites=provisional` stores agent memories as expiring drafts
//! (W1), and `sessionWriteCap` bounds the distinct ids one session writes (W5).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

use std::cell::Cell;
use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{decode_and_validate_request, format_utc_timestamp};
use engram::store::ledger::load_head_snapshot_tx;
use engram::store::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_map, load_memory_rev};
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};

const T0: i64 = 1_795_700_000;
const DAY: i64 = 86_400;

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Every row of every ledger table (FTS shadow tables excluded), for "nothing was written" checks.
type Dump = Vec<(String, Vec<Vec<SqlValue>>)>;

struct Project {
    _tmp: TempDir,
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
        let init = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", &data)
            .args(["--root", root.to_str().unwrap(), "init"])
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");
        let canon = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            data,
            compute_project_key(None, &canon),
            compute_root_id(&canon),
            canon,
        );
        let now = jiff::Timestamp::now().as_second();
        Self {
            _tmp: tmp,
            paths,
            clock: Arc::new(TestClock(AtomicI64::new(now.max(T0)))),
            requests: Cell::new(0),
        }
    }

    fn now(&self) -> i64 {
        self.clock.now_utc_secs()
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
        format!("4a000000-0000-4000-8000-{:012}", self.requests.get())
    }

    fn set(&self, key: &str, value: &str) {
        let request = json!({"v": 1, "op": "settings_set", "args": {
            "requestId": self.request_id(), "key": key, "value": value
        }});
        let (resp, code) = dispatch(&mut self.owner(), &request);
        assert_eq!(code, 0, "{resp}");
    }

    fn commit_request(&self, app: &AppDispatcher, changes: &[Value]) -> Value {
        json!({"v": 1, "op": "commit", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "message": "aw4a commit", "changes": changes
        }})
    }

    fn commit(&self, app: &mut AppDispatcher, changes: &[Value]) -> (Value, u8) {
        let request = self.commit_request(app, changes);
        dispatch(app, &request)
    }

    fn commit_ok(&self, app: &mut AppDispatcher, changes: &[Value]) -> Value {
        let (resp, code) = self.commit(app, changes);
        assert_eq!(code, 0, "{changes:?}: {resp}");
        resp
    }

    fn dry_run(&self, app: &mut AppDispatcher, changes: &[Value]) -> (Value, u8) {
        let mut request = self.commit_request(app, changes);
        request["args"]["dryRun"] = json!(true);
        dispatch(app, &request)
    }

    fn rollback(&self, app: &mut AppDispatcher, target: &str) -> (Value, u8) {
        let request = json!({"v": 1, "op": "rollback", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "target": target
        }});
        dispatch(app, &request)
    }

    fn sql(&self) -> Connection {
        Connection::open(&self.paths.ledger_db).unwrap()
    }

    fn dump(&self) -> Dump {
        dump(&self.sql())
    }

    /// The revision the live HEAD holds for an active memory.
    fn current(&self, id: &str) -> Option<StoredMemoryRev> {
        let conn = self.sql();
        let head = load_head_snapshot_tx(&conn).unwrap();
        let (map, _) =
            load_id_set_map(&conn, IdSetKind::ActiveMemory, &head.active_memory_set).unwrap();
        map.get(id).map(|rev| load_memory_rev(&conn, rev).unwrap())
    }

    /// `(draft, expiresAt)` of an active memory.
    fn draft_state(&self, id: &str) -> (bool, Option<i64>) {
        let m = self.current(id).unwrap();
        (m.draft, m.expires_at)
    }
}

fn dump(conn: &Connection) -> Dump {
    let tables: Vec<(String, i64)> = conn
        .prepare(
            "SELECT m.name, count(*) FROM sqlite_schema m JOIN pragma_table_info(m.name) p
             WHERE m.type = 'table' AND m.name NOT LIKE 'memory_fts%'
             GROUP BY m.name ORDER BY m.name",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    tables
        .into_iter()
        .map(|(table, columns)| {
            let count = usize::try_from(columns).unwrap();
            let order: Vec<String> = (1..=count).map(|i| i.to_string()).collect();
            let sql = format!("SELECT * FROM {table} ORDER BY {}", order.join(","));
            let rows = conn
                .prepare(&sql)
                .unwrap()
                .query_map([], |r| (0..count).map(|i| r.get(i)).collect())
                .unwrap()
                .map(Result::unwrap)
                .collect();
            (table, rows)
        })
        .collect()
}

fn dispatch(app: &mut AppDispatcher, request: &Value) -> (Value, u8) {
    let req = decode_and_validate_request(&serde_json::to_vec(request).unwrap()).unwrap();
    let res = app.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.exit_code,
    )
}

/// Each id gets its own text, so exact dedup (AW5a) never folds one fixture into another.
fn put(id: &str) -> Value {
    let text = format!("AW4a memory text for {id}.");
    json!({"type": "memory.put", "id": id, "kind": "invariant", "text": text})
}

fn with(mut change: Value, key: &str, value: Value) -> Value {
    change[key] = value;
    change
}

fn expiring(id: &str, at: i64) -> Value {
    with(put(id), "expiresAt", json!(format_utc_timestamp(at)))
}

fn pinned(id: &str) -> Value {
    with(put(id), "pinned", json!(true))
}

fn on(op: &str, id: &str) -> Value {
    json!({"type": format!("memory.{op}"), "id": id})
}

fn by(id: &str, session: &str) -> Value {
    with(put(id), "session", json!(session))
}

fn assert_error((resp, code): (Value, u8), error: &str, message: &str) {
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], error, "{resp}");
    assert_eq!(resp["error"]["message"], message, "{resp}");
}

fn assert_confirmed(outcome: (Value, u8)) {
    let message = "confirmed memory; operator edits only";
    assert_error(outcome, "permission_denied", message);
}

fn assert_capped(outcome: (Value, u8), cap: u16) {
    let message = format!("session write cap {cap} reached");
    assert_error(outcome, "capacity_limit", &message);
}

#[test]
fn v16_provisional_puts_become_drafts() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    proj.set("draftTtlDays", "2");
    let latest = proj.now() + 2 * DAY;
    let mut agent = proj.agent();

    let resp = proj.commit_ok(
        &mut agent,
        &[
            put("M-NONE"),
            expiring("M-UNDER", latest - 1),
            expiring("M-AT", latest),
            expiring("M-OVER", latest + 1),
            with(put("M-USER"), "origin", json!("user")),
            with(put("M-OWN"), "draft", json!(true)),
            put("M-NONE"),
        ],
    );

    let applied = &resp["data"]["applied"];
    assert_eq!(applied["memoriesPut"], 7, "{resp}");
    assert_eq!(
        applied["drafted"],
        json!(["M-NONE", "M-UNDER", "M-AT", "M-OVER", "M-USER", "M-OWN"]),
        "each drafted id is listed once: {resp}"
    );
    assert!(applied.get("deduplicated").is_none(), "{resp}");
    assert!(applied.get("similar").is_none(), "{resp}");
    for (id, expiry) in [
        ("M-NONE", latest),
        ("M-UNDER", latest - 1),
        ("M-AT", latest),
        ("M-OVER", latest),
        ("M-USER", latest),
        ("M-OWN", latest),
    ] {
        assert_eq!(proj.draft_state(id), (true, Some(expiry)), "{id}");
    }
    // Reopening runs the ledger integrity check over the stored draft revisions.
    drop(agent);
    proj.agent();
}

#[test]
fn v16_provisional_rejects_pins_and_past_expiry_without_writing() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    let mut agent = proj.agent();
    let before = proj.dump();

    let outcome = proj.commit(&mut agent, &[put("M-OK"), pinned("M-PIN")]);
    assert_error(
        outcome,
        "invalid_input",
        "agentWrites=provisional: M-PIN cannot be pinned; agent memories are stored as drafts",
    );
    let past = expiring("M-PAST", proj.now() - 1);
    let outcome = proj.commit(&mut agent, &[put("M-OK"), past]);
    assert_error(outcome, "invalid_input", "expiresAt is in the past");
    let pin_draft = json!({"type": "memory.pin", "id": "M-OK", "pinned": true});
    let outcome = proj.commit(&mut agent, &[put("M-OK"), pin_draft]);
    assert_error(outcome, "invalid_input", "drafts cannot be pinned");

    assert_eq!(proj.dump(), before, "a rejected commit writes nothing");
}

#[test]
fn v16_provisional_leaves_operator_and_legacy_puts_alone() {
    let proj = Project::init();
    let legacy = proj.commit_ok(&mut proj.agent(), &[put("M-LEGACY"), pinned("M-LPIN")]);
    assert!(legacy["data"]["applied"].get("drafted").is_none());
    assert_eq!(proj.draft_state("M-LEGACY"), (false, None));

    proj.set("agentWrites", "provisional");
    let owned = proj.commit_ok(&mut proj.owner(), &[put("M-OWNER"), pinned("M-OPIN")]);
    assert!(owned["data"]["applied"].get("drafted").is_none(), "{owned}");
    assert_eq!(proj.draft_state("M-OWNER"), (false, None));
    assert!(proj.current("M-OPIN").unwrap().pinned);

    // A confirmed memory is the operator's to edit: the agent put is refused.
    assert_confirmed(proj.commit(&mut proj.agent(), &[put("M-OWNER")]));
    assert_eq!(proj.draft_state("M-OWNER"), (false, None));
}

#[test]
fn v16_provisional_refuses_agent_puts_over_confirmed_memories() {
    let proj = Project::init();
    let seed = [put("M-CONF"), pinned("M-PIN"), put("M-GONE")];
    proj.commit_ok(&mut proj.agent(), &seed);
    proj.commit_ok(&mut proj.agent(), &[on("archive", "M-GONE")]);
    proj.set("agentWrites", "provisional");
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[put("M-DRAFT")]);
    let before = proj.dump();

    for changes in [
        vec![put("M-CONF")],
        vec![pinned("M-CONF")],
        vec![put("M-PIN")],
        vec![put("M-NEW"), put("M-CONF")],
        vec![on("restore", "M-GONE"), put("M-GONE")],
    ] {
        assert_confirmed(proj.commit(&mut agent, &changes));
    }
    assert_confirmed(proj.dry_run(&mut agent, &[put("M-CONF")]));
    assert_eq!(proj.dump(), before, "a refused commit writes nothing");

    // Drafts and new ids stay writable, also through a restore.
    proj.commit_ok(&mut agent, &[put("M-DRAFT"), put("M-NEW")]);
    proj.commit_ok(&mut agent, &[on("archive", "M-DRAFT")]);
    proj.commit_ok(&mut agent, &[on("restore", "M-DRAFT"), put("M-DRAFT")]);

    // The operator and legacy mode still edit confirmed memories.
    proj.commit_ok(&mut proj.owner(), &[put("M-CONF")]);
    assert_eq!(proj.draft_state("M-CONF"), (false, None));
    proj.set("agentWrites", "legacy");
    proj.commit_ok(&mut agent, &[put("M-CONF")]);
    assert_eq!(proj.draft_state("M-CONF"), (false, None));
}

#[test]
fn v16_provisional_receipts_replay_and_dry_run_writes_nothing() {
    let proj = Project::init();
    let mut agent = proj.agent();
    let request = proj.commit_request(&agent, &[put("M-OLD")]);
    let (first, code) = dispatch(&mut agent, &request);
    assert_eq!(code, 0, "{first}");

    proj.set("agentWrites", "provisional");
    let (replayed, code) = dispatch(&mut agent, &request);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, first, "a 1.5 receipt replays unchanged");
    assert_eq!(proj.draft_state("M-OLD"), (false, None));

    let before = proj.dump();
    let (planned, code) = proj.dry_run(&mut agent, &[put("M-DRY")]);
    assert_eq!(code, 0, "{planned}");
    assert_eq!(planned["data"]["applied"]["drafted"], json!(["M-DRY"]));
    assert_eq!(proj.dump(), before);

    // The stored receipt of a drafted commit replays after the policy is switched back.
    let request = proj.commit_request(&agent, &[put("M-NEW")]);
    let (drafted, code) = dispatch(&mut agent, &request);
    assert_eq!(code, 0, "{drafted}");
    proj.set("agentWrites", "legacy");
    let (replayed, code) = dispatch(&mut agent, &request);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, drafted);
}

#[test]
fn v16_provisional_drafts_never_move_owner_pins() {
    let proj = Project::init();
    proj.commit_ok(&mut proj.agent(), &[pinned("INV-PIN")]);
    proj.set("pinPolicy", "owner");
    proj.set("agentWrites", "provisional");
    let mut agent = proj.agent();
    let before = proj.dump();

    for change in [put("INV-PIN"), pinned("INV-PIN"), pinned("INV-NEW")] {
        let (resp, _) = proj.commit(&mut agent, std::slice::from_ref(&change));
        assert_eq!(
            resp["error"]["code"], "permission_denied",
            "{change}: {resp}"
        );
    }

    assert_eq!(proj.dump(), before);
    assert!(proj.current("INV-PIN").unwrap().pinned);
}

#[test]
fn v16_session_write_cap() {
    let proj = Project::init();
    proj.set("sessionWriteCap", "2");
    let mut agent = proj.agent();
    let start = agent.head_hash().unwrap();
    proj.commit_ok(&mut agent, &[by("A", "s1")]);
    let request = proj.commit_request(&agent, &[by("B", "s1")]);
    let (second, code) = dispatch(&mut agent, &request);
    assert_eq!(code, 0, "reaching the cap is allowed: {second}");

    let before = proj.dump();
    assert_capped(proj.commit(&mut agent, &[by("C", "s1")]), 2);
    assert_capped(proj.dry_run(&mut agent, &[by("C", "s1")]), 2);
    assert_capped(proj.commit(&mut agent, &[put("D"), by("E", "s1")]), 2);
    let three = [by("F", "s3"), by("G", "s3"), by("H", "s3")];
    assert_capped(proj.commit(&mut agent, &three), 2);
    assert_eq!(proj.dump(), before, "the whole commit is rejected");

    // Ids already counted, puts without a session and other sessions stay free.
    proj.commit_ok(&mut agent, &[by("A", "s1")]);
    proj.commit_ok(&mut agent, &[put("C")]);
    proj.commit_ok(&mut agent, &[by("C", "S1")]);
    proj.commit_ok(&mut agent, &[by("F", "s3"), by("F", "s3"), by("G", "s3")]);

    // Archiving or rolling back does not give the session its writes back.
    proj.commit_ok(&mut agent, &[on("archive", "A")]);
    assert_capped(proj.commit(&mut agent, &[by("H", "s1")]), 2);
    let (rolled, code) = proj.rollback(&mut agent, &start);
    assert_eq!(code, 0, "{rolled}");
    assert_capped(proj.commit(&mut agent, &[by("H", "s1")]), 2);

    // A lowered cap still replays an accepted receipt, and `0` turns the cap off.
    proj.set("sessionWriteCap", "1");
    let (replayed, code) = dispatch(&mut agent, &request);
    assert_eq!(code, 0, "{replayed}");
    assert_eq!(replayed, second);
    assert_capped(proj.commit(&mut agent, &[by("B", "s1")]), 1);
    proj.set("sessionWriteCap", "0");
    proj.commit_ok(&mut agent, &[by("H", "s1")]);
}

#[test]
fn v16_failed_commits_fail_closed_and_spend_no_session_budget() {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    proj.set("sessionWriteCap", "1");
    let mut agent = proj.agent();
    let before = proj.dump();

    // Fault after the draft revision is written: the receipt insert aborts.
    proj.sql()
        .execute_batch(
            "CREATE TRIGGER aw4a_fault BEFORE INSERT ON requests
             BEGIN SELECT RAISE(ABORT, 'fault'); END",
        )
        .unwrap();
    let (resp, code) = proj.commit(&mut agent, &[by("A", "s1")]);
    assert_ne!(code, 0, "{resp}");
    proj.sql().execute_batch("DROP TRIGGER aw4a_fault").unwrap();
    assert_eq!(proj.dump(), before);

    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[by("B", "s1")]);
    assert!(proj.draft_state("B").0);

    // A hand-edited policy never falls back to the permissive default.
    proj.sql()
        .execute(
            "UPDATE settings SET value = 'nope' WHERE key = 'agentWrites'",
            [],
        )
        .unwrap();
    let before = proj.dump();
    let (resp, _) = proj.commit(&mut agent, &[put("C")]);
    assert_eq!(resp["error"]["code"], "corrupt", "{resp}");
    assert_eq!(proj.dump(), before);
}

/// A provisional project whose agent already stored the draft `M`.
fn with_draft() -> (Project, AppDispatcher) {
    let proj = Project::init();
    proj.set("agentWrites", "provisional");
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[put("M")]);
    (proj, agent)
}

fn assert_refused_commit(proj: &Project, agent: &mut AppDispatcher, changes: &[Value]) {
    let before = proj.dump();
    assert_confirmed(proj.commit(agent, changes));
    assert_confirmed(proj.dry_run(agent, changes));
    assert_eq!(proj.dump(), before, "a refused commit writes nothing");
}

fn assert_refused_rollback(proj: &Project, agent: &mut AppDispatcher, target: &str) {
    let before = proj.dump();
    assert_confirmed(proj.rollback(agent, target));
    assert_eq!(proj.dump(), before, "a refused rollback writes nothing");
}

fn assert_rolled_back(proj: &Project, app: &mut AppDispatcher, target: &str) {
    let (resp, code) = proj.rollback(app, target);
    assert_eq!(code, 0, "{resp}");
}

#[test]
fn v16_agent_rollback_cannot_undo_an_owner_put() {
    let (proj, mut agent) = with_draft();
    let drafted = agent.head_hash().unwrap();
    proj.commit_ok(&mut proj.owner(), &[put("M")]);
    assert_refused_rollback(&proj, &mut agent, &drafted);
}

#[test]
fn v16_agent_rollback_cannot_undo_an_owner_promote() {
    let (proj, mut agent) = with_draft();
    let drafted = agent.head_hash().unwrap();
    proj.commit_ok(&mut proj.owner(), &[on("promote", "M")]);
    assert_refused_rollback(&proj, &mut agent, &drafted);
    assert_rolled_back(&proj, &mut proj.owner(), &drafted);
    assert!(proj.draft_state("M").0);
}

#[test]
fn v16_agent_cannot_archive_a_confirmed_memory() {
    let (proj, mut agent) = with_draft();
    proj.commit_ok(&mut proj.owner(), &[put("M-CONF")]);
    assert_refused_commit(&proj, &mut agent, &[on("archive", "M-CONF")]);
    let mixed = [on("archive", "M"), on("archive", "M-CONF")];
    assert_refused_commit(&proj, &mut agent, &mixed);
    proj.commit_ok(&mut agent, &[on("archive", "M")]);
}

#[test]
fn v16_agent_cannot_restore_an_owner_archived_memory() {
    let (proj, mut agent) = with_draft();
    let mut owner = proj.owner();
    proj.commit_ok(&mut owner, &[put("M-CONF")]);
    proj.commit_ok(&mut owner, &[on("archive", "M-CONF")]);
    assert_refused_commit(&proj, &mut agent, &[on("restore", "M-CONF")]);
    proj.commit_ok(&mut agent, &[on("archive", "M")]);
    proj.commit_ok(&mut agent, &[on("restore", "M")]);
}

#[test]
fn v16_agent_rollback_guards_confirmed_revisions_in_both_sets() {
    let (proj, mut agent) = with_draft();
    let mut owner = proj.owner();
    let start = agent.head_hash().unwrap();
    proj.commit_ok(&mut owner, &[put("M-CONF")]);
    assert_refused_rollback(&proj, &mut agent, &start); // would remove it
    let kept = agent.head_hash().unwrap();
    proj.clock.0.fetch_add(60, Ordering::SeqCst);
    proj.commit_ok(&mut agent, &[on("touch", "M-CONF")]);
    assert_refused_rollback(&proj, &mut agent, &kept); // `lastTouch` alone changes it
    proj.commit_ok(&mut owner, &[on("archive", "M-CONF")]);
    assert_refused_rollback(&proj, &mut agent, &kept); // would add it back
    assert_refused_rollback(&proj, &mut agent, &start); // only the archived sets differ

    // Rolling back over drafts alone stays open.
    let clean = agent.head_hash().unwrap();
    proj.commit_ok(&mut agent, &[put("M-NEW"), on("archive", "M")]);
    assert_rolled_back(&proj, &mut agent, &clean);
    assert!(proj.draft_state("M").0);
    assert!(proj.current("M-NEW").is_none());
}
