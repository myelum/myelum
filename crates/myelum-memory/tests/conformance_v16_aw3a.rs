//! Conformance tests for AW3a: `memory.pin` and the owner pin policy (`pinPolicy=owner`), including
//! fail-closed paths and proof that 1.5 ledgers, receipts and revision hashes stay unchanged.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

use std::cell::Cell;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{ErrorCode, decode_and_validate_request};
use engram::core::ledger::hash_memory_rev;
use engram::store::ledger::load_head_snapshot_tx;
use engram::store::ledger_commit::preimage_from_stored;
use engram::store::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_map, load_memory_rev};
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};

const T0: i64 = 1_795_700_000;
const TEXT: &str = "AW3a memory text.";

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn run_cli(root: &Path, data: &Path, args: &[&str], stdin: Option<&[u8]>) -> (Value, i32) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
    cmd.env("ENGRAM_DATA_DIR", data)
        .args(["--root", root.to_str().unwrap()])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "CLI non-JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (parsed, out.status.code().unwrap_or(-1))
}

fn put(id: &str, pinned: bool) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "invariant", "text": TEXT, "pinned": pinned})
}

fn pin(id: &str, pinned: bool) -> Value {
    json!({"type": "memory.pin", "id": id, "pinned": pinned})
}

fn on(op: &str, id: &str) -> Value {
    json!({"type": format!("memory.{op}"), "id": id})
}

/// Every row of every ledger table (FTS shadow tables excluded), for "nothing was written" checks.
type Dump = Vec<(String, Vec<Vec<SqlValue>>)>;

struct Project {
    tmp: TempDir,
    root: PathBuf,
    data: PathBuf,
    paths: ProjectPaths,
    clock: Arc<TestClock>,
    requests: Cell<u32>,
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("proj");
        let data = tmp.path().join("data");
        fs::create_dir_all(root.join("src")).unwrap();
        let (init_v, rc) = run_cli(&root, &data, &["init"], None);
        assert_eq!(rc, 0, "{init_v}");
        let canon = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            data.clone(),
            compute_project_key(None, &canon),
            compute_root_id(&canon),
            canon,
        );
        let now = jiff::Timestamp::now().as_second();
        Self {
            tmp,
            root,
            data,
            paths,
            clock: Arc::new(TestClock(AtomicI64::new(now.max(T0)))),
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
        format!("3a000000-0000-4000-8000-{:012}", self.requests.get())
    }

    fn commit_request(&self, app: &AppDispatcher, changes: &[Value]) -> Value {
        json!({"v": 1, "op": "commit", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "message": "aw3a commit", "changes": changes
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

    fn rollback(&self, app: &mut AppDispatcher, target: &str) -> (Value, u8) {
        let request = json!({"v": 1, "op": "rollback", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "target": target
        }});
        dispatch(app, &request)
    }

    fn set_pin_policy(&self, value: &str) {
        let request = json!({"v": 1, "op": "settings_set", "args": {
            "requestId": self.request_id(), "key": "pinPolicy", "value": value
        }});
        let (resp, code) = dispatch(&mut self.owner(), &request);
        assert_eq!(code, 0, "{resp}");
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

    fn is_pinned(&self, id: &str) -> bool {
        self.current(id).is_some_and(|m| m.pinned)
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

fn assert_denied((resp, code): (Value, u8), what: &str) {
    assert_eq!(resp["error"]["code"], "permission_denied", "{what}: {resp}");
    assert_eq!(code, ErrorCode::PermissionDenied.exit_code(), "{what}");
}

fn assert_error((resp, code): (Value, u8), error: &str, message: &str) {
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], error, "{resp}");
    assert_eq!(resp["error"]["message"], message, "{resp}");
}

#[test]
fn v16_owner_pin_policy_blocks_agent_pins() {
    let proj = Project::init();
    let mut agent = proj.agent();
    let before_pin = agent.head_hash().unwrap();
    proj.commit_ok(&mut agent, &[put("INV-PIN", true), put("DEC-FREE", false)]);
    proj.set_pin_policy("owner");

    let before = proj.dump();
    let denied: [(&str, Vec<Value>); 9] = [
        ("put new pinned", vec![put("INV-NEW", true)]),
        ("put over a pin, unpinned", vec![put("INV-PIN", false)]),
        ("put over a pin, pinned", vec![put("INV-PIN", true)]),
        ("put that pins", vec![put("DEC-FREE", true)]),
        ("archive pinned", vec![on("archive", "INV-PIN")]),
        ("pin op unpins", vec![pin("INV-PIN", false)]),
        ("pin op pins", vec![pin("DEC-FREE", true)]),
        ("pin op on unknown id", vec![pin("INV-GONE", true)]),
        (
            "denied change after an allowed one",
            vec![on("touch", "DEC-FREE"), on("archive", "INV-PIN")],
        ),
    ];
    for (what, changes) in &denied {
        assert_denied(proj.commit(&mut agent, changes), what);
        let mut dry = proj.commit_request(&agent, changes);
        dry["args"]["dryRun"] = json!(true);
        assert_denied(dispatch(&mut agent, &dry), what);
    }
    assert_denied(proj.rollback(&mut agent, &before_pin), "rollback");
    assert_eq!(proj.dump(), before, "denials must write nothing");

    // `engram request` is not the operator channel either.
    let request = proj.commit_request(&agent, &[pin("INV-PIN", false)]);
    let bytes = serde_json::to_vec(&request).unwrap();
    let (resp, code) = run_cli(&proj.root, &proj.data, &["request"], Some(&bytes));
    assert_eq!(resp["error"]["code"], "permission_denied", "{resp}");
    assert_eq!(code, i32::from(ErrorCode::PermissionDenied.exit_code()));

    // Touch of a pin and every unpinned write stay open to agents.
    proj.clock.0.fetch_add(60, Ordering::SeqCst);
    proj.commit_ok(&mut agent, &[on("touch", "INV-PIN")]);
    assert!(proj.is_pinned("INV-PIN"), "touch keeps the pin");
    proj.commit_ok(&mut agent, &[put("DEC-NEW", false), pin("DEC-FREE", false)]);
    proj.commit_ok(&mut agent, &[on("archive", "DEC-FREE")]);
    proj.commit_ok(&mut agent, &[on("restore", "DEC-FREE")]);

    // The operator channel changes the pinned set.
    let mut owner = proj.owner();
    proj.commit_ok(&mut owner, &[pin("DEC-NEW", true), put("INV-NEW", true)]);
    assert!(proj.is_pinned("DEC-NEW") && proj.is_pinned("INV-NEW"));
    proj.commit_ok(
        &mut owner,
        &[pin("DEC-NEW", false), on("archive", "INV-PIN")],
    );
    assert!(!proj.is_pinned("DEC-NEW"));
    let (resp, code) = proj.rollback(&mut owner, &before_pin);
    assert_eq!(code, 0, "{resp}");
    assert!(proj.current("INV-NEW").is_none());
}

#[test]
fn v16_memory_pin_changes_only_pinned_and_last_touch() {
    let proj = Project::init();
    let mut agent = proj.agent();
    let rich = json!({"type": "memory.put", "id": "DEC-RICH", "kind": "decision", "text": TEXT,
        "title": "Rich", "scopePaths": ["src"], "session": "s1", "verificationStatus": "verified",
        "evidence": {"path": "src/a.rs", "blob": "sha1:0123456789abcdef0123456789abcdef01234567"}});
    proj.commit_ok(&mut agent, &[rich]);
    let original = proj.current("DEC-RICH").unwrap();

    for pinned in [true, false] {
        proj.clock.0.fetch_add(90, Ordering::SeqCst);
        let resp = proj.commit_ok(&mut agent, &[pin("DEC-RICH", pinned)]);
        assert_eq!(resp["data"]["applied"], json!({"memoriesTouched": 1}));
        let now = proj.clock.now_utc_secs();
        let m = proj.current("DEC-RICH").unwrap();
        assert_eq!((m.pinned, m.last_touch), (pinned, now));
        let mut expected = preimage_from_stored(&original, false, now);
        expected.pinned = pinned;
        assert_eq!(
            m.rev,
            hash_memory_rev(&expected),
            "only pinned and lastTouch change"
        );
    }

    // Repeating a pin within the same second lands on the same revision.
    proj.commit_ok(&mut agent, &[pin("DEC-RICH", true)]);
    let pinned = proj.current("DEC-RICH").unwrap().rev;
    proj.commit_ok(&mut agent, &[pin("DEC-RICH", true)]);
    assert_eq!(proj.current("DEC-RICH").unwrap().rev, pinned);

    // A pin sees earlier changes of its own commit.
    proj.commit_ok(&mut agent, &[put("INV-SAME", false), pin("INV-SAME", true)]);
    assert!(proj.is_pinned("INV-SAME"));
}

#[test]
fn v16_memory_pin_rejects_missing_archived_draft_and_over_limit() {
    let proj = Project::init();
    let mut agent = proj.agent();
    let mut draft = put("DEC-DRAFT", false);
    draft["draft"] = json!(true);
    let mut big = put("DEC-BIG", false);
    // Inside the 4,096-byte text limit, far over the 1,536-token pin admission limit.
    big["text"] = json!("x!y@".repeat(1000));
    proj.commit_ok(&mut agent, &[draft, big, put("DEC-OLD", false)]);
    proj.commit_ok(&mut agent, &[on("archive", "DEC-OLD")]);

    let before = proj.dump();
    for pinned in [true, false] {
        for id in ["DEC-NONE", "DEC-OLD"] {
            let result = proj.commit(&mut agent, &[pin(id, pinned)]);
            assert_error(result, "not_found", "active memory not found");
        }
        let result = proj.commit(&mut agent, &[pin("DEC-DRAFT", pinned)]);
        assert_error(result, "invalid_input", "drafts cannot be pinned");
    }
    // The pin revision is already written when admission fails: the transaction takes it back.
    let (resp, code) = proj.commit(&mut agent, &[pin("DEC-BIG", true)]);
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], "pin_limit", "{resp}");
    assert_eq!(proj.dump(), before, "failed pins must write nothing");
}

#[test]
fn v16_owner_pin_policy_guards_restore_of_pinned_archive() {
    let proj = Project::init();
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[put("INV-PIN", true)]);
    proj.commit_ok(&mut agent, &[on("archive", "INV-PIN")]);
    proj.set_pin_policy("owner");

    let before = proj.dump();
    let result = proj.commit(&mut agent, &[on("restore", "INV-PIN")]);
    assert_denied(result, "restore would bring a pin back");
    assert_eq!(proj.dump(), before);

    proj.commit_ok(&mut proj.owner(), &[on("restore", "INV-PIN")]);
    assert!(proj.is_pinned("INV-PIN"));
}

#[test]
fn v16_owner_pin_policy_rollback_compares_pin_content() {
    let proj = Project::init();
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[put("INV-PIN", true)]);
    proj.set_pin_policy("owner");
    let pinned_once = agent.head_hash().unwrap();

    // Only touches and unpinned changes since the target: the pins are the same.
    proj.clock.0.fetch_add(60, Ordering::SeqCst);
    proj.commit_ok(
        &mut agent,
        &[on("touch", "INV-PIN"), put("DEC-FREE", false)],
    );
    let (resp, code) = proj.rollback(&mut agent, &pinned_once);
    assert_eq!(code, 0, "{resp}");

    // The owner rewrites the pinned text: an agent must not bring the old text back.
    let mut reworded = put("INV-PIN", true);
    reworded["text"] = json!("Owner reworded this pin.");
    proj.commit_ok(&mut proj.owner(), &[reworded]);
    let before = proj.dump();
    assert_denied(proj.rollback(&mut agent, &pinned_once), "pin text revert");
    assert_eq!(proj.dump(), before);
    let (resp, code) = proj.rollback(&mut proj.owner(), &pinned_once);
    assert_eq!(code, 0, "{resp}");
    assert_eq!(proj.current("INV-PIN").unwrap().text, TEXT);
}

#[test]
fn v16_pin_policy_is_read_inside_the_write_and_fails_closed() {
    let proj = Project::init();
    // A long-lived session opened and read HEAD while pins were still open.
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[put("INV-PIN", true)]);
    let stale = proj.commit_request(&agent, &[pin("INV-PIN", false)]);
    proj.set_pin_policy("owner");
    assert_denied(
        dispatch(&mut agent, &stale),
        "policy changed after HEAD read",
    );

    proj.sql()
        .execute(
            "UPDATE settings SET value = 'bogus' WHERE key = 'pinPolicy'",
            [],
        )
        .unwrap();
    let before = proj.dump();
    let head = agent.head_hash().unwrap();
    for mut app in [proj.agent(), proj.owner()] {
        let (resp, _) = proj.commit(&mut app, &[pin("INV-PIN", false)]);
        assert_eq!(resp["error"]["code"], "corrupt", "{resp}");
    }
    let (resp, _) = proj.rollback(&mut proj.agent(), &head);
    assert_eq!(resp["error"]["code"], "corrupt", "{resp}");
    assert_eq!(proj.dump(), before, "a bad policy row must never fall open");
}

#[test]
fn v16_pin_receipts_replay_and_denials_leave_no_receipt() {
    let proj = Project::init();
    let mut agent = proj.agent();
    let genesis = agent.head_hash().unwrap();
    let committed = proj.commit_request(&agent, &[put("INV-PIN", true)]);
    let (receipt, code) = dispatch(&mut agent, &committed);
    assert_eq!(code, 0, "{receipt}");
    let unpin = proj.commit_request(&agent, &[pin("INV-PIN", false)]);
    proj.set_pin_policy("owner");

    // A receipt from before the policy replays unchanged and writes nothing.
    let before = proj.dump();
    let (replay, code) = dispatch(&mut agent, &committed);
    assert_eq!(code, 0, "{replay}");
    assert_eq!(replay, receipt);
    assert_denied(dispatch(&mut agent, &unpin), "unpin");
    assert_eq!(proj.dump(), before);

    // The denial consumed no requestId: the same request commits once the owner opens pins.
    proj.set_pin_policy("open");
    let (resp, code) = dispatch(&mut agent, &unpin);
    assert_eq!(code, 0, "{resp}");
    assert!(!proj.is_pinned("INV-PIN"));
    let (resp, code) = proj.rollback(&mut agent, &genesis);
    assert_eq!(code, 0, "default policy keeps 1.5 rollback: {resp}");
}

#[test]
fn v16_pin_write_fault_rolls_back_and_reopen_keeps_the_channel() {
    let proj = Project::init();
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[put("INV-PIN", true)]);
    let pinned_head = agent.head_hash().unwrap();
    proj.commit_ok(&mut agent, &[put("DEC-FREE", false)]);
    proj.set_pin_policy("owner");
    let mut owner = proj.owner();

    // Fail after the pin revision and buckets are written, before the snapshot lands.
    proj.sql()
        .execute_batch(
            "CREATE TRIGGER aw3a_fault BEFORE INSERT ON snapshots
             BEGIN SELECT RAISE(ABORT, 'injected fault'); END;",
        )
        .unwrap();
    let before = proj.dump();
    for changes in [[pin("DEC-FREE", true)], [pin("INV-PIN", false)]] {
        let (resp, _) = proj.commit(&mut owner, &changes);
        assert_eq!(resp["error"]["code"], "io_error", "{resp}");
    }
    let (resp, _) = proj.rollback(&mut owner, &pinned_head);
    assert_eq!(resp["error"]["code"], "io_error", "{resp}");
    let (resp, _) = proj.commit(&mut agent, &[put("DEC-OTHER", false)]);
    assert_eq!(resp["error"]["code"], "io_error", "{resp}");
    assert_eq!(proj.dump(), before, "a failed write must leave no residue");
    proj.sql().execute_batch("DROP TRIGGER aw3a_fault").unwrap();

    // Both dispatchers reopened the ledger after the I/O error; each keeps its own channel.
    assert_denied(proj.commit(&mut agent, &[pin("INV-PIN", false)]), "agent");
    proj.commit_ok(&mut owner, &[pin("INV-PIN", false)]);
    assert!(!proj.is_pinned("INV-PIN"));
}

const V15_LEDGER_SQL: &str = include_str!("fixtures/v15_ledger/ledger.sql");
const V15_REQUESTS: &str = include_str!("fixtures/v15_ledger/requests.jsonl");

/// Replaces a fresh ledger with the frozen 1.5.0 dump, migrates it and registers the temp root.
fn restore_v15_ledger() -> Project {
    let proj = Project::init();
    let db = &proj.paths.ledger_db;
    for suffix in ["", "-wal", "-shm"] {
        let mut file = db.as_os_str().to_owned();
        file.push(suffix);
        if Path::new(&file).exists() {
            fs::remove_file(&file).unwrap();
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    drop(options.open(db).unwrap());
    proj.sql().execute_batch(V15_LEDGER_SQL).unwrap();
    proj.sql()
        .pragma_update(None, "journal_mode", "WAL")
        .unwrap();
    let backups = proj.tmp.path().join("backups");
    for args in [
        vec!["migrate", "--backup-dir", backups.to_str().unwrap()],
        vec!["init"],
    ] {
        let (resp, rc) = run_cli(&proj.root, &proj.data, &args, None);
        assert_eq!(rc, 0, "{args:?}: {resp}");
    }
    proj
}

fn replay_v15_requests(proj: &Project) {
    for line in V15_REQUESTS.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let bytes = serde_json::to_vec(&case["request"]).unwrap();
        let (replayed, rc) = run_cli(&proj.root, &proj.data, &["request"], Some(&bytes));
        assert_eq!(rc, 0, "{}: {replayed}", case["name"]);
        assert_eq!(replayed, case["response"], "receipt of {}", case["name"]);
    }
}

#[test]
fn v16_15_ledger_keeps_receipts_and_hashes_under_owner_pins() {
    let proj = restore_v15_ledger();
    proj.set_pin_policy("owner");
    let before = proj.dump();
    replay_v15_requests(&proj);
    let original = proj.current("INV-1").unwrap();
    assert!(original.pinned, "fixture pins INV-1");
    let sealed = load_head_snapshot_tx(&proj.sql()).unwrap();

    let mut agent = proj.agent();
    assert_denied(proj.commit(&mut agent, &[pin("INV-1", false)]), "1.5 pin");
    assert_eq!(proj.dump(), before, "replays and denials change no row");

    // Unpin and re-pin at the original lastTouch: the 1.5 revision and set hashes come back.
    let mut owner = proj.owner();
    proj.clock.0.store(original.last_touch, Ordering::SeqCst);
    proj.commit_ok(&mut owner, &[pin("INV-1", false)]);
    let unpinned = proj.current("INV-1").unwrap();
    let mut expected = preimage_from_stored(&original, false, original.last_touch);
    expected.pinned = false;
    assert_eq!(unpinned.rev, hash_memory_rev(&expected));
    proj.commit_ok(&mut owner, &[pin("INV-1", true)]);
    assert_eq!(proj.current("INV-1").unwrap().rev, original.rev);
    let head = load_head_snapshot_tx(&proj.sql()).unwrap();
    assert_eq!(head.active_memory_set, sealed.active_memory_set);

    // Every stored revision still re-hashes to its key, old receipts still replay, check passes.
    let conn = proj.sql();
    let revs: Vec<Vec<u8>> = conn
        .prepare("SELECT rev FROM memory_rev")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for rev in revs {
        let rev: [u8; 32] = rev.try_into().unwrap();
        let m = load_memory_rev(&conn, &rev).unwrap();
        let preimage = preimage_from_stored(&m, m.archived, m.last_touch);
        assert_eq!(hash_memory_rev(&preimage), rev, "rev hash of {}", m.id);
    }
    drop(conn);
    replay_v15_requests(&proj);
    let (chk, rc) = run_cli(&proj.root, &proj.data, &["check"], None);
    assert_eq!(rc, 0, "{chk}");
    assert_eq!(chk["data"]["integrity"], "ok");
}
