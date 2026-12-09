//! Conformance tests for AW3a: `memory.pin`, including fail-closed paths and proof that 1.5
//! ledgers, receipts and revision hashes stay unchanged.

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
use engram::contract::decode_and_validate_request;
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

fn assert_error((resp, code): (Value, u8), error: &str, message: &str) {
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], error, "{resp}");
    assert_eq!(resp["error"]["message"], message, "{resp}");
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
    let mut filler = put("INV-FILL", true);
    filler["text"] = json!("x!y@".repeat(750));
    let mut big = put("DEC-BIG", false);
    // Together with INV-FILL (~3,000 B), pinning DEC-BIG (~3,500 B) exceeds the 1,536-token pin limit.
    big["text"] = json!("x!y@".repeat(875));
    proj.commit_ok(&mut agent, &[draft, filler, big, put("DEC-OLD", false)]);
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
fn v16_pin_write_fault_rolls_back_cleanly() {
    let proj = Project::init();
    let mut agent = proj.agent();
    proj.commit_ok(&mut agent, &[put("INV-PIN", true), put("DEC-FREE", false)]);

    // Fail after the pin revision and buckets are written, before the snapshot lands.
    proj.sql()
        .execute_batch(
            "CREATE TRIGGER aw3a_fault BEFORE INSERT ON snapshots
             BEGIN SELECT RAISE(ABORT, 'injected fault'); END;",
        )
        .unwrap();
    let before = proj.dump();
    for changes in [[pin("DEC-FREE", true)], [pin("INV-PIN", false)]] {
        let (resp, _) = proj.commit(&mut agent, &changes);
        assert_eq!(resp["error"]["code"], "io_error", "{resp}");
    }
    assert_eq!(proj.dump(), before, "a failed write must leave no residue");
    proj.sql().execute_batch("DROP TRIGGER aw3a_fault").unwrap();

    proj.commit_ok(&mut agent, &[pin("INV-PIN", false)]);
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
        if case["name"] == "commit1" {
            // Historical v1.5 seed commit included ticket.put changes removed in v2.
            continue;
        }
        let bytes = serde_json::to_vec(&case["request"]).unwrap();
        let (replayed, rc) = run_cli(&proj.root, &proj.data, &["request"], Some(&bytes));
        assert_eq!(rc, 0, "{}: {replayed}", case["name"]);
        assert_eq!(replayed, case["response"], "receipt of {}", case["name"]);
    }
}

#[test]
fn v16_15_ledger_keeps_receipts_and_hashes_across_pin_roundtrip() {
    let proj = restore_v15_ledger();
    let before = proj.dump();
    replay_v15_requests(&proj);
    let original = proj.current("INV-1").unwrap();
    assert!(original.pinned, "fixture pins INV-1");
    let sealed = load_head_snapshot_tx(&proj.sql()).unwrap();
    assert_eq!(proj.dump(), before, "replays change no row");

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
