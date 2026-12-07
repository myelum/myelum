//! Shared fixtures and helpers for the AW5a dedup, link and similar-id conformance tests.

#![allow(
    dead_code,
    reason = "each AW5a test binary uses its own subset of the shared helpers"
)]

use std::cell::Cell;
use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::ledger::load_head_snapshot_tx;
use engram::store::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_map, load_memory_rev};
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};

pub const T0: i64 = 1_795_700_000;

pub struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub struct Project {
    _tmp: TempDir,
    paths: ProjectPaths,
    clock: Arc<TestClock>,
    requests: Cell<u32>,
}

impl Project {
    pub fn init() -> Self {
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

    pub fn now(&self) -> i64 {
        self.clock.now_utc_secs()
    }

    pub fn tick(&self, delta: i64) {
        self.clock.0.fetch_add(delta, Ordering::SeqCst);
    }

    pub fn app(&self, caps: Capabilities) -> AppDispatcher {
        AppDispatcher::open(self.paths.clone(), caps, self.clock.clone()).unwrap()
    }

    pub fn agent(&self) -> AppDispatcher {
        self.app(Capabilities::full())
    }

    pub fn owner(&self) -> AppDispatcher {
        self.app(Capabilities::operator())
    }

    pub fn request_id(&self) -> String {
        self.requests.set(self.requests.get() + 1);
        format!("4a5a0000-0000-4000-8000-{:012}", self.requests.get())
    }

    pub fn set(&self, key: &str, value: &str) {
        let request = json!({"v": 1, "op": "settings_set", "args": {
            "requestId": self.request_id(), "key": key, "value": value
        }});
        let (resp, code) = dispatch(&mut self.owner(), &request);
        assert_eq!(code, 0, "{resp}");
    }

    pub fn commit_request(&self, app: &AppDispatcher, changes: &[Value]) -> Value {
        json!({"v": 1, "op": "commit", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "message": "aw5a commit", "changes": changes
        }})
    }

    pub fn commit(&self, app: &mut AppDispatcher, changes: &[Value]) -> (Value, u8) {
        let request = self.commit_request(app, changes);
        dispatch(app, &request)
    }

    pub fn commit_ok(&self, app: &mut AppDispatcher, changes: &[Value]) -> Value {
        let (resp, code) = self.commit(app, changes);
        assert_eq!(code, 0, "{changes:?}: {resp}");
        resp
    }

    pub fn dry_run(&self, app: &mut AppDispatcher, changes: &[Value]) -> (Value, u8) {
        let mut request = self.commit_request(app, changes);
        request["args"]["dryRun"] = json!(true);
        dispatch(app, &request)
    }

    pub fn sql(&self) -> Connection {
        Connection::open(&self.paths.ledger_db).unwrap()
    }

    /// The revision the live HEAD holds for an active memory.
    pub fn current(&self, id: &str) -> Option<StoredMemoryRev> {
        let conn = self.sql();
        let head = load_head_snapshot_tx(&conn).unwrap();
        let (map, _) =
            load_id_set_map(&conn, IdSetKind::ActiveMemory, &head.active_memory_set).unwrap();
        map.get(id).map(|rev| load_memory_rev(&conn, rev).unwrap())
    }

    /// The revision the live HEAD holds for an archived memory.
    pub fn archived(&self, id: &str) -> Option<StoredMemoryRev> {
        let conn = self.sql();
        let head = load_head_snapshot_tx(&conn).unwrap();
        let (map, _) =
            load_id_set_map(&conn, IdSetKind::ArchivedMemory, &head.archived_memory_set).unwrap();
        map.get(id).map(|rev| load_memory_rev(&conn, rev).unwrap())
    }
}

pub fn dispatch(app: &mut AppDispatcher, request: &Value) -> (Value, u8) {
    let req = decode_and_validate_request(&serde_json::to_vec(request).unwrap()).unwrap();
    let res = app.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.exit_code,
    )
}

pub fn put(id: &str, text: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "decision", "text": text})
}

pub fn with(mut change: Value, key: &str, value: Value) -> Value {
    change[key] = value;
    change
}

pub fn on(op: &str, id: &str) -> Value {
    json!({"type": format!("memory.{op}"), "id": id})
}

pub fn assert_error((resp, code): (Value, u8), error: &str) {
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], error, "{resp}");
}
