//! Conformance tests for SF2: `status` reports non-default settings and draft/disputed counts.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests may panic on assertion failure"
)]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{ErrorCode, decode_and_validate_request, format_utc_timestamp};
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};

const T0: i64 = 1_795_700_000;
/// Expiry of the short-lived draft; the long-lived one expires a day later.
const EXPIRY: i64 = T0 + 3_600;
const V16_HEALTH_KEYS: [&str; 3] = ["drafts", "expiredDrafts", "disputedMemories"];

struct FixedClock;

impl Clock for FixedClock {
    fn now_utc_secs(&self) -> i64 {
        T0
    }
}

struct Project {
    _tmp: TempDir,
    paths: ProjectPaths,
    requests: u32,
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let canon = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canon),
            compute_root_id(&canon),
            canon,
        );
        LedgerStore::init_or_register_root(&paths, T0).unwrap();
        Self {
            _tmp: tmp,
            paths,
            requests: 0,
        }
    }

    fn app(&self, caps: Capabilities) -> AppDispatcher {
        AppDispatcher::open(self.paths.clone(), caps, Arc::new(FixedClock)).unwrap()
    }

    fn request_id(&mut self) -> String {
        self.requests += 1;
        format!("5f200000-0000-4000-8000-{:012}", self.requests)
    }

    fn send(app: &mut AppDispatcher, request: &Value) {
        let req = decode_and_validate_request(&serde_json::to_vec(request).unwrap()).unwrap();
        let resp: Value = serde_json::from_str(&app.dispatch(req).json_with_lf).unwrap();
        assert!(resp.get("error").is_none(), "{request}: {resp}");
    }

    /// Owner edit: under provisional only the operator channel may archive confirmed rows (AW4a).
    fn commit_as_operator(&mut self, changes: &[Value]) {
        let mut app = self.app(Capabilities::operator());
        let request = json!({"v": 1, "op": "commit", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "message": "sf2 owner commit", "changes": changes
        }});
        Self::send(&mut app, &request);
    }

    fn commit(&mut self, changes: &[Value]) {
        let mut app = self.app(Capabilities::full());
        let request = json!({"v": 1, "op": "commit", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "message": "sf2 commit", "changes": changes
        }});
        Self::send(&mut app, &request);
    }

    fn set_policy(&mut self, key: &str, value: &str) {
        let request = json!({"v": 1, "op": "settings_set", "args": {
            "requestId": self.request_id(), "key": key, "value": value
        }});
        Self::send(&mut self.app(Capabilities::operator()), &request);
    }

    fn status_at(&self, as_of: i64) -> Value {
        let store = LedgerStore::open(self.paths.clone()).unwrap();
        serde_json::to_value(store.status(as_of).unwrap()).unwrap()
    }

    fn cli_status(&self) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", &self.paths.data_dir)
            .args(["--root", path_str(&self.paths.root_path), "status"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn put(id: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "decision", "text": format!("SF2 {id}.")})
}

fn draft(id: &str, expires_at: i64) -> Value {
    let mut change = put(id);
    change["draft"] = json!(true);
    change["expiresAt"] = json!(format_utc_timestamp(expires_at));
    change
}

fn draft_hints(status: &Value) -> Vec<&str> {
    status["health"]["hints"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .filter(|hint| hint.contains("await review"))
        .collect()
}

fn assert_v15_shape(status: &Value) {
    assert!(status.get("settings").is_none(), "{status}");
    for key in V16_HEALTH_KEYS {
        assert!(status["health"].get(key).is_none(), "{key}: {status}");
    }
    assert!(draft_hints(status).is_empty(), "{status}");
}

#[test]
fn v16_status_reports_drafts_and_settings() {
    let mut proj = Project::init();
    // An expiring or confirmed non-draft is not a draft: nothing new reaches the wire.
    let mut expiring = put("DEC-A");
    expiring["expiresAt"] = json!(format_utc_timestamp(EXPIRY));
    proj.commit(&[expiring, put("DEC-B")]);
    assert_v15_shape(&proj.status_at(EXPIRY + 1));

    proj.commit(&[
        draft("DEC-SHORT", EXPIRY),
        draft("DEC-LONG", EXPIRY + 86_400),
        json!({"type": "memory.outcome", "id": "DEC-B", "outcome": "contradicted"}),
    ]);
    proj.set_policy("agentWrites", "provisional");
    proj.set_policy("draftTtlDays", "7");

    let live = proj.status_at(EXPIRY - 1);
    assert_eq!(
        live["settings"],
        json!({
            "agentWrites": "provisional", "pinPolicy": "open", "sessionWriteCap": 0,
            "bootAgentRows": 0, "draftTtlDays": 7, "machineQuirks": "off"
        }),
        "{live}"
    );
    assert_eq!(live["health"]["drafts"], 2, "{live}");
    assert!(live["health"].get("expiredDrafts").is_none(), "{live}");
    assert_eq!(live["health"]["disputedMemories"], 1, "{live}");
    assert_eq!(
        draft_hints(&live),
        ["2 drafts await review: engram admin review"]
    );

    // `expiresAt <= asOf` is expired (boot's rule); an expired draft still awaits review.
    for as_of in [EXPIRY, EXPIRY + 1] {
        let status = proj.status_at(as_of);
        assert_eq!(status["health"]["drafts"], 2, "{status}");
        assert_eq!(status["health"]["expiredDrafts"], 1, "{status}");
    }

    let cli = proj.cli_status();
    assert_eq!(cli["data"]["health"]["drafts"], 2, "{cli}");
    assert_eq!(cli["data"]["health"]["disputedMemories"], 1, "{cli}");
    assert_eq!(cli["data"]["settings"], live["settings"], "{cli}");

    // Archived drafts and disputes leave the counts; default values leave the wire.
    proj.commit_as_operator(&[
        json!({"type": "memory.archive", "id": "DEC-SHORT"}),
        json!({"type": "memory.archive", "id": "DEC-LONG"}),
        json!({"type": "memory.archive", "id": "DEC-B"}),
    ]);
    proj.set_policy("agentWrites", "legacy");
    proj.set_policy("draftTtlDays", "14");
    assert_v15_shape(&proj.status_at(EXPIRY + 1));
}

#[test]
fn v16_status_fails_closed_on_an_invalid_stored_setting() {
    let proj = Project::init();
    Connection::open(&proj.paths.ledger_db)
        .unwrap()
        .execute(
            "INSERT INTO settings (key, value, updated_at) VALUES ('pinPolicy', 'anyone', ?1)",
            [T0],
        )
        .unwrap();
    let store = LedgerStore::open(proj.paths.clone()).unwrap();
    assert_eq!(store.status(T0).unwrap_err().code, ErrorCode::Corrupt);
}
