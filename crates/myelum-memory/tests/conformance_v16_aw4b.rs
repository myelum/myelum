//! Conformance tests for AW4b: boot leaves out drafts and expired memories (expiry is judged at
//! `asOf`), `bootAgentRows` caps unpinned agent rows, and `memory_search` still returns both.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{decode_and_validate_request, format_utc_timestamp};
use engram::store::ledger::LedgerStore;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use tempfile::TempDir;

const T0: i64 = 1_795_700_000;
/// Expiry shared by every expiring fixture memory.
const EXPIRY: i64 = T0 + 3_600;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Project {
    _tmp: TempDir,
    app: AppDispatcher,
    clock: Arc<TestClock>,
    requests: u32,
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        LedgerStore::init_or_register_root(&paths, T0).unwrap();
        let clock = Arc::new(TestClock(AtomicI64::new(T0)));
        // Operator caps: `bootAgentRows` is only writable through the operator channel (D4).
        let app = AppDispatcher::open(paths, Capabilities::operator(), clock.clone()).unwrap();
        Self {
            _tmp: tmp,
            app,
            clock,
            requests: 0,
        }
    }

    /// Dispatches one request and returns the exact success envelope bytes.
    fn run_raw(&mut self, op: &str, args: Value) -> String {
        let raw = serde_json::to_vec(&json!({"v": 1, "op": op, "args": args})).unwrap();
        let res = self
            .app
            .dispatch(decode_and_validate_request(&raw).unwrap());
        assert_eq!(res.exit_code, 0, "{op} must succeed: {}", res.json_with_lf);
        res.json_with_lf
    }

    /// Dispatches one request and returns the parsed success envelope.
    fn run(&mut self, op: &str, args: Value) -> Value {
        serde_json::from_str(&self.run_raw(op, args)).unwrap()
    }

    fn next_request_id(&mut self) -> String {
        self.requests += 1;
        format!("164b0000-0000-4000-8000-{:012}", self.requests)
    }

    fn commit(&mut self, changes: Value) {
        let request_id = self.next_request_id();
        let head = self.app.head_hash().unwrap();
        self.run(
            "commit",
            json!({"expectHead": head, "requestId": request_id,
                   "message": "aw4b commit", "changes": changes}),
        );
    }

    fn set_boot_agent_rows(&mut self, rows: u16) {
        let request_id = self.next_request_id();
        self.run(
            "settings_set",
            json!({"requestId": request_id, "key": "bootAgentRows", "value": rows.to_string()}),
        );
    }

    fn boot(&mut self, args: Value) -> Value {
        self.run("boot", args)["data"].clone()
    }

    fn boot_at(&mut self, as_of: i64) -> Value {
        self.boot(json!({"asOf": format_utc_timestamp(as_of)}))
    }
}

fn hot_ids(data: &Value) -> Vec<&str> {
    data["hot"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect()
}

fn expiring_fixture() -> Project {
    let mut proj = Project::init();
    let expires = format_utc_timestamp(EXPIRY);
    proj.commit(json!([
        {"type": "ticket.put", "id": "E-AW4B", "kind": "epic", "title": "AW4b epic"},
        {"type": "ticket.put", "id": "S-AW4B", "kind": "story", "epic": "E-AW4B",
         "title": "AW4b story", "status": "todo", "priority": 2},
        {"type": "memory.put", "id": "FND-LIVE", "kind": "finding",
         "text": "aw4b live finding."},
        {"type": "memory.put", "id": "FND-DRAFT", "kind": "finding",
         "text": "aw4b open draft.", "draft": true},
        {"type": "memory.put", "id": "FND-DRAFT-STORY", "kind": "finding", "story": "S-AW4B",
         "text": "aw4b story draft.", "draft": true, "expiresAt": expires},
        {"type": "memory.put", "id": "FND-EXPIRING", "kind": "finding",
         "text": "aw4b expiring finding.", "expiresAt": expires},
        {"type": "memory.put", "id": "INV-EXPIRING", "kind": "invariant", "pinned": true,
         "text": "aw4b expiring pin.", "expiresAt": expires},
        {"type": "memory.put", "id": "DEC-SCOPED-EXPIRING", "kind": "decision", "pinned": true,
         "scopePaths": ["src/"], "text": "aw4b expiring scoped pin.", "expiresAt": expires}
    ]));
    proj
}

#[test]
fn v16_drafts_and_expired_leave_boot() {
    let mut proj = expiring_fixture();

    // Drafts never enter boot, with or without an expiry, in global, story and epic scope.
    for args in [
        json!({}),
        json!({"story": "S-AW4B"}),
        json!({"epic": "E-AW4B"}),
    ] {
        let data = proj.boot(args);
        let ids = hot_ids(&data);
        assert!(ids.contains(&"FND-LIVE"), "{data}");
        assert!(!ids.contains(&"FND-DRAFT"), "{data}");
        assert!(!ids.contains(&"FND-DRAFT-STORY"), "{data}");
    }

    // One second before the expiry everything unexpired is still there.
    let before = proj.boot_at(EXPIRY - 1);
    assert!(hot_ids(&before).contains(&"FND-EXPIRING"), "{before}");
    assert!(hot_ids(&before).contains(&"INV-EXPIRING"), "{before}");
    assert_eq!(before["scopedOmitted"], 1, "{before}");

    // `expiresAt <= asOf` leaves boot; an expired scoped pin is not counted as scoped-omitted.
    for as_of in [EXPIRY, EXPIRY + 1] {
        let data = proj.boot_at(as_of);
        assert_eq!(hot_ids(&data), ["FND-LIVE"], "asOf={as_of}: {data}");
        assert!(data.get("scopedOmitted").is_none(), "{data}");
        assert!(data.get("agentRowsOmitted").is_none(), "{data}");
    }

    // Expiry follows `asOf`, not the clock: a historic read stays byte-reproducible.
    proj.clock.0.store(EXPIRY + 600, Ordering::SeqCst);
    let snapshot = before["snapshot"].as_str().unwrap();
    let historic = proj.boot(json!({
        "snapshot": snapshot, "asOf": format_utc_timestamp(EXPIRY - 1)
    }));
    assert_eq!(historic, before);
    let now = proj.boot(json!({}));
    assert_eq!(hot_ids(&now), ["FND-LIVE"], "{now}");
}

#[test]
fn v16_search_keeps_drafts_and_expired_after_boot_drops_them() {
    let mut proj = expiring_fixture();
    proj.clock.0.store(EXPIRY, Ordering::SeqCst);

    let found = proj.run("memory_search", json!({"query": "aw4b"}));
    let items = found["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 6, "{found}");
    let item = |id: &str| items.iter().find(|i| i["id"] == id).unwrap();
    assert_eq!(item("FND-DRAFT")["draft"], true);
    assert!(item("FND-DRAFT").get("expired").is_none(), "{found}");
    assert_eq!(item("FND-EXPIRING")["expired"], true);
    assert_eq!(item("FND-DRAFT-STORY")["draft"], true);
    assert_eq!(item("FND-DRAFT-STORY")["expired"], true);
}

/// Three unpinned agent rows (hottest first: DEC-Z, FND-A, FND-B), one owner row, one pin, one
/// draft.
fn agent_rows_fixture() -> Project {
    let mut proj = Project::init();
    proj.commit(json!([
        {"type": "memory.put", "id": "FND-A", "kind": "finding", "text": "aw4b agent a."},
        {"type": "memory.put", "id": "FND-B", "kind": "finding", "text": "aw4b agent b."},
        {"type": "memory.put", "id": "DEC-Z", "kind": "decision", "text": "aw4b agent z."},
        {"type": "memory.put", "id": "FND-OWNER", "kind": "finding", "origin": "owner",
         "text": "aw4b owner row."},
        {"type": "memory.put", "id": "INV-PIN", "kind": "invariant", "pinned": true,
         "text": "aw4b agent pin."},
        {"type": "memory.put", "id": "FND-HIDDEN", "kind": "finding", "draft": true,
         "text": "aw4b agent draft."}
    ]));
    proj
}

#[test]
fn v16_boot_agent_rows_caps_unpinned_agent_rows_in_rank_order() {
    let mut proj = agent_rows_fixture();

    // Default 0 means no cap and no new field (1.5 bytes).
    let uncapped = proj.boot(json!({}));
    assert_eq!(
        hot_ids(&uncapped),
        ["INV-PIN", "DEC-Z", "FND-A", "FND-B", "FND-OWNER"],
        "{uncapped}"
    );
    assert!(uncapped.get("agentRowsOmitted").is_none(), "{uncapped}");

    // Cap 1 keeps the hottest agent row; pins and owner rows never count against it.
    proj.set_boot_agent_rows(1);
    let env = proj.run("boot", json!({}));
    assert_eq!(
        hot_ids(&env["data"]),
        ["INV-PIN", "DEC-Z", "FND-OWNER"],
        "{env}"
    );
    assert_eq!(env["data"]["agentRowsOmitted"], 2, "{env}");
    assert_eq!(env["truncated"], false, "a cap is not truncation: {env}");

    // Limit boundaries around the three eligible agent rows (the draft is not one of them).
    proj.set_boot_agent_rows(2);
    assert_eq!(proj.boot(json!({}))["agentRowsOmitted"], 1);
    for cap in [3, 4] {
        proj.set_boot_agent_rows(cap);
        let data = proj.boot(json!({}));
        assert_eq!(hot_ids(&data).len(), 5, "cap={cap}: {data}");
        assert!(data.get("agentRowsOmitted").is_none(), "cap={cap}: {data}");
    }
}

#[test]
fn v16_boot_agent_rows_spares_demoted_scoped_pins() {
    let mut proj = Project::init();
    proj.commit(json!([
        {"type": "ticket.put", "id": "E-AW4B", "kind": "epic", "title": "AW4b epic"},
        {"type": "ticket.put", "id": "S-AW4B", "kind": "story", "epic": "E-AW4B",
         "title": "AW4b story", "status": "todo", "priority": 2},
        {"type": "memory.put", "id": "FND-STORY", "kind": "finding", "story": "S-AW4B",
         "text": "aw4b story row."},
        {"type": "memory.put", "id": "DEC-GLOBAL", "kind": "decision",
         "text": "aw4b hotter global row."},
        {"type": "memory.put", "id": "DEC-SCOPED", "kind": "decision", "pinned": true,
         "scopePaths": ["src/"], "story": "S-AW4B", "text": "aw4b scoped pin."}
    ]));
    proj.set_boot_agent_rows(1);

    // Story rows rank before global ones, so the story row wins the single agent slot. The
    // demoted scoped pin is still a pin: it neither uses the slot nor is cut by the cap.
    let data = proj.boot(json!({"story": "S-AW4B"}));
    assert_eq!(hot_ids(&data), ["DEC-SCOPED", "FND-STORY"], "{data}");
    assert_eq!(data["agentRowsOmitted"], 1, "{data}");
}

#[test]
fn v16_boot_replay_with_snapshot_ignores_live_agent_row_cap() {
    let mut proj = agent_rows_fixture();
    let first = proj.boot(json!({}));
    let replay = json!({"snapshot": first["snapshot"], "asOf": first["asOf"]});
    let before = proj.run_raw("boot", replay.clone());

    // `{snapshot, asOf}` replays are byte-identical: live policy is not part of the snapshot.
    proj.set_boot_agent_rows(1);
    assert_eq!(proj.run_raw("boot", replay), before);
    assert_eq!(proj.boot(json!({}))["agentRowsOmitted"], 2);
}
