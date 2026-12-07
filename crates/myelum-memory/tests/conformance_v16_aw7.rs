//! Conformance tests for AW7: the operator `review` triage listing (drafts, nominations,
//! expiring, expired, disputed and contradicted memories), per-section limits and preview cap.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests may panic on assertion failure"
)]

use std::cell::Cell;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::{Value, json};
use tempfile::TempDir;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{EvidenceFreshness, decode_and_validate_request};
use engram::source::git::{BlobHashAlg, hash_working_blob};
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};

const BASE: i64 = 1_795_700_000;
const FILE_A: &str = "fn review_a() {\n    1\n}\n";
const FILE_B: &str = "fn review_b() {\n    2\n}\n";

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Project {
    _tmp: TempDir,
    paths: ProjectPaths,
    clock: Arc<TestClock>,
    requests: Cell<u32>,
}

impl Project {
    fn init(files: &[(&str, &str)]) -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("proj");
        fs::create_dir_all(&root).unwrap();
        for (rel, text) in files {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let canon = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canon),
            compute_root_id(&canon),
            canon,
        );
        LedgerStore::init_or_register_root(&paths, BASE).unwrap();
        Self {
            _tmp: tmp,
            paths,
            clock: Arc::new(TestClock(AtomicI64::new(BASE))),
            requests: Cell::new(0),
        }
    }

    fn app(&self) -> AppDispatcher {
        AppDispatcher::open(self.paths.clone(), Capabilities::full(), self.clock.clone()).unwrap()
    }

    fn request_id(&self) -> String {
        self.requests.set(self.requests.get() + 1);
        format!("a7000000-0000-4000-8000-{:012}", self.requests.get())
    }

    fn commit(&self, app: &mut AppDispatcher, changes: &[Value]) -> Value {
        let request = json!({"v": 1, "op": "commit", "args": {
            "expectHead": app.head_hash().unwrap(), "requestId": self.request_id(),
            "message": "aw7 commit", "changes": changes
        }});
        let resp = dispatch(app, &request);
        assert!(resp.get("error").is_none(), "{changes:?}: {resp}");
        resp
    }

    fn review(&self, app: &mut AppDispatcher, limit: Option<u32>) -> Value {
        let mut args = json!({});
        if let Some(n) = limit {
            args["limit"] = json!(n);
        }
        let resp = dispatch(app, &json!({"v": 1, "op": "review", "args": args}));
        assert!(resp.get("error").is_none(), "{resp}");
        resp["data"].clone()
    }

    fn advance(&self, secs: i64) {
        self.clock.0.fetch_add(secs, Ordering::SeqCst);
    }
}

fn dispatch(app: &mut AppDispatcher, request: &Value) -> Value {
    let req = decode_and_validate_request(&serde_json::to_vec(request).unwrap()).unwrap();
    serde_json::from_str(&app.dispatch(req).json_with_lf).unwrap()
}

fn put(id: &str) -> Value {
    json!({"type": "memory.put", "id": id, "kind": "decision", "text": "AW7 memory text."})
}

fn draft(id: &str) -> Value {
    let mut change = put(id);
    change["draft"] = json!(true);
    change["expiresAt"] = json!("2099-01-01T00:00:00Z");
    change
}

fn evidence(path: &str, bytes: &[u8]) -> Value {
    json!({"path": path, "blob": hash_working_blob(BlobHashAlg::Sha256, bytes)})
}

fn outcome(id: &str, value: &str) -> Value {
    json!({"type": "memory.outcome", "id": id, "outcome": value})
}

/// Sorted ids listed in one review section.
fn ids(data: &Value, section: &str) -> Vec<String> {
    data[section]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|r| r["id"].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn reason(data: &Value, section: &str, id: &str) -> String {
    data[section]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap()["reason"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn v16_review_lists_drafts_and_nominations() {
    let proj = Project::init(&[("src/a.rs", FILE_A), ("src/b.rs", FILE_B)]);
    let mut app = proj.app();

    // A bare draft, a draft used twice, and a draft whose evidence all still matches.
    let mut ev = draft("DEC-EV");
    ev["evidence"] = evidence("src/a.rs", FILE_A.as_bytes());
    ev["extraEvidence"] = json!([evidence("src/b.rs", FILE_B.as_bytes())]);
    // Changed evidence (blob mismatch) and a mix of matching + changed stay un-nominated.
    let mut changed = draft("DEC-CHANGED");
    changed["evidence"] = evidence("src/a.rs", FILE_B.as_bytes());
    let mut mixed = draft("DEC-MIXED");
    mixed["evidence"] = evidence("src/a.rs", FILE_A.as_bytes());
    mixed["extraEvidence"] = json!([evidence("src/b.rs", FILE_A.as_bytes())]);
    proj.commit(
        &mut app,
        &[
            draft("DEC-PLAIN"),
            draft("DEC-USED"),
            ev,
            changed,
            mixed,
            put("DEC-LIVE"),
        ],
    );
    proj.commit(
        &mut app,
        &[outcome("DEC-USED", "used"), outcome("DEC-USED", "used")],
    );

    let data = proj.review(&mut app, None);
    assert_eq!(
        ids(&data, "drafts"),
        [
            "DEC-CHANGED",
            "DEC-EV",
            "DEC-MIXED",
            "DEC-PLAIN",
            "DEC-USED"
        ],
        "{data}"
    );
    assert_eq!(ids(&data, "nominated"), ["DEC-EV", "DEC-USED"], "{data}");
    assert!(
        reason(&data, "nominated", "DEC-USED").contains("used"),
        "{data}"
    );
    assert!(
        reason(&data, "nominated", "DEC-EV").contains("evidence"),
        "{data}"
    );
    // A non-draft never appears in drafts or nominations; empty sections are omitted.
    assert!(!ids(&data, "drafts").contains(&"DEC-LIVE".to_owned()));
    assert!(data.get("expired").is_none(), "{data}");
}

#[test]
fn v16_review_lists_expiry_dispute_and_contradiction() {
    let proj = Project::init(&[]);
    let mut app = proj.app();

    let now = proj.clock.now_utc_secs();
    let soon = jiff::Timestamp::from_second(now + 2 * 86_400).unwrap();
    let mut expiring = draft("DEC-EXP");
    expiring["expiresAt"] = json!(soon.to_string());
    let mut brief = draft("DEC-BRIEF");
    brief["expiresAt"] = json!(jiff::Timestamp::from_second(now + 60).unwrap().to_string());
    let mut disputed = put("DEC-DISPUTED");
    disputed["verificationStatus"] = json!("disputed");
    proj.commit(&mut app, &[expiring, brief, disputed, put("DEC-CONTRA")]);
    proj.commit(&mut app, &[outcome("DEC-CONTRA", "contradicted")]);

    // DEC-BRIEF expires once the clock passes it; DEC-EXP stays within the 3-day window.
    proj.advance(3_600);
    let data = proj.review(&mut app, None);
    assert_eq!(ids(&data, "expiring"), ["DEC-EXP"], "{data}");
    assert_eq!(ids(&data, "expired"), ["DEC-BRIEF"], "{data}");
    assert_eq!(
        ids(&data, "disputed"),
        ["DEC-CONTRA", "DEC-DISPUTED"],
        "{data}"
    );
    assert_eq!(ids(&data, "contradicted"), ["DEC-CONTRA"], "{data}");
    assert!(data["expiring"][0]["expiresAt"].is_string(), "{data}");
}

#[test]
fn v16_review_respects_limit_and_preview_cap() {
    let proj = Project::init(&[]);
    let mut app = proj.app();
    let long = "x".repeat(400);
    let mut changes = Vec::new();
    for i in 0..5 {
        let mut d = draft(&format!("DEC-{i:02}"));
        d["text"] = json!(long);
        changes.push(d);
    }
    // A titled draft: the preview drops the leading title line.
    let mut titled = draft("DEC-TITLE");
    titled["title"] = json!("The title");
    titled["text"] = json!("The title\nBody stays.");
    changes.push(titled);
    proj.commit(&mut app, &changes);

    let data = proj.review(&mut app, Some(2));
    assert_eq!(ids(&data, "drafts"), ["DEC-00", "DEC-01"], "{data}");
    for row in data["drafts"].as_array().unwrap() {
        assert!(row["preview"].as_str().unwrap().len() <= 200, "{row}");
    }

    let all = proj.review(&mut app, None);
    let titled_row = all["drafts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "DEC-TITLE")
        .unwrap();
    assert_eq!(titled_row["preview"], "Body stays.", "{titled_row}");
    assert_eq!(titled_row["title"], "The title", "{titled_row}");
}

#[test]
fn v16_review_empty_ledger_and_read_only() {
    let proj = Project::init(&[]);
    let mut app = proj.app();
    let data = proj.review(&mut app, None);
    assert!(data.as_object().unwrap().is_empty(), "{data}");

    // review is a read: it works under read-only capabilities too.
    let mut ro = AppDispatcher::open(
        proj.paths.clone(),
        Capabilities::read_only(),
        proj.clock.clone(),
    )
    .unwrap();
    let resp = dispatch(&mut ro, &json!({"v": 1, "op": "review", "args": {}}));
    assert!(resp.get("error").is_none(), "{resp}");
    assert_eq!(resp["ok"], true, "{resp}");
}

#[test]
fn v16_review_stops_probing_when_nominated_full() {
    let proj = Project::init(&[]);
    let mut app = proj.app();
    let mut changes = Vec::new();
    for i in 0..10 {
        let mut d = draft(&format!("DEC-{i:02}"));
        d["evidence"] = evidence("src/a.rs", FILE_A.as_bytes());
        changes.push(d);
    }
    proj.commit(&mut app, &changes);
    drop(app);

    // A counting probe: with limit 2 only enough drafts to fill `nominated` may be probed.
    let mut ledger = LedgerStore::open(proj.paths.clone()).unwrap();
    let mut probes = 0usize;
    let data = ledger
        .review(BASE, 2, &mut |_ev| {
            probes += 1;
            EvidenceFreshness::Matching
        })
        .unwrap();
    assert_eq!(data.nominated.len(), 2, "{data:?}");
    assert!(probes <= 2, "probed {probes} drafts for --limit 2");
}

#[test]
fn v16_review_over_budget_is_budget_too_small() {
    let proj = Project::init(&[]);
    let mut app = proj.app();
    let long = "x".repeat(200);
    let mut changes = Vec::new();
    for i in 0..8 {
        let mut d = draft(&format!("DEC-{i:02}"));
        d["text"] = json!(long);
        changes.push(d);
    }
    proj.commit(&mut app, &changes);
    let req = json!({"v": 1, "op": "review", "args": {}, "budget": {"tokens": 128, "bytes": 512}});
    let resp = dispatch(&mut app, &req);
    assert_eq!(resp["error"]["code"], "budget_too_small", "{resp}");
    let details = &resp["error"]["details"];
    let tokens = details["neededTokens"].as_u64().unwrap() as usize;
    let bytes = details["neededBytes"].as_u64().unwrap() as usize;
    assert!(tokens >= 128, "{resp}");
    assert!(bytes >= 512, "{resp}");
    let retry = json!({"v": 1, "op": "review", "args": {},
        "budget": {"tokens": tokens, "bytes": bytes}});
    let ok = dispatch(&mut app, &retry);
    assert_eq!(ok["ok"], true, "exact retry failed: {ok}");
    let raw = serde_json::to_vec(&ok).unwrap();
    assert!(
        engram::contract::count_tokens(&String::from_utf8_lossy(&raw)) <= tokens,
        "{ok}"
    );
    assert!(raw.len() < bytes, "{ok}");
}
