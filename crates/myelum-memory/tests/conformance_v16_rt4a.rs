//! Conformance tests for RT4a: `match` answers with the live memories that are anchored, scoped
//! or checked at one file path, ranked, capped at eight and trimmed to 400 bytes of text.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{decode_and_validate_request, format_utc_timestamp};
use engram::source::git::{BlobHashAlg, hash_working_blob};
use engram::source::span::span_hash;
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use tempfile::TempDir;

const T0: i64 = 1_795_700_000;
const DEMO: &str = "fn rt4a_demo() {\n    42\n}\n";

struct TestClock(Arc<AtomicI64>);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Project {
    _tmp: TempDir,
    root: PathBuf,
    paths: ProjectPaths,
    app: AppDispatcher,
    now: Arc<AtomicI64>,
    requests: u32,
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), DEMO).unwrap();
        fs::write(root.join("src/b.rs"), DEMO).unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        LedgerStore::init_or_register_root(&paths, T0).unwrap();
        let now = Arc::new(AtomicI64::new(T0));
        let clock = Arc::new(TestClock(Arc::clone(&now)));
        let app = AppDispatcher::open(paths.clone(), Capabilities::full(), clock).unwrap();
        Self {
            _tmp: tmp,
            root,
            paths,
            app,
            now,
            requests: 0,
        }
    }

    fn dispatch(&mut self, request: &Value) -> (Value, u8) {
        let raw = serde_json::to_vec(request).unwrap();
        let res = self
            .app
            .dispatch(decode_and_validate_request(&raw).unwrap());
        (
            serde_json::from_str(&res.json_with_lf).unwrap(),
            res.exit_code,
        )
    }

    fn run(&mut self, op: &str, args: Value) -> Value {
        let (env, code) = self.dispatch(&json!({"v": 1, "op": op, "args": args}));
        assert_eq!(code, 0, "{op} must succeed: {env}");
        env
    }

    fn commit(&mut self, changes: Value) {
        self.requests += 1;
        let request_id = format!("164a0000-0000-4000-8000-{:012}", self.requests);
        let head = self.app.head_hash().unwrap();
        self.run(
            "commit",
            json!({"expectHead": head, "requestId": request_id,
                   "message": "rt4a commit", "changes": changes}),
        );
    }

    fn rev(&mut self, id: &str) -> String {
        let found = self.run("inspect", json!({"kind": "memory", "id": id}));
        found["data"]["item"]["rev"].as_str().unwrap().to_owned()
    }

    fn matched(&mut self, path: &str) -> Value {
        self.run("match", json!({"path": path}))["data"].clone()
    }
}

fn ids(data: &Value) -> Vec<String> {
    data["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|i| i["id"].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn row<'a>(data: &'a Value, id: &str) -> &'a Value {
    data["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == id)
        .unwrap_or_else(|| panic!("{id} missing from {data}"))
}

fn put(id: &str, kind: &str, extra: Value) -> Value {
    let mut change = json!({"type": "memory.put", "id": id, "kind": kind,
                            "text": format!("rt4a {id}.")});
    for (key, value) in extra.as_object().unwrap() {
        change[key] = value.clone();
    }
    change
}

fn blob_evidence(path: &str, bytes: &[u8]) -> Value {
    json!({"path": path, "blob": hash_working_blob(BlobHashAlg::Sha256, bytes)})
}

fn span_evidence(path: &str) -> Value {
    let mut ev = blob_evidence(path, DEMO.as_bytes());
    ev["symbol"] = json!("rt4a_demo");
    ev["firstLine"] = json!(1);
    ev["lastLine"] = json!(3);
    ev["spanHash"] = json!(span_hash(DEMO.as_bytes(), 1, 3).unwrap());
    ev
}

fn symbol(kind: &str, path: &str) -> Value {
    json!({"type": kind, "path": path, "symbol": "rt4a_demo"})
}

#[test]
fn v16_match_scope_anchor_deadend_invariant() {
    let mut proj = Project::init();
    let on_a = blob_evidence("src/a.rs", DEMO.as_bytes());
    let on_b = blob_evidence("src/b.rs", DEMO.as_bytes());
    let stale = blob_evidence("src/a.rs", b"fn gone() {}\n");
    let expires = format_utc_timestamp(T0 + 3_600);
    proj.commit(json!([
        put("AAA-SCOPE", "finding", json!({"scopePaths": ["src/"]})),
        put("FND-ANCHOR", "finding", json!({"evidence": on_a})),
        put(
            "FND-EXTRA",
            "finding",
            json!({"evidence": on_b, "extraEvidence": [on_a]})
        ),
        put("ZED-DEC", "decision", json!({"evidence": on_a})),
        put(
            "ZZ-BROKEN",
            "invariant",
            json!({"predicate": symbol("symbol_absent", "src/a.rs")})
        ),
        put(
            "INV-OK",
            "invariant",
            json!({"predicate": symbol("symbol_exists", "src/a.rs")})
        ),
        put("YY-DEAD", "dead_end", json!({"evidence": on_a})),
        // Rows that must not show.
        put(
            "DE-STALE",
            "dead_end",
            json!({"evidence": stale, "scopePaths": ["src/"]})
        ),
        put("FND-OLD", "finding", json!({"evidence": on_a})),
        put("FND-OTHER", "finding", json!({"evidence": on_b})),
        put("FND-GLOBAL", "finding", json!({})),
        put("FND-DOCS", "finding", json!({"scopePaths": ["docs/"]})),
        put(
            "FND-DRAFT",
            "finding",
            json!({"evidence": on_a, "draft": true})
        ),
        put(
            "FND-AGED",
            "finding",
            json!({"evidence": on_a, "expiresAt": expires})
        ),
        put(
            "INV-ELSEWHERE",
            "invariant",
            json!({"predicate": symbol("symbol_exists", "src/b.rs")})
        ),
    ]));
    let old = proj.rev("FND-OLD");
    proj.commit(json!([put(
        "FND-NEW",
        "finding",
        json!({"evidence": on_a, "supersedes": [old]})
    )]));
    // Expiry is judged at the current minute, as in boot, so step one minute past `expiresAt`.
    proj.now.store(T0 + 3_660, Ordering::SeqCst);

    let data = proj.matched("src/a.rs");
    // Violated invariant, dead end, then the file's own rows by heat and id, then scope.
    assert_eq!(
        ids(&data),
        [
            "ZZ-BROKEN",
            "YY-DEAD",
            "INV-OK",
            "ZED-DEC",
            "FND-ANCHOR",
            "FND-EXTRA",
            "FND-NEW",
            "AAA-SCOPE"
        ],
        "{data}"
    );
    for (id, reason, status) in [
        ("ZZ-BROKEN", "invariant", json!("violated")),
        ("INV-OK", "invariant", json!("holds")),
        ("YY-DEAD", "deadEnd", Value::Null),
        ("FND-ANCHOR", "anchor", Value::Null),
        ("FND-EXTRA", "anchor", Value::Null),
        ("AAA-SCOPE", "scope", Value::Null),
    ] {
        assert_eq!(row(&data, id)["reason"], reason, "{data}");
        assert_eq!(row(&data, id)["status"], status, "{data}");
    }
    let anchor = row(&data, "FND-ANCHOR");
    assert_eq!(anchor["rev"], proj.rev("FND-ANCHOR"));
    assert_eq!(anchor["kind"], "finding");
    assert_eq!(anchor["text"], "rt4a FND-ANCHOR.");
    assert!(data.get("omitted").is_none(), "{data}");

    // A path nothing speaks about answers with an empty object.
    assert_eq!(proj.matched("README.md"), json!({}));
}

#[test]
fn v16_match_deadend_and_status_follow_the_live_file() {
    let mut proj = Project::init();
    proj.commit(json!([
        put(
            "DE-SPAN",
            "dead_end",
            json!({"evidence": span_evidence("src/a.rs")})
        ),
        put(
            "INV-LIVE",
            "invariant",
            json!({"predicate": symbol("symbol_exists", "src/a.rs")})
        ),
    ]));
    let data = proj.matched("src/a.rs");
    assert_eq!(ids(&data), ["DE-SPAN", "INV-LIVE"], "{data}");

    // The span only moved: the dead end still stands.
    fs::write(proj.root.join("src/a.rs"), format!("// header\n{DEMO}")).unwrap();
    let data = proj.matched("src/a.rs");
    assert_eq!(ids(&data), ["DE-SPAN", "INV-LIVE"], "{data}");

    // The body changed: the dead end was learnt on other code.
    fs::write(proj.root.join("src/a.rs"), "fn rt4a_demo() {\n    43\n}\n").unwrap();
    assert_eq!(ids(&proj.matched("src/a.rs")), ["INV-LIVE"]);

    // A missing file drops the dead end and breaks the invariant.
    fs::remove_file(proj.root.join("src/a.rs")).unwrap();
    let data = proj.matched("src/a.rs");
    assert_eq!(ids(&data), ["INV-LIVE"], "{data}");
    assert_eq!(row(&data, "INV-LIVE")["status"], "violated");

    // A target that cannot be read as a file is unknown, never holds or violated.
    fs::create_dir(proj.root.join("src/a.rs")).unwrap();
    let data = proj.matched("src/a.rs");
    assert_eq!(ids(&data), ["INV-LIVE"], "{data}");
    assert_eq!(row(&data, "INV-LIVE")["status"], "unknown");
}

#[test]
fn v16_match_deadend_listing_the_path_second_follows_its_primary_evidence() {
    let mut proj = Project::init();
    let on_a = blob_evidence("src/a.rs", DEMO.as_bytes());
    let on_b = blob_evidence("src/b.rs", DEMO.as_bytes());
    proj.commit(json!([
        put(
            "DE-SECOND",
            "dead_end",
            json!({"evidence": on_b, "extraEvidence": [on_a]})
        ),
        // No primary evidence: nothing can say the warning still stands.
        put(
            "DE-NO-PRIMARY",
            "dead_end",
            json!({"extraEvidence": [on_a]})
        ),
    ]));
    let data = proj.matched("src/a.rs");
    assert_eq!(ids(&data), ["DE-SECOND"], "{data}");
    assert_eq!(row(&data, "DE-SECOND")["reason"], "deadEnd");

    fs::write(proj.root.join("src/b.rs"), "fn other() {}\n").unwrap();
    assert_eq!(proj.matched("src/a.rs"), json!({}));
}

#[cfg(unix)]
#[test]
fn v16_match_never_reads_through_a_link_out_of_the_root() {
    let mut proj = Project::init();
    proj.commit(json!([
        put(
            "DE-LINK",
            "dead_end",
            json!({"evidence": blob_evidence("src/a.rs", DEMO.as_bytes())})
        ),
        put(
            "INV-LINK",
            "invariant",
            json!({"predicate": symbol("symbol_exists", "src/a.rs")})
        ),
    ]));
    // The file is swapped for a link to identical bytes outside the root.
    let outside = proj.root.parent().unwrap().join("outside.rs");
    fs::write(&outside, DEMO).unwrap();
    fs::remove_file(proj.root.join("src/a.rs")).unwrap();
    std::os::unix::fs::symlink(&outside, proj.root.join("src/a.rs")).unwrap();

    let data = proj.matched("src/a.rs");
    assert_eq!(ids(&data), ["INV-LINK"], "{data}");
    assert_eq!(row(&data, "INV-LINK")["status"], "unknown");
}

#[test]
fn v16_match_hides_superseded_as_boot_does() {
    let mut proj = Project::init();
    let on_a = blob_evidence("src/a.rs", DEMO.as_bytes());
    let anchored = |id: &str| put(id, "finding", json!({"evidence": on_a}));
    let over = |id: &str, rev: &str| {
        put(
            id,
            "finding",
            json!({"evidence": on_a, "supersedes": [rev]}),
        )
    };
    proj.commit(json!([
        put(
            "PIN-OLD",
            "finding",
            json!({"evidence": on_a, "pinned": true})
        ),
        anchored("DRAFTED"),
        anchored("CYCLE-A"),
        anchored("RETITLED"),
        anchored("GONE-OLD"),
    ]));
    let pinned = proj.rev("PIN-OLD");
    let drafted = proj.rev("DRAFTED");
    let cycle_a = proj.rev("CYCLE-A");
    let retitled = proj.rev("RETITLED");
    let gone = proj.rev("GONE-OLD");
    proj.commit(json!([
        over("UNPINNED", &pinned),
        put(
            "DRAFT-OVER",
            "finding",
            json!({"supersedes": [drafted], "draft": true})
        ),
        over("CYCLE-B", &cycle_a),
        over("RETITLE-OVER", &retitled),
        over("GONE-NEW", &gone),
    ]));
    let cycle_b = proj.rev("CYCLE-B");
    proj.commit(json!([over("CYCLE-A", &cycle_b)]));
    proj.commit(json!([put(
        "RETITLED",
        "finding",
        json!({"evidence": on_a, "title": "A new statement"})
    )]));

    let data = proj.matched("src/a.rs");
    let mut shown = ids(&data);
    shown.sort_unstable();
    assert_eq!(
        shown,
        [
            "CYCLE-A",
            "CYCLE-B",
            "DRAFTED",
            "GONE-NEW",
            "PIN-OLD",
            "RETITLE-OVER",
            "RETITLED",
            "UNPINNED"
        ],
        "{data}"
    );
    let boot = proj.run("boot", json!({}))["data"].clone();
    let mut hot: Vec<&str> = boot["hot"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    hot.sort_unstable();
    assert_eq!(hot, shown, "{boot}");

    // An archived superseder asserts nothing.
    proj.commit(json!([{"type": "memory.archive", "id": "GONE-NEW"}]));
    assert!(ids(&proj.matched("src/a.rs")).contains(&"GONE-OLD".to_owned()));
}

#[test]
fn v16_match_caps_trims_and_excludes() {
    let mut proj = Project::init();
    let on_a = blob_evidence("src/a.rs", DEMO.as_bytes());
    // 1 + 200 two-byte letters: byte 400 falls inside a letter.
    let long = format!("a{}", "é".repeat(200));
    let mut changes: Vec<Value> = (0..10)
        .map(|n| put(&format!("FND-{n}"), "finding", json!({"evidence": on_a})))
        .collect();
    changes[0]["text"] = json!(long);
    changes[1]["title"] = json!("A title");
    changes[1]["text"] = json!("A title\nThe body.");
    proj.commit(Value::Array(changes));

    let env = proj.run("match", json!({"path": "src/a.rs"}));
    let data = &env["data"];
    assert_eq!(ids(data).len(), 8, "{env}");
    assert_eq!(data["omitted"], 2);
    assert_eq!(env["truncated"], true);
    assert_eq!(row(data, "FND-0")["text"], format!("a{}", "é".repeat(199)));
    assert_eq!(row(data, "FND-1")["title"], "A title");
    assert_eq!(row(data, "FND-1")["text"], "The body.");

    // An excluded rev is dropped, not counted as omitted, and the next row moves up.
    let seen = [proj.rev("FND-0"), proj.rev("FND-1")];
    let env = proj.run("match", json!({"path": "src/a.rs", "exclude": seen}));
    assert_eq!(
        ids(&env["data"]),
        (2..10).map(|n| format!("FND-{n}")).collect::<Vec<_>>()
    );
    assert!(env["data"].get("omitted").is_none(), "{env}");
    assert_eq!(env["truncated"], false);

    // A small budget keeps the best-ranked rows and counts the others.
    let request = |tokens: u32| {
        json!({"v": 1, "op": "match", "args": {"path": "src/a.rs"},
               "budget": {"tokens": tokens}})
    };
    let (env, code) = proj.dispatch(&request(600));
    assert_eq!(code, 0, "{env}");
    let shown = ids(&env["data"]).len();
    assert!((1..8).contains(&shown), "{env}");
    assert_eq!(env["data"]["omitted"], json!(10 - shown));
    assert_eq!(env["truncated"], true);

    // Not even one row fits: an error with the size needed, never an empty success.
    let (env, code) = proj.dispatch(&request(128));
    assert_ne!(code, 0, "{env}");
    assert_eq!(env["error"]["code"], "budget_too_small", "{env}");
}

#[test]
fn v16_match_is_a_read_that_changes_nothing() {
    let mut proj = Project::init();
    proj.commit(json!([put(
        "FND-1",
        "finding",
        json!({"scopePaths": ["src"]})
    )]));
    let head = proj.app.head_hash().unwrap();
    let clock = Arc::new(TestClock(Arc::clone(&proj.now)));
    proj.app = AppDispatcher::open(proj.paths.clone(), Capabilities::read_only(), clock).unwrap();

    assert_eq!(ids(&proj.matched("src/a.rs")), ["FND-1"]);
    assert_eq!(proj.app.head_hash().unwrap(), head);
}
