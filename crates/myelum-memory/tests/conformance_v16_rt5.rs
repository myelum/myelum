//! Conformance tests for RT5: `brief` with a `task` answers with verified symbol spans, the
//! memories linked to them and one evidenced test.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{ErrorCode, decode_and_validate_request, format_utc_timestamp};
use engram::source::git::{BlobHashAlg, hash_working_blob};
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};
use engram::transport::mcp_schemas::enabled_tool_specs;
use serde_json::{Value, json};
use tempfile::TempDir;

const T0: i64 = 1_795_700_000;
const TASK: &str = "change the compute_size result";
const MANIFEST: &str = "[package]\nname = \"widget\"\nversion = \"0.1.0\"\n";
const LIB: &str = "pub fn compute_size() -> u32 {\n    42\n}\n";
const DIMS: &str = "use widget::compute_size;\n\n#[test]\nfn dims_are_fixed() {\n    let v = compute_size();\n    assert_eq!(v, 42);\n}\n";
const WIDGET: [(&str, &str); 3] = [
    ("Cargo.toml", MANIFEST),
    ("src/lib.rs", LIB),
    ("tests/widget_dims.rs", DIMS),
];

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
    /// A fully indexed project: a cold first read stops at its deadline and may see fewer files.
    fn init(files: &[(&str, &str)]) -> Self {
        let mut proj = Self::unindexed(files);
        proj.run("index", json!({"all": true}));
        proj
    }

    fn unindexed(files: &[(&str, &str)]) -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        for (rel, content) in files {
            let full = root.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, content).unwrap();
        }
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

    /// The same project behind a dispatcher that may neither write nor refresh the cache.
    fn read_only(&self) -> AppDispatcher {
        let clock = Arc::new(TestClock(Arc::clone(&self.now)));
        AppDispatcher::open(self.paths.clone(), Capabilities::read_only(), clock).unwrap()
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
        let request_id = format!("165a0000-0000-4000-8000-{:012}", self.requests);
        let head = self.app.head_hash().unwrap();
        self.run(
            "commit",
            json!({"expectHead": head, "requestId": request_id,
                   "message": "rt5 commit", "changes": changes}),
        );
    }

    fn rev(&mut self, id: &str) -> String {
        let found = self.run("inspect", json!({"kind": "memory", "id": id}));
        found["data"]["item"]["rev"].as_str().unwrap().to_owned()
    }

    fn brief(&mut self, args: Value) -> Value {
        self.run("brief", args)
    }
}

/// A `memory.put` change; `extra` adds fields such as `evidence`, `draft` or `supersedes`.
fn put(id: &str, kind: &str, text: &str, extra: Value) -> Value {
    let mut change = json!({"type": "memory.put", "id": id, "kind": kind, "text": text});
    let fields = change.as_object_mut().unwrap();
    for (key, value) in extra.as_object().unwrap() {
        fields.insert(key.clone(), value.clone());
    }
    change
}

fn anchored_at(path: &str, content: &str) -> Value {
    json!({"path": path, "blob": hash_working_blob(BlobHashAlg::Sha256, content.as_bytes())})
}

fn memories(data: &Value) -> Vec<(String, String)> {
    data["memories"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|m| {
                    let field = |k: &str| m[k].as_str().unwrap().to_owned();
                    (field("id"), field("reason"))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter()
        .map(|(id, reason)| ((*id).to_owned(), (*reason).to_owned()))
        .collect()
}

/// One memory anchored on the hit file and one that only the task text finds.
fn widget_project() -> Project {
    let mut proj = Project::init(&WIDGET);
    proj.commit(json!([
        put(
            "ANCH",
            "finding",
            "Widget size is cached upstream.",
            json!({"evidence": anchored_at("src/lib.rs", LIB)})
        ),
        put(
            "TXT",
            "decision",
            "The compute_size result is part of the public contract.",
            json!({})
        ),
    ]));
    proj
}

#[test]
fn v16_task_brief_returns_spans_memories_and_test() {
    let mut proj = widget_project();

    let env = proj.brief(json!({"task": TASK}));
    let data = &env["data"];

    assert_eq!(env["truncated"], false, "{env}");
    assert_eq!(data["task"], TASK);
    let top = &data["symbols"][0];
    assert_eq!(top["name"], "compute_size", "{env}");
    assert_eq!(top["path"], "src/lib.rs");
    assert_eq!(
        (&top["firstLine"], &top["lastLine"]),
        (&json!(1), &json!(3))
    );
    assert_eq!(top["graph"]["tests"][0]["name"], "dims_are_fixed", "{env}");
    assert!(top.get("body").is_none(), "body is opt-in: {env}");
    // ANCH matches the path and the task text, and shows once with its path reason.
    assert_eq!(
        memories(data),
        pairs(&[("ANCH", "anchor"), ("TXT", "search")]),
        "{env}"
    );
    assert_eq!(
        data["test"],
        json!({"name": "dims_are_fixed", "path": "tests/widget_dims.rs", "line": 5,
               "commands": ["cargo test -p widget --test widget_dims"]}),
        "{env}"
    );
    assert!(data.get("omitted").is_none(), "{env}");
    for absent in ["story", "head", "commits", "quirks", "markdown"] {
        assert!(data.get(absent).is_none(), "{absent}: {env}");
    }
}

#[test]
fn v16_task_brief_attaches_bodies_on_request() {
    let mut proj = widget_project();

    let env = proj.brief(json!({"task": TASK, "body": true}));

    assert_eq!(
        env["data"]["symbols"][0]["body"], "pub fn compute_size() -> u32 {\n    42\n}",
        "{env}"
    );
}

#[test]
fn v16_task_brief_hides_rows_that_boot_and_match_hide() {
    let mut proj = widget_project();
    fs::write(proj.root.join("notes.txt"), "first\n").unwrap();
    let expires = format_utc_timestamp(T0 + 60);
    proj.commit(json!([
        put(
            "AGED",
            "finding",
            "The compute_size result expires.",
            json!({"expiresAt": expires})
        ),
        put(
            "DEAD",
            "dead_end",
            "Caching the compute_size result failed.",
            json!({"evidence": anchored_at("notes.txt", "first\n")})
        ),
        put(
            "DRAFT",
            "finding",
            "Draft: the compute_size result should double.",
            json!({"draft": true})
        ),
        put(
            "DRAFT-HERE",
            "finding",
            "Draft note on this file.",
            json!({"draft": true, "evidence": anchored_at("src/lib.rs", LIB)})
        ),
        put(
            "OLD",
            "finding",
            "The compute_size result used to be bytes.",
            json!({})
        ),
    ]));
    let old = proj.rev("OLD");
    proj.commit(json!([put(
        "NEW",
        "finding",
        "Units are now cells.",
        json!({"supersedes": [old]})
    )]));
    // The code the dead end was learnt on is gone, so it no longer warns.
    fs::write(proj.root.join("notes.txt"), "rewritten\n").unwrap();
    proj.now.store(T0 + 3_600, Ordering::SeqCst);

    let env = proj.brief(json!({"task": TASK}));

    assert_eq!(
        memories(&env["data"]),
        pairs(&[("ANCH", "anchor"), ("TXT", "search")]),
        "{env}"
    );
}

#[test]
fn v16_task_brief_takes_three_search_hits() {
    let mut proj = Project::init(&WIDGET);
    let changes: Vec<Value> = (1..=4)
        .map(|n| {
            put(
                &format!("TXT-{n}"),
                "finding",
                &format!("compute_size result note {n}."),
                json!({}),
            )
        })
        .collect();
    proj.commit(json!(changes));

    let env = proj.brief(json!({"task": TASK}));

    assert_eq!(
        memories(&env["data"]),
        pairs(&[
            ("TXT-1", "search"),
            ("TXT-2", "search"),
            ("TXT-3", "search")
        ]),
        "{env}"
    );
}

#[test]
fn v16_task_brief_caps_memories_at_eight_and_counts_the_rest() {
    let mut proj = Project::init(&WIDGET);
    let changes: Vec<Value> = (0..9)
        .map(|n| {
            put(
                &format!("ANCH-{n}"),
                "finding",
                &format!("Anchored note {n}."),
                json!({"evidence": anchored_at("src/lib.rs", LIB)}),
            )
        })
        .collect();
    proj.commit(json!(changes));

    let env = proj.brief(json!({"task": TASK}));

    assert_eq!(memories(&env["data"]).len(), 8, "{env}");
    assert_eq!(env["data"]["omitted"], json!({"memories": 1}), "{env}");
    assert_eq!(env["truncated"], true, "{env}");
}

#[test]
fn v16_task_brief_matches_only_four_hit_paths() {
    let source = "pub fn probe_target() {}\n";
    let paths = ["src/a.rs", "src/b.rs", "src/c.rs", "src/d.rs", "src/e.rs"];
    let files: Vec<(&str, &str)> = paths.iter().map(|p| (*p, source)).collect();
    let mut proj = Project::init(&files);
    let changes: Vec<Value> = paths
        .iter()
        .zip(["A", "B", "C", "D", "E"])
        .map(|(path, id)| {
            put(
                id,
                "finding",
                "A note that the task text does not find.",
                json!({"evidence": anchored_at(path, source)}),
            )
        })
        .collect();
    proj.commit(json!(changes));

    let env = proj.brief(json!({"task": "probe_target"}));

    assert_eq!(env["data"]["symbols"].as_array().unwrap().len(), 5, "{env}");
    let ids: Vec<String> = memories(&env["data"]).into_iter().map(|m| m.0).collect();
    assert_eq!(ids, ["A", "B", "C", "D"], "{env}");
    // No graph test and no manifest: there is no test to name.
    assert!(env["data"].get("test").is_none(), "{env}");
}

#[test]
fn v16_task_brief_without_a_graph_test_offers_the_top_hit_commands() {
    let mut proj = Project::init(&[("Cargo.toml", MANIFEST), ("src/lib.rs", LIB)]);

    let env = proj.brief(json!({"task": TASK}));

    assert_eq!(
        env["data"]["test"],
        json!({"commands": ["cargo test -p widget"]}),
        "{env}"
    );
}

#[test]
fn v16_task_brief_with_no_hit_is_an_empty_success() {
    let mut proj = widget_project();

    let env = proj.brief(json!({"task": "zzqx"}));

    assert_eq!(env["data"], json!({"task": "zzqx"}), "{env}");
}

#[test]
fn v16_task_brief_fits_a_small_budget_by_dropping_bodies_first() {
    let mut proj = widget_project();
    let full = proj.brief(json!({"task": TASK, "body": true}));
    let bytes = serde_json::to_vec(&full).unwrap().len();

    let (env, code) = proj.dispatch(&json!({"v": 1, "op": "brief",
        "args": {"task": TASK, "body": true}, "budget": {"bytes": bytes - 8}}));

    assert_eq!(code, 0, "{env}");
    assert_eq!(env["truncated"], true, "{env}");
    assert_eq!(env["data"]["omitted"], json!({"bodies": true}), "{env}");
    assert!(env["data"]["symbols"][0].get("body").is_none(), "{env}");
    assert!(env["data"]["symbols"][0]["graph"].is_object(), "{env}");
}

#[test]
fn v16_task_brief_reads_without_writing() {
    let proj = widget_project();
    let head = proj.app.head_hash().unwrap();
    let mut read_only = proj.read_only();

    let raw = serde_json::to_vec(&json!({"v": 1, "op": "brief", "args": {"task": TASK}})).unwrap();
    let res = read_only.dispatch(decode_and_validate_request(&raw).unwrap());

    assert!(res.ok, "{}", res.json_with_lf);
    let env: Value = serde_json::from_str(&res.json_with_lf).unwrap();
    assert_eq!(env["data"]["symbols"][0]["name"], "compute_size", "{env}");
    assert_eq!(proj.app.head_hash().unwrap(), head);
}

#[test]
fn v16_task_brief_marks_an_unread_cache_as_incomplete() {
    // Nothing has indexed this worktree and a read-only call may not: no symbol is not "none".
    let mut proj = Project::unindexed(&WIDGET);
    proj.commit(json!([put(
        "TXT",
        "decision",
        "The compute_size result is part of the public contract.",
        json!({})
    )]));
    let mut read_only = proj.read_only();

    let raw = serde_json::to_vec(&json!({"v": 1, "op": "brief", "args": {"task": TASK}})).unwrap();
    let res = read_only.dispatch(decode_and_validate_request(&raw).unwrap());

    assert!(res.ok, "{}", res.json_with_lf);
    let env: Value = serde_json::from_str(&res.json_with_lf).unwrap();
    assert!(env["data"].get("symbols").is_none(), "{env}");
    assert_eq!(env["truncated"], true, "{env}");
}

#[test]
fn v16_task_brief_survives_an_unreadable_code_cache() {
    // Without cache.lock a read-only caller cannot open the code index; the ledger is fine.
    let proj = widget_project();
    fs::remove_file(proj.paths.cache_db.with_file_name("cache.lock")).unwrap();
    let mut read_only = proj.read_only();

    let raw = serde_json::to_vec(&json!({"v": 1, "op": "brief", "args": {"task": TASK}})).unwrap();
    let res = read_only.dispatch(decode_and_validate_request(&raw).unwrap());

    assert!(res.ok, "{}", res.json_with_lf);
    let env: Value = serde_json::from_str(&res.json_with_lf).unwrap();
    assert!(env["data"].get("symbols").is_none(), "{env}");
    assert!(!memories(&env["data"]).is_empty(), "{env}");
    assert_eq!(env["truncated"], true, "{env}");
}

#[test]
fn v16_mcp_brief_schema_offers_a_task_and_requires_nothing() {
    let tool = enabled_tool_specs(Capabilities::read_only())
        .into_iter()
        .find(|t| t.name == "engram_brief")
        .unwrap();
    let args = &tool.input_schema["properties"]["args"];

    assert!(args.get("required").is_none(), "{args}");
    for key in ["story", "task", "body", "snapshot", "asOf", "markdown"] {
        assert!(args["properties"][key].is_object(), "{key}: {args}");
    }
    assert_eq!(args["properties"]["body"]["type"], "boolean", "{args}");
    assert_eq!(
        tool.description,
        "Use before delegating a story, or with a free-text task, to get a work brief with scoped rules, symbols and evidence."
    );
}

#[test]
fn v16_brief_takes_at_most_one_of_story_and_task() {
    let code_of = |args: Value| {
        let raw = serde_json::to_vec(&json!({"v": 1, "op": "brief", "args": args})).unwrap();
        decode_and_validate_request(&raw).err().map(|e| e.code)
    };
    let sized = |len: usize| json!({"task": "x".repeat(len)});

    for good in [
        json!({"task": "t"}),
        json!({"task": "t", "body": true}),
        json!({"story": "S-1"}),
        sized(511),
        sized(512),
    ] {
        assert_eq!(code_of(good.clone()), None, "{good}");
    }
    for bad in [
        sized(513),
        json!({"task": ""}),
        json!({"task": "   "}),
        json!({"task": "two\nlines"}),
        json!({"task": "t", "story": "S-1"}),
        json!({"story": "S-1", "body": true}),
        json!({"task": "t", "markdown": true}),
        json!({"task": "t", "snapshot": "0".repeat(64)}),
        json!({"task": "t", "asOf": "2026-11-30T00:00:00Z"}),
    ] {
        assert_eq!(code_of(bad.clone()), Some(ErrorCode::InvalidInput), "{bad}");
    }
}
