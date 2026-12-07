//! Shared fixtures for the RT7 zero-arg `brief` conformance tests.

#![allow(
    dead_code,
    clippy::unwrap_used,
    reason = "each test binary uses its own subset; fixture setup may panic"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use tempfile::TempDir;

pub const T0: i64 = 1_795_700_000;
pub const LIB: &str = "pub fn compute_size() -> u32 {\n    42\n}\n";

struct TestClock(Arc<AtomicI64>);
impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub fn git(root: &Path, home: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", home)
        .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
        .args(args)
        .current_dir(root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "git {args:?} failed");
}

pub fn write(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    fs::create_dir_all(full.parent().unwrap()).unwrap();
    fs::write(full, content).unwrap();
}

/// A Git worktree on branch `work` with `files` committed, so it starts clean.
pub fn seeded_repo(files: &[(&str, &str)]) -> (TempDir, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    git(
        &root,
        tmp.path(),
        &["-c", "init.defaultBranch=work", "init", "-q"],
    );
    for (rel, content) in files {
        write(&root, rel, content);
    }
    git(&root, tmp.path(), &["add", "."]);
    git(
        &root,
        tmp.path(),
        &["commit", "-q", "--allow-empty", "-m", "seed"],
    );
    (tmp, root)
}

pub struct Project {
    pub tmp: TempDir,
    pub root: PathBuf,
    pub paths: ProjectPaths,
    pub app: AppDispatcher,
    pub now: Arc<AtomicI64>,
    requests: u32,
}

impl Project {
    pub fn init(files: &[(&str, &str)]) -> Self {
        let (tmp, root) = seeded_repo(files);
        Self::open(tmp, root)
    }

    /// Registers an engram project over an already prepared worktree.
    pub fn open(tmp: TempDir, root: PathBuf) -> Self {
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
            tmp,
            root,
            paths,
            app,
            now,
            requests: 0,
        }
    }

    /// The same project behind a dispatcher that may neither write nor refresh the cache.
    pub fn read_only(&self) -> AppDispatcher {
        let clock = Arc::new(TestClock(Arc::clone(&self.now)));
        AppDispatcher::open(self.paths.clone(), Capabilities::read_only(), clock).unwrap()
    }

    pub fn write(&self, rel: &str, content: &str) {
        write(&self.root, rel, content);
    }

    pub fn dispatch(&mut self, request: &Value) -> (Value, u8) {
        let raw = serde_json::to_vec(request).unwrap();
        let res = self
            .app
            .dispatch(decode_and_validate_request(&raw).unwrap());
        (
            serde_json::from_str(&res.json_with_lf).unwrap(),
            res.exit_code,
        )
    }

    pub fn run(&mut self, op: &str, args: Value) -> Value {
        let (env, code) = self.dispatch(&json!({"v": 1, "op": op, "args": args}));
        assert_eq!(code, 0, "{op} must succeed: {env}");
        env
    }

    fn next_request_id(&mut self) -> String {
        self.requests += 1;
        format!("167a0000-0000-4000-8000-{:012}", self.requests)
    }

    pub fn commit(&mut self, changes: Value) {
        let request_id = self.next_request_id();
        let head = self.app.head_hash().unwrap();
        self.run(
            "commit",
            json!({"expectHead": head, "requestId": request_id,
                   "message": "rt7 commit", "changes": changes}),
        );
    }

    pub fn handoff(&mut self, summary: &str) {
        let request_id = self.next_request_id();
        self.run(
            "handoff_save",
            json!({"requestId": request_id, "summary": summary,
                   "nextSteps": ["Finish the resize."]}),
        );
    }

    pub fn brief(&mut self) -> Value {
        self.run("brief", json!({}))
    }
}

/// A `memory.put` change; `extra` adds fields such as `evidence`, `draft` or `scopePaths`.
pub fn put(id: &str, kind: &str, text: &str, extra: Value) -> Value {
    let mut change = json!({"type": "memory.put", "id": id, "kind": kind, "text": text});
    let fields = change.as_object_mut().unwrap();
    for (key, value) in extra.as_object().unwrap() {
        fields.insert(key.clone(), value.clone());
    }
    change
}

pub fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}
