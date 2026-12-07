//! Conformance tests for RT9a: first-parent commit facts and the `capture` operation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::decode_and_validate_request;
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const T0: i64 = 1_795_700_000;
const DAY: i64 = 86_400;

struct FixedClock;
impl Clock for FixedClock {
    fn now_utc_secs(&self) -> i64 {
        T0
    }
}

struct Repo {
    tmp: TempDir,
    root: PathBuf,
    paths: ProjectPaths,
}

impl Repo {
    /// A registered root; `git` decides whether it is also a Git worktree.
    fn new(git: bool) -> Self {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("repo");
        fs::create_dir_all(&dir).unwrap();
        let root = fs::canonicalize(&dir).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &root),
            compute_root_id(&root),
            root.clone(),
        );
        let repo = Self { tmp, root, paths };
        if git {
            repo.git(&["init", "-q", "-b", "main"]);
        }
        LedgerStore::init_or_register_root(&repo.paths, T0).unwrap();
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        self.git_with_input(args, "")
    }

    fn git_with_input(&self, args: &[&str], input: &str) -> String {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", self.tmp.path())
            .env("XDG_CONFIG_HOME", self.tmp.path())
            .env("GIT_AUTHOR_NAME", "admin")
            .env("GIT_AUTHOR_EMAIL", "admin@example.invalid")
            .env("GIT_COMMITTER_NAME", "admin")
            .env("GIT_COMMITTER_EMAIL", "admin@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-11-30T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-11-30T12:00:00Z")
            .current_dir(&self.root)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn write(&self, rel: &str, body: &str) {
        let path = self.root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    /// Stages everything and commits; returns the 12-hex short id.
    fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        self.short_head()
    }

    fn short_head(&self) -> String {
        self.git(&["rev-parse", "HEAD"])[..12].to_owned()
    }

    fn open(&self, caps: Capabilities) -> AppDispatcher {
        AppDispatcher::open(self.paths.clone(), caps, Arc::new(FixedClock)).unwrap()
    }

    fn db(&self) -> Connection {
        Connection::open(&self.paths.ledger_db).unwrap()
    }
}

fn run(app: &mut AppDispatcher, request: &Value) -> (Value, String) {
    let raw = serde_json::to_vec(request).unwrap();
    let req = decode_and_validate_request(&raw).unwrap();
    let res = app.dispatch(req);
    (
        serde_json::from_str(&res.json_with_lf).unwrap(),
        res.json_with_lf,
    )
}

fn request_id(n: u32) -> String {
    format!("bbbb0000-0000-4000-8000-{n:012}")
}

fn capture_req(n: u32, mut args: Value) -> Value {
    args["requestId"] = json!(request_id(n));
    json!({ "v": 1, "op": "capture", "args": args })
}

/// Runs a capture that must succeed and returns its `data`.
fn capture(app: &mut AppDispatcher, n: u32, args: Value) -> Value {
    let (env, _) = run(app, &capture_req(n, args));
    assert_eq!(env["ok"], true, "capture failed: {env}");
    env["data"].clone()
}

fn ids(data: &Value, key: &str) -> Vec<String> {
    data[key]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}

fn inspect(app: &mut AppDispatcher, id: &str) -> Value {
    let req = json!({ "v": 1, "op": "inspect", "args": {
        "kind": "memory", "id": id, "verifyEvidence": true
    }});
    let (env, _) = run(app, &req);
    assert_eq!(env["ok"], true, "inspect {id} failed: {env}");
    env["data"]["item"].clone()
}

fn test_id(name: &str, path: &str) -> String {
    let digest = Sha256::digest(format!("{name}\0{path}").as_bytes());
    format!("CAPT-{}", &hex::encode(digest)[..8])
}

fn draft_row(db: &Connection, id: &str) -> (bool, bool, Option<i64>) {
    db.query_row(
        "SELECT draft, pinned, expires_at FROM memory_rev WHERE logical_id = ?1 AND archived = 0",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap()
}

/// Three commits: `src/lib.rs`, then `src/parser.rs` + lib, then `README.md`.
fn three_commits() -> (Repo, [String; 3]) {
    let repo = Repo::new(true);
    repo.write("src/lib.rs", "pub fn a() {}\n");
    let c1 = repo.commit("feat: add lib");
    repo.write("src/parser.rs", "pub fn parse() {}\n");
    repo.write("src/lib.rs", "pub mod parser;\n");
    let c2 = repo.commit("fix: parser bounds\n\nlonger body that is not stored");
    repo.write("README.md", "# demo\n");
    let c3 = repo.commit("docs: readme");
    (repo, [c1, c2, c3])
}

#[test]
fn v16_capture_creates_drafts_and_skips_existing() {
    let (repo, [c1, c2, c3]) = three_commits();
    let mut app = repo.open(Capabilities::full());
    let head0 = app.head_hash().unwrap();
    let test = json!({ "name": "parser_bounds", "outcome": "fail", "path": "src/parser.rs" });
    let capt = test_id("parser_bounds", "src/parser.rs");
    let (cap1, cap2, cap3) = (
        format!("CAP-{c1}"),
        format!("CAP-{c2}"),
        format!("CAP-{c3}"),
    );

    let first_req = capture_req(1, json!({ "commits": 2, "test": test }));
    let (first, first_raw) = run(&mut app, &first_req);
    assert_eq!(first["ok"], true, "capture failed: {first}");
    let data = &first["data"];
    assert_eq!(
        ids(data, "created"),
        [cap3.clone(), cap2.clone(), capt.clone()]
    );
    assert!(data.get("existing").is_none(), "{first}");
    let head1 = app.head_hash().unwrap();
    assert_ne!(head1, head0);
    assert_eq!(data["head"], head1.as_str());

    let fix = inspect(&mut app, &cap2);
    assert_eq!(fix["kind"], "finding");
    assert_eq!(fix["origin"], "capture");
    assert_eq!(
        fix["text"],
        "fix: parser bounds\nfiles: src/lib.rs, src/parser.rs"
    );
    assert!(fix.get("evidence").is_none(), "{fix}");
    let outcome = inspect(&mut app, &capt);
    assert_eq!(
        outcome["text"],
        "test parser_bounds fail touching src/parser.rs"
    );
    assert_eq!(outcome["evidence"]["path"], "src/parser.rs");
    assert_eq!(outcome["evidenceStatus"], "matching");
    for id in [&cap2, &cap3, &capt] {
        assert_eq!(
            draft_row(&repo.db(), id),
            (true, false, Some(T0 + 14 * DAY)),
            "{id} must be an unpinned draft expiring after draftTtlDays"
        );
    }

    // Same requestId replays the stored receipt byte for byte, even after new Git history.
    repo.write("later.txt", "later\n");
    let c4 = repo.commit("chore: later");
    let (_, replay_raw) = run(&mut app, &first_req);
    assert_eq!(replay_raw, first_raw);
    assert_eq!(app.head_hash().unwrap(), head1);

    // A new request only creates what is missing and lists the rest.
    let second = capture(&mut app, 2, json!({ "commits": 4, "test": test }));
    assert_eq!(ids(&second, "created"), [format!("CAP-{c4}"), cap1.clone()]);
    assert_eq!(
        ids(&second, "existing"),
        [cap3.clone(), cap2.clone(), capt.clone()]
    );

    // Nothing new: no snapshot, and the no-op receipt replays too.
    let head2 = app.head_hash().unwrap();
    let noop_req = capture_req(3, json!({ "commits": 4 }));
    let (noop, noop_raw) = run(&mut app, &noop_req);
    assert!(noop["data"].get("created").is_none(), "{noop}");
    assert_eq!(ids(&noop["data"], "existing").len(), 4, "{noop}");
    assert_eq!(noop["data"]["head"], head2.as_str());
    assert_eq!(app.head_hash().unwrap(), head2);
    assert_eq!(run(&mut app, &noop_req).1, noop_raw);

    // Archived ids still count as existing: a capture never revives them.
    let archive = json!({ "v": 1, "op": "commit", "args": {
        "expectHead": head2, "requestId": request_id(90), "message": "archive",
        "changes": [{ "type": "memory.archive", "id": cap1 }]
    }});
    assert_eq!(run(&mut app, &archive).0["ok"], true);
    let after = capture(&mut app, 4, json!({ "commits": 4 }));
    assert!(after.get("created").is_none(), "{after}");
    assert!(ids(&after, "existing").contains(&cap1), "{after}");

    // One requestId never names two payloads.
    let (mismatch, _) = run(&mut app, &capture_req(1, json!({ "commits": 1 })));
    assert_eq!(
        mismatch["error"]["code"], "idempotency_mismatch",
        "{mismatch}"
    );
}

/// A credential shape that is obviously fake but matches secret screening.
fn fake_token() -> String {
    format!("ghp_{}", "0a".repeat(18))
}

fn count(db: &Connection, table: &str) -> i64 {
    db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn v16_capture_never_stores_secrets_from_history() {
    let repo = Repo::new(true);
    let token = fake_token();
    repo.write(&format!("keys/{token}.txt"), "x\n");
    repo.write("src/ok.rs", "x\n");
    let c1 = repo.commit(&format!("add key {token}"));
    let mut app = repo.open(Capabilities::full());

    let (env, raw) = run(&mut app, &capture_req(1, json!({ "commits": 1 })));
    assert_eq!(env["ok"], true, "{env}");
    assert!(!raw.contains(&token));
    assert_eq!(
        inspect(&mut app, &format!("CAP-{c1}"))["text"],
        "[withheld by secret screening]\nfiles: src/ok.rs (+1 more)"
    );
    drop(app);
    for file in [
        repo.paths.ledger_db.clone(),
        PathBuf::from(format!("{}-wal", repo.paths.ledger_db.display())),
    ] {
        let bytes = fs::read(&file).unwrap_or_default();
        assert!(
            !bytes.windows(token.len()).any(|w| w == token.as_bytes()),
            "token stored in {}",
            file.display()
        );
    }
}

#[test]
fn v16_capture_is_all_or_nothing_and_retries_with_the_same_request_id() {
    let (repo, _) = three_commits();
    let mut app = repo.open(Capabilities::full());
    let head0 = app.head_hash().unwrap();
    let req = capture_req(1, json!({ "commits": 3 }));
    // Fail the very last statement: the snapshot is already written inside the transaction.
    repo.db()
        .execute_batch(
            "CREATE TRIGGER block_capture BEFORE INSERT ON requests WHEN NEW.op = 'capture'
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    let (failed, _) = run(&mut app, &req);
    assert_eq!(failed["ok"], false, "{failed}");
    drop(app);

    let db = repo.db();
    assert_eq!(count(&db, "memory_rev"), 0);
    assert_eq!(count(&db, "requests"), 0);
    db.execute_batch("DROP TRIGGER block_capture").unwrap();
    drop(db);

    let mut app = repo.open(Capabilities::full());
    assert_eq!(app.head_hash().unwrap(), head0);
    let (retried, raw) = run(&mut app, &req);
    assert_eq!(ids(&retried["data"], "created").len(), 3, "{retried}");
    drop(app);
    // The ledger passes its open-time checks and replays the receipt after a restart.
    let mut app = repo.open(Capabilities::full());
    assert_eq!(run(&mut app, &req).1, raw);
}

#[test]
fn v16_capture_over_budget_writes_nothing() {
    let repo = Repo::new(true);
    for n in 0..12 {
        repo.commit(&format!("chore: step {n}"));
    }
    let mut app = repo.open(Capabilities::full());
    let head0 = app.head_hash().unwrap();
    let mut req = capture_req(1, json!({ "commits": 12 }));
    req["budget"] = json!({ "tokens": 128 });
    let (env, _) = run(&mut app, &req);
    assert_eq!(env["error"]["code"], "budget_too_small", "{env}");
    assert_eq!(app.head_hash().unwrap(), head0);
    assert_eq!(count(&repo.db(), "requests"), 0);

    req.as_object_mut().unwrap().remove("budget");
    let (env, _) = run(&mut app, &req);
    assert_eq!(ids(&env["data"], "created").len(), 12, "{env}");
}

#[test]
fn v16_capture_refuses_unreadable_test_paths_without_writing() {
    let (repo, _) = three_commits();
    repo.write(".gitignore", "local.env\n");
    repo.write("local.env", "x\n");
    let outside = repo.tmp.path().join("outside.txt");
    fs::write(&outside, "x\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, repo.root.join("link.txt")).unwrap();
    let mut app = repo.open(Capabilities::full());
    let head0 = app.head_hash().unwrap();

    let paths = ["src/missing.rs", "local.env", "link.txt", "src"];
    for (n, path) in (1..).zip(paths) {
        let test = json!({ "name": "t", "outcome": "pass", "path": path });
        let args = json!({ "commits": 3, "test": test });
        let (env, _) = run(&mut app, &capture_req(n, args));
        assert_eq!(env["error"]["code"], "invalid_input", "{path}: {env}");
    }
    assert_eq!(app.head_hash().unwrap(), head0);
    assert_eq!(count(&repo.db(), "requests"), 0);
}

#[test]
fn v16_capture_keeps_a_test_draft_whose_file_is_gone() {
    let (repo, _) = three_commits();
    let mut app = repo.open(Capabilities::full());
    let capt = test_id("parser_bounds", "src/parser.rs");
    let mut test = json!({ "name": "parser_bounds", "outcome": "fail", "path": "src/parser.rs" });
    capture(&mut app, 1, json!({ "test": test }));
    fs::remove_file(repo.root.join("src/parser.rs")).unwrap();

    // The id ignores the outcome: the first recorded one stays.
    test["outcome"] = json!("pass");
    let again = capture(&mut app, 2, json!({ "test": test }));
    assert_eq!(ids(&again, "existing"), std::slice::from_ref(&capt));
    assert_eq!(
        inspect(&mut app, &capt)["text"],
        "test parser_bounds fail touching src/parser.rs"
    );
}

#[test]
fn v16_capture_outside_git_records_only_the_test() {
    let repo = Repo::new(false);
    repo.write("t.py", "x\n");
    let mut app = repo.open(Capabilities::full());
    assert!(app.source().recent_commits(20).is_empty());
    let test = json!({ "name": "t_ok", "outcome": "pass", "path": "t.py" });
    let data = capture(&mut app, 1, json!({ "commits": 20, "test": test }));
    assert_eq!(ids(&data, "created"), [test_id("t_ok", "t.py")]);
}

#[test]
fn v16_capture_expiry_follows_draft_ttl_days() {
    let (repo, [_, _, c3]) = three_commits();
    let mut app = repo.open(Capabilities::operator());
    let set = json!({ "v": 1, "op": "settings_set", "args": {
        "requestId": request_id(50), "key": "draftTtlDays", "value": "3"
    }});
    let (env, _) = run(&mut app, &set);
    assert_eq!(env["ok"], true, "{env}");
    capture(&mut app, 1, json!({ "commits": 1 }));
    assert_eq!(
        draft_row(&repo.db(), &format!("CAP-{c3}")),
        (true, false, Some(T0 + 3 * DAY))
    );
}

/// Turns on `agentWrites=provisional`, the only policy under which commits deduplicate puts.
fn set_provisional(repo: &Repo) {
    let set = json!({ "v": 1, "op": "settings_set", "args": {
        "requestId": request_id(60), "key": "agentWrites", "value": "provisional"
    }});
    let (env, _) = run(&mut repo.open(Capabilities::operator()), &set);
    assert_eq!(env["ok"], true, "{env}");
}

/// Stores a finding that a capture draft with the same `text` and no evidence repeats.
fn put_finding(app: &mut AppDispatcher, id: &str, text: &str) {
    let req = json!({ "v": 1, "op": "commit", "args": {
        "expectHead": app.head_hash().unwrap(), "requestId": request_id(61), "message": "note",
        "changes": [{ "type": "memory.put", "id": id, "kind": "finding", "text": text,
            "origin": "agent", "verificationStatus": "unverified" }]
    }});
    let (env, _) = run(app, &req);
    assert_eq!(env["ok"], true, "{env}");
}

/// One commit per entry of `bodies`, all with the same subject and path, so the same draft text.
fn repeated_commits(bodies: &[&str]) -> (Repo, Vec<String>) {
    let repo = Repo::new(true);
    let ids = bodies.iter().map(|body| bump(&repo, body)).collect();
    (repo, ids)
}

fn bump(repo: &Repo, body: &str) -> String {
    repo.write("v.txt", body);
    repo.commit("chore: bump")
}

const BUMP_TEXT: &str = "chore: bump\nfiles: v.txt";

fn assert_never_stored(repo: &Repo, id: &str) {
    let sql = "SELECT COUNT(*) FROM memory_rev WHERE logical_id = ?1";
    let revs: i64 = repo.db().query_row(sql, [id], |r| r.get(0)).unwrap();
    assert_eq!(revs, 0, "{id} must not be stored");
}

#[test]
fn v16_capture_receipt_names_the_stored_memory_a_draft_landed_on() {
    let (repo, [c1, c2, c3]) = three_commits();
    set_provisional(&repo);
    let mut app = repo.open(Capabilities::full());
    put_finding(&mut app, "F-STORED", "docs: readme\nfiles: README.md");

    let req = capture_req(1, json!({ "commits": 3 }));
    let (env, raw) = run(&mut app, &req);
    let data = &env["data"];
    assert_eq!(
        ids(data, "created"),
        [format!("CAP-{c2}"), format!("CAP-{c1}")],
        "{env}"
    );
    assert_eq!(ids(data, "existing"), ["F-STORED"], "{env}");
    assert_never_stored(&repo, &format!("CAP-{c3}"));
    assert_eq!(data["head"], app.head_hash().unwrap().as_str());
    assert_eq!(run(&mut app, &req).1, raw, "replay");
}

#[test]
fn v16_capture_identical_drafts_report_only_the_stored_one() {
    let (repo, commits) = repeated_commits(&["1\n", "2\n", "3\n"]);
    set_provisional(&repo);
    let mut app = repo.open(Capabilities::full());

    let req = capture_req(1, json!({ "commits": 3 }));
    let (env, raw) = run(&mut app, &req);
    let newest = format!("CAP-{}", commits[2]);
    assert_eq!(ids(&env["data"], "created"), [newest], "{env}");
    // Both older drafts landed on a memory of this same capture: nothing to add.
    assert!(env["data"].get("existing").is_none(), "{env}");
    assert_never_stored(&repo, &format!("CAP-{}", commits[1]));
    assert_never_stored(&repo, &format!("CAP-{}", commits[0]));
    assert_eq!(run(&mut app, &req).1, raw, "replay");
}

#[test]
fn v16_capture_that_deduplicates_every_draft_lists_each_target_once() {
    let (repo, _) = repeated_commits(&["1\n", "2\n"]);
    set_provisional(&repo);
    let mut app = repo.open(Capabilities::full());
    put_finding(&mut app, "F-STORED", BUMP_TEXT);
    let before = app.head_hash().unwrap();

    let req = capture_req(1, json!({ "commits": 2 }));
    let (env, raw) = run(&mut app, &req);
    assert!(env["data"].get("created").is_none(), "{env}");
    assert_eq!(ids(&env["data"], "existing"), ["F-STORED"], "{env}");
    // The commit path still appends one snapshot, which touches the target.
    let head = app.head_hash().unwrap();
    assert_ne!(head, before);
    assert_eq!(env["data"]["head"], head.as_str());
    assert_eq!(run(&mut app, &req).1, raw, "replay");
    assert_eq!(app.head_hash().unwrap(), head);
}

#[test]
fn v16_capture_never_repeats_a_target_that_is_also_a_recorded_draft() {
    let (repo, commits) = repeated_commits(&["1\n"]);
    set_provisional(&repo);
    let mut app = repo.open(Capabilities::full());
    capture(&mut app, 1, json!({ "commits": 1 }));
    bump(&repo, "2\n");

    // The new draft lands on the older one, which the capture also finds recorded.
    let data = capture(&mut app, 2, json!({ "commits": 2 }));
    assert!(data.get("created").is_none(), "{data}");
    assert_eq!(ids(&data, "existing"), [format!("CAP-{}", commits[0])]);
}

#[test]
fn v16_capture_needs_write_permission() {
    let (repo, _) = three_commits();
    let mut app = repo.open(Capabilities::read_only());
    let (env, _) = run(&mut app, &capture_req(1, json!({ "commits": 1 })));
    assert_eq!(env["error"]["code"], "permission_denied", "{env}");
}

#[test]
fn v16_recent_commits_follow_first_parent_with_bounded_paths() {
    let repo = Repo::new(true);
    let mut app = repo.open(Capabilities::full());
    assert!(app.source().recent_commits(20).is_empty(), "unborn HEAD");

    for n in 0..40 {
        repo.write(&format!("f/{n:02}.txt"), "x\n");
    }
    let root = repo.commit("root");
    repo.git(&["checkout", "-q", "-b", "side"]);
    repo.write("side.txt", "s\n");
    repo.commit("side work");
    repo.git(&["checkout", "-q", "main"]);
    fs::remove_file(repo.root.join("f/00.txt")).unwrap();
    let removal = repo.commit("drop one");
    repo.git(&["merge", "-q", "--no-ff", "-m", "merge side", "side"]);
    let merge = repo.short_head();

    let facts = app.source().recent_commits(20);
    let found: Vec<&str> = facts.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(found, [merge.as_str(), removal.as_str(), root.as_str()]);
    assert_eq!(facts[0].paths, ["side.txt"]);
    assert_eq!(facts[1].paths, ["f/00.txt"]);
    assert!(!facts[1].truncated);
    assert_eq!(facts[1].time, "2026-11-30T12:00:00Z");
    assert_eq!(facts[2].paths.len(), 32);
    assert!(facts[2].truncated);
    assert_eq!(app.source().recent_commits(2).len(), 2);

    capture(&mut app, 1, json!({ "commits": 20 }));
    let listed: Vec<String> = (0..32).map(|n| format!("f/{n:02}.txt")).collect();
    assert_eq!(
        inspect(&mut app, &format!("CAP-{root}"))["text"],
        format!("root\nfiles: {} (+8 more)", listed.join(", "))
    );
}

#[test]
fn v16_capture_commit_whose_tree_is_a_blob_records_unknown_files() {
    let repo = Repo::new(true);
    repo.write("a.txt", "a\n");
    let base = repo.commit("base");
    let blob = repo.git(&["rev-parse", "HEAD:a.txt"]);
    let parent = repo.git(&["rev-parse", "HEAD"]);
    let who = "admin <admin@example.invalid> 1795700000 +0000";
    let raw =
        format!("tree {blob}\nparent {parent}\nauthor {who}\ncommitter {who}\n\ntree is a blob\n");
    let args = [
        "hash-object",
        "-t",
        "commit",
        "-w",
        "--literally",
        "--stdin",
    ];
    let bad = repo.git_with_input(&args, &raw);
    repo.git(&["update-ref", "HEAD", &bad]);

    let mut app = repo.open(Capabilities::full());
    capture(&mut app, 1, json!({ "commits": 20 }));
    assert_eq!(
        inspect(&mut app, &format!("CAP-{}", &bad[..12]))["text"],
        "tree is a blob\nfiles: unknown"
    );
    assert_eq!(
        inspect(&mut app, &format!("CAP-{base}"))["text"],
        "base\nfiles: a.txt"
    );
}

#[test]
fn v16_capture_refuses_a_tree_over_the_size_cap() {
    let repo = Repo::new(true);
    repo.write("a.txt", "a\n");
    let base = repo.commit("base");
    let blob = repo.git(&["rev-parse", "HEAD:a.txt"]);
    // 4,097 entries of exactly 1 KiB each: just over 4 MiB, far under the entry bound.
    let listing: String = (0..4097)
        .map(|n| format!("100644 blob {blob}\t{n:0>996}\n"))
        .collect();
    let big = repo.git_with_input(&["mktree"], &listing);
    let nested = repo.git_with_input(&["mktree"], &format!("040000 tree {big}\tdir\n"));
    let commit_tree = |tree: &str, subject: &str| {
        let id = repo.git(&["commit-tree", tree, "-p", "HEAD", "-m", subject]);
        repo.git(&["update-ref", "HEAD", &id]);
        id[..12].to_owned()
    };
    let big_root = commit_tree(&big, "big root");
    // Its own tree is the small index tree; only its parent's tree is oversized.
    let child = repo.commit("child of big root");
    let big_subtree = commit_tree(&nested, "big subtree");

    let mut app = repo.open(Capabilities::full());
    capture(&mut app, 1, json!({ "commits": 20 }));
    for (id, subject) in [
        (&big_subtree, "big subtree"),
        (&child, "child of big root"),
        (&big_root, "big root"),
    ] {
        assert_eq!(
            inspect(&mut app, &format!("CAP-{id}"))["text"],
            format!("{subject}\nfiles: unknown")
        );
    }
    assert_eq!(
        inspect(&mut app, &format!("CAP-{base}"))["text"],
        "base\nfiles: a.txt"
    );
}
