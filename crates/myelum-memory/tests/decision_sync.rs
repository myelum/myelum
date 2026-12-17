//! Exercise durable CLI consumers and the stateless, read-only snapshot protocol.
#![allow(clippy::expect_used, reason = "test fixture assertions")]

use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

struct Project(TempDir);

impl Project {
    fn new() -> Self {
        let dir = TempDir::new().expect("fixture");
        std::fs::create_dir(dir.path().join("repo")).expect("root");
        let p = Self(dir);
        p.run(&["init"]);
        p
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_engram"));
        c.env("ENGRAM_DATA_DIR", self.0.path().join("data"))
            .env_remove("ENGRAM_SESSION")
            .current_dir(self.0.path().join("repo"));
        c
    }
    fn run(&self, args: &[&str]) -> Value {
        let out = self.cmd().args(args).output().expect("engram");
        let v: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert!(out.status.success(), "{v}");
        v["data"].clone()
    }
    fn put(&self, id: &str, text: &str, session: &str) {
        self.run(&[
            "remember",
            "--kind",
            "decision",
            "--title",
            "Decision",
            "--id",
            id,
            "--text",
            text,
            "--session",
            session,
        ]);
    }
    fn commit(&self, changes: Value) {
        let head = self.run(&["sync"]);
        let mut child = self
            .cmd()
            .args([
                "commit",
                "--message",
                "test",
                "--expect-head",
                head["snapshot"].as_str().expect("head"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("commit");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(changes.to_string().as_bytes())
            .expect("write");
        let out = child.wait_with_output().expect("wait");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn session_cursors_filter_noise_and_own_writes_but_report_revisions_and_retractions() {
    let p = Project::new();
    let poll = |who: &str| p.run(&["sync", "--session", who])["items"].clone();
    p.put("D-OLD", "before attachment", "writer");
    assert_eq!(poll("left"), json!([]));
    assert_eq!(poll("right"), json!([]));
    p.put("D-1", "first", "left");
    assert_eq!(poll("left"), json!([]));
    assert_eq!(poll("right")[0]["change"], "added");
    p.put("D-1", "second", "right");
    assert_eq!(poll("left")[0]["change"], "revised");
    assert_eq!(poll("right"), json!([]));
    p.commit(json!([
        {"type":"memory.touch","id":"D-1"},
        {"type":"memory.put","kind":"finding","id":"F-1","text":"not a decision"},
        {"type":"memory.put","kind":"decision","id":"D-private","text":"draft","draft":true,"expiresAt":"2099-01-01T00:00:00Z"}
    ]));
    assert_eq!(poll("left"), json!([]));
    p.commit(json!([{"type":"memory.archive","id":"D-1"}]));
    assert_eq!(poll("left"), json!([{"id":"D-1","change":"withdrawn"}]));
    assert_eq!(poll("left"), json!([]));
}

#[test]
fn immutable_pages_survive_concurrent_commits_and_reject_wrong_bases() {
    let p = Project::new();
    let base = p.run(&["sync", "--read-only"]);
    let since = base["snapshot"].as_str().expect("snapshot");
    p.put("D-a", "one", "x");
    p.put("D-b", "two", "x");
    let a = p.run(&["sync", "--since", since, "--limit", "1"]);
    let cursor = a["nextCursor"].as_str().expect("page two");
    p.put("D-c", "three", "x");
    let b = p.run(&["sync", "--since", since, "--cursor", cursor]);
    assert_eq!(a["snapshot"], b["snapshot"]);
    assert_ne!(a["items"][0]["id"], b["items"][0]["id"]);
    assert_eq!(b["items"].as_array().expect("items").len(), 1);
    let checkpoint = b["snapshot"].as_str().expect("snapshot");
    let c = p.run(&["sync", "--since", checkpoint]);
    assert_eq!(c["items"][0]["id"], "D-c");
    for args in [
        vec!["sync", "--since", checkpoint, "--cursor", cursor],
        vec![
            "sync",
            "--since",
            since,
            "--cursor",
            cursor,
            "--exclude-session",
            "x",
        ],
        vec!["sync", "--session", "test", "--read-only"],
        vec!["sync", "--session", "../../bad"],
        vec!["sync", "--cursor", cursor],
    ] {
        assert!(
            !p.cmd()
                .args(args)
                .output()
                .expect("bad request")
                .status
                .success()
        );
    }
    assert!(!p.0.path().join("data/sync-v1").exists());
    assert!(
        !Project::new()
            .cmd()
            .args(["sync", "--since", since])
            .output()
            .expect("foreign")
            .status
            .success()
    );
}

#[test]
fn failed_budget_preserves_pending_page_and_long_text_stays_utf8() {
    let p = Project::new();
    let poll = || p.run(&["sync", "--session", "peer", "--limit", "1"]);
    poll();
    let long = "Ș🍋".repeat(300);
    p.put("D-1", &long, "other");
    p.put("D-2", &long, "other");
    assert!(
        !p.cmd()
            .args(["sync", "--session", "peer", "--budget-bytes", "512"])
            .output()
            .expect("budget")
            .status
            .success()
    );
    let a = poll();
    assert_eq!(a["items"][0]["omitted"], "truncated");
    assert!(a["items"][0]["text"].as_str().expect("body").len() <= 640);
    p.put("D-3", "later", "other");
    let b = poll();
    assert_ne!(a["items"][0]["id"], b["items"][0]["id"]);
    assert_eq!(a["snapshot"], b["snapshot"]);
    assert_eq!(poll()["items"][0]["id"], "D-3");
    assert_eq!(poll()["items"], json!([]));
}

#[test]
fn dropped_adapter_does_not_consume_a_packet() {
    let p = Project::new();
    let poll = ["sync", "--session", "consumer"];
    p.run(&poll);
    p.put("D-ACK", "pending", "writer");
    let lost = p
        .cmd()
        .args(poll)
        .arg("--ack-stdin")
        .stdin(Stdio::null())
        .output()
        .expect("failed delivery");
    assert!(!lost.status.success());
    let sent: Value = serde_json::from_slice(&lost.stdout).expect("one valid envelope");
    assert_eq!(sent["data"]["items"][0]["id"], "D-ACK");
    assert_eq!(p.run(&poll), sent["data"]);
    assert_eq!(p.run(&poll)["items"], json!([]));
}

#[test]
fn expiry_is_pinned_between_pages_and_late_archive_retracts() {
    use engram::app::{AppDispatcher, Capabilities, Clock};
    use engram::contract::{decode_and_validate_request, format_utc_timestamp};
    use engram::store::resolve_registered_root;
    use std::sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    };

    struct TestClock(AtomicI64);
    impl Clock for TestClock {
        fn now_utc_secs(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    let p = Project::new();
    let base = p.run(&["sync"]);
    let expiry = 2_100_000_000;
    let date = format_utc_timestamp(expiry);
    p.commit(json!([
        {"type":"memory.put","kind":"decision","id":"D-a","text":"first","expiresAt":date},
        {"type":"memory.put","kind":"decision","id":"D-b","text":"second","expiresAt":date}
    ]));
    let dir = p.0.path();
    let paths = resolve_registered_root(&dir.join("data"), &dir.join("repo")).expect("registered");
    let clock = Arc::new(TestClock(AtomicI64::new(expiry - 1)));
    let mut dispatcher =
        AppDispatcher::open(paths, Capabilities::read_only(), clock.clone()).expect("open");
    let mut request = |args: Value| {
        let v = json!({"v":1,"op":"sync","args":args});
        let req =
            decode_and_validate_request(&serde_json::to_vec(&v).expect("json")).expect("sync");
        let out = dispatcher.dispatch(req);
        assert!(out.ok, "{}", out.json_with_lf);
        serde_json::from_str::<Value>(&out.json_with_lf).expect("reply")["data"].clone()
    };
    let a = request(json!({"since":base["snapshot"],"limit":1}));
    clock.0.store(expiry + 1, Ordering::SeqCst);
    let b = request(json!({"since":base["snapshot"],"cursor":a["nextCursor"]}));
    assert_eq!(b["items"][0]["expiresAt"], date);
    assert_ne!(a["items"][0]["id"], b["items"][0]["id"]);
    assert_eq!(
        request(json!({"since":base["snapshot"]}))["items"],
        json!([])
    );
    p.commit(json!([{"type":"memory.archive","id":"D-a"}]));
    let retract = request(json!({"since":b["snapshot"]}));
    assert_eq!(retract["items"], json!([{"id":"D-a","change":"withdrawn"}]));
}
