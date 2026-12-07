//! v1.6 OP1 conformance: `invalid_transition` errors carry `details.currentState`,
//! `details.allowed` and (where specified) `details.hint`, while code, message and exit
//! code stay exactly as in 1.5.

#![allow(
    clippy::expect_used,
    reason = "integration test helpers may panic on failure"
)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

struct Project {
    repo: TempDir,
    data: TempDir,
}

impl Project {
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
        cmd.env("ENGRAM_DATA_DIR", self.data.path().join("engram-data"))
            .current_dir(self.repo.path())
            .arg("--root")
            .arg(self.repo.path())
            .args(args)
            .stdin(Stdio::null());
        cmd
    }

    fn ok_json(&self, args: &[&str]) -> Value {
        let out = self.command(args).output().expect("engram spawn");
        assert!(out.status.success(), "{args:?}: {out:?}");
        serde_json::from_slice(&out.stdout).expect("json stdout")
    }

    fn head(&self) -> String {
        self.ok_json(&["status"])["data"]["head"]
            .as_str()
            .expect("head")
            .to_owned()
    }

    /// Runs `commit` with `changes` on stdin; returns (exit code, parsed envelope).
    fn commit(&self, changes: Value) -> (Option<i32>, Value) {
        let head = self.head();
        let mut child = self
            .command(&["commit", "--expect-head", &head, "--message", "op1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("engram spawn");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(changes.to_string().as_bytes())
            .expect("write changes");
        let out = child.wait_with_output().expect("commit output");
        let body = serde_json::from_slice(&out.stdout).expect("json stdout");
        (out.status.code(), body)
    }

    fn commit_ok(&self, changes: Value) {
        let (code, body) = self.commit(changes);
        assert_eq!(code, Some(0), "{body:?}");
    }
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .expect("git spawn");
    assert!(out.status.success(), "git {args:?} failed");
}

fn project() -> Project {
    let repo = TempDir::new().expect("repo dir");
    let data = TempDir::new().expect("data dir");
    git(repo.path(), &["init", "-b", "main"]);
    git(repo.path(), &["config", "user.email", "admin@localhost"]);
    git(repo.path(), &["config", "user.name", "admin"]);
    let p = Project { repo, data };
    p.ok_json(&["init"]);
    p
}

fn epic_put(id: &str) -> Value {
    json!({"type": "ticket.put", "id": id, "kind": "epic", "title": "Epic"})
}

fn story_put(id: &str, epic: &str, status: &str) -> Value {
    json!({"type": "ticket.put", "id": id, "kind": "story", "epic": epic,
           "title": "Story", "status": status, "priority": 1})
}

/// Asserts the 1.5 code/message/exit stay intact and the v1.6 details match exactly.
fn assert_transition(
    run: (Option<i32>, Value),
    message: &str,
    current: &str,
    allowed: Value,
    hint: Option<&str>,
) {
    let (code, body) = run;
    assert_eq!(code, Some(3), "{body:?}");
    assert_eq!(body["error"]["code"], "invalid_transition", "{body:?}");
    assert_eq!(body["error"]["message"], message, "{body:?}");
    assert_eq!(body["error"]["retryable"], false, "{body:?}");
    let details = &body["error"]["details"];
    assert_eq!(details["currentState"], current, "{body:?}");
    assert_eq!(details["allowed"], allowed, "{body:?}");
    match hint {
        Some(h) => assert_eq!(details["hint"], h, "{body:?}"),
        None => assert!(details.get("hint").is_none(), "{body:?}"),
    }
}

#[test]
fn v16_invalid_transition_details_for_tickets() {
    let p = project();
    p.commit_ok(json!([epic_put("E1"), story_put("S1", "E1", "todo")]));

    // todo -> done is not an edge: status row names the old state and its targets.
    assert_transition(
        p.commit(
            json!([{"type": "ticket.patch", "id": "S1", "status": "done",
                         "acceptance": "ok"}]),
        ),
        "invalid story status transition; move todo -> doing -> done or reopen to todo",
        "status=todo",
        json!(["todo", "doing"]),
        None,
    );

    // doing without owner (store patch site).
    assert_transition(
        p.commit(json!([{"type": "ticket.patch", "id": "S1", "status": "doing"}])),
        "doing story requires owner",
        "status=doing, owner=none",
        json!(["todo", "doing with owner"]),
        Some("add --owner <name>"),
    );

    // Walk to done, then done -> doing is rejected with the done row.
    p.commit_ok(
        json!([{"type": "ticket.patch", "id": "S1", "status": "doing",
                        "owner": "admin"}]),
    );
    p.commit_ok(
        json!([{"type": "ticket.patch", "id": "S1", "status": "done",
                        "acceptance": "shipped"}]),
    );
    assert_transition(
        p.commit(json!([{"type": "ticket.patch", "id": "S1", "status": "doing"}])),
        "invalid story status transition; move todo -> doing -> done or reopen to todo",
        "status=done",
        json!(["done", "todo"]),
        None,
    );
}

#[test]
fn v16_transition_details_for_put_validation_and_kind_change() {
    let p = project();
    p.commit_ok(json!([epic_put("E1")]));

    // doing without owner (request validation site).
    assert_transition(
        p.commit(json!([story_put("S2", "E1", "doing")])),
        "doing story requires owner",
        "status=doing, owner=none",
        json!(["todo", "doing with owner"]),
        Some("add --owner <name>"),
    );

    // done without acceptance (request validation site).
    assert_transition(
        p.commit(
            json!([{"type": "ticket.put", "id": "S2", "kind": "story", "epic": "E1",
                         "title": "Story", "status": "done", "priority": 1, "owner": "admin"}]),
        ),
        "done story requires acceptance notes",
        "status=done, acceptance=none",
        json!(["doing", "done with acceptance"]),
        Some("add --acceptance <text>"),
    );

    // Kind change: only the current kind stays allowed.
    assert_transition(
        p.commit(json!([story_put("E1", "E1", "todo")])),
        "cannot change ticket kind between epic and story",
        "kind=epic",
        json!(["epic"]),
        Some("create a new ticket instead"),
    );
}

#[test]
fn v16_transition_details_for_graph_and_archive() {
    let p = project();
    p.commit_ok(json!([
        epic_put("E1"),
        story_put("A", "E1", "todo"),
        story_put("B", "E1", "todo"),
        {"type": "edge.add", "story": "B", "requires": "A"}
    ]));

    // Unsatisfied prerequisites name the blocking ids.
    assert_transition(
        p.commit(
            json!([{"type": "ticket.patch", "id": "B", "status": "doing",
                         "owner": "admin"}]),
        ),
        "story has unsatisfied prerequisites",
        "blocked by A",
        json!(["todo"]),
        Some("finish the prerequisites first"),
    );

    // Missing epic names the epic; nothing is allowed.
    assert_transition(
        p.commit(json!([story_put("S9", "E404", "todo")])),
        "story references missing or archived epic",
        "epic E404 missing or archived",
        json!([]),
        None,
    );

    // Archive with incident edges counts them.
    assert_transition(
        p.commit(json!([{"type": "ticket.archive", "id": "B"}])),
        "cannot archive ticket while incident edges remain",
        "1 edges remain",
        json!([]),
        None,
    );

    // Archive epic with child stories counts them.
    assert_transition(
        p.commit(json!([{"type": "ticket.archive", "id": "E1"}])),
        "cannot archive epic while active stories belong to it",
        "2 active stories remain",
        json!([]),
        None,
    );
}
