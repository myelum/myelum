//! Engram v1.6 GM7 and GM9 conformance: `ticket new` names every missing story flag at once, and
//! `ticket ready` pages and filters like `ready`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "end-to-end CLI conformance tests"
)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

struct Project {
    root: TempDir,
    data: TempDir,
}

impl Project {
    fn init() -> Self {
        let project = Self {
            root: TempDir::new().unwrap(),
            data: TempDir::new().unwrap(),
        };
        project.ok(&["init"]);
        project
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", self.data.path().join("engram-data"))
            .arg("--root")
            .arg(self.root.path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> Value {
        let out = self.run(args, "");
        assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// Runs a refused command and returns its error object.
    fn error(&self, args: &[&str], stdin: &str) -> Value {
        let out = self.run(args, stdin);
        let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(envelope["ok"], false, "{args:?}: {envelope}");
        envelope["error"].clone()
    }

    fn head(&self) -> String {
        self.ok(&["status"])["data"]["head"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn epic(&self, id: &str) {
        self.ok(&["ticket", "new", id, "--kind", "epic", "--title", id]);
    }

    fn story(&self, id: &str, epic: &str, priority: &str) {
        self.ok(&[
            "ticket",
            "new",
            id,
            "--title",
            id,
            "--epic",
            epic,
            "--status",
            "todo",
            "--priority",
            priority,
        ]);
    }
}

fn ids(ready: &Value) -> Vec<&str> {
    ready["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect()
}

#[test]
fn v16_gm7_ticket_new_names_every_missing_story_flag() {
    let p = Project::init();
    p.epic("E1");
    let head = p.head();
    for (flags, message) in [
        (&[][..], "a story needs --epic, --status, --priority"),
        (
            &["--status", "doing"],
            "a story needs --epic, --priority, --owner",
        ),
        (
            &["--epic", "E1", "--status", "done"],
            "a story needs --priority, --acceptance",
        ),
    ] {
        let args = [&["ticket", "new", "S1", "--title", "x"][..], flags].concat();
        let error = p.error(&args, "");
        assert_eq!(error["code"], "invalid_input", "{args:?}: {error}");
        assert_eq!(error["message"], message, "{args:?}: {error}");
    }
    assert_eq!(p.head(), head, "a refused write moves no HEAD");
}

#[test]
fn v16_gm7_ticket_new_keeps_transition_details_for_a_lone_owner_or_acceptance() {
    let p = Project::init();
    p.epic("E1");
    let head = p.head();
    for (status, state, allowed, hint) in [
        (
            "doing",
            "status=doing, owner=none",
            ["todo", "doing with owner"],
            "add --owner <name>",
        ),
        (
            "done",
            "status=done, acceptance=none",
            ["doing", "done with acceptance"],
            "add --acceptance <text>",
        ),
    ] {
        let story = ["ticket", "new", "S1", "--title", "x", "--epic", "E1"];
        let args = [&story[..], &["--priority", "1", "--status", status]].concat();
        let error = p.error(&args, "");
        assert_eq!(error["code"], "invalid_transition", "{args:?}: {error}");
        let details = json!({"currentState": state, "allowed": allowed, "hint": hint});
        assert_eq!(error["details"], details, "{args:?}: {error}");
    }
    assert_eq!(p.head(), head, "a refused write moves no HEAD");
}

#[test]
fn v16_gm7_commit_keeps_its_one_field_messages() {
    let p = Project::init();
    let head = p.head();
    for (change, code, message) in [
        (
            json!({"type": "ticket.put", "id": "S1", "kind": "story", "title": "x"}),
            "invalid_input",
            "story requires epic",
        ),
        (
            json!({"type": "ticket.put", "id": "S1", "kind": "story", "title": "x",
                   "epic": "E1", "status": "doing", "priority": 1}),
            "invalid_transition",
            "doing story requires owner",
        ),
    ] {
        let error = p.error(
            &["commit", "--expect-head", &head, "--message", "m"],
            &json!([change]).to_string(),
        );
        assert_eq!(error["code"], code, "{error}");
        assert_eq!(error["message"], message, "{error}");
    }
}

#[test]
fn v16_gm9_ticket_ready_pages_and_filters() {
    let p = Project::init();
    p.epic("E1");
    p.epic("E2");
    p.story("S1", "E1", "2");
    p.story("S2", "E1", "1");
    p.story("S3", "E2", "0");

    let first = p.ok(&["ticket", "ready", "--limit", "1"]);
    assert_eq!(ids(&first), ["S1"], "{first}");
    let cursor = first["data"]["nextCursor"].as_str().unwrap();
    let second = p.ok(&["ticket", "ready", "--limit", "1", "--cursor", cursor]);
    assert_eq!(ids(&second), ["S2"], "{second}");

    let filtered = p.ok(&["ticket", "ready", "--epic", "E2"]);
    assert_eq!(ids(&filtered), ["S3"], "{filtered}");

    let before = p.head();
    p.story("S4", "E2", "3");
    let pinned = ["--snapshot", before.as_str(), "--depth", "2"];
    let through_ticket = p.run(&[&["ticket", "ready"][..], &pinned].concat(), "");
    let through_ready = p.run(&[&["ready"][..], &pinned].concat(), "");
    assert_eq!(through_ticket.status.code(), Some(0), "{through_ticket:?}");
    assert_eq!(through_ticket.stdout, through_ready.stdout);
    let at_before: Value = serde_json::from_slice(&through_ticket.stdout).unwrap();
    assert_eq!(ids(&at_before), ["S1", "S2", "S3"], "{at_before}");

    // A dropped `--depth` would list stories here instead of refusing like `ready`.
    let too_deep = p.error(&["ticket", "ready", "--depth", "3"], "");
    assert_eq!(too_deep["code"], "invalid_input", "{too_deep}");
}
