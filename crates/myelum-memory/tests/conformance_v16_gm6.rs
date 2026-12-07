//! Engram v1.6 GM6 conformance: `handoff save --stdin` refuses the v1.6 supersede flags instead
//! of silently dropping them, while the JSON fields keep working.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "end-to-end CLI conformance tests"
)]

use std::io::{ErrorKind, Write};
use std::process::{Command, Stdio};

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
        project.ok(&["init"], "");
        project
    }

    fn run(&self, args: &[&str], stdin: &str) -> (Value, Option<i32>) {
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
        // A parse error exits before stdin is read, which can break the pipe.
        if let Err(err) = child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
            assert_eq!(err.kind(), ErrorKind::BrokenPipe, "{args:?}: {err}");
        }
        let out = child.wait_with_output().unwrap();
        let envelope = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
            panic!("{args:?}: {err}: {}", String::from_utf8_lossy(&out.stderr))
        });
        (envelope, out.status.code())
    }

    fn ok(&self, args: &[&str], stdin: &str) -> Value {
        let (envelope, code) = self.run(args, stdin);
        assert_eq!(code, Some(0), "{args:?}: {envelope}");
        envelope
    }

    /// Every handoff of the project, resolved ones included.
    fn handoffs(&self) -> Vec<Value> {
        self.ok(&["handoff", "--include-resolved", "--limit", "20"], "")["data"]["items"]
            .as_array()
            .unwrap()
            .clone()
    }
}

#[test]
fn v16_gm6_stdin_conflicts_with_the_supersede_flags() {
    let p = Project::init();
    p.ok(&["handoff", "save", "--summary", "one"], "");
    let body = json!({"requestId": "11111111-1111-4111-8111-111111111111", "summary": "two"});
    for verb in [&["handoff", "save"][..], &["handoff-save"]] {
        for flag in [
            &["--supersede-latest"][..],
            &["--continues-session", "sess-old"],
        ] {
            let args = [verb, &["--stdin"], flag].concat();
            let (envelope, code) = p.run(&args, &body.to_string());
            assert_eq!(code, Some(2), "{args:?}: {envelope}");
            assert_eq!(envelope["error"]["code"], "invalid_input", "{args:?}");
            let message = envelope["error"]["message"].as_str().unwrap();
            for named in ["--stdin", flag[0], "cannot be used with"] {
                assert!(message.contains(named), "{args:?}: {message}");
            }
        }
    }
    let kept = p.handoffs();
    assert_eq!(kept.len(), 1, "a refused save writes nothing: {kept:?}");
    assert!(kept[0]["resolvedAt"].is_null(), "{kept:?}");
}

#[test]
fn v16_gm6_stdin_json_supersedes_and_pre_16_flags_stay_ignored() {
    let p = Project::init();
    let older = p.ok(&["handoff", "save", "--summary", "one"], "");
    let body = json!({
        "requestId": "22222222-2222-4222-8222-222222222222",
        "summary": "two",
        "supersedeLatest": true,
    });
    // 1.5 accepted and ignored a content flag beside --stdin; that does not change.
    let saved = p.ok(
        &["handoff", "save", "--stdin", "--summary", "ignored"],
        &body.to_string(),
    );
    assert_eq!(
        saved["data"]["supersededId"], older["data"]["handoffId"],
        "{saved}"
    );
    let items = p.handoffs();
    let newest = items
        .iter()
        .find(|item| item["handoffId"] == saved["data"]["handoffId"])
        .unwrap();
    assert_eq!(newest["summary"], "two", "{items:?}");
}
