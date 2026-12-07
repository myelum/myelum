//! Conformance tests for RT4b: the hidden `engram match` and `engram impact` commands give the
//! same bytes as their `request` ops, with and without the `admin` prefix.

#![allow(
    clippy::unwrap_used,
    reason = "integration tests may panic on assertion failure"
)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const FILE: &str = "src/lib.rs";

/// Captured process result.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: Option<i32>,
    stdout: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim()).unwrap()
    }

    /// `data.items[].<key>` of a `match` answer.
    fn column(&self, key: &str) -> Vec<String> {
        self.json()["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item[key].as_str().unwrap().to_owned())
            .collect()
    }
}

/// A registered one-crate root with three findings scoped to `src`.
struct Project(TempDir);

impl Project {
    fn seeded() -> Self {
        let project = Self(TempDir::new().unwrap());
        let root = project.0.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(root.join(FILE), "pub fn demo() {}\n").unwrap();
        assert_eq!(project.cli(&["init"]).code, Some(0));
        let head = project.cli(&["status"]).json()["data"]["head"]
            .as_str()
            .unwrap()
            .to_owned();
        // Long enough that only one row fits the smallest byte budget.
        let changes: Vec<Value> = ["RT4B-A", "RT4B-B", "RT4B-C"]
            .iter()
            .map(|id| {
                json!({"type": "memory.put", "id": id, "kind": "finding",
                       "text": format!("{id} {}", "x".repeat(200)), "scopePaths": ["src"]})
            })
            .collect();
        let seed = project.run(
            &["commit", "--expect-head", &head, "--message", "seed"],
            &Value::Array(changes).to_string(),
        );
        assert_eq!(seed.code, Some(0), "{seed:?}");
        project
    }

    fn run(&self, args: &[&str], stdin: &str) -> Run {
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", self.0.path().join("data"))
            .arg("--root")
            .arg(self.0.path().join("repo"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that fails at argument parsing exits without reading stdin.
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        let out = child.wait_with_output().unwrap();
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        }
    }

    fn cli(&self, args: &[&str]) -> Run {
        self.run(args, "")
    }

    /// The wire spelling that every named command is compared with.
    fn request(&self, flags: &[&str], request: &Value) -> Run {
        let args = [flags, &["request"]].concat();
        self.run(&args, &request.to_string())
    }
}

#[test]
fn v16_match_and_impact_cli() {
    let p = Project::seeded();

    let named = p.cli(&["match", "--path", FILE]);
    let wire = p.request(&[], &json!({"v": 1, "op": "match", "args": {"path": FILE}}));
    assert_eq!(named, wire);
    assert_eq!(named.code, Some(0), "{named:?}");
    assert_eq!(named.column("id"), ["RT4B-A", "RT4B-B", "RT4B-C"]);

    // The hook spelling: read-only, with one `--exclude` per seen revision.
    let revs = named.column("rev");
    let seen = p.cli(&[
        "--read-only",
        "match",
        "--path",
        FILE,
        "--exclude",
        &revs[0],
        "--exclude",
        &revs[1],
    ]);
    let wire = p.request(
        &["--read-only"],
        &json!({"v": 1, "op": "match", "args": {"path": FILE, "exclude": &revs[..2]}}),
    );
    assert_eq!(seen, wire);
    assert_eq!(seen.column("id"), ["RT4B-C"]);

    // The global budget flag reaches the request.
    let tight = p.cli(&["--budget-bytes", "512", "match", "--path", FILE]);
    let wire = p.request(
        &[],
        &json!({"v": 1, "op": "match", "args": {"path": FILE}, "budget": {"bytes": 512}}),
    );
    assert_eq!(tight, wire);
    assert_eq!(tight.column("id"), ["RT4B-A"]);
    assert_eq!(tight.json()["data"]["omitted"], 2);

    let paths = [FILE, "notes.txt"];
    let impact = p.cli(&["impact", paths[0], paths[1]]);
    let wire = p.request(
        &[],
        &json!({"v": 1, "op": "impact", "args": {"paths": paths}}),
    );
    assert_eq!(impact, wire);
    assert_eq!(impact.code, Some(0), "{impact:?}");
    assert_eq!(impact.json()["data"]["items"][0]["path"], FILE);

    assert_eq!(p.cli(&["admin", "match", "--path", FILE]), named);
    assert_eq!(p.cli(&["admin", "impact", paths[0], paths[1]]), impact);
}

#[test]
fn v16_match_and_impact_cli_reject_bad_input() {
    let p = Project::seeded();
    // Each case names what its message must point at.
    for (args, culprit) in [
        (&["match"][..], "--path <PATH>"),
        (&["impact"], "<PATH>"),
        (&["match", "--path", "../outside"], "path"),
        (&["impact", "../outside"], "paths"),
        (&["match", "--path", FILE, "--exclude", "short"], "exclude"),
    ] {
        let run = p.cli(args);
        assert_eq!(run.code, Some(2), "{args:?}: {run:?}");
        let error = &run.json()["error"];
        assert_eq!(error["code"], "invalid_input", "{args:?}: {run:?}");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains(culprit), "{args:?}: {message}");
        assert!(!message.contains("unrecognized"), "{args:?}: {message}");
    }
}
