//! Conformance tests for RT6: `recall --graph --body`.

#![allow(
    clippy::unwrap_used,
    reason = "integration tests may panic on assertion failure"
)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const MANIFEST: &str = "[package]\nname = \"widget\"\nversion = \"0.1.0\"\n";
const LIB: &str = "pub fn compute_size() -> u32 {\n    42\n}\n";
const DIMS: &str = "use widget::compute_size;\n\n#[test]\nfn dims_are_fixed() {\n    let v = compute_size();\n    assert_eq!(v, 42);\n}\n";
/// What a page cut by the 50 ms read deadline (`ARCHITECTURE.md:165`) carries.
const CUT_MARKS: [&str; 4] = [
    "\"busy\":",
    "\"discoveryLimit\":",
    "\"truncated\":true",
    "a source was not fully read",
];

/// Captured process result.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(self.stdout.trim()).unwrap()
    }

    /// Asserts a JSON error envelope with `code` and returns its message.
    fn error(&self, code: &str) -> String {
        let error = &self.json()["error"];
        assert_eq!(error["code"], code, "{self:?}");
        error["message"].as_str().unwrap().to_owned()
    }
}

/// A registered, fully indexed one-crate Git root with a story and linked memories. Git keeps the
/// graph read complete on every call, so two spellings of one request answer byte for byte.
struct Project(TempDir);

impl Project {
    fn seeded(changes: &[Value]) -> Self {
        let project = Self(TempDir::new().unwrap());
        let root = project.0.path().join("repo");
        for (rel, content) in [
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", LIB),
            ("tests/widget_dims.rs", DIMS),
        ] {
            let full = root.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, content).unwrap();
        }
        let git = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(git.success());
        project.ok(&["init"]);
        let head = project.ok(&["status"]).json()["data"]["head"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut all = vec![
            json!({"type": "memory.put", "id": "TXT", "kind": "decision",
                   "text": "The compute_size result is part of the public contract."}),
        ];
        all.extend_from_slice(changes);
        let seed = project.run(
            &["commit", "--expect-head", &head, "--message", "seed"],
            &Value::Array(all).to_string(),
        );
        assert_eq!(seed.code, Some(0), "{seed:?}");
        project.ok(&["index", "--all"]);
        project
    }

    fn run(&self, args: &[&str], stdin: &str) -> Run {
        self.spawn(args, stdin, "off")
    }

    /// Repeats a source read until it is not cut: a loaded host can cut any call.
    fn complete(&self, args: &[&str], stdin: &str, cmdlog: &str) -> Run {
        let mut run = self.spawn(args, stdin, cmdlog);
        for _ in 0..20 {
            if !CUT_MARKS.iter().any(|mark| run.stdout.contains(mark)) {
                break;
            }
            run = self.spawn(args, stdin, cmdlog);
        }
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        run
    }

    /// A complete source read.
    fn read(&self, args: &[&str]) -> Run {
        self.complete(args, "", "off")
    }

    fn spawn(&self, args: &[&str], stdin: &str, cmdlog: &str) -> Run {
        let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", self.0.path().join("data"))
            .env("ENGRAM_CMDLOG", cmdlog)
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
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn cli(&self, args: &[&str]) -> Run {
        self.run(args, "")
    }

    fn ok(&self, args: &[&str]) -> Run {
        let run = self.cli(args);
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        run
    }

    /// The wire spelling that a named command is compared with.
    fn request(&self, op: &str, args: &Value) -> Run {
        let wire = json!({"v": 1, "op": op, "args": args}).to_string();
        self.complete(&["request"], &wire, "off")
    }
}

#[test]
fn v16_recall_graph_and_body_flags() {
    let p = Project::seeded(&[]);

    let named = p.read(&["recall", "compute_size", "--graph", "--body"]);
    let wire = p.request(
        "recall",
        &json!({"query": "compute_size", "graph": true, "body": true}),
    );
    assert_eq!(named.stdout, wire.stdout);
    let hit = &named.json()["data"]["items"][0];
    assert_eq!(hit["body"], LIB.trim_end(), "{hit}");
    assert!(hit["graph"]["tests"][0].is_object(), "{hit}");

    // Neither flag is dropped silently where it cannot apply.
    for args in [
        &["recall", "--path", "src/lib.rs", "--graph"][..],
        &["recall", "--path", "src/lib.rs", "--body"],
        &["recall", "--memories", "contract", "--graph"],
        &["recall", "--memories", "contract", "--body"],
    ] {
        let run = p.cli(args);
        assert_eq!(run.code, Some(2), "{args:?}: {run:?}");
        let message = run.error("invalid_input");
        assert!(
            !message.contains("unexpected argument"),
            "{args:?}: {message}"
        );
    }
}
