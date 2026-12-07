//! Engram v1.6 AW1b conformance: `engram remember` stores a title and up to 8 structured
//! evidence pointers, and accepts kind `dead-end`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "end-to-end CLI conformance tests"
)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

use engram::source::git::{BlobHashAlg, hash_working_blob};

const SRC_A: &str = "pub fn start() {}\npub fn stop() {}\npub fn tick() {}\n";
const SRC_B: &str = "pub const VERSION: u32 = 1;\npub const LIMIT: u32 = 5;\n";

struct Project {
    _tmp: TempDir,
    root: PathBuf,
    data: PathBuf,
}

impl Project {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("proj");
        let data = tmp.path().join("data");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), SRC_A).unwrap();
        fs::write(root.join("src/b.rs"), SRC_B).unwrap();
        let project = Self {
            _tmp: tmp,
            root,
            data,
        };
        project.ok(&["init"]);
        project
    }

    fn run(&self, args: &[&str]) -> (Value, i32) {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", &self.data)
            .args(["--root", self.root.to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        let parsed = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "CLI non-JSON ({e}): stderr={}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (parsed, out.status.code().unwrap_or(-1))
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (value, code) = self.run(args);
        assert_eq!(code, 0, "{args:?}: {value}");
        value
    }

    /// `remember` with a fixed title/body and one `--evidence` per spec.
    fn remember(&self, kind: &str, id: &str, specs: &[&str]) -> (Value, i32) {
        let mut args = vec![
            "remember",
            "--kind",
            kind,
            "--id",
            id,
            "--title",
            "Retry loop",
            "--text",
            "Backoff never resets.",
        ];
        for spec in specs {
            args.extend(["--evidence", spec]);
        }
        self.run(&args)
    }

    fn item(&self, id: &str) -> Value {
        self.ok(&["inspect", "--kind", "memory", "--id", id])["data"]["item"].clone()
    }

    fn head(&self) -> String {
        self.ok(&["status"])["data"]["head"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

#[test]
fn v16_remember_title_evidence_dead_end() {
    let proj = Project::init();
    let blob_a = hash_working_blob(BlobHashAlg::Sha256, SRC_A.as_bytes());
    let blob_b = hash_working_blob(BlobHashAlg::Sha256, SRC_B.as_bytes());

    let (value, code) = proj.run(&[
        "remember",
        "--kind",
        "finding",
        "--id",
        "F-AW1B",
        "--title",
        "Retry loop",
        "--text",
        "Backoff never resets.",
        "--tags",
        "net,retry",
        "--evidence",
        "src/a.rs:2-3",
        "--evidence",
        "src/b.rs:1-1",
    ]);
    assert_eq!(code, 0, "{value}");

    let item = proj.item("F-AW1B");
    assert_eq!(item["title"], "Retry loop", "{item}");
    assert_eq!(
        item["text"], "Retry loop\nBackoff never resets.\n[tags: net, retry]",
        "title and tags stay folded; no evidence suffix"
    );
    assert_eq!(item["verificationStatus"], "verified");
    assert_eq!(
        item["evidence"],
        json!({"path": "src/a.rs", "symbol": "L2-L3", "blob": blob_a,
               "firstLine": 2, "lastLine": 3})
    );
    assert_eq!(
        item["extraEvidence"],
        json!([{"path": "src/b.rs", "symbol": "L1-L1", "blob": blob_b,
                "firstLine": 1, "lastLine": 1, "status": "unknown"}])
    );

    let (value, code) = proj.remember("dead-end", "DE-AW1B", &["src/a.rs:1-1"]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(proj.item("DE-AW1B")["kind"], "dead_end");

    let found = proj.ok(&["memory-search", "--query", "backoff", "--kind", "dead-end"]);
    let hits = found["data"]["items"].as_array().unwrap();
    assert_eq!(hits.len(), 1, "{found}");
    assert_eq!(hits[0]["id"], "DE-AW1B");
}

#[test]
fn v16_remember_accepts_8_evidence_pointers_and_rejects_9() {
    let proj = Project::init();

    let (value, code) = proj.remember("finding", "F-EIGHT", &["src/a.rs:1-1"; 8]);
    assert_eq!(code, 0, "{value}");
    let item = proj.item("F-EIGHT");
    assert_eq!(item["extraEvidence"].as_array().unwrap().len(), 7, "{item}");

    let head = proj.head();
    // The cap is checked first: the missing ninth file is never read.
    let mut nine = vec!["src/a.rs:1-1"; 8];
    nine.push("src/missing.rs:1-1");
    let (value, code) = proj.remember("finding", "F-NINE", &nine);
    assert_eq!(code, 2, "{value}");
    assert_eq!(value["error"]["code"], "invalid_input", "{value}");
    assert_eq!(value["error"]["message"], "at most 8 --evidence pointers");
    assert_eq!(proj.head(), head, "a rejected remember must not commit");
}

#[test]
fn v16_remember_dead_end_needs_evidence_and_gets_de_prefix() {
    let proj = Project::init();

    let head = proj.head();
    let (value, code) = proj.remember("dead-end", "DE-BARE", &[]);
    assert_eq!(code, 2, "{value}");
    assert_eq!(value["error"]["code"], "invalid_input", "{value}");
    assert_eq!(proj.head(), head, "a rejected remember must not commit");

    let value = proj.ok(&[
        "remember",
        "--kind",
        "dead-end",
        "--title",
        "Auto id",
        "--text",
        "No luck.",
        "--evidence",
        "src/b.rs:1-2",
    ]);
    let found = proj.ok(&["memory-search", "--query", "luck"]);
    let id = found["data"]["items"][0]["id"].as_str().unwrap();
    assert!(id.starts_with("DE-"), "{value} {found}");
}
