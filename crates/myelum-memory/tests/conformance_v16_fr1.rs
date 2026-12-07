//! v1.6 FR1 conformance: replay of recorded 1.5 CLI mistakes (`fixtures/cli-mistakes-1.5.jsonl`),
//! hidden forms/aliases, positional `inspect`, and bounded error hints.

#![allow(
    clippy::expect_used,
    reason = "integration test helpers may panic on failure"
)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

mod alias_out;

/// Captured process result: exit code, stdout, stderr.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

struct Project {
    repo: TempDir,
    data: TempDir,
}

impl Project {
    fn raw(&self, args: &[&str]) -> Run {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", self.data.path().join("engram-data"))
            .current_dir(self.repo.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("engram spawn");
        Run {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn root(&self) -> &str {
        self.repo.path().to_str().expect("utf-8 temp path")
    }

    fn run(&self, args: &[&str]) -> Run {
        let mut all = vec!["--root", self.root()];
        all.extend_from_slice(args);
        self.raw(&all)
    }

    fn ok_json(&self, args: &[&str]) -> Value {
        let run = self.run(args);
        assert_eq!(run.code, Some(0), "{args:?}: {run:?}");
        serde_json::from_str(run.stdout.trim()).expect("json stdout")
    }

    /// Both spellings give the same result. Raw bytes are the fast path; `observedAt` and
    /// `asOf` are compared after they are removed.
    fn assert_same(&self, legacy: &[&str], other: &[&str]) -> Run {
        let pair = (self.run(legacy), self.run(other));
        alias_out::assert_equivalent(
            alias_out::CliOutput {
                code: pair.0.code,
                stdout: &pair.0.stdout,
                stderr: &pair.0.stderr,
            },
            alias_out::CliOutput {
                code: pair.1.code,
                stdout: &pair.1.stdout,
                stderr: &pair.1.stderr,
            },
            &format!("{legacy:?} differs from {other:?}"),
        );
        pair.0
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

fn seeded_project() -> Project {
    let repo = TempDir::new().expect("repo dir");
    let data = TempDir::new().expect("data dir");
    git(repo.path(), &["init", "-b", "main"]);
    git(repo.path(), &["config", "user.email", "admin@localhost"]);
    git(repo.path(), &["config", "user.name", "admin"]);
    fs::create_dir_all(repo.path().join("src")).expect("src dir");
    fs::write(
        repo.path().join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .expect("lib.rs");
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-m", "initial"]);
    let project = Project { repo, data };
    project.ok_json(&["init"]);
    seed_ticket(&project);
    project.ok_json(&[
        "remember",
        "--kind",
        "finding",
        "--id",
        "M-1",
        "--title",
        "answer",
        "--text",
        "The answer is forty two.",
    ]);
    project
}

/// The fixture replays `inspect UPD-0`, so the temp project must contain that ticket.
fn seed_ticket(project: &Project) {
    let head = project.ok_json(&["status"])["data"]["head"]
        .as_str()
        .expect("head")
        .to_owned();
    let changes = json!([
        {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Epic"},
        {"type": "ticket.put", "id": "UPD-0", "kind": "story", "epic": "E1", "title": "Update",
         "status": "todo", "priority": 1, "acceptance": "done"}
    ]);
    let mut child = Command::new(env!("CARGO_BIN_EXE_engram"))
        .env("ENGRAM_DATA_DIR", project.data.path().join("engram-data"))
        .args(["--root", project.root(), "commit", "--expect-head", &head])
        .args(["--message", "seed"])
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
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn v16_replay_recorded_cli_mistakes() {
    let p = seeded_project();
    let fixture = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cli-mistakes-1.5.jsonl"
    ))
    .expect("fixture file");
    let mut count = 0;
    for line in fixture.lines().filter(|l| !l.trim().is_empty()) {
        let case: Value = serde_json::from_str(line).expect("fixture json");
        let argv: Vec<&str> = case["argv"]
            .as_array()
            .expect("argv array")
            .iter()
            .map(|v| v.as_str().expect("argv string"))
            .collect();
        let mut run = p.run(&argv);
        // L2 can report a transient `busy` skip under host load; retry before judging content.
        for _ in 0..4 {
            if !run.stdout.contains("\"busy\":1") {
                break;
            }
            run = p.run(&argv);
        }
        let want_rc = i32::try_from(case["expectRc"].as_i64().expect("rc")).expect("rc range");
        assert_eq!(run.code, Some(want_rc), "{argv:?}: {run:?}");
        for want in case["expect"].as_array().expect("expect array") {
            let want = want.as_str().expect("expect string");
            assert!(
                run.stdout.contains(want),
                "{argv:?} missing {want:?}: {run:?}"
            );
        }
        count += 1;
    }
    assert_eq!(count, 56, "fixture must hold every recorded mistake");
}

#[test]
fn v16_hidden_forms_and_aliases_are_byte_identical() {
    let p = seeded_project();
    // `recall --path P` without a query is the outline of P; with a query it stays recall.
    let outline = p.assert_same(
        &["outline", "--path", "src/lib.rs"],
        &["recall", "--path", "src/lib.rs"],
    );
    assert_eq!(outline.code, Some(0), "{outline:?}");
    let recall = p.assert_same(
        &["recall", "--query", "answer", "--path", "src/lib.rs"],
        &["recall", "--path", "src/lib.rs", "answer"],
    );
    assert_eq!(recall.code, Some(0), "{recall:?}");
    // Hidden `--file` alias and the `stories` command alias.
    for (legacy, alias) in [
        (
            &["outline", "--path", "src/lib.rs"][..],
            &["outline", "--file", "src/lib.rs"][..],
        ),
        (
            &["recall", "--path", "src/lib.rs", "answer"],
            &["recall", "--file", "src/lib.rs", "answer"],
        ),
        (&["ready"][..], &["stories"]),
        (
            &["inspect", "--kind", "ticket", "--id", "UPD-0"][..],
            &["inspect", "UPD-0"],
        ),
    ] {
        let run = p.assert_same(legacy, alias);
        assert_eq!(run.code, Some(0), "{alias:?}: {run:?}");
    }
    // Hidden spellings stay out of help.
    for args in [&["outline", "--help"][..], &["recall", "--help"]] {
        let help = p.run(args);
        assert_eq!(help.code, Some(0), "{help:?}");
        assert!(!help.stdout.contains("--file"), "{args:?}: {help:?}");
        assert!(!help.stdout.contains("--story"), "{args:?}: {help:?}");
    }
    // The visible `--path` prose stays exactly as 1.5 rendered it.
    let recall_help = p.run(&["recall", "--help"]);
    assert!(
        recall_help
            .stdout
            .contains("Restrict recall to one root-relative file path\n"),
        "{recall_help:?}"
    );
    let top = p.run(&["--help"]);
    assert!(!top.stdout.contains("stories"), "{top:?}");
}

#[test]
fn v16_inspect_without_kind_tries_memory_then_ticket() {
    let p = seeded_project();
    // Memory wins when the id exists as a memory.
    let mem = p.assert_same(
        &["inspect", "--kind", "memory", "--id", "M-1"],
        &["inspect", "M-1"],
    );
    assert_eq!(mem.code, Some(0), "{mem:?}");
    // Both missing: the ticket error carries the combined hint.
    let miss = p.run(&["inspect", "NOPE-9"]);
    assert_eq!(miss.code, Some(2), "{miss:?}");
    assert!(miss.stdout.contains("not_found"), "{miss:?}");
    assert!(
        miss.stdout.contains("ticket not found in snapshot"),
        "{miss:?}"
    );
    assert!(
        miss.stdout.contains("no memory or ticket has this id"),
        "{miss:?}"
    );
    // Positional and flag id together are rejected; each alone still works.
    let both = p.run(&["inspect", "UPD-0", "--id", "UPD-0"]);
    assert_eq!(both.code, Some(2), "{both:?}");
    assert!(both.stdout.contains("invalid_input"), "{both:?}");
    let flag = p.run(&["inspect", "--kind", "ticket", "--id", "UPD-0"]);
    assert_eq!(flag.code, Some(0), "{flag:?}");
    // Explicit kind keeps its own error without the combined hint.
    let mem_miss = p.run(&["inspect", "--kind", "memory", "--id", "UPD-0"]);
    assert_eq!(mem_miss.code, Some(2), "{mem_miss:?}");
    assert!(
        !mem_miss.stdout.contains("no memory or ticket"),
        "{mem_miss:?}"
    );
}

#[test]
fn v16_parse_errors_keep_usage_within_bounds() {
    let p = seeded_project();
    // A short clap failure keeps its whole text: usage and the trailing help pointer.
    let run = p.run(&["outline", "--bogus-flag"]);
    assert_eq!(run.code, Some(2), "{run:?}");
    let env: Value = serde_json::from_str(run.stdout.trim()).expect("json");
    let msg = env["error"]["message"].as_str().expect("message");
    assert!(
        msg.contains("--bogus-flag"),
        "offending flag dropped: {msg}"
    );
    assert!(msg.contains("Usage:"), "usage dropped: {msg}");
    assert!(msg.contains("For more information"), "tail dropped: {msg}");
    // A long echoed value is cut at 1 KiB with an ellipsis; control chars become spaces.
    let long = "x\t".repeat(2048);
    let run = p.run(&["ready", &long]);
    assert_eq!(run.code, Some(2), "{run:?}");
    let env: Value = serde_json::from_str(run.stdout.trim()).expect("json");
    let msg = env["error"]["message"].as_str().expect("message");
    assert!(msg.len() <= 1024, "message too long: {}", msg.len());
    assert!(msg.lines().count() <= 12, "too many lines: {msg}");
    assert!(msg.ends_with('…'), "truncation marker missing: {msg}");
    assert!(
        msg.contains("unexpected argument"),
        "first line lost: {msg}"
    );
    assert!(!msg.contains('\t'), "control char leaked: {msg}");
    // A secret-looking argument value falls back to the fixed message.
    let secret = format!("-----BEGIN RSA PRIVATE KEY-----{}", "A".repeat(64));
    let run = p.run(&["--budget", &secret, "ready"]);
    assert_eq!(run.code, Some(2), "{run:?}");
    assert!(run.stdout.contains("invalid CLI arguments"), "{run:?}");
    assert!(!run.stdout.contains("BEGIN RSA"), "{run:?}");
}

#[test]
fn v16_parse_error_envelope_fits_argv_budget() {
    let p = seeded_project();
    let long = "x".repeat(4096);
    // The argv byte budget caps the whole envelope; the clap text is cut, not replaced.
    for budget_arg in [&["--budget-bytes", "512"][..], &["--budget-bytes=512"]] {
        let args = [budget_arg, &["ready", &long]].concat();
        let run = p.run(&args);
        assert_eq!(run.code, Some(2), "{args:?}: {run:?}");
        assert!(
            run.stdout.len() <= 512,
            "{args:?}: envelope {} bytes > 512",
            run.stdout.len()
        );
        let env: Value = serde_json::from_str(run.stdout.trim()).expect("json");
        let msg = env["error"]["message"].as_str().expect("message");
        assert!(msg.contains("unexpected argument"), "{args:?}: {msg}");
        assert!(msg.ends_with('…'), "{args:?}: no cut marker: {msg}");
    }
    // The hint survives when it fits inside the same budget.
    let run = p.run(&["--budget-bytes", "512", "recall"]);
    assert_eq!(run.code, Some(2), "{run:?}");
    assert!(
        run.stdout.len() <= 512,
        "envelope {} bytes",
        run.stdout.len()
    );
    assert!(run.stdout.contains("recall needs a query"), "{run:?}");
    // The argv token budget caps the envelope too.
    let run = p.run(&["--budget", "128", "ready", &long]);
    assert_eq!(run.code, Some(2), "{run:?}");
    let tokens = engram::contract::count_tokens(&run.stdout);
    assert!(tokens <= 128, "envelope {tokens} tokens > 128");
    // An unreadable budget value falls back to the default (shaped text, <= 1 KiB).
    let run = p.run(&["--budget-bytes", "bogus", "ready", &long]);
    assert_eq!(run.code, Some(2), "{run:?}");
    let env: Value = serde_json::from_str(run.stdout.trim()).expect("json");
    let msg = env["error"]["message"].as_str().expect("message");
    assert!(msg.len() <= 1024 && msg.ends_with('…'), "{msg}");
}

#[test]
fn v16_kindless_inspect_story_view_goes_straight_to_ticket() {
    let p = seeded_project();
    let run = p.assert_same(
        &[
            "inspect", "--kind", "ticket", "--id", "UPD-0", "--view", "story",
        ],
        &["inspect", "UPD-0", "--view", "story"],
    );
    assert_eq!(run.code, Some(0), "{run:?}");
    // A missing id under a ticket-only view is not_found, never a view validation error.
    let miss = p.run(&["inspect", "NOPE-9", "--view", "story"]);
    assert_eq!(miss.code, Some(2), "{miss:?}");
    assert!(miss.stdout.contains("not_found"), "{miss:?}");
    assert!(
        miss.stdout.contains("ticket not found in snapshot"),
        "{miss:?}"
    );
    // The 1.5 `--id <ID>` value name survives the positional form.
    let help = p.run(&["inspect", "--help"]);
    assert!(help.stdout.contains("--id <ID>"), "{help:?}");
}

#[test]
fn v16_story_flag_rejects_unsafe_ids_without_echoing_them() {
    let p = seeded_project();
    let long = "A".repeat(65);
    for bad in [
        "a;echo hi $(id)`x`",
        "HEX\n1",
        "HEX\x1b[31m1",
        "é-1",
        "HEX 1",
        long.as_str(),
    ] {
        let run = p.run(&["recall", "--story", bad]);
        assert_eq!(run.code, Some(2), "{bad:?}: {run:?}");
        assert!(run.stdout.contains("invalid_input"), "{bad:?}: {run:?}");
        assert!(!run.stdout.contains("echo"), "{bad:?}: {run:?}");
        assert!(!run.stdout.contains("\\u001b"), "{bad:?}: {run:?}");
    }
    // Existing stories succeed as `brief --story`; missing valid IDs report `not_found`.
    let ok = p.run(&["recall", "--story", "UPD-0"]);
    assert_eq!(ok.code, Some(0), "{ok:?}");
    assert!(ok.stdout.contains("\"id\":\"UPD-0\""), "{ok:?}");

    let miss = p.run(&["recall", "--story", "HEX-1"]);
    assert_eq!(miss.code, Some(2), "{miss:?}");
    assert!(miss.stdout.contains("not_found"), "{miss:?}");
}

#[test]
fn v16_inspect_fallback_ignores_snapshot_not_found() {
    let p = seeded_project();
    let unknown = "f".repeat(64);
    // An unknown snapshot is not a missing ID: no ticket retry, no combined hint.
    let run = p.run(&["inspect", "UPD-0", "--snapshot", &unknown]);
    assert_eq!(run.code, Some(2), "{run:?}");
    assert!(run.stdout.contains("snapshot not found"), "{run:?}");
    assert!(
        !run.stdout.contains("no memory or ticket has this id"),
        "{run:?}"
    );
    // Byte-identical to the explicit-kind form (plain pass-through).
    let explicit = p.run(&[
        "inspect",
        "--kind",
        "memory",
        "--id",
        "UPD-0",
        "--snapshot",
        &unknown,
    ]);
    assert_eq!(run.stdout, explicit.stdout, "{run:?} vs {explicit:?}");
    // The real missing-ID fallback still works at HEAD.
    let miss = p.run(&["inspect", "NOPE-9"]);
    assert_eq!(miss.code, Some(2), "{miss:?}");
    assert!(
        miss.stdout.contains("no memory or ticket has this id"),
        "{miss:?}"
    );
}
