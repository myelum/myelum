//! v1.6 CLI shape (FD6): agent verbs, the `engram admin` namespace, and hidden 1.5 spellings
//! that must keep byte-identical output.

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
    /// Raw invocation: the caller places `--root` itself.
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

    /// Both spellings give the same result. Raw bytes are the fast path; a wall-clock
    /// `observedAt` or `asOf` does not have to land in the same UTC second.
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
    seed_tickets(&project);
    for (id, kind) in [("D-1", "decision"), ("F-1", "finding"), ("F-2", "finding")] {
        project.ok_json(&[
            "remember",
            "--kind",
            kind,
            "--id",
            id,
            "--story",
            "S-1",
            "--title",
            "answer",
            "--text",
            "The answer is forty two.",
        ]);
    }
    project
}

fn seed_tickets(project: &Project) {
    let head = project.ok_json(&["status"])["data"]["head"]
        .as_str()
        .expect("head")
        .to_owned();
    let changes = json!([
        {"type": "ticket.put", "id": "E1", "kind": "epic", "title": "Epic"},
        {"type": "ticket.put", "id": "S-1", "kind": "story", "epic": "E1", "title": "Story",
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
fn v16_admin_alias_is_byte_identical() {
    let p = seeded_project();
    // Warm the derived cache so `status` sizes are stable between the two spellings.
    p.ok_json(&["outline", "--path", "src/lib.rs"]);
    for legacy in [
        &["status"][..],
        &["boot"],
        &["outline", "--path", "src/lib.rs"],
        &["claims"],
    ] {
        let mut admin = vec!["admin"];
        admin.extend_from_slice(legacy);
        let run = p.assert_same(legacy, &admin);
        assert_eq!(run.code, Some(0), "{legacy:?}: {run:?}");
    }
    let resume = p.assert_same(
        &["resume", "--story", "S-1"],
        &["brief", "--story", "S-1", "--resume"],
    );
    assert_eq!(resume.code, Some(0), "{resume:?}");
}

#[test]
fn v16_admin_prefix_is_found_after_global_flags_and_keeps_them() {
    let p = seeded_project();
    let root_eq = format!("--root={}", p.root());
    let plain = p.raw(&["--root", p.root(), "--budget", "2000", "ready"]);
    assert_eq!(plain.code, Some(0), "{plain:?}");
    for args in [
        &["--root", p.root(), "--budget", "2000", "admin", "ready"][..],
        &[&root_eq, "--max-tokens=2000", "admin", "ready"],
        &["admin", "--root", p.root(), "--budget=2000", "ready"],
    ] {
        let run = p.raw(args);
        alias_out::assert_equivalent(
            alias_out::CliOutput {
                code: plain.code,
                stdout: &plain.stdout,
                stderr: &plain.stderr,
            },
            alias_out::CliOutput {
                code: run.code,
                stdout: &run.stdout,
                stderr: &run.stderr,
            },
            &format!("{args:?}"),
        );
    }
    // `--read-only` survives the rewrite: writes stay refused.
    for args in [
        &["--read-only", "admin", "init"][..],
        &["admin", "--read-only", "init"],
        &["--read-only", "handoff", "save", "--summary", "x"],
        &["--read-only", "admin", "handoff", "save", "--summary", "x"],
    ] {
        let run = p.run(args);
        assert!(
            run.stdout.contains("permission_denied"),
            "{args:?}: {run:?}"
        );
        assert_ne!(run.code, Some(0), "{args:?}");
    }
}

#[test]
fn v16_brief_resume_matches_resume_with_pins_and_rejects_markdown() {
    let p = seeded_project();
    let snapshot = p.ok_json(&["status"])["data"]["head"]
        .as_str()
        .expect("head")
        .to_owned();
    let pins = ["--snapshot", &snapshot, "--as-of", "2026-11-30T10:00:00Z"];
    let legacy = [&["resume", "--story", "S-1"][..], &pins].concat();
    let verb = [&["brief", "--story", "S-1", "--resume"][..], &pins].concat();
    assert_eq!(p.assert_same(&legacy, &verb).code, Some(0));

    let both = p.run(&["brief", "--story", "S-1", "--resume", "--markdown"]);
    assert_eq!(both.code, Some(2), "{both:?}");
    assert!(both.stdout.contains("invalid_input"), "{both:?}");
}

#[test]
fn v16_recall_memories_is_memory_search() {
    let p = seeded_project();
    let all = p.assert_same(
        &["memory-search", "--query", "forty"],
        &["recall", "--memories", "forty"],
    );
    assert_eq!(all.code, Some(0), "{all:?}");
    let filtered = p.assert_same(
        &[
            "memory-search",
            "--query",
            "forty",
            "--kind",
            "finding",
            "--limit",
            "1",
        ],
        &[
            "recall",
            "--memories",
            "forty",
            "--kind",
            "finding",
            "--limit",
            "1",
        ],
    );
    let page: Value = serde_json::from_str(filtered.stdout.trim()).expect("json");
    let cursor = page["data"]["nextCursor"].as_str().expect("second page");
    let next = p.assert_same(
        &[
            "memory-search",
            "--query",
            "forty",
            "--kind",
            "finding",
            "--limit",
            "1",
            "--cursor",
            cursor,
        ],
        &[
            "recall",
            "--memories",
            "forty",
            "--kind",
            "finding",
            "--limit",
            "1",
            "--cursor",
            cursor,
        ],
    );
    assert_eq!(next.code, Some(0), "{next:?}");

    // Symbol-only flags and the memory-only `--kind` fail closed.
    for args in [
        &["recall", "--memories", "forty", "--path", "src/lib.rs"][..],
        &["recall", "--memories", "forty", "--include-calls"],
        &["recall", "answer", "--kind", "finding"],
        &["recall", "--memories"],
    ] {
        let run = p.run(args);
        assert_eq!(run.code, Some(2), "{args:?}: {run:?}");
        assert!(run.stdout.contains("invalid_input"), "{args:?}: {run:?}");
    }
}

#[test]
fn v16_handoff_save_verb_is_handoff_save() {
    let p = seeded_project();
    for tail in [&["--help"][..], &[], &["--bogus"], &["--summary"]] {
        let legacy = [&["handoff-save"][..], tail].concat();
        let verb = [&["handoff", "save"][..], tail].concat();
        p.assert_same(&legacy, &verb);
    }
    p.ok_json(&[
        "handoff",
        "save",
        "--summary",
        "saved by verb",
        "--story",
        "S-1",
    ]);
    p.ok_json(&[
        "admin",
        "handoff",
        "save",
        "--summary",
        "saved by admin verb",
    ]);
    let listed = p.ok_json(&["handoff", "--story", "S-1"]).to_string();
    assert!(listed.contains("saved by verb"), "{listed}");
}

#[test]
fn v16_admin_lists_operator_commands_and_does_not_nest() {
    let p = seeded_project();
    let bare = p.raw(&["admin"]);
    assert_eq!(bare.code, Some(0), "{bare:?}");
    assert!(bare.stderr.is_empty(), "{bare:?}");
    let listed: Vec<&str> = bare
        .stdout
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let expected = "boot outline memory-search decay ready index commit rollback history diff \
        claim heartbeat release claims activity inspect init status check backup restore \
        migrate revoke request mcp";
    assert_eq!(listed, expected.split_whitespace().collect::<Vec<_>>());
    for args in [
        &["admin", "--help"][..],
        &["admin", "-h"],
        &["--read-only", "admin"],
        &["admin", "--root", p.root()],
    ] {
        assert_eq!(p.raw(args), bare, "{args:?}");
    }
    for args in [
        &["admin", "admin"][..],
        &["admin", "admin", "status"],
        &["admin", "nope"],
        &["admin", "--bogus"],
        &["admin", "--budget", "many"],
        &["admin", "--root"],
    ] {
        let run = p.raw(args);
        assert_eq!(run.code, Some(2), "{args:?}: {run:?}");
        assert!(run.stdout.contains("invalid_input"), "{args:?}: {run:?}");
    }
}

#[test]
fn v16_top_level_help_advertises_only_agent_verbs() {
    let p = seeded_project();
    let help = p.raw(&["--help"]);
    assert_eq!(help.code, Some(0), "{help:?}");
    let commands: Vec<&str> = help
        .stdout
        .lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.strip_prefix("  "))
        .filter(|line| !line.starts_with(' '))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(
        commands,
        [
            "brief", "recall", "remember", "handoff", "ticket", "admin", "help"
        ]
    );
}

#[test]
fn v16_double_dash_stops_argv_rewrites() {
    let p = seeded_project();
    let root_eq = format!("--root={}", p.root());
    for (args, unexpected) in [
        (&["--root", "--", "handoff", "save"][..], "'handoff'"),
        (&["--root", "--", "admin", "status"], "'admin'"),
        (&[root_eq.as_str(), "--", "admin", "status"], "'admin'"),
    ] {
        let run = p.raw(args);
        assert_eq!(run.code, Some(2), "{args:?}: {run:?}");
        assert!(run.stdout.contains("invalid_input"), "{args:?}: {run:?}");
        assert!(
            run.stdout
                .contains(&format!("unexpected argument {unexpected}")),
            "{args:?}: {run:?}"
        );
    }
}
