//! Conformance tests for RT9b: a task brief with `commits` adds the last five commits that touched
//! its hit files.

#![allow(
    clippy::unwrap_used,
    reason = "integration tests may panic on assertion failure and run multi-step commit flows"
)]

mod rt7_common;

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use engram::contract::{
    CommitFactItem, EffectiveBudget, ErrorCode, MatchItem, MatchReason, MemoryKind, TaskBriefData,
    TaskBriefOmitted, decode_and_validate_request,
};
use engram::core::task_brief::pack_task_brief;
use rt7_common::{LIB, Project, git, list, seeded_repo, write};
use serde_json::{Value, json};
use tempfile::TempDir;

const TASK: &str = "change the compute_size result";

/// Commits whatever is in the worktree under `message`.
fn commit_all(root: &Path, home: &Path, message: &str) {
    git(root, home, &["add", "-A"]);
    git(
        root,
        home,
        &["commit", "-q", "--allow-empty", "-m", message],
    );
}

fn indexed(tmp: TempDir, root: std::path::PathBuf) -> Project {
    let mut proj = Project::open(tmp, root);
    proj.run("index", json!({"all": true}));
    proj
}

/// History after `seed`: for 1..=6, `lib N` touches `src/lib.rs` and `notes N` does not.
fn alternating_history() -> Project {
    let (tmp, root) = seeded_repo(&[("src/lib.rs", LIB), ("notes.md", "0\n")]);
    for n in 1..=6 {
        write(&root, "src/lib.rs", &format!("{LIB}// edit {n}\n"));
        commit_all(&root, tmp.path(), &format!("lib {n}"));
        write(&root, "notes.md", &format!("{n}\n"));
        commit_all(&root, tmp.path(), &format!("notes {n}"));
    }
    indexed(tmp, root)
}

fn summaries(env: &Value) -> Vec<&str> {
    list(&env["data"]["commits"])
        .iter()
        .map(|c| c["summary"].as_str().unwrap())
        .collect()
}

#[test]
fn v16_task_brief_commits() {
    let mut proj = alternating_history();

    let plain = proj.run("brief", json!({"task": TASK}));
    assert!(plain["data"].get("commits").is_none(), "opt-in: {plain}");

    let env = proj.run("brief", json!({"task": TASK, "commits": true}));

    assert_eq!(env["data"]["symbols"][0]["path"], "src/lib.rs", "{env}");
    assert_eq!(
        summaries(&env),
        ["lib 6", "lib 5", "lib 4", "lib 3", "lib 2"],
        "{env}"
    );
    let newest = &env["data"]["commits"][0];
    assert_eq!(newest["id"].as_str().unwrap().len(), 12, "{env}");
    assert_eq!(newest["paths"], json!(["src/lib.rs"]), "{env}");
    assert!(newest["time"].as_str().unwrap().ends_with('Z'), "{env}");
    assert_eq!(env["truncated"], false, "{env}");
}

#[test]
fn v16_commits_apply_only_to_a_task() {
    for args in [
        json!({"commits": true}),
        json!({"story": "S-1", "commits": true}),
    ] {
        let raw = serde_json::to_vec(&json!({"v": 1, "op": "brief", "args": args})).unwrap();
        let error = decode_and_validate_request(&raw).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput, "{args}");
        assert_eq!(
            error.message, "brief commits applies only to a task",
            "{args}"
        );
    }
}

#[test]
fn v16_commits_without_git_are_absent_and_not_truncated() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    write(&root, "src/lib.rs", LIB);
    let mut proj = indexed(tmp, root);

    let plain = proj.run("brief", json!({"task": TASK}));
    let env = proj.run("brief", json!({"task": TASK, "commits": true}));

    assert_eq!(env["data"]["symbols"][0]["path"], "src/lib.rs", "{env}");
    assert!(env["data"].get("commits").is_none(), "{env}");
    assert_eq!(env, plain);
}

#[test]
fn v16_a_commit_with_unlisted_paths_marks_the_brief_truncated() {
    let (tmp, root) = seeded_repo(&[("src/lib.rs", LIB)]);
    // 40 paths sort before `src/lib.rs`, so the commit fact cannot list it.
    for n in 0..40 {
        write(&root, &format!("assets/{n:02}.txt"), "x\n");
    }
    write(&root, "src/lib.rs", &format!("{LIB}// wide\n"));
    commit_all(&root, tmp.path(), "wide change");
    let mut proj = indexed(tmp, root);

    let env = proj.run("brief", json!({"task": TASK, "commits": true}));

    assert_eq!(summaries(&env), ["seed"], "{env}");
    assert_eq!(env["truncated"], true, "{env}");
}

#[test]
fn v16_brief_commits_cli_markdown_is_screened_and_sanitized() {
    let token = format!("ghp_{}", "0a".repeat(18));
    let (tmp, root) = seeded_repo(&[("src/lib.rs", LIB)]);
    write(&root, "src/lib.rs", &format!("{LIB}// one\n"));
    commit_all(&root, tmp.path(), &format!("add key {token}"));
    write(&root, "src/lib.rs", &format!("{LIB}// two\n"));
    commit_all(&root, tmp.path(), "paint \u{1b}[31mred\u{7}");
    let proj = indexed(tmp, root);
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", proj.tmp.path().join("data"))
            .env("ENGRAM_CMDLOG", "off")
            .arg("--root")
            .arg(&proj.root)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (String::from_utf8(out.stdout).unwrap(), out.status.code())
    };

    let (markdown, code) = run(&["brief", TASK, "--commits", "--format", "md"]);
    assert_eq!(code, Some(0), "{markdown}");
    assert!(markdown.contains("## Recent Commits"), "{markdown}");
    assert!(markdown.contains("paint  [31mred"), "{markdown}");
    assert!(
        markdown.contains("[withheld by secret screening]"),
        "{markdown}"
    );
    assert!(!markdown.contains(&token), "{markdown}");
    assert!(
        markdown.chars().all(|c| !c.is_control() || c == '\n'),
        "{markdown:?}"
    );

    let (json_out, code) = run(&["brief", TASK, "--commits"]);
    assert_eq!(code, Some(0), "{json_out}");
    assert!(!json_out.contains(&token), "{json_out}");
    assert!(json_out.contains("\"commits\":["), "{json_out}");

    // Resume ignores brief options, so the flag is refused instead of dropped.
    let (_, code) = run(&["brief", "--story", "S-1", "--resume", "--commits"]);
    assert_eq!(code, Some(2));
}

/// Four memories and two commits, so budget trimming has something of each to drop.
fn packed(budget_bytes: usize) -> Value {
    let memory = |n: usize| MatchItem {
        id: format!("M-{n}"),
        rev: "r".repeat(64),
        kind: MemoryKind::Finding,
        title: None,
        text: "memory text ".repeat(8),
        reason: MatchReason::Search,
        status: None,
    };
    let commit = |n: usize| CommitFactItem {
        id: format!("{n:012}"),
        summary: "summary ".repeat(8),
        time: "2026-12-01T00:00:00Z".to_owned(),
        paths: vec!["src/lib.rs".to_owned()],
        truncated: false,
    };
    let data = TaskBriefData {
        task: TASK.to_owned(),
        relaxed: false,
        symbols: Vec::new(),
        memories: (0..4).map(memory).collect(),
        test: None,
        commits: (0..2).map(commit).collect(),
        quirks: Vec::new(),
        quirks_error: None,
        omitted: TaskBriefOmitted::default(),
    };
    let budget = EffectiveBudget {
        tokens: 32_768,
        bytes: budget_bytes,
    };
    serde_json::from_str(&pack_task_brief(data, false, Default::default(), budget).unwrap())
        .unwrap()
}

#[test]
fn v16_brief_budget_drops_oldest_commits_before_any_memory() {
    let full = packed(262_144);
    assert_eq!(full["truncated"], false, "{full}");
    let mut size = serde_json::to_string(&full).unwrap().len() + 1;

    for left in [1, 0] {
        let env = packed(size - 1);
        assert_eq!(list(&env["data"]["commits"]).len(), left, "{env}");
        assert_eq!(list(&env["data"]["memories"]).len(), 4, "{env}");
        assert_eq!(env["truncated"], true, "{env}");
        if left == 1 {
            assert_eq!(env["data"]["commits"][0]["id"], "000000000000", "{env}");
        }
        size = serde_json::to_string(&env).unwrap().len() + 1;
    }

    let env = packed(size - 1);
    assert_eq!(list(&env["data"]["memories"]).len(), 3, "{env}");
}
