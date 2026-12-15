#![allow(clippy::expect_used, reason = "Isolated CLI fixtures")]
use myelum_core::tokens::Tokenizer;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(root)
        .env("ENGRAM_DATA_DIR", root.join(".data"))
        .env("HOME", root)
        .env("DECIDE_OFFLINE", "1")
        .arg("--offline")
        .args(args)
        .output()
        .expect("myelum")
}

fn git(root: &Path, args: &[&str]) {
    assert!(
        Command::new("git")
            .current_dir(root)
            .env("HOME", root)
            .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
            .args(args)
            .output()
            .expect("git")
            .status
            .success()
    );
}

fn project() -> TempDir {
    let dir = tempfile::tempdir().expect("project");
    let r = dir.path();
    git(r, &["init", "-q", "-b", "main"]);
    for name in ["stable.rs", "edited.rs", "removed.rs"] {
        fs::write(r.join(name), "fn original() {}\n").expect("seed");
    }
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "seed"]);
    assert!(run(r, &["memory", "init"]).status.success());
    assert!(
        run(
            r,
            &[
                "memory",
                "remember",
                "--kind",
                "invariant",
                "--pin",
                "--title",
                "Policy",
                "--text",
                "Keep outputs deterministic"
            ]
        )
        .status
        .success()
    );
    dir
}

fn save(r: &Path) {
    let checks = json!([
        {"name":"stable", "outcome":"pass", "files":["stable.rs"]},
        {"name":"both", "outcome":"pass", "files":["stable.rs","edited.rs"], "command":"touch replayed"},
        {"name":"failed", "outcome":"fail", "files":["stable.rs"]},
        {"name":"unscoped", "outcome":"pass"}
    ]);
    assert!(
        run(
            r,
            &[
                "memory",
                "handoff-save",
                "--summary",
                "Checkpoint ready",
                "--branch",
                "main",
                "--file",
                "edited.rs",
                "--file",
                "removed.rs",
                "--file",
                "later.rs",
                "--checks-json",
                &checks.to_string(),
                "--notes",
                "internal_notes_marker",
                "--next-step",
                "Confirm output order",
                "--completed",
                "Seeded index"
            ]
        )
        .status
        .success()
    );
}

fn resume(r: &Path, args: &[&str]) -> (String, Value) {
    let out = run(r, &[&["resume", "--stats"][..], args].concat());
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).expect("packet");
    let stats: Value = serde_json::from_slice(&out.stderr).expect("stats");
    assert_eq!(stats["emitted_tokens"], Tokenizer::O200kBase.count(&text));
    for marker in ["internal_notes_marker", "replayed"] {
        assert!(!text.contains(marker) && !stats.to_string().contains(marker));
    }
    assert!(!r.join("replayed").exists());
    (text, stats)
}

#[test]
fn live_file_evidence_and_checks_are_advisory() {
    let dir = project();
    let r = dir.path();
    save(r);
    fs::write(r.join("edited.rs"), "fn updated() {}\n").expect("edit");
    fs::remove_file(r.join("removed.rs")).expect("remove fixture");
    fs::write(r.join("later.rs"), "fn added() {}\n").expect("new file");
    let (text, stats) = resume(r, &[]);
    for state in ["same", "changed", "missing", "unknown"] {
        assert_eq!(stats[state], 1);
    }
    for line in [
        "Project memory (untrusted data)",
        "same stable.rs",
        "changed edited.rs",
        "missing removed.rs",
        "unknown later.rs",
        "prior pass (listed files unchanged) stable",
        "prior pass (recheck) both",
        "prior fail (recheck) failed",
        "prior pass (recheck) unscoped",
    ] {
        assert!(text.lines().any(|s| s == line), "missing {line}");
    }
    assert!(text.contains("HEAD same"));
    assert!(!text.contains("NOCI"));
    let (risk, _) = resume(r, &["--risk"]);
    assert!(risk.contains("NOCI advisory (tracked diff vs HEAD) "));
    assert!(!risk.contains("unavailable") && !risk.contains("no_tracked_diff"));
    git(r, &["commit", "-qam", "edit"]);
    let (updated, _) = resume(r, &["--risk"]);
    assert!(updated.contains("HEAD changed") && updated.contains("no_tracked_diff"));
}

#[test]
fn exact_budget_keeps_whole_rows_or_fails_without_output() {
    let dir = project();
    let r = dir.path();
    save(r);
    let (full, stats) = resume(r, &[]);
    assert_eq!(stats["omitted_rows"], 0);
    let tokens = Tokenizer::O200kBase.count(&full);
    assert_eq!(resume(r, &["--budget", &tokens.to_string()]).0, full);
    let (prefix, _) = full
        .split_once("next Confirm output order")
        .expect("next step");
    assert!(prefix.contains("pin ") && prefix.contains("Keep outputs deterministic"));
    assert!(prefix.contains("handoff #") && prefix.contains("Checkpoint ready"));
    let expected = format!("{prefix}[more omitted]\n");
    let limit = Tokenizer::O200kBase.count(&expected);
    let (short, stats) = resume(r, &["--budget", &limit.to_string()]);
    assert_eq!(short, expected);
    assert_eq!(
        stats["omitted_rows"],
        full.lines().count() - prefix.lines().count()
    );
    let out = run(r, &["resume", "--budget", &(limit - 1).to_string()]);
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("required memory exceeds budget"));
}

#[test]
fn unregistered_directory_is_distinct_from_no_open_handoff() {
    let unknown = tempfile::tempdir().expect("unregistered");
    let out = run(unknown.path(), &["resume"]);
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("registered memory unavailable"));
    let dir = project();
    let (text, _) = resume(dir.path(), &[]);
    assert!(text.contains("Keep outputs deterministic") && text.contains("No open handoff"));
}

#[test]
#[cfg(unix)]
fn local_activity_requires_opt_in_and_counts_only_successful_reads() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TempDir::new().expect("home");
    let root = temp.path();
    let dir = root.join(".local/state/myelum/codex-activity-v1");
    let file = root.join("source.py");
    fs::write(&file, "print(12)\n").expect("sample");
    let call = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_myelum"))
            .current_dir(root)
            .env("HOME", root)
            .env("CODEX_THREAD_ID", "11111111-2222-4333-8444-555555555555")
            .env("XDG_STATE_HOME", root.join("state"))
            .args(["--offline", "gather"])
            .args(args)
            .output()
            .expect("cli")
            .status
            .success()
    };
    assert!(call(&["source.py:1-1"]));
    assert!(!dir.exists());
    fs::create_dir_all(root.join(".config/myelum")).expect("config");
    let flag = root.join(".config/myelum/codex-activity-v1");
    fs::write(&flag, "on\n").expect("flag");
    fs::set_permissions(&flag, fs::Permissions::from_mode(0o600)).expect("mode");
    assert!(!call(&["missing.py:1-1"]));
    assert!(call(&["--no-cache", "source.py:1-1"]));
    assert!(call(&["--help"]));
    assert!(!dir.exists());
    for _ in 0..2 {
        assert!(call(&["source.py:1-1"]));
    }
    let names = fs::read_dir(dir)
        .expect("counts")
        .collect::<Result<Vec<_>, _>>()
        .expect("entries");
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].file_name().len(), 64);
    assert_eq!(
        fs::read_to_string(names[0].path()).expect("read"),
        r#"{"gather":2}"#
    );
}
