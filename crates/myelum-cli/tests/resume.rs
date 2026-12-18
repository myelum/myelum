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

fn engine_project() -> TempDir {
    let dir = project();
    let r = dir.path();
    fs::write(r.join(".gitignore"), ".*\n").expect("ignore host state");
    fs::write(r.join("route.py"), "def route_user():\n    return 17\n").expect("route");
    fs::write(r.join("index.py"), "def build_index():\n    return 18\n").expect("index");
    fs::write(
        r.join("test_route.py"),
        "import pytest\ndef test_routing():\n    assert route_user() == 17\n",
    )
    .expect("test");
    git(r, &["add", "route.py", "index.py", "test_route.py"]);
    git(r, &["commit", "-qm", "fixture"]);
    save(r);
    fs::write(r.join("edited.rs"), "fn updated() {}\n").expect("edit");
    dir
}

fn engine(r: &Path, session: &str, opts: &[&str]) -> (String, Value) {
    let args = [
        &[
            "brief",
            "--engine",
            "--stats",
            "--policy",
            "auto",
            "--session",
            session,
        ][..],
        opts,
        &["route_user", "build_index"],
    ]
    .concat();
    let out = run(r, &args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("packet");
    let stats: Value = serde_json::from_slice(&out.stderr).expect("counts");
    assert_eq!(stats["emitted_tokens"], Tokenizer::O200kBase.count(&text));
    assert!(!text.contains("internal_notes_marker") && !text.contains("replayed"));
    assert!(!r.join("replayed").exists());
    (text, stats)
}

#[test]
fn engine_shares_one_scope_across_recall_source_risk_and_test_symbols() {
    let dir = engine_project();
    let r = dir.path();
    let (first, stats) = engine(r, "main", &[]);
    for marker in [
        "Keep outputs deterministic",
        "Checkpoint ready",
        "changed edited.rs",
        "NOCI advisory",
        "verify plan only",
        "suggested python3",
        "Lens test_route.py:test_routing",
        "def route_user",
        "def build_index",
    ] {
        assert!(first.contains(marker), "missing {marker} in {first}");
    }
    assert_eq!(stats["selected"], 2);
    let risk = run(r, &["verify", "--json"]);
    let verify: Value = serde_json::from_slice(&risk.stdout).expect("plan");
    assert!(first.contains(&format!(
        "NOCI advisory {}",
        verify["noci"].as_str().expect("band")
    )));
    let (repeat, stats) = engine(r, "main", &[]);
    assert!(repeat.is_empty(), "{repeat}");
    assert_eq!(stats["reused_sections"], 2);
    let gather = run(r, &["gather", "--session", "main", "route.py:1-2"]);
    assert!(gather.status.success());
    assert!(String::from_utf8_lossy(&gather.stdout).contains("= 1:2"));
    assert_eq!(engine(r, "other", &[]).0, first);
    fs::write(r.join("route.py"), "def route_user():\n    return 22\n").expect("update one");
    let (delta, _) = engine(r, "main", &[]);
    assert!(delta.contains("return 22") && !delta.contains("def build_index"));
    assert!(!delta.contains("Checkpoint ready"));
    fs::write(
        r.join("test_route.py"),
        "import pytest\ndef test_live_change():\n    assert route_user() == 22\n",
    )
    .expect("new test");
    let (new_plan, _) = engine(r, "main", &[]);
    assert!(new_plan.contains("test_live_change") && !new_plan.contains("test_routing"));
    assert!(!new_plan.contains("return 22"));
    assert!(
        run(
            r,
            &[
                "memory",
                "handoff-save",
                "--summary",
                "Second checkpoint",
                "--branch",
                "main"
            ]
        )
        .status
        .success()
    );
    let (next, _) = engine(r, "main", &[]);
    assert!(next.contains("Second checkpoint") && !next.contains("Checkpoint ready"));
}

#[test]
fn engine_bounds_privacy_and_supplied_boot() {
    let dir = engine_project();
    let r = dir.path();
    let (extra, _) = engine(r, "agy", &["--boot-supplied"]);
    assert!(extra.contains("changed edited.rs") && extra.contains("NOCI advisory"));
    assert!(!extra.contains("Checkpoint ready") && !extra.contains("Keep outputs deterministic"));
    for limit in [32, 64, 128, 256, 512, 1024, 1800] {
        let session = format!("budget{limit}");
        let (part, stats) = engine(r, &session, &["--budget", &limit.to_string()]);
        assert!(stats["emitted_tokens"].as_u64().expect("tokens") <= limit);
        let retry = engine(r, &session, &[]).0;
        for marker in [
            "Checkpoint ready",
            "NOCI advisory",
            "def route_user",
            "def build_index",
        ] {
            assert!(
                part.contains(marker) || retry.contains(marker),
                "lost {marker} at {limit}"
            );
        }
    }
    assert!(
        run(
            r,
            &[
                "brief",
                "--engine",
                "--policy",
                "never",
                "route_user",
                "build_index"
            ]
        )
        .stdout
        .is_empty()
    );
    let guard = r.join(".engram");
    fs::create_dir_all(&guard).expect("guard");
    fs::write(guard.join("no-egress"), "").expect("sentinel");
    let allowed = run(r, &["brief", "--engine", "route_user", "build_index"]);
    assert!(
        allowed.status.success() && !allowed.stdout.is_empty(),
        "offline brief --engine must succeed under .engram/no-egress: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );

    let env_blocked = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(r)
        .env("ENGRAM_DATA_DIR", r.join(".data"))
        .env("HOME", r)
        .env("DECIDE_OFFLINE", "1")
        .env("MYELUM_BRIEF_DISABLE", "1")
        .args([
            "--offline",
            "brief",
            "--engine",
            "route_user",
            "build_index",
        ])
        .output()
        .expect("env disable");
    assert!(env_blocked.stdout.is_empty() && !env_blocked.status.success());

    let myelum_dir = r.join(".myelum");
    fs::create_dir_all(&myelum_dir).expect("myelum dir");
    let opt_out = myelum_dir.join("no-auto-brief");
    fs::write(&opt_out, "").expect("opt out");
    let blocked = run(r, &["brief", "--engine", "route_user", "build_index"]);
    assert!(blocked.stdout.is_empty() && !blocked.status.success());

    #[cfg(unix)]
    {
        fs::remove_file(&opt_out).expect("rm opt out");
        std::os::unix::fs::symlink(r.join("nonexistent-target"), &opt_out).expect("symlink");
        let sym_blocked = run(r, &["brief", "--engine", "route_user", "build_index"]);
        assert!(sym_blocked.stdout.is_empty() && !sym_blocked.status.success());
    }
}

#[test]
fn engine_bundle_tracks_helper_edits_independently_of_boot() {
    let dir = engine_project();
    let r = dir.path();
    let route = "def route_user(value):\n    clean = value.strip()\n    if len(clean) > 20:\n        clean = clean.upper()\n    return map_value(clean)\n\ndef map_value(v):\n    return v.lower()\n";
    fs::write(r.join("route.py"), route).expect("route");
    let read = || engine(r, "bundle-engine", &["--bundle", "--boot-supplied"]).0;
    let first = read();
    assert!(first.contains("def map_value") && first.contains("def build_index"));
    assert!(!read().contains("def map_value"));
    fs::write(r.join("route.py"), route.replace("v.lower()", "v.strip()")).expect("edit");
    let changed = read();
    assert!(changed.contains("return v.strip()"));
    assert!(!changed.contains("def route_user") && !changed.contains("def build_index"));
}

#[test]
fn linked_checkout_reads_main_memory_but_verifies_its_own_files() {
    let dir = project();
    let r = dir.path();
    save(r);
    let sibling = tempfile::tempdir().expect("sibling");
    let work = sibling.path().join("checkout");
    git(
        r,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            work.to_str().expect("fixture path"),
        ],
    );
    let query = |at: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_myelum"))
            .current_dir(at)
            .env("HOME", r)
            .env("ENGRAM_DATA_DIR", r.join(".data"))
            .env("DECIDE_OFFLINE", "1")
            .arg("--offline")
            .args(args)
            .output()
            .expect("recall")
    };
    fs::write(work.join("edited.rs"), "fn local_only() -> u8 { 42 }\n").expect("drift");
    for args in [
        &["resume", "--risk"][..],
        &["brief", "--engine", "--max-tokens", "1600", "local_only"],
    ] {
        let out = query(&work, args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let packet = String::from_utf8_lossy(&out.stdout);
        assert!(
            packet.contains("Checkpoint ready") && packet.contains("changed edited.rs"),
            "{packet}"
        );
        if args[0] == "brief" {
            assert!(packet.contains("fn local_only"));
        }
    }
    let nested = work.join("nested");
    fs::create_dir(&nested).expect("nested");
    assert!(!query(&nested, &["resume", "--risk"]).status.success());
    git(&nested, &["init", "-q"]);
    assert!(!query(&nested, &["resume", "--risk"]).status.success());
    assert!(query(&work, &["memory", "init"]).status.success());
    let local = query(&work, &["resume", "--risk"]);
    assert!(local.status.success());
    // Registered worktrees share project memory but keep their own live files.
    assert!(String::from_utf8_lossy(&local.stdout).contains("changed edited.rs"));
}

fn run_boot_supplied_stdin(root: &Path, session: &str, input: &str) -> String {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new(env!("CARGO_BIN_EXE_myelum"))
        .current_dir(root)
        .env("ENGRAM_DATA_DIR", root.join(".data"))
        .env("HOME", root)
        .env("DECIDE_OFFLINE", "1")
        .args([
            "--offline",
            "brief",
            "--engine",
            "--boot-supplied",
            "--policy",
            "auto",
            "--task-stdin",
            "--session",
            session,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8")
}

#[test]
fn boot_supplied_suppresses_clean_zero_drift_and_empty_checks() {
    let dir = project();
    let r = dir.path();
    fs::write(
        r.join(".gitignore"),
        ".data/\n.local/\n.config/\n.engram/\n.myelum/\n",
    )
    .expect("ignore");
    git(r, &["add", ".gitignore"]);
    git(r, &["commit", "-qm", "ignore"]);
    assert!(
        run(
            r,
            &[
                "memory",
                "handoff-save",
                "--summary",
                "Clean ready",
                "--branch",
                "main",
                "--file",
                "stable.rs",
                "--next-step",
                "Keep going",
                "--verification",
                "cargo test"
            ]
        )
        .status
        .success()
    );

    let clean = run_boot_supplied_stdin(r, "s-clean", "resume");
    assert!(
        clean.is_empty(),
        "expected 0 bytes on clean repo, got: {clean:?}"
    );

    fs::write(r.join("notes.txt"), "scratch\n").expect("untracked");
    let with_untracked = run_boot_supplied_stdin(r, "s-untracked", "resume");
    assert!(
        with_untracked.is_empty(),
        "expected empty @ [checks] omitted, got: {with_untracked:?}"
    );
    fs::remove_file(r.join("notes.txt")).expect("rm notes");

    git(r, &["commit", "--allow-empty", "-qm", "empty bump"]);
    let moved_head = run_boot_supplied_stdin(r, "s-head", "resume");
    assert!(
        moved_head.contains("HEAD changed"),
        "expected HEAD changed emission, got: {moved_head:?}"
    );
}

#[test]
fn boot_supplied_emits_on_missing_unreadable_handoff_and_unborn_head() {
    let dir = project();
    let r = dir.path();
    fs::write(
        r.join(".gitignore"),
        ".data/\n.local/\n.config/\n.engram/\n.myelum/\n",
    )
    .expect("ignore");
    git(r, &["add", ".gitignore"]);
    git(r, &["commit", "-qm", "ignore"]);
    assert!(
        run(
            r,
            &[
                "memory",
                "handoff-save",
                "--summary",
                "Clean ready 2",
                "--branch",
                "main",
                "--file",
                "stable.rs"
            ]
        )
        .status
        .success()
    );
    assert!(run_boot_supplied_stdin(r, "s-clean2", "resume").is_empty());

    let saved_body = fs::read_to_string(r.join("stable.rs")).expect("read");
    fs::remove_file(r.join("stable.rs")).expect("rm stable");
    let removed = run_boot_supplied_stdin(r, "s-removed", "resume");
    assert!(removed.contains("missing stable.rs"), "got: {removed:?}");
    fs::write(r.join("stable.rs"), &saved_body).expect("restore");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(r.join("stable.rs"), fs::Permissions::from_mode(0o000))
            .expect("chmod 000");
        let unreadable = run_boot_supplied_stdin(r, "s-unreadable", "resume");
        fs::set_permissions(r.join("stable.rs"), fs::Permissions::from_mode(0o644))
            .expect("restore mode");
        assert!(
            unreadable.contains("unknown stable.rs"),
            "got: {unreadable:?}"
        );
    }

    assert!(
        run(
            r,
            &[
                "memory",
                "handoff-save",
                "--summary",
                "Many steps",
                "--branch",
                "main",
                "--next-step",
                "One",
                "--next-step",
                "Two",
                "--next-step",
                "Three",
                "--next-step",
                "Four"
            ]
        )
        .status
        .success()
    );
    let extra_step = run_boot_supplied_stdin(r, "s-handoff", "resume");
    assert!(extra_step.contains("next Four"), "got: {extra_step:?}");

    let unborn_dir = tempfile::tempdir().expect("unborn");
    let u = unborn_dir.path();
    git(u, &["init", "-q", "-b", "main"]);
    assert!(run(u, &["memory", "init"]).status.success());
    let unborn_out = run_boot_supplied_stdin(u, "s-unborn", "resume");
    assert!(unborn_out.contains("HEAD unborn"), "got: {unborn_out:?}");
}

#[test]
fn five_handoff_bumps_emit_unchanged_pins_and_decisions_once() {
    let dir = engine_project();
    let r = dir.path();
    assert!(
        run(
            r,
            &[
                "memory",
                "remember",
                "--kind",
                "decision",
                "--title",
                "BPE",
                "--text",
                "Use zero-copy flat BPE tables"
            ]
        )
        .status
        .success()
    );

    let mut pin_count = 0usize;
    let mut dec_count = 0usize;
    for bump in 1..=5 {
        let summary = format!("Bump checkpoint #{bump}");
        assert!(
            run(
                r,
                &[
                    "memory",
                    "handoff-save",
                    "--summary",
                    &summary,
                    "--branch",
                    "main"
                ]
            )
            .status
            .success()
        );
        let (packet, _) = engine(r, "five-bumps", &[]);
        assert!(
            packet.contains(&summary),
            "expected {summary} in turn {bump}: {packet}"
        );
        if packet.contains("Keep outputs deterministic") {
            pin_count += 1;
        }
        if packet.contains("Use zero-copy flat BPE tables") {
            dec_count += 1;
        }
    }
    assert_eq!(
        pin_count, 1,
        "unchanged pin must be emitted once across 5 bumps"
    );
    assert_eq!(
        dec_count, 1,
        "unchanged decision must be emitted once across 5 bumps"
    );
}

#[test]
fn closing_last_handoff_emits_deletion_notice_then_suppresses_subsequent_recall() {
    let dir = tempfile::tempdir().expect("project");
    let r = dir.path();
    git(r, &["init", "-q", "-b", "main"]);
    fs::write(r.join(".gitignore"), ".*\n").expect("ignore");
    fs::write(r.join("route.py"), "def route_user():\n    return 17\n").expect("route");
    fs::write(r.join("index.py"), "def build_index():\n    return 18\n").expect("index");
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "seed"]);
    assert!(run(r, &["memory", "init"]).status.success());

    // Save a single handoff with NO pins and NO hot decisions/optional items.
    let saved = run(
        r,
        &[
            "memory",
            "handoff-save",
            "--summary",
            "Only handoff item",
            "--branch",
            "main",
        ],
    );
    assert!(saved.status.success());
    let saved_val: Value = serde_json::from_slice(&saved.stdout).expect("handoff json");
    let hid = saved_val["data"]["handoffId"]
        .as_str()
        .expect("handoffId")
        .to_owned();

    // 1. First non-boot-supplied engine recall delivers the handoff.
    let (first, _) = engine(r, "close-last", &[]);
    assert!(
        first.contains("Only handoff item"),
        "expected handoff in first packet: {first}"
    );

    // 2. Close the handoff: no open handoff, no pins, no optional items remain.
    let closed = run(r, &["memory", "handoff-resolve", "--id", &hid]);
    assert!(
        closed.status.success(),
        "handoff-resolve failed: {}",
        String::from_utf8_lossy(&closed.stderr)
    );

    // 3. Next non-boot-supplied recall must emit deletion notice and clear the old receipt.
    let (second, _) = engine(r, "close-last", &[]);
    assert!(
        second.contains("prior item") && second.contains("removed"),
        "expected deletion notice after closing last handoff, got: {second:?}"
    );

    // 4. Subsequent recall must emit nothing (0 bytes).
    let (third, _) = engine(r, "close-last", &[]);
    assert!(
        third.is_empty(),
        "expected empty output after deletion notice committed, got: {third:?}"
    );
}
