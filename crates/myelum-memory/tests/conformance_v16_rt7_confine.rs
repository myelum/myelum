//! RT7 fail-closed cases: what the zero-arg `brief` must never read, repeat or call clean.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests may panic on assertion failure"
)]

mod rt7_common;

use std::fs;
use std::time::{Duration, Instant, SystemTime};

use engram::contract::{ErrorCode, decode_and_validate_request};
use engram::source::SourceEngine;
use engram::source::dirty::ProbeBudget;
use engram::store::path_fs_identity;
use rt7_common::{LIB, Project, git, seeded_repo};
#[cfg(unix)]
use rt7_common::{put, write};
use serde_json::json;

#[test]
fn v16_zero_arg_brief_fails_closed_on_an_unreadable_index() {
    let mut proj = Project::init(&[("src/lib.rs", LIB)]);
    fs::write(proj.root.join(".git/index"), b"not an index").unwrap();

    let (env, code) = proj.dispatch(&json!({"v": 1, "op": "brief", "args": {}}));

    assert_ne!(code, 0, "an unreadable index is never a clean tree: {env}");
    assert_eq!(env["error"]["code"], "io_error", "{env}");
    // The fault is the worktree's, not the ledger's, which keeps working.
    proj.run("boot", json!({}));
}

#[cfg(unix)]
#[test]
fn v16_zero_arg_brief_never_outlines_through_a_link_out_of_the_root() {
    let mut proj = Project::init(&[("src/lib.rs", LIB)]);
    let outside = proj.tmp.path().join("outside.rs");
    fs::write(&outside, "pub fn outside_only() {}\n").unwrap();
    fs::remove_file(proj.root.join("src/lib.rs")).unwrap();
    std::os::unix::fs::symlink(&outside, proj.root.join("src/lib.rs")).unwrap();

    let env = proj.brief();

    assert_eq!(env["data"]["modified"], json!(["src/lib.rs"]), "{env}");
    assert!(!env.to_string().contains("outside_only"), "{env}");
    assert_eq!(
        env["truncated"], true,
        "a refused file may hide names: {env}"
    );
}

/// The outside copy holds the committed bytes, so a probe that read it would call it unchanged.
#[cfg(unix)]
#[test]
fn v16_zero_arg_brief_counts_a_path_behind_a_linked_parent_as_modified() {
    for keep_mtime in [false, true] {
        let mut proj = Project::init(&[("a/b/lib.rs", LIB)]);
        let tracked = proj.root.join("a/b/lib.rs");
        let mtime = fs::metadata(&tracked).unwrap().modified().unwrap();
        let outside = proj.tmp.path().join("outside");
        write(&outside, "b/lib.rs", LIB);
        if keep_mtime {
            let copy = fs::File::options()
                .write(true)
                .open(outside.join("b/lib.rs"));
            copy.unwrap().set_modified(mtime).unwrap();
        }
        fs::remove_dir_all(proj.root.join("a")).unwrap();
        std::os::unix::fs::symlink(&outside, proj.root.join("a")).unwrap();

        let env = proj.brief();

        assert_eq!(env["data"]["clean"], false, "{keep_mtime}: {env}");
        assert_eq!(env["data"]["modified"], json!(["a/b/lib.rs"]), "{env}");
        assert!(env["data"]["files"][0].get("symbols").is_none(), "{env}");
    }
}

#[cfg(unix)]
#[test]
fn v16_zero_arg_brief_sees_a_staged_removal_behind_a_linked_parent() {
    let mut proj = Project::init(&[("a/lib.rs", LIB)]);
    let outside = proj.tmp.path().join("outside");
    write(&outside, "lib.rs", LIB);
    git(
        &proj.root,
        proj.tmp.path(),
        &["rm", "-q", "-r", "--cached", "a"],
    );
    fs::remove_dir_all(proj.root.join("a")).unwrap();
    std::os::unix::fs::symlink(&outside, proj.root.join("a")).unwrap();

    let env = proj.brief();

    assert_eq!(env["data"]["deleted"], json!(["a/lib.rs"]), "{env}");
}

#[test]
fn v16_zero_arg_brief_marks_a_file_outline_cannot_read_as_truncated() {
    let oversize = "// padding\n".repeat(100_000).into_bytes();
    let not_utf8 = b"pub fn broken() {} // \xff\n".to_vec();
    for content in [oversize, not_utf8] {
        let mut proj = Project::init(&[("src/lib.rs", LIB)]);
        fs::write(proj.root.join("src/lib.rs"), &content).unwrap();

        let env = proj.brief();

        assert_eq!(env["data"]["modified"], json!(["src/lib.rs"]), "{env}");
        assert!(env["data"]["files"][0].get("symbols").is_none(), "{env}");
        assert_eq!(env["truncated"], true, "{env}");
    }
}

#[cfg(unix)]
fn not_utf8_name() -> &'static std::ffi::OsStr {
    std::os::unix::ffi::OsStrExt::from_bytes(b"caf\xe9.txt")
}

#[cfg(unix)]
#[test]
fn v16_zero_arg_brief_never_calls_an_unnameable_file_clean() {
    // A new file, then a committed one that is removed from disk only or from the index too.
    for state in ["untracked", "deleted", "staged removal"] {
        let (tmp, root) = seeded_repo(&[]);
        let odd = root.join(not_utf8_name());
        fs::write(&odd, "x\n").unwrap();
        if state != "untracked" {
            git(&root, tmp.path(), &["add", "."]);
            git(&root, tmp.path(), &["commit", "-q", "-m", "odd"]);
            fs::remove_file(&odd).unwrap();
        }
        if state == "staged removal" {
            git(&root, tmp.path(), &["add", "--all"]);
        }
        let mut proj = Project::open(tmp, root);

        let env = proj.brief();

        assert_eq!(env["data"]["clean"], false, "{state}: {env}");
        assert_eq!(env["truncated"], true, "{state}: {env}");
        assert!(env["data"].get("files").is_none(), "{state}: {env}");
    }
}

#[cfg(unix)]
#[test]
fn v16_zero_arg_brief_never_reads_a_backslash_name_as_a_separator() {
    let mut proj = Project::init(&[("src/lib.rs", LIB)]);
    proj.commit(json!([put(
        "LIB",
        "invariant",
        "Belongs to src/lib.rs only.",
        json!({"scopePaths": ["src/lib.rs"]})
    )]));
    proj.write("src\\lib.rs", "pub fn other() {}\n");

    let env = proj.brief();

    assert_eq!(env["data"]["clean"], false, "{env}");
    assert_eq!(env["truncated"], true, "{env}");
    assert!(env["data"].get("untracked").is_none(), "{env}");
    assert!(!env.to_string().contains("Belongs to"), "{env}");
}

/// Shaped like a real token, built at run time so the source holds none.
fn token() -> String {
    format!("ghp_{}", "0123456789abcdef".repeat(2))
}

#[test]
fn v16_zero_arg_brief_omits_a_branch_name_that_holds_a_credential() {
    let mut proj = Project::init(&[("src/lib.rs", LIB)]);
    let branch = format!("fix/{}", token());
    git(
        &proj.root,
        proj.tmp.path(),
        &["checkout", "-q", "-b", &branch],
    );
    proj.write("notes.txt", "new\n");

    let env = proj.brief();

    assert!(!env.to_string().contains(&token()), "{env}");
    assert!(env["data"].get("branch").is_none(), "{env}");
    assert_eq!(env["truncated"], true, "{env}");
}

#[test]
fn v16_zero_arg_brief_never_repeats_a_credential_from_a_path_symbol_or_handoff() {
    let named = |prefix: &str| format!("{prefix}-{}.txt", token());
    let (modified, deleted) = (named("modified"), named("deleted"));
    let mut proj = Project::init(&[
        (&modified, "old\n"),
        (&deleted, "old\n"),
        ("src/lib.rs", LIB),
    ]);
    proj.write(&modified, "new text\n");
    fs::remove_file(proj.root.join(&deleted)).unwrap();
    proj.write(&named("untracked"), "new\n");
    proj.write("src/lib.rs", &format!("pub fn {}() {{}}\n", token()));
    let save = serde_json::to_vec(&json!({"v": 1, "op": "handoff_save", "args": {
        "requestId": "167a0000-0000-4000-8000-0000000000ff",
        "summary": "Half way.", "nextSteps": [format!("Rotate {}", token())]}}));
    let refused = decode_and_validate_request(&save.unwrap()).err();

    let env = proj.brief();

    assert_eq!(refused.map(|e| e.code), Some(ErrorCode::SecretBlocked));
    assert!(!env.to_string().contains(&token()), "{env}");
    assert_eq!(env["data"]["modified"], json!(["src/lib.rs"]), "{env}");
    assert_eq!(env["truncated"], true, "the outline was refused: {env}");
}

#[test]
fn v16_zero_arg_brief_reports_a_file_replaced_by_a_directory_as_deleted() {
    for staged_removal in [false, true] {
        for child in [None, Some("a/inner.txt")] {
            let mut proj = Project::init(&[("a", "x\n")]);
            if staged_removal {
                git(&proj.root, proj.tmp.path(), &["rm", "-q", "--cached", "a"]);
            }
            fs::remove_file(proj.root.join("a")).unwrap();
            fs::create_dir(proj.root.join("a")).unwrap();
            if let Some(child) = child {
                proj.write(child, "new\n");
            }

            let env = proj.brief();

            let case = format!("{staged_removal} {child:?}: {env}");
            assert_eq!(env["data"]["clean"], false, "{case}");
            assert_eq!(env["data"]["deleted"], json!(["a"]), "{case}");
            let untracked = child.map(|c| json!([c]));
            assert_eq!(env["data"].get("untracked"), untracked.as_ref(), "{case}");
        }
    }
}

#[test]
fn v16_zero_arg_brief_never_calls_a_submodule_directory_deleted() {
    let (tmp, root) = seeded_repo(&[("a", "x\n")]);
    let commit = fs::read_to_string(root.join(".git/refs/heads/work")).unwrap();
    let gitlink = |path: &str| {
        fs::create_dir_all(root.join(path)).unwrap();
        let info = format!("160000,{},{path}", commit.trim());
        git(
            &root,
            tmp.path(),
            &["update-index", "--add", "--cacheinfo", &info],
        );
    };
    gitlink("sub");
    git(&root, tmp.path(), &["commit", "-q", "-m", "sub"]);
    // A committed file staged as a submodule is a type change, not a deletion.
    fs::remove_file(root.join("a")).unwrap();
    git(&root, tmp.path(), &["rm", "-q", "--cached", "a"]);
    gitlink("a");
    let mut proj = Project::open(tmp, root);

    let env = proj.brief();

    assert!(env["data"].get("deleted").is_none(), "{env}");
    assert!(env["data"].get("modified").is_none(), "{env}");
}

fn engine(proj: &Project) -> SourceEngine {
    let paths = &proj.paths;
    SourceEngine::new(
        paths.root_path.clone(),
        paths.cache_db.clone(),
        paths.project_key.clone(),
        paths.root_id.clone(),
        path_fs_identity(&paths.root_path).unwrap(),
    )
    .unwrap()
}

#[test]
fn v16_dirty_probe_shares_one_byte_budget_between_files() {
    let proj = Project::init(&[("a.txt", "old\n"), ("b.txt", "old\n"), ("c.txt", "old\n")]);
    // Ten bytes each, so each one has to be hashed.
    for name in ["a.txt", "b.txt", "c.txt"] {
        proj.write(name, "new text!\n");
    }
    let engine = engine(&proj);

    for (hash_bytes, listed, truncated) in
        [(30, 3, false), (29, 2, true), (20, 2, true), (9, 0, true)]
    {
        let budget = ProbeBudget {
            hash_bytes,
            ..ProbeBudget::default()
        };

        let state = engine.dirty_state_within(budget).unwrap();

        let case = format!("{hash_bytes}: {state:?}");
        assert_eq!(state.modified.len(), listed, "{case}");
        assert_eq!(state.truncated, truncated, "{case}");
        assert!(state.untracked.is_empty(), "{case}");
        assert!(!state.is_clean(), "{case}");
    }
}

#[test]
fn v16_dirty_probe_out_of_budget_never_reads_as_clean() {
    let proj = Project::init(&[("a.txt", "same\n")]);
    // Only the mtime moves, so a hash is what proves the file unchanged.
    let file = fs::File::options()
        .write(true)
        .open(proj.root.join("a.txt"));
    let earlier = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
    file.unwrap().set_modified(earlier).unwrap();
    let engine = engine(&proj);
    let probe = |budget| engine.dirty_state_within(budget).unwrap();

    assert!(probe(ProbeBudget::default()).is_clean());
    let unpaid = probe(ProbeBudget {
        hash_bytes: 4,
        ..ProbeBudget::default()
    });
    assert!(unpaid.truncated && !unpaid.is_clean(), "{unpaid:?}");
    proj.write("new.txt", "new\n");
    let late = probe(ProbeBudget {
        deadline: Instant::now(),
        ..ProbeBudget::default()
    });
    assert!(late.truncated && !late.is_clean(), "{late:?}");
    assert!(late.untracked.is_empty(), "the walk stopped too: {late:?}");
}
