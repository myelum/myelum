//! FX6: the dirty probe stays inside its own repository, sees mode changes and bounds the HEAD
//! trees it loads.

#![allow(
    clippy::unwrap_used,
    reason = "integration tests may panic on assertion failure"
)]

mod rt7_common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use engram::source::SourceEngine;
use engram::source::dirty::{DirtyState, ProbeBudget};
use engram::store::path_fs_identity;
use rt7_common::{LIB, Project, git};

fn probe(proj: &Project, budget: ProbeBudget) -> DirtyState {
    let paths = &proj.paths;
    SourceEngine::new(
        paths.root_path.clone(),
        paths.cache_db.clone(),
        paths.project_key.clone(),
        paths.root_id.clone(),
        path_fs_identity(&paths.root_path).unwrap(),
    )
    .unwrap()
    .dirty_state_within(budget)
    .unwrap()
}

fn state(proj: &Project) -> DirtyState {
    probe(proj, ProbeBudget::default())
}

fn run(proj: &Project, args: &[&str]) {
    git(&proj.root, proj.tmp.path(), args);
}

fn own_repository(proj: &Project, dir: &str) {
    git(&proj.root.join(dir), proj.tmp.path(), &["init", "-q"]);
}

#[test]
fn v16_fx6_nested_repository_worktree_stays_out_of_the_parent() {
    let proj = Project::init(&[
        ("third_party/lib.rs", LIB),
        ("third_party/sub/gone.rs", LIB),
    ]);
    own_repository(&proj, "third_party");
    proj.write("third_party/lib.rs", "pub fn other() {}\n");
    fs::remove_file(proj.root.join("third_party/sub/gone.rs")).unwrap();

    let state = state(&proj);

    assert!(state.is_clean(), "{state:?}");
}

/// What the parent's index holds against HEAD is the parent's own, whatever sits on disk.
#[test]
fn v16_fx6_staged_changes_under_a_nested_repository_still_count() {
    let proj = Project::init(&[("third_party/edit.rs", LIB), ("third_party/gone.rs", LIB)]);
    proj.write("third_party/edit.rs", "pub fn other() {}\n");
    proj.write("third_party/new.rs", "pub fn new() {}\n");
    run(&proj, &["add", "third_party/edit.rs", "third_party/new.rs"]);
    run(&proj, &["rm", "-q", "--cached", "third_party/gone.rs"]);
    own_repository(&proj, "third_party");

    let state = state(&proj);

    assert_eq!(state.modified, ["third_party/edit.rs"], "{state:?}");
    assert_eq!(state.deleted, ["third_party/gone.rs"], "{state:?}");
    assert_eq!(state.untracked, ["third_party/new.rs"], "{state:?}");
}

#[test]
fn v16_fx6_a_directory_replaced_by_a_file_is_still_a_deletion() {
    let proj = Project::init(&[("a/b/lib.rs", LIB)]);
    fs::remove_dir_all(proj.root.join("a")).unwrap();
    proj.write("a", "now a file\n");

    let state = state(&proj);

    assert_eq!(state.deleted, ["a/b/lib.rs"], "{state:?}");
}

#[cfg(unix)]
fn make_executable(proj: &Project, rel: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(proj.root.join(rel), fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn v16_fx6_an_executable_bit_change_is_never_clean() {
    // Worktree only, worktree and index, then index only.
    for case in ["unstaged", "staged", "index only"] {
        let proj = Project::init(&[("run.sh", "echo\n")]);
        run(&proj, &["config", "core.filemode", "true"]);
        if case == "index only" {
            run(&proj, &["update-index", "--chmod=+x", "run.sh"]);
        } else {
            make_executable(&proj, "run.sh");
        }
        if case == "staged" {
            run(&proj, &["add", "run.sh"]);
        }

        let state = state(&proj);

        assert_eq!(state.modified, ["run.sh"], "{case}: {state:?}");
        assert!(!state.truncated, "{case}: {state:?}");
    }
}

#[cfg(unix)]
#[test]
fn v16_fx6_filemode_false_ignores_the_worktree_bit_but_not_a_staged_one() {
    let proj = Project::init(&[("run.sh", "echo\n")]);
    run(&proj, &["config", "core.filemode", "false"]);
    make_executable(&proj, "run.sh");
    assert!(state(&proj).is_clean(), "{:?}", state(&proj));

    run(&proj, &["update-index", "--chmod=+x", "run.sh"]);

    assert_eq!(state(&proj).modified, ["run.sh"]);
}

/// A link holding the committed bytes hashes like the file it replaced.
#[cfg(unix)]
#[test]
fn v16_fx6_a_file_turned_into_a_link_with_the_same_blob_is_modified() {
    let proj = Project::init(&[("pointer", "target")]);
    fs::remove_file(proj.root.join("pointer")).unwrap();
    std::os::unix::fs::symlink("target", proj.root.join("pointer")).unwrap();

    let state = state(&proj);

    assert_eq!(state.modified, ["pointer"], "{state:?}");
}

#[cfg(unix)]
#[test]
fn v16_fx6_a_committed_link_is_clean_as_a_link_or_as_a_plain_file_without_symlinks() {
    let (tmp, root) = rt7_common::seeded_repo(&[]);
    std::os::unix::fs::symlink("target", root.join("pointer")).unwrap();
    git(&root, tmp.path(), &["add", "pointer"]);
    git(&root, tmp.path(), &["commit", "-q", "-m", "link"]);
    let proj = Project::open(tmp, root);
    assert!(state(&proj).is_clean(), "{:?}", state(&proj));
    fs::remove_file(proj.root.join("pointer")).unwrap();
    proj.write("pointer", "target");
    assert_eq!(state(&proj).modified, ["pointer"]);

    run(&proj, &["config", "core.symlinks", "false"]);

    assert!(state(&proj).is_clean(), "{:?}", state(&proj));
}

/// The root tree is 63 bytes and `sub` 33.
#[test]
fn v16_fx6_head_trees_over_the_byte_budget_are_not_loaded() {
    let proj = Project::init(&[("a.txt", "a\n"), ("sub/b.txt", "b\n")]);
    run(&proj, &["rm", "-q", "sub/b.txt"]);
    let within = |tree_bytes| {
        let budget = ProbeBudget {
            tree_bytes,
            ..ProbeBudget::default()
        };
        probe(&proj, budget)
    };

    let whole = within(96);
    assert_eq!(whole.deleted, ["sub/b.txt"], "{whole:?}");
    assert!(!whole.truncated, "{whole:?}");
    for tree_bytes in [95, 62, 0] {
        let cut = within(tree_bytes);
        assert!(cut.truncated && !cut.is_clean(), "{tree_bytes}: {cut:?}");
        assert!(cut.deleted.is_empty(), "{tree_bytes}: {cut:?}");
        assert!(cut.untracked.is_empty(), "unread is not new: {cut:?}");
    }
    proj.write("a.txt", "edited\n");
    assert_eq!(within(0).modified, ["a.txt"]);
}

#[test]
fn v16_fx6_an_expired_probe_loads_no_head_tree() {
    let proj = Project::init(&[("a.txt", "a\n"), ("b.txt", "b\n")]);
    run(&proj, &["rm", "-q", "b.txt"]);
    let budget = ProbeBudget {
        deadline: Instant::now(),
        ..ProbeBudget::default()
    };

    let late = probe(&proj, budget);

    assert!(late.truncated && !late.is_clean(), "{late:?}");
    assert!(late.deleted.is_empty(), "{late:?}");
}

/// The loose object file behind `spec`.
fn loose_object(proj: &Project, spec: &str) -> PathBuf {
    let out = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", proj.tmp.path())
        .args(["rev-parse", spec])
        .current_dir(&proj.root)
        .output()
        .unwrap();
    let id = String::from_utf8(out.stdout).unwrap();
    let (dir, file) = id.trim().split_at(2);
    proj.root.join(".git/objects").join(dir).join(file)
}

/// A missing object fails the header read; a blob under the tree's name fails the tree load.
#[test]
fn v16_fx6_an_unreadable_head_subtree_is_never_clean() {
    for broken in ["missing", "not a tree"] {
        let proj = Project::init(&[("a.txt", "a\n"), ("sub/b.txt", "b\n")]);
        let tree = loose_object(&proj, "HEAD:sub");
        let blob = loose_object(&proj, "HEAD:a.txt");
        run(&proj, &["rm", "-q", "sub/b.txt"]);
        fs::remove_file(&tree).unwrap();
        if broken == "not a tree" {
            fs::copy(blob, &tree).unwrap();
        }

        let state = state(&proj);

        assert!(state.truncated && !state.is_clean(), "{broken}: {state:?}");
    }
}

/// A `.git` Git would not honour marks no repository: edits and cached removals still count.
#[test]
fn v16_fx6_a_stray_git_entry_hides_nothing() {
    for stray in ["empty directory", "file without gitdir"] {
        let proj = Project::init(&[("docs/a.md", "a\n"), ("docs/cached.md", "c\n")]);
        run(&proj, &["rm", "-q", "--cached", "docs/cached.md"]);
        if stray == "empty directory" {
            fs::create_dir(proj.root.join("docs/.git")).unwrap();
        } else {
            proj.write("docs/.git", "notes\n");
        }
        proj.write("docs/a.md", "edited\n");

        let state = state(&proj);

        assert_eq!(state.modified, ["docs/a.md"], "{stray}: {state:?}");
        assert_eq!(state.deleted, ["docs/cached.md"], "{stray}: {state:?}");
    }
}

#[test]
fn v16_fx6_a_gitdir_file_marks_a_nested_repository() {
    let proj = Project::init(&[("third_party/lib.rs", LIB)]);
    proj.write("third_party/.git", "gitdir: ../elsewhere\n");
    proj.write("third_party/lib.rs", "pub fn other() {}\n");

    let state = state(&proj);

    assert!(state.is_clean(), "{state:?}");
}

#[cfg(unix)]
#[test]
fn v16_fx6_a_git_link_is_followed_only_inside_the_root() {
    let proj = Project::init(&[("inner/lib.rs", LIB), ("outer/lib.rs", LIB)]);
    let inside = proj.root.join(".git/modules/inner");
    let outside = proj.tmp.path().join("outer-git");
    for (dir, link) in [(inside, "inner/.git"), (outside, "outer/.git")] {
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink(&dir, proj.root.join(link)).unwrap();
    }
    proj.write("inner/lib.rs", "pub fn other() {}\n");
    proj.write("outer/lib.rs", "pub fn other() {}\n");

    let state = state(&proj);

    assert_eq!(state.modified, ["outer/lib.rs"], "{state:?}");
}
