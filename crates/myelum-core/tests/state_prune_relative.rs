#![cfg(unix)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use myelum_core::state_prune::{lock_dir_writer, prune_dir_with};
use tempfile::TempDir;

#[test]
fn relative_path_prunes_and_locks_consistently_while_rejecting_empty_and_parent_traversal() {
    let td = TempDir::new().expect("tempdir");
    let state = td.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    let expired = state.join("old.json");
    let f = File::create(&expired).unwrap();
    let old_time = SystemTime::now() - Duration::from_secs(7200);
    f.set_modified(old_time).unwrap();
    drop(f);

    let prev_cwd = std::env::current_dir().expect("cwd");
    std::env::set_current_dir(td.path()).expect("chdir to tempdir");

    // Empty path and parent-dir traversal must fail closed.
    let empty_rep = prune_dir_with(Path::new(""), Duration::from_secs(60), Duration::ZERO);
    let parent_rep = prune_dir_with(
        Path::new("../state"),
        Duration::from_secs(60),
        Duration::ZERO,
    );
    let empty_lock = lock_dir_writer(Path::new(""));
    let parent_lock = lock_dir_writer(Path::new("../state"));

    // Relative private directory locks and prunes identically to an absolute path.
    let rel_lock = lock_dir_writer(Path::new("state"));
    drop(rel_lock);
    let rel_rep = prune_dir_with(
        Path::new("state"),
        Duration::from_secs(60),
        Duration::from_secs(3600),
    );
    let dot_rep = prune_dir_with(
        Path::new("./state"),
        Duration::from_secs(60),
        Duration::ZERO,
    );

    let _ = std::env::set_current_dir(&prev_cwd);

    assert!(!empty_rep.ran && empty_rep.deleted == 0);
    assert!(!parent_rep.ran && parent_rep.deleted == 0);
    assert!(empty_lock.is_none());
    assert!(parent_lock.is_none());
    assert!(rel_rep.ran);
    assert_eq!(rel_rep.deleted, 1);
    assert!(!expired.exists());
    assert!(dot_rep.ran);
}
