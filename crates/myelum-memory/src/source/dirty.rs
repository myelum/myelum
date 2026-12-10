//! Dirty-tree probe for `handoff save --auto` via bounded read-only `git status --porcelain=v1 -z -b`.

use std::collections::BTreeSet;
use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::contract::{DomainError, ErrorCode, validate_relative_path};
use crate::source::SourceEngine;
use crate::source::paths::is_excluded_relative_path;

/// Maximum untracked paths reported before [`DirtyState::truncated`] is set.
pub const MAX_UNTRACKED: usize = 20;
/// Hard byte cap on `git status --porcelain=v1 -z -b` stdout (2 MiB).
const MAX_STATUS_BYTES: u64 = 2 * 1024 * 1024;
/// Hard deadline waiting for the bounded `git status` child process.
const STATUS_TIMEOUT: Duration = Duration::from_millis(1_000);

/// Worktree dirty state relative to the Git index and HEAD.
/// `modified` and `deleted` hold tracked paths; `untracked` holds new paths (staged-new or
/// non-ignored worktree files, capped at [`MAX_UNTRACKED`]). Ignored and excluded paths are omitted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirtyState {
    /// Current branch short name, or `None` on detached HEAD / outside Git.
    pub branch: Option<String>,
    /// Current HEAD commit lowercase hex, or `None` on unborn HEAD / outside Git.
    pub head: Option<String>,
    /// Tracked paths modified in the index or worktree.
    pub modified: Vec<String>,
    /// Tracked paths deleted in the index or worktree.
    pub deleted: Vec<String>,
    /// New paths absent from HEAD: staged-new or non-ignored worktree paths (<= [`MAX_UNTRACKED`]).
    pub untracked: Vec<String>,
    /// True when untracked paths exceeded [`MAX_UNTRACKED`], the probe timed out or hit its byte
    /// cap, or a path could not be represented on the wire; a truncated state is never clean.
    pub truncated: bool,
}

impl DirtyState {
    /// True only when nothing is modified, deleted or untracked and nothing was truncated.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.truncated
            && self.modified.is_empty()
            && self.deleted.is_empty()
            && self.untracked.is_empty()
    }

    /// Modified, then deleted, then untracked paths, capped at `cap` (sets are disjoint).
    #[must_use]
    pub fn touched_files(&self, cap: usize) -> Vec<String> {
        self.modified
            .iter()
            .chain(&self.deleted)
            .chain(&self.untracked)
            .take(cap)
            .cloned()
            .collect()
    }
}

impl SourceEngine {
    /// Probes the bound worktree's dirty state via read-only `git status --porcelain=v1 -z -b`.
    /// Returns a clean default state outside Git, `io_error` if `git` fails (e.g. corrupt index),
    /// and a `truncated = true` state on timeout or output cap overflow.
    pub fn dirty_state(&self) -> Result<DirtyState, DomainError> {
        if self.git.git_dir.is_none() {
            return Ok(DirtyState::default());
        }
        let head = self.current_git_head();
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(self.root.path())
            .args([
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "status",
                "--porcelain=v1",
                "-z",
                "-b",
                "--untracked-files=normal",
            ])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let child = cmd.spawn().map_err(|_| {
            DomainError::new(
                ErrorCode::IoError,
                "failed spawning git status for dirty-tree probe",
            )
        })?;
        collect_status_child(child, head, MAX_STATUS_BYTES, STATUS_TIMEOUT)
    }
}

fn collect_status_child(
    mut child: Child,
    head: Option<String>,
    max_bytes: u64,
    timeout: Duration,
) -> Result<DirtyState, DomainError> {
    let Some(stdout) = child.stdout.take() else {
        kill_and_reap(&mut child);
        return Err(DomainError::new(
            ErrorCode::IoError,
            "git status stdout pipe unavailable",
        ));
    };
    let (tx, rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let io_err = stdout
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .is_err();
        let capped = (buf.len() as u64) > max_bytes;
        if capped {
            buf.truncate(usize::try_from(max_bytes).unwrap_or(usize::MAX));
        }
        let _ = tx.send((buf, capped, io_err));
    });
    let deadline = Instant::now() + timeout;
    let Ok((buf, capped, io_err)) = rx.recv_timeout(timeout) else {
        kill_and_reap(&mut child);
        drop(rx);
        drop(reader);
        return Ok(DirtyState {
            head,
            truncated: true,
            ..Default::default()
        });
    };
    if capped {
        kill_and_reap(&mut child);
        drop(rx);
        drop(reader);
        return Ok(parse_porcelain_z(&buf, head, true));
    }
    if io_err {
        kill_and_reap(&mut child);
        drop(rx);
        drop(reader);
        return Err(DomainError::new(
            ErrorCode::IoError,
            "failed reading git status output",
        ));
    }
    let Some(status) = wait_until(&mut child, deadline) else {
        drop(reader);
        return Ok(DirtyState {
            head,
            truncated: true,
            ..Default::default()
        });
    };
    let _ = reader.join();
    if !status.success() {
        return Err(DomainError::new(
            ErrorCode::IoError,
            "git status exited with error during dirty-tree probe",
        ));
    }
    Ok(parse_porcelain_z(&buf, head, false))
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    kill_and_reap(child);
                    return None;
                }
                std::thread::sleep(rem.min(Duration::from_millis(2)));
            }
            Err(_) => {
                kill_and_reap(child);
                return None;
            }
        }
    }
}

#[derive(Default)]
struct DirtySets {
    modified: BTreeSet<String>,
    deleted: BTreeSet<String>,
    untracked: BTreeSet<String>,
    truncated: bool,
}

impl DirtySets {
    fn insert_wire(&mut self, raw: &[u8], bucket: Bucket) {
        if let Some(path) = filter_wire_path(raw, &mut self.truncated) {
            match bucket {
                Bucket::Modified => self.modified.insert(path),
                Bucket::Deleted => self.deleted.insert(path),
                Bucket::Untracked => self.untracked.insert(path),
            };
        }
    }

    fn record_entry<'a>(&mut self, entry: &[u8], tokens: &mut impl Iterator<Item = &'a [u8]>) {
        if entry.len() < 4 || entry[2] != b' ' {
            self.truncated = true;
            return;
        }
        let (x, y, raw_path) = (entry[0], entry[1], &entry[3..]);
        match (x, y) {
            (b'!', b'!') => {}
            (b'?', b'?') => self.insert_wire(raw_path, Bucket::Untracked),
            (b'R', _) | (b'C', _) => {
                let orig = tokens.next();
                if orig.is_none() {
                    self.truncated = true;
                }
                let dest_bucket = if y == b'D' {
                    Bucket::Deleted
                } else {
                    Bucket::Modified
                };
                self.insert_wire(raw_path, dest_bucket);
                if x == b'R'
                    && let Some(orig_bytes) = orig
                {
                    self.insert_wire(orig_bytes, Bucket::Deleted);
                }
            }
            (b'A', b'D') => self.insert_wire(raw_path, Bucket::Deleted),
            (b'A', _) => self.insert_wire(raw_path, Bucket::Untracked),
            (b'D', _) | (_, b'D') => self.insert_wire(raw_path, Bucket::Deleted),
            _ => self.insert_wire(raw_path, Bucket::Modified),
        }
    }
}

#[derive(Clone, Copy)]
enum Bucket {
    Modified,
    Deleted,
    Untracked,
}

/// Parses `git status --porcelain=v1 -z -b` bytes into a disjoint, capped [`DirtyState`].
fn parse_porcelain_z(bytes: &[u8], head: Option<String>, force_truncated: bool) -> DirtyState {
    let slice = if force_truncated {
        match bytes.iter().rposition(|&b| b == 0) {
            Some(pos) => &bytes[..pos],
            None => &[],
        }
    } else {
        bytes.strip_suffix(b"\0").unwrap_or(bytes)
    };
    let mut branch = None;
    let mut sets = DirtySets {
        truncated: force_truncated,
        ..Default::default()
    };
    if !slice.is_empty() {
        let mut tokens = slice.split(|&b| b == 0).peekable();
        if let Some(first) = tokens.peek()
            && first.starts_with(b"## ")
        {
            branch = parse_branch_header(&first[3..]);
            tokens.next();
        }
        while let Some(entry) = tokens.next() {
            sets.record_entry(entry, &mut tokens);
        }
    }
    sets.deleted.retain(|p| !sets.modified.contains(p));
    sets.untracked
        .retain(|p| !sets.modified.contains(p) && !sets.deleted.contains(p));
    if sets.untracked.len() > MAX_UNTRACKED {
        sets.truncated = true;
    }
    DirtyState {
        branch,
        head,
        modified: sets.modified.into_iter().collect(),
        deleted: sets.deleted.into_iter().collect(),
        untracked: sets.untracked.into_iter().take(MAX_UNTRACKED).collect(),
        truncated: sets.truncated,
    }
}

/// Validates and filters one NUL-separated path. Checks exclusions before stripping a trailing
/// directory slash so excluded directories like `target/` are ignored rather than kept.
fn filter_wire_path(raw: &[u8], truncated: &mut bool) -> Option<String> {
    let Ok(text) = std::str::from_utf8(raw) else {
        *truncated = true;
        return None;
    };
    if is_excluded_relative_path(text) {
        return None;
    }
    let clean = text.strip_suffix('/').unwrap_or(text);
    if validate_relative_path(clean, "dirty").is_err() {
        *truncated = true;
        return None;
    }
    Some(clean.to_owned())
}

fn parse_branch_header(header: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(header).ok()?;
    if text == "HEAD" || text.starts_with("HEAD (") {
        return None;
    }
    let rest = text
        .strip_prefix("No commits yet on ")
        .or_else(|| text.strip_prefix("Initial commit on "))
        .unwrap_or(text);
    let branch = rest.split("...").next().unwrap_or(rest).trim();
    (!branch.is_empty()).then(|| branch.to_owned())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests for bounded git status porcelain-z parsing and subprocess limits"
)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::store::path_fs_identity;

    fn git(repo: &Path, home: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", home)
            .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
            .args(args)
            .current_dir(repo)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "git {args:?} failed");
    }

    fn open_engine(root: &Path, cache: &Path) -> SourceEngine {
        let canonical = fs::canonicalize(root).unwrap();
        let fs_id = path_fs_identity(&canonical).unwrap();
        SourceEngine::new(
            canonical,
            cache.to_path_buf(),
            "p".into(),
            "r".into(),
            fs_id,
        )
        .unwrap()
    }

    #[test]
    fn is_clean_and_touched_files_behave_as_expected() {
        assert!(DirtyState::default().is_clean());
        let truncated = DirtyState {
            truncated: true,
            ..Default::default()
        };
        assert!(!truncated.is_clean());
        let s = DirtyState {
            branch: Some("main".into()),
            head: None,
            modified: vec!["m0.rs".into(), "m1.rs".into()],
            deleted: vec!["d0.rs".into()],
            untracked: vec!["u0.txt".into(), "u1.txt".into()],
            truncated: false,
        };
        assert!(!s.is_clean());
        assert_eq!(s.touched_files(0), Vec::<String>::new());
        assert_eq!(s.touched_files(4).len(), 4);
        assert_eq!(
            s.touched_files(6),
            vec!["m0.rs", "m1.rs", "d0.rs", "u0.txt", "u1.txt"]
        );
    }

    #[test]
    fn parse_porcelain_handles_branch_headers_and_status_codes() {
        let clean = parse_porcelain_z(
            b"## main...origin/main [ahead 1]\0",
            Some("abc".into()),
            false,
        );
        assert!(clean.is_clean());
        assert_eq!(clean.branch.as_deref(), Some("main"));
        assert_eq!(clean.head.as_deref(), Some("abc"));

        let unborn = parse_porcelain_z(b"## No commits yet on feat/x\0A  new.rs\0", None, false);
        assert_eq!(unborn.branch.as_deref(), Some("feat/x"));
        assert_eq!(unborn.head, None);
        assert_eq!(unborn.untracked, vec!["new.rs"]);

        let detached = parse_porcelain_z(
            b"## HEAD (no branch)\0 M src/a.rs\0 D src/b.rs\0?? u.txt\0",
            Some("deadbeef".into()),
            false,
        );
        assert_eq!(detached.branch, None);
        assert_eq!(detached.modified, vec!["src/a.rs"]);
        assert_eq!(detached.deleted, vec!["src/b.rs"]);
        assert_eq!(detached.untracked, vec!["u.txt"]);
        assert!(!detached.truncated);
    }

    #[test]
    fn parse_porcelain_handles_renames_copies_exclusions_and_invalid_paths() {
        let raw = b"## main\0R  new.rs\0old.rs\0C  copy.rs\0src.rs\0?? target/\0?? .env\0?? ok/\0";
        let state = parse_porcelain_z(raw, None, false);
        assert_eq!(state.modified, vec!["copy.rs", "new.rs"]);
        assert_eq!(state.deleted, vec!["old.rs"]);
        assert_eq!(state.untracked, vec!["ok"]);
        assert!(!state.truncated);

        // Non-UTF-8 and wire-invalid paths set truncated instead of reading as clean.
        let bad_utf8 = parse_porcelain_z(b"## main\0?? bad\xffname.txt\0", None, false);
        assert!(bad_utf8.truncated);
        assert!(!bad_utf8.is_clean());

        let bad_wire = parse_porcelain_z(b"## main\0?? bad:colon.txt\0", None, false);
        assert!(bad_wire.truncated);
        assert!(!bad_wire.is_clean());
    }

    #[test]
    fn parse_porcelain_caps_untracked_at_max_untracked() {
        let mut raw = b"## main\0".to_vec();
        for i in 0..25 {
            raw.extend_from_slice(format!("?? u{i:02}.txt\0").as_bytes());
        }
        let state = parse_porcelain_z(&raw, None, false);
        assert_eq!(state.untracked.len(), MAX_UNTRACKED);
        assert!(state.truncated);
    }

    #[test]
    fn dirty_state_covers_live_repo_unborn_detached_rename_and_non_git() {
        let tmp = tempfile::TempDir::new().unwrap();
        let non_git = tmp.path().join("plain");
        fs::create_dir_all(&non_git).unwrap();
        fs::write(non_git.join("a.txt"), "hi").unwrap();
        let plain_engine = open_engine(&non_git, &tmp.path().join("plain.db"));
        assert_eq!(plain_engine.dirty_state().unwrap(), DirtyState::default());

        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        git(
            &repo,
            tmp.path(),
            &["-c", "init.defaultBranch=dev", "init", "-q"],
        );
        fs::write(repo.join("src/a.rs"), "fn a() {}\n").unwrap();
        let engine = open_engine(&repo, &tmp.path().join("cache.db"));
        let unborn = engine.dirty_state().unwrap();
        assert_eq!(unborn.branch.as_deref(), Some("dev"));
        assert_eq!(unborn.head, None);
        assert_eq!(unborn.untracked, vec!["src"]);

        git(&repo, tmp.path(), &["add", "src/a.rs"]);
        git(&repo, tmp.path(), &["commit", "-q", "-m", "init"]);
        assert!(engine.dirty_state().unwrap().is_clean());

        git(&repo, tmp.path(), &["mv", "src/a.rs", "src/b.rs"]);
        let renamed = engine.dirty_state().unwrap();
        assert_eq!(renamed.modified, vec!["src/b.rs"]);
        assert_eq!(renamed.deleted, vec!["src/a.rs"]);
        assert!(renamed.head.is_some());

        git(&repo, tmp.path(), &["commit", "-q", "-m", "rename"]);
        git(&repo, tmp.path(), &["checkout", "-q", "--detach"]);
        fs::write(repo.join("src/b.rs"), "fn b() {}\n").unwrap();
        let detached = engine.dirty_state().unwrap();
        assert_eq!(detached.branch, None);
        assert!(detached.head.is_some());
        assert_eq!(detached.modified, vec!["src/b.rs"]);
    }

    #[cfg(unix)]
    #[test]
    fn timeout_and_byte_cap_kill_child_and_set_truncated() {
        let sleepy = Command::new("sh")
            .args(["-c", "sleep 10"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let t0 = Instant::now();
        let timed =
            collect_status_child(sleepy, Some("abc".into()), 4096, Duration::from_millis(40))
                .unwrap();
        assert!(timed.truncated);
        assert!(!timed.is_clean());
        assert_eq!(timed.head.as_deref(), Some("abc"));
        assert!(t0.elapsed() < Duration::from_millis(500));

        let noisy = Command::new("sh")
            .args([
                "-c",
                "printf '## main\\0 M src/a.rs\\0 M src/bbbbbbbbbbbbbbbbbbbbbbbb.rs\\0'; sleep 10",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let t1 = Instant::now();
        let capped = collect_status_child(noisy, None, 24, Duration::from_secs(2)).unwrap();
        assert!(capped.truncated);
        assert_eq!(capped.branch.as_deref(), Some("main"));
        assert_eq!(capped.modified, vec!["src/a.rs"]);
        assert!(t1.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn dirty_state_ignores_inherited_git_env_vars() {
        if let Some(repo_raw) = std::env::var_os("ENGRAM_DIRTY_ENV_TEST_REPO") {
            let repo = std::path::PathBuf::from(repo_raw);
            let cache =
                std::path::PathBuf::from(std::env::var_os("ENGRAM_DIRTY_ENV_TEST_CACHE").unwrap());
            let engine = open_engine(&repo, &cache);
            let state = engine.dirty_state().unwrap();
            assert_eq!(
                state.branch.as_deref(),
                Some("dirty-branch"),
                "inherited GIT_* env hijacked branch: {state:?}"
            );
            assert_eq!(
                state.modified,
                vec!["src/a.rs"],
                "inherited GIT_* env hid dirty worktree modifications: {state:?}"
            );
            return;
        }

        let tmp = tempfile::TempDir::new().unwrap();
        let clean_repo = tmp.path().join("clean");
        fs::create_dir_all(&clean_repo).unwrap();
        git(
            &clean_repo,
            tmp.path(),
            &["-c", "init.defaultBranch=clean-branch", "init", "-q"],
        );
        fs::write(clean_repo.join("clean.txt"), "clean\n").unwrap();
        git(&clean_repo, tmp.path(), &["add", "clean.txt"]);
        git(&clean_repo, tmp.path(), &["commit", "-q", "-m", "clean"]);

        let dirty_repo = tmp.path().join("dirty");
        fs::create_dir_all(dirty_repo.join("src")).unwrap();
        git(
            &dirty_repo,
            tmp.path(),
            &["-c", "init.defaultBranch=dirty-branch", "init", "-q"],
        );
        fs::write(dirty_repo.join("src/a.rs"), "fn a() {}\n").unwrap();
        git(&dirty_repo, tmp.path(), &["add", "src/a.rs"]);
        git(&dirty_repo, tmp.path(), &["commit", "-q", "-m", "init"]);
        fs::write(dirty_repo.join("src/a.rs"), "fn a() { /* dirty */ }\n").unwrap();

        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "source::dirty::tests::dirty_state_ignores_inherited_git_env_vars",
                "--nocapture",
            ])
            .env("ENGRAM_DIRTY_ENV_TEST_REPO", &dirty_repo)
            .env("ENGRAM_DIRTY_ENV_TEST_CACHE", tmp.path().join("cache.db"))
            .env("GIT_DIR", clean_repo.join(".git"))
            .env("GIT_WORK_TREE", &clean_repo)
            .env("GIT_INDEX_FILE", clean_repo.join(".git/index"))
            .env("GIT_COMMON_DIR", clean_repo.join(".git"))
            .env("GIT_OBJECT_DIRECTORY", clean_repo.join(".git/objects"))
            .env(
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                clean_repo.join(".git/objects"),
            )
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "dirty_state failed under inherited GIT_* env:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
    }
}
