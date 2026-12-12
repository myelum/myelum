//! Bounded read-only `git log -z` co-change collector for D923 `engram impact --blast`.
//!
//! Sets `GIT_OPTIONAL_LOCKS=0`, enforces a 1 MiB byte cap and hard deadline through child exit
//! via `try_wait`, kills + reaps on timeout or cap, and implements [`Drop`] so early errors never
//! leak orphaned `git` processes.

use std::collections::BTreeMap;
use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::contract::{ImpactCoChange, ImpactRankedPath};
use crate::core::impact_blast::parse_co_changed;
use crate::core::impact_heat::{
    WeightedCoChange, parse_history_co_changed, parse_weighted_co_changed,
};
use crate::source::SourceEngine;

/// Hard byte cap on `git log --name-only -z` stdout (1 MiB).
const MAX_GIT_LOG_BYTES: u64 = 1_048_576;
/// Hard ceiling on waiting for the bounded `git log` child process.
const MAX_GIT_LOG_WAIT: Duration = Duration::from_millis(40);

struct GitReadResult {
    bytes: Vec<u8>,
    capped: bool,
    io_error: bool,
    finished_at: Instant,
}

/// Combined output of one bounded read-only `git log` co-change collection pass.
pub struct CoChangeOutcome {
    pub co_changed: BTreeMap<String, Vec<ImpactCoChange>>,
    pub weighted: BTreeMap<String, Vec<WeightedCoChange>>,
    pub history: BTreeMap<String, Vec<ImpactRankedPath>>,
    pub truncated: bool,
}

/// In-flight bounded `git log` child process collecting co-changed files in parallel with SQLite reads.
pub struct GitCoChangeHandle {
    child: Option<Child>,
    rx: Option<Receiver<GitReadResult>>,
    reader: Option<JoinHandle<()>>,
    wait_cap: Duration,
}

impl Drop for GitCoChangeHandle {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            kill_and_reap(&mut child);
        }
        // Detach reader without blocking `join()` so an inherited stdout pipe held by a
        // descendant process can never hang drop past the service deadline.
        let _ = self.rx.take();
        let _ = self.reader.take();
    }
}

impl GitCoChangeHandle {
    fn from_child(child: Child, max_bytes: u64, wait_cap: Duration) -> Option<Self> {
        Self::from_child_inner(child, max_bytes, wait_cap, None)
    }

    fn from_child_inner(
        mut child: Child,
        max_bytes: u64,
        wait_cap: Duration,
        queued_notify: Option<mpsc::SyncSender<()>>,
    ) -> Option<Self> {
        let stdout = child.stdout.take()?;
        let (tx, rx) = mpsc::sync_channel(1);
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let io_error = stdout
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut buf)
                .is_err();
            let finished_at = Instant::now();
            let capped = (buf.len() as u64) > max_bytes;
            if capped {
                buf.truncate(usize::try_from(max_bytes).unwrap_or(usize::MAX));
            }
            let _ = tx.send(GitReadResult {
                bytes: buf,
                capped,
                io_error,
                finished_at,
            });
            if let Some(notify) = queued_notify {
                let _ = notify.send(());
            }
        });
        Some(Self {
            child: Some(child),
            rx: Some(rx),
            reader: Some(reader),
            wait_cap,
        })
    }

    /// Collects bounded NUL-delimited `git log` stdout before `deadline`, enforcing the deadline
    /// through child exit with `try_wait` and killing/reaping on timeout or byte cap.
    /// Detaches the reader thread on timeout/cap/error so an inherited descendant stdout fd
    /// never blocks past the deadline. Returns `(co_changed_map, truncated)`.
    pub fn finish(
        self,
        target_paths: &[String],
        deadline: Instant,
    ) -> (BTreeMap<String, Vec<ImpactCoChange>>, bool) {
        let out = self.finish_with_weights(target_paths, deadline);
        (out.co_changed, out.truncated)
    }

    /// Collects legacy `coChanged` counts, recency/size-weighted Q16 co-change scores, and
    /// clean 1/m history-first co-change rankings from one bounded `git log` pass.
    pub fn finish_with_weights(
        self,
        target_paths: &[String],
        deadline: Instant,
    ) -> CoChangeOutcome {
        let (bytes, truncated) = self.collect_raw_bytes(deadline);
        if bytes.is_empty() {
            return CoChangeOutcome {
                co_changed: empty_co_changed(target_paths),
                weighted: empty_weighted_co_changed(target_paths),
                history: empty_history_co_changed(target_paths),
                truncated,
            };
        }
        CoChangeOutcome {
            co_changed: parse_co_changed(&bytes, target_paths),
            weighted: parse_weighted_co_changed(&bytes, target_paths),
            history: parse_history_co_changed(&bytes, target_paths),
            truncated,
        }
    }

    fn collect_raw_bytes(mut self, deadline: Instant) -> (Vec<u8>, bool) {
        let (Some(mut child), Some(rx), reader) =
            (self.child.take(), self.rx.take(), self.reader.take())
        else {
            return (Vec::new(), true);
        };
        let now = Instant::now();
        if now >= deadline {
            kill_and_reap(&mut child);
            drop(rx);
            drop(reader);
            return (Vec::new(), true);
        }
        let wait_until = (now + self.wait_cap).min(deadline);
        let recv_wait = wait_until.saturating_duration_since(Instant::now());

        let Ok(res) = rx.recv_timeout(recv_wait) else {
            kill_and_reap(&mut child);
            drop(rx);
            drop(reader);
            return (Vec::new(), true);
        };
        if res.finished_at >= wait_until || Instant::now() >= wait_until || res.io_error {
            kill_and_reap(&mut child);
            drop(rx);
            drop(reader);
            return (Vec::new(), true);
        }
        if res.capped {
            kill_and_reap(&mut child);
            drop(rx);
            drop(reader);
            return (truncate_to_last_commit_boundary(&res.bytes).to_vec(), true);
        }
        match wait_child_until(&mut child, wait_until) {
            Some(status) if status.success() => {
                if let Some(handle) = reader {
                    let _ = handle.join();
                }
                (res.bytes, false)
            }
            Some(_) | None => {
                drop(reader);
                (Vec::new(), true)
            }
        }
    }
}

impl SourceEngine {
    /// Spawns one bounded read-only non-merge `git log` process covering all confined target paths.
    /// Uses `--literal-pathspecs`, `GIT_OPTIONAL_LOCKS=0`, and `GIT_NO_LAZY_FETCH=1`.
    /// Returns `None` outside a git repo or on spawn failure.
    #[must_use]
    pub fn start_co_changed(&self, paths: &[String]) -> Option<GitCoChangeHandle> {
        if self.git.git_dir.is_none() || paths.is_empty() {
            return None;
        }
        let commit_limit = if paths.len() <= 1 { "100" } else { "200" };
        let mut cmd = Command::new("git");
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(k);
            }
        }
        cmd.arg("-C")
            .arg(self.root.path())
            .arg("--no-pager")
            .arg("--literal-pathspecs")
            .args([
                "log",
                "--no-merges",
                "-n",
                commit_limit,
                "--no-renames",
                "--full-diff",
                "--format=%x1e",
                "--name-only",
                "-z",
                "--",
            ])
            .args(paths)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let child = cmd.spawn().ok()?;
        GitCoChangeHandle::from_child(child, MAX_GIT_LOG_BYTES, MAX_GIT_LOG_WAIT)
    }
}

/// Returns an empty `coChanged` entry per requested target path.
#[must_use]
pub fn empty_co_changed(target_paths: &[String]) -> BTreeMap<String, Vec<ImpactCoChange>> {
    target_paths
        .iter()
        .map(|p| (p.clone(), Vec::new()))
        .collect()
}

/// Returns an empty weighted co-change entry per requested target path.
#[must_use]
pub fn empty_weighted_co_changed(
    target_paths: &[String],
) -> BTreeMap<String, Vec<WeightedCoChange>> {
    target_paths
        .iter()
        .map(|p| (p.clone(), Vec::new()))
        .collect()
}

/// Returns an empty history-first co-change entry per requested target path.
#[must_use]
pub fn empty_history_co_changed(
    target_paths: &[String],
) -> BTreeMap<String, Vec<ImpactRankedPath>> {
    target_paths
        .iter()
        .map(|p| (p.clone(), Vec::new()))
        .collect()
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_child_until(child: &mut Child, wait_until: Instant) -> Option<ExitStatus> {
    wait_child_until_with(child, wait_until, Child::try_wait, Instant::now)
}

fn wait_child_until_with<F, C>(
    child: &mut Child,
    wait_until: Instant,
    mut try_wait: F,
    mut now: C,
) -> Option<ExitStatus>
where
    F: FnMut(&mut Child) -> std::io::Result<Option<ExitStatus>>,
    C: FnMut() -> Instant,
{
    loop {
        if now() >= wait_until {
            kill_and_reap(child);
            return None;
        }
        match try_wait(child) {
            Ok(Some(status)) => {
                // Re-check after observing exit: if the thread was descheduled past `wait_until`
                // between the pre-check and `try_wait()`, conservatively treat the exit as late.
                if now() >= wait_until {
                    return None;
                }
                return Some(status);
            }
            Ok(None) => {
                let rem = wait_until.saturating_duration_since(now());
                if rem.is_zero() {
                    kill_and_reap(child);
                    return None;
                }
                std::thread::sleep(rem.min(Duration::from_millis(1)));
            }
            Err(_) => {
                kill_and_reap(child);
                return None;
            }
        }
    }
}

/// Drops the trailing partial commit block (starting at the last `\x1e\0` marker) when stdout
/// was truncated by the 1 MiB cap, preserving every complete commit block before it.
fn truncate_to_last_commit_boundary(bytes: &[u8]) -> &[u8] {
    if bytes.len() < 2 {
        return &[];
    }
    for i in (0..=bytes.len() - 2).rev() {
        if bytes[i] == 0x1e && bytes[i + 1] == 0 {
            return &bytes[..i];
        }
    }
    &[]
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests for bounded subprocess timeouts, drop cleanup, and byte-cap truncation"
)]
mod tests {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn early_stdout_close_then_hang_is_killed_within_deadline_and_marked_truncated() {
        let child = Command::new("sh")
            .args([
                "-c",
                "printf '\\036\\0\\nsrc/a.rs\\0src/b.rs\\0'; exec 1>&-; sleep 10",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let handle = GitCoChangeHandle::from_child(child, 4096, Duration::from_millis(35)).unwrap();
        let targets = vec!["src/a.rs".to_owned()];
        let t0 = Instant::now();
        let (map, truncated) = handle.finish(&targets, Instant::now() + Duration::from_secs(5));
        let elapsed = t0.elapsed();
        assert!(
            truncated,
            "hanging child after stdout EOF must be truncated"
        );
        assert!(map["src/a.rs"].is_empty());
        assert!(
            elapsed < Duration::from_millis(500),
            "must not block on hanging child (took {elapsed:?})"
        );
    }

    #[cfg(unix)]
    #[test]
    fn byte_cap_kills_child_marks_truncated_and_keeps_complete_commits() {
        let child = Command::new("sh")
            .args([
                "-c",
                "printf '\\036\\0\\nsrc/a.rs\\0src/b.rs\\0\\036\\0\\nsrc/a.rs\\0src/cccccccccccccccccccccccccccccccccccc.rs\\0'; sleep 10",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let handle = GitCoChangeHandle::from_child(child, 40, Duration::from_secs(2)).unwrap();
        let targets = vec!["src/a.rs".to_owned()];
        let t0 = Instant::now();
        let (map, truncated) = handle.finish(&targets, Instant::now() + Duration::from_secs(5));
        assert!(truncated, "exceeding byte cap must mark truncated");
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "exceeding byte cap must kill child without waiting"
        );
        assert_eq!(map["src/a.rs"].len(), 1);
        assert_eq!(map["src/a.rs"][0].path, "src/b.rs");
    }

    #[cfg(unix)]
    #[test]
    fn silent_timeout_kills_child_and_marks_truncated() {
        let child = Command::new("sh")
            .args(["-c", "sleep 10"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let handle = GitCoChangeHandle::from_child(child, 4096, Duration::from_millis(30)).unwrap();
        let targets = vec!["src/a.rs".to_owned()];
        let t0 = Instant::now();
        let (map, truncated) = handle.finish(&targets, Instant::now() + Duration::from_secs(5));
        assert!(truncated);
        assert!(map["src/a.rs"].is_empty());
        assert!(t0.elapsed() < Duration::from_millis(500));
    }

    #[cfg(unix)]
    #[test]
    fn dropping_live_handle_kills_and_reaps_child_promptly() {
        let child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let handle = GitCoChangeHandle::from_child(child, 4096, Duration::from_secs(5)).unwrap();
        let t0 = Instant::now();
        drop(handle);
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "dropping handle must kill and reap promptly"
        );
        // On Linux, a reaped process disappears from /proc/<pid> immediately.
        #[cfg(target_os = "linux")]
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} must be reaped, not alive or zombie"
        );
    }

    #[cfg(unix)]
    #[test]
    fn grandchild_holding_stdout_open_never_blocks_timeout_finish_or_drop() {
        // Grandchild inherits stdout fd 1 and sleeps 5s; direct child also sleeps 5s.
        // Neither timeout `finish()` nor early `Drop` may block waiting for the grandchild pipe.
        let child_timeout = Command::new("sh")
            .args(["-c", "(sleep 5) & printf '\\036\\0\\nsrc/a.rs\\0'; sleep 5"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let handle_timeout =
            GitCoChangeHandle::from_child(child_timeout, 4096, Duration::from_millis(35)).unwrap();
        let targets = vec!["src/a.rs".to_owned()];
        let t0 = Instant::now();
        let (map, truncated) =
            handle_timeout.finish(&targets, Instant::now() + Duration::from_secs(5));
        assert!(truncated);
        assert!(map["src/a.rs"].is_empty());
        assert!(
            t0.elapsed() < Duration::from_millis(300),
            "timeout finish blocked on grandchild stdout (took {:?})",
            t0.elapsed()
        );

        let child_drop = Command::new("sh")
            .args(["-c", "(sleep 5) & sleep 5"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let handle_drop =
            GitCoChangeHandle::from_child(child_drop, 4096, Duration::from_secs(5)).unwrap();
        let t1 = Instant::now();
        drop(handle_drop);
        assert!(
            t1.elapsed() < Duration::from_millis(300),
            "Drop blocked on grandchild stdout (took {:?})",
            t1.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn queued_result_past_deadline_is_marked_truncated() {
        let child = Command::new("sh")
            .args(["-c", "printf '\\036\\0\\nsrc/a.rs\\0src/b.rs\\0'"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (queued_tx, queued_rx) = mpsc::sync_channel(1);
        let handle = GitCoChangeHandle::from_child_inner(
            child,
            4096,
            Duration::from_secs(2),
            Some(queued_tx),
        )
        .unwrap();
        // Deterministically wait until the reader thread has queued its result in `rx`.
        queued_rx.recv().unwrap();
        let targets = vec!["src/a.rs".to_owned()];
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let (map, truncated) = handle.finish(&targets, expired);
        assert!(
            truncated,
            "queued result observed after deadline must be marked truncated"
        );
        assert!(map["src/a.rs"].is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn queued_result_with_late_eof_timestamp_is_marked_truncated() {
        let child = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        let deadline = Instant::now() + Duration::from_secs(2);
        tx.send(GitReadResult {
            bytes: b"\x1e\0\nsrc/a.rs\0src/b.rs\0".to_vec(),
            capped: false,
            io_error: false,
            finished_at: deadline + Duration::from_millis(5),
        })
        .unwrap();
        let handle = GitCoChangeHandle {
            child: Some(child),
            rx: Some(rx),
            reader: None,
            wait_cap: Duration::from_secs(5),
        };
        let targets = vec!["src/a.rs".to_owned()];
        let (map, truncated) = handle.finish(&targets, deadline);
        assert!(
            truncated,
            "queued result whose EOF completed after deadline must be marked truncated"
        );
        assert!(map["src/a.rs"].is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn child_exit_observed_after_deadline_is_rejected() {
        let mut child = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let wait_until = Instant::now() + Duration::from_secs(10);
        let before = wait_until - Duration::from_millis(5);
        let at_deadline = wait_until;
        let observed_exit = std::cell::Cell::new(false);
        let status = wait_child_until_with(
            &mut child,
            wait_until,
            |c| {
                // Reap deterministically so this hits `Ok(Some(status))` on the first call,
                // modeling a thread descheduled past `wait_until` after the pre-check passed.
                let st = c.wait()?;
                observed_exit.set(true);
                Ok(Some(st))
            },
            || {
                if observed_exit.get() {
                    at_deadline
                } else {
                    before
                }
            },
        );
        assert!(observed_exit.get(), "child exit must have been observed");
        assert!(
            status.is_none(),
            "child exit observed at/after wait_until must be conservatively treated as truncated"
        );

        // Positive control: child exit observed strictly before `wait_until` is accepted.
        let mut child_ok = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let ok_status = wait_child_until_with(
            &mut child_ok,
            wait_until,
            |c| Ok(Some(c.wait()?)),
            || before,
        );
        assert!(ok_status.is_some_and(|s| s.success()));
    }

    #[cfg(unix)]
    #[test]
    fn clean_nul_output_returns_not_truncated() {
        let child = Command::new("sh")
            .args(["-c", "printf '\\036\\0\\nsrc/a.rs\\0src/b.rs\\0'"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let handle = GitCoChangeHandle::from_child(child, 4096, Duration::from_secs(2)).unwrap();
        let targets = vec!["src/a.rs".to_owned()];
        let (map, truncated) = handle.finish(&targets, Instant::now() + Duration::from_secs(5));
        assert!(!truncated);
        assert_eq!(map["src/a.rs"].len(), 1);
        assert_eq!(map["src/a.rs"][0].path, "src/b.rs");
    }

    #[cfg(unix)]
    fn run_test_git(repo: &std::path::Path, args: &[&str]) {
        let mut cmd = Command::new("git");
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(k);
            }
        }
        let out = cmd
            .arg("-C")
            .arg(repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "admin")
            .env("GIT_AUTHOR_EMAIL", "admin@example.invalid")
            .env("GIT_COMMITTER_NAME", "admin")
            .env("GIT_COMMITTER_EMAIL", "admin@example.invalid")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn start_co_changed_ignores_inherited_git_object_and_index_env() {
        use crate::store::{compute_project_key, compute_root_id, path_fs_identity};
        use std::fs;
        use std::path::PathBuf;

        if let Some(repo_raw) = std::env::var_os("ENGRAM_IMPACT_GIT_ENV_TEST_REPO") {
            let repo = fs::canonicalize(PathBuf::from(repo_raw)).unwrap();
            let cache =
                PathBuf::from(std::env::var_os("ENGRAM_IMPACT_GIT_ENV_TEST_CACHE").unwrap());
            let fs_id = path_fs_identity(&repo).unwrap();
            let engine = SourceEngine::new(
                repo.clone(),
                cache,
                compute_project_key(None, &repo),
                compute_root_id(&repo),
                fs_id,
            )
            .unwrap();
            let targets = vec!["src/a.rs".to_owned()];
            let handle = engine
                .start_co_changed(&targets)
                .expect("start_co_changed must spawn in git repo");
            let (map, truncated) = handle.finish(&targets, Instant::now() + Duration::from_secs(2));
            assert!(
                !truncated,
                "inherited GIT_* env broke co-change git log (truncated=true)"
            );
            assert_eq!(map["src/a.rs"].len(), 1, "map={map:?}");
            assert_eq!(map["src/a.rs"][0].path, "src/b.rs");
            return;
        }

        let tmp = tempfile::TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        run_test_git(&repo, &["init", "-q"]);
        fs::write(repo.join("src/a.rs"), "pub fn a() {}\n").unwrap();
        fs::write(repo.join("src/b.rs"), "pub fn b() {}\n").unwrap();
        run_test_git(&repo, &["add", "src/a.rs", "src/b.rs"]);
        run_test_git(&repo, &["commit", "-q", "-m", "cochange 1"]);

        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "source::impact_git::tests::start_co_changed_ignores_inherited_git_object_and_index_env",
                "--nocapture",
            ])
            .env("ENGRAM_IMPACT_GIT_ENV_TEST_REPO", &repo)
            .env("ENGRAM_IMPACT_GIT_ENV_TEST_CACHE", tmp.path().join("cache.db"))
            .env("GIT_OBJECT_DIRECTORY", "/dev/null")
            .env("GIT_INDEX_FILE", "/dev/null")
            .env("GIT_COMMON_DIR", "/dev/null")
            .env("GIT_DIR", "/dev/null")
            .env("GIT_WORK_TREE", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "impact_git failed under inherited GIT_* env:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
