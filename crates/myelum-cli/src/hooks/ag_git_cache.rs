//! Hardened, bounded, and soundly cached `git diff --numstat HEAD` helper for `SessionStart`.
//!
//! - Scrubs ALL inherited `GIT_*` environment variables via [`scrub_all_git_env`].
//! - Runs `git` in its own process group (Unix) with a bounded timeout and byte cap, killing
//!   the full process group on timeout/error/overflow so a hung FUSE/NFS mount never stalls hooks.
//! - Uses `saturating_add` in [`parse_numstat`] so hostile/corrupt diff counters never overflow.
//! - Caches results privately (`0600`) keyed on canonical repo root + full `gix` worktree
//!   fingerprint (HEAD OID, index stat, git config/attributes stats, and `lstat` of every tracked
//!   entry with a racily-clean `mtime`/`ctime` margin), verified before AND after `git diff`.

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use engram::source::git_fingerprint::{
    DEFAULT_RACILY_CLEAN_GUARD_NS, MAX_FINGERPRINT_TRACKED_FILES,
    compute_worktree_dirty_fingerprint,
};
use myelum_core::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::hooks::common::{atomic_write_private, autopilot_state_dir};
use crate::hooks::edit_git::{read_regular_bounded, scrub_all_git_env};

pub(crate) const DEFAULT_GIT_DIFF_TIMEOUT: Duration = Duration::from_millis(1_000);
pub(crate) const MAX_NUMSTAT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CACHE_BYTES: usize = 256 * 1024;
const CACHE_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct DirtyCacheEntry {
    v: u32,
    repo_root: String,
    fingerprint: String,
    cached_at_ns: u128,
    files: Vec<String>,
    total_lines: usize,
}

/// Returns `(changed_files, changed_lines)` for `root`, consulting the sound local cache.
pub(crate) fn git_dirty_context(root: &Path) -> (Vec<String>, usize) {
    let cache_dir = autopilot_state_dir().join("git-dirty-cache");
    let now_ns = now_unix_ns();
    let (files, total_lines, _hit) =
        git_dirty_context_with_cache(root, &cache_dir, now_ns, DEFAULT_RACILY_CLEAN_GUARD_NS);
    (files, total_lines)
}

/// Cache-aware dirty context lookup returning `(files, total_lines, cache_hit)`.
pub(crate) fn git_dirty_context_with_cache(
    root: &Path,
    cache_dir: &Path,
    now_ns: u128,
    racily_clean_guard_ns: u128,
) -> (Vec<String>, usize, bool) {
    let Ok(canon) = fs::canonicalize(root) else {
        let (files, lines) =
            run_git_diff_numstat(root, DEFAULT_GIT_DIFF_TIMEOUT, MAX_NUMSTAT_BYTES)
                .unwrap_or_default();
        return (files, lines, false);
    };
    let canon_str = canon.to_string_lossy();
    let filename = format!("{}.json", &sha256_hex(canon_str.as_bytes())[..32]);
    let fp1 = compute_worktree_dirty_fingerprint(
        &canon,
        MAX_FINGERPRINT_TRACKED_FILES,
        now_ns,
        racily_clean_guard_ns,
    );
    if let Some(ref fp) = fp1
        && let Some(hit) =
            load_cache_hit(&cache_dir.join(&filename), &canon, &canon_str, fp, now_ns)
    {
        return (hit.0, hit.1, true);
    }

    let Some((files, total_lines)) =
        run_git_diff_numstat(&canon, DEFAULT_GIT_DIFF_TIMEOUT, MAX_NUMSTAT_BYTES)
    else {
        return (Vec::new(), 0, false);
    };
    if let Some(ref fp) = fp1
        && !has_nested_gitattributes(&canon, &files)
        && now_unix_ns() >= now_ns
        && compute_worktree_dirty_fingerprint(
            &canon,
            MAX_FINGERPRINT_TRACKED_FILES,
            now_ns,
            racily_clean_guard_ns,
        )
        .as_deref()
            == Some(fp.as_str())
    {
        let entry = DirtyCacheEntry {
            v: CACHE_VERSION,
            repo_root: canon_str.into_owned(),
            fingerprint: fp.clone(),
            cached_at_ns: now_ns,
            files: files.clone(),
            total_lines,
        };
        if let Ok(bytes) = serde_json::to_vec(&entry)
            && bytes.len() <= MAX_CACHE_BYTES
        {
            let _ = atomic_write_private(cache_dir, &filename, &bytes);
        }
    }
    (files, total_lines, false)
}

fn load_cache_hit(
    path: &Path,
    canon_root: &Path,
    canon_str: &str,
    fingerprint: &str,
    now_ns: u128,
) -> Option<(Vec<String>, usize)> {
    let bytes = read_regular_bounded(path, MAX_CACHE_BYTES)?;
    let entry: DirtyCacheEntry = serde_json::from_slice(&bytes).ok()?;
    if entry.v != CACHE_VERSION
        || entry.repo_root != canon_str
        || entry.fingerprint != fingerprint
        || now_ns < entry.cached_at_ns
        || has_nested_gitattributes(canon_root, &entry.files)
    {
        return None;
    }
    Some((entry.files, entry.total_lines))
}

fn has_nested_gitattributes(canon_root: &Path, files: &[String]) -> bool {
    for file in files {
        if file.is_empty()
            || file.starts_with('/')
            || file.starts_with('"')
            || file.contains(" => ")
            || file.contains('\0')
            || file.split('/').any(|seg| seg == "..")
        {
            return true;
        }
        let mut cur = Path::new(file).parent();
        while let Some(dir) = cur {
            if dir.as_os_str().is_empty() {
                break;
            }
            match fs::symlink_metadata(canon_root.join(dir).join(".gitattributes")) {
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                _ => return true,
            }
            cur = dir.parent();
        }
    }
    false
}

/// Parse `git diff --numstat` output with saturating line summation.
pub(crate) fn parse_numstat(text: &str) -> (Vec<String>, usize) {
    let mut files = Vec::new();
    let mut total_lines = 0usize;
    for line in text.lines() {
        let mut parts = line.split('\t');
        let (Some(added), Some(removed), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Ok(n) = added.parse::<usize>() {
            total_lines = total_lines.saturating_add(n);
        }
        if let Ok(n) = removed.parse::<usize>() {
            total_lines = total_lines.saturating_add(n);
        }
        files.push(path.to_owned());
    }
    (files, total_lines)
}

/// Run scrubbed, bounded `git diff --numstat HEAD` with timeout and process-group kill.
pub(crate) fn run_git_diff_numstat(
    root: &Path,
    timeout: Duration,
    max_bytes: u64,
) -> Option<(Vec<String>, usize)> {
    let mut cmd = Command::new("git");
    scrub_all_git_env(&mut cmd);
    cmd.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--numstat",
            "HEAD",
        ])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let child = cmd.spawn().ok()?;
    let bytes = collect_child_stdout(child, timeout, max_bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    Some(parse_numstat(&text))
}

fn collect_child_stdout(mut child: Child, timeout: Duration, max_bytes: u64) -> Option<Vec<u8>> {
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let io_err = stdout
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .is_err();
        let capped = (buf.len() as u64) > max_bytes;
        let _ = tx.send((buf, capped, io_err));
    });
    let deadline = Instant::now() + timeout;
    let Ok((buf, capped, io_err)) = rx.recv_timeout(timeout) else {
        kill_and_reap(&mut child);
        drop(rx);
        drop(reader);
        return None;
    };
    if capped || io_err {
        kill_and_reap(&mut child);
        drop(rx);
        drop(reader);
        return None;
    }
    let status = wait_until(&mut child, deadline)?;
    let _ = reader.join();
    status.success().then_some(buf)
}

fn kill_and_reap(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(raw) = i32::try_from(child.id())
        && let Some(pid) = rustix::process::Pid::from_raw(raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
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

fn now_unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn git(repo: &Path, home: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(repo)
            .env("HOME", home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn parse_numstat_saturates_on_usize_max_and_skips_binary() {
        let max = usize::MAX;
        let sample =
            format!("{max}\t{max}\ta.rs\n{max}\t1\tb.rs\n-\t-\timg.png\nbadline\n3\t2\tc.rs\n");
        let (files, total) = parse_numstat(&sample);
        assert_eq!(files, vec!["a.rs", "b.rs", "img.png", "c.rs"]);
        assert_eq!(total, usize::MAX);

        let (empty_files, empty_total) = parse_numstat("");
        assert!(empty_files.is_empty());
        assert_eq!(empty_total, 0);
    }

    #[cfg(unix)]
    #[test]
    fn collect_child_stdout_enforces_timeout_and_byte_cap() {
        use std::os::unix::process::CommandExt;

        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 10 & sleep 10; wait"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        let child = cmd.spawn().unwrap();
        let t0 = Instant::now();
        assert!(collect_child_stdout(child, Duration::from_millis(50), 4096).is_none());
        assert!(t0.elapsed() < Duration::from_millis(500));

        let mut noisy = Command::new("sh");
        noisy
            .args(["-c", "printf '0123456789abcdef0123456789abcdef'; sleep 10"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        let child2 = noisy.spawn().unwrap();
        let t1 = Instant::now();
        assert!(collect_child_stdout(child2, Duration::from_secs(2), 8).is_none());
        assert!(t1.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn cache_hits_when_unchanged_and_invalidates_on_every_mutation() {
        let tmp = tempfile::TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        let cache_dir = tmp.path().join("cache");
        fs::create_dir_all(repo.join("src")).unwrap();
        git(&repo, tmp.path(), &["init", "-q"]);
        fs::write(repo.join("src/a.rs"), "fn a() {}\n").unwrap();
        fs::write(repo.join("src/b.rs"), "fn b() {}\n").unwrap();
        git(&repo, tmp.path(), &["add", "-A"]);
        git(&repo, tmp.path(), &["commit", "-q", "-m", "init"]);

        std::thread::sleep(Duration::from_millis(130));
        let now1 = now_unix_ns();
        let (f1, l1, hit1) =
            git_dirty_context_with_cache(&repo, &cache_dir, now1, DEFAULT_RACILY_CLEAN_GUARD_NS);
        assert!(!hit1);
        assert!(f1.is_empty() && l1 == 0);

        let now2 = now_unix_ns();
        let (f2, l2, hit2) =
            git_dirty_context_with_cache(&repo, &cache_dir, now2, DEFAULT_RACILY_CLEAN_GUARD_NS);
        assert!(hit2, "second lookup on unchanged clean repo must hit cache");
        assert_eq!((f2, l2), (f1, l1));

        // Edit clean tracked file WITHOUT touching .git/index or HEAD: must NOT return stale clean!
        fs::write(
            repo.join("src/a.rs"),
            "fn a() { let x = 1; }\nfn extra() {}\n",
        )
        .unwrap();
        let now3 = now_unix_ns();
        let (f3, l3, hit3) =
            git_dirty_context_with_cache(&repo, &cache_dir, now3, DEFAULT_RACILY_CLEAN_GUARD_NS);
        assert!(!hit3, "worktree edit must miss cache immediately");
        assert_eq!(f3, vec!["src/a.rs"]);
        assert!(l3 >= 3, "expected changed lines >= 3, got {l3}");

        // Wait past racily-clean guard -> dirty repo caches soundly.
        std::thread::sleep(Duration::from_millis(130));
        let now4 = now_unix_ns();
        let (f4, l4, hit4) =
            git_dirty_context_with_cache(&repo, &cache_dir, now4, DEFAULT_RACILY_CLEAN_GUARD_NS);
        assert!(!hit4);
        assert_eq!((f4.clone(), l4), (f3, l3));

        let now5 = now_unix_ns();
        let (f5, l5, hit5) =
            git_dirty_context_with_cache(&repo, &cache_dir, now5, DEFAULT_RACILY_CLEAN_GUARD_NS);
        assert!(hit5, "unchanged dirty repo must hit cache");
        assert_eq!((f5, l5), (f4, l4));

        // Untracked nested .gitattributes could alter diff numstat line counts -> must miss cache!
        fs::write(repo.join("src/.gitattributes"), "*.rs -diff\n").unwrap();
        let now6 = now_unix_ns();
        let (f6, l6, hit6) =
            git_dirty_context_with_cache(&repo, &cache_dir, now6, DEFAULT_RACILY_CLEAN_GUARD_NS);
        assert!(!hit6, "nested untracked .gitattributes must bypass cache");
        assert_eq!(f6, vec!["src/a.rs"]);
        assert_eq!(l6, 0, "-diff must yield 0 numeric lines, got {l6}");
        fs::remove_file(repo.join("src/.gitattributes")).unwrap();

        // Direct parity against uncached git diff after removing nested .gitattributes.
        let direct =
            run_git_diff_numstat(&repo, DEFAULT_GIT_DIFF_TIMEOUT, MAX_NUMSTAT_BYTES).unwrap();
        let (fc, lc, _) = git_dirty_context_with_cache(
            &repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert_eq!((fc, lc), direct);

        // Stage & commit -> cache misses and returns clean.
        git(&repo, tmp.path(), &["add", "src/a.rs"]);
        let (fs1, ls1, hits1) = git_dirty_context_with_cache(
            &repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert!(!hits1);
        assert_eq!((fs1, ls1), direct);
        git(&repo, tmp.path(), &["commit", "-q", "-m", "edit"]);
        let (fc2, lc2, hitc2) = git_dirty_context_with_cache(
            &repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert!(!hitc2);
        assert!(fc2.is_empty() && lc2 == 0);
    }

    #[test]
    fn git_dirty_context_scrubs_all_inherited_git_env_vars() {
        if let Some(repo_raw) = std::env::var_os("A6_DIRTY_ENV_TEST_REPO") {
            let repo = PathBuf::from(repo_raw);
            let cache_dir = PathBuf::from(std::env::var_os("A6_DIRTY_ENV_TEST_CACHE").unwrap());
            let (files, lines) =
                run_git_diff_numstat(&repo, DEFAULT_GIT_DIFF_TIMEOUT, MAX_NUMSTAT_BYTES)
                    .expect("diff ok");
            assert_eq!(files, vec!["src/a.rs"], "env hijacked git diff");
            assert!(lines > 0);
            let (cfiles, clines, _) = git_dirty_context_with_cache(
                &repo,
                &cache_dir,
                now_unix_ns(),
                DEFAULT_RACILY_CLEAN_GUARD_NS,
            );
            assert_eq!((cfiles, clines), (files, lines));
            return;
        }

        let tmp = tempfile::TempDir::new().unwrap();
        let clean = tmp.path().join("clean");
        let dirty = tmp.path().join("dirty");
        let marker = tmp.path().join("pwned");
        fs::create_dir_all(&clean).unwrap();
        fs::create_dir_all(dirty.join("src")).unwrap();
        git(&clean, tmp.path(), &["init", "-q"]);
        fs::write(clean.join("c.txt"), "clean\n").unwrap();
        git(&clean, tmp.path(), &["add", "c.txt"]);
        git(&clean, tmp.path(), &["commit", "-q", "-m", "clean"]);

        git(&dirty, tmp.path(), &["init", "-q"]);
        fs::write(dirty.join("src/a.rs"), "fn a() {}\n").unwrap();
        git(&dirty, tmp.path(), &["add", "src/a.rs"]);
        git(&dirty, tmp.path(), &["commit", "-q", "-m", "dirty"]);
        fs::write(dirty.join("src/a.rs"), "fn a() { let v = 2; }\n").unwrap();

        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "hooks::ag_git_cache::tests::git_dirty_context_scrubs_all_inherited_git_env_vars",
                "--nocapture",
            ])
            .env("A6_DIRTY_ENV_TEST_REPO", &dirty)
            .env("A6_DIRTY_ENV_TEST_CACHE", tmp.path().join("cache"))
            .env("GIT_DIR", clean.join(".git"))
            .env("GIT_WORK_TREE", &clean)
            .env("GIT_INDEX_FILE", clean.join(".git/index"))
            .env("GIT_COMMON_DIR", clean.join(".git"))
            .env("GIT_OBJECT_DIRECTORY", clean.join(".git/objects"))
            .env(
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                clean.join(".git/objects"),
            )
            .env(
                "GIT_CONFIG_PARAMETERS",
                format!("'core.fsmonitor=touch {}'", marker.display()),
            )
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
            .env("GIT_CONFIG_VALUE_0", format!("touch {}", marker.display()))
            .env("GIT_EXTERNAL_DIFF", format!("touch {}", marker.display()))
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "env isolation test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
        assert!(
            !marker.exists(),
            "GIT_CONFIG_PARAMETERS/COUNT/EXTERNAL_DIFF executed!"
        );
    }

    fn assert_attr_invalidations(repo: &Path, home: &Path, xdg: &Path) {
        let cache_dir = home.join("cache");
        std::thread::sleep(Duration::from_millis(130));
        let (f0, l0, h0) = git_dirty_context_with_cache(
            repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert!(!h0 && f0.is_empty() && l0 == 0);
        let (_, _, h1) = git_dirty_context_with_cache(
            repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert!(h1, "clean CRLF repo must cache");

        fs::write(repo.join("src/.gitattributes"), "*.rs text\n").unwrap();
        let (f2, l2, h2) = git_dirty_context_with_cache(
            repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert!(
            !h2,
            "untracked nested .gitattributes on clean repo must miss"
        );
        assert_eq!(f2, vec!["src/crlf.rs"]);
        assert!(l2 > 0, "expected CRLF text diff lines, got {l2}");
        fs::remove_file(repo.join("src/.gitattributes")).unwrap();

        fs::write(repo.join("src/crlf.rs"), "line1\r\nline2\r\nline3\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(130));
        let (f3, l3, _) = git_dirty_context_with_cache(
            repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert_eq!(f3, vec!["src/crlf.rs"]);
        assert!(l3 > 0);
        fs::create_dir_all(xdg.join("git")).unwrap();
        fs::write(xdg.join("git/attributes"), "*.rs -diff\n").unwrap();
        let (f4, l4, h4) = git_dirty_context_with_cache(
            repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert!(!h4, "XDG git/attributes change must miss cache");
        assert_eq!(f4, vec!["src/crlf.rs"]);
        assert_eq!(l4, 0, "-diff in XDG git/attributes must yield 0 lines");

        git(repo, home, &["config", "extensions.worktreeConfig", "true"]);
        fs::write(
            repo.join(".git/config.worktree"),
            "[core]\n\tattributesFile = /dev/null\n",
        )
        .unwrap();
        let (f5, l5, h5) = git_dirty_context_with_cache(
            repo,
            &cache_dir,
            now_unix_ns(),
            DEFAULT_RACILY_CLEAN_GUARD_NS,
        );
        assert!(!h5, "config.worktree core.attributesFile must bypass cache");
        assert_eq!(f5, vec!["src/crlf.rs"]);
        assert!(
            l5 > 0,
            "attributesFile=/dev/null must restore numeric lines"
        );
    }

    #[test]
    fn cache_invalidates_on_clean_nested_gitattributes_xdg_attrs_and_worktree_config() {
        if let Some(repo_raw) = std::env::var_os("A6_ATTR_TEST_REPO") {
            let repo = PathBuf::from(repo_raw);
            let home = PathBuf::from(std::env::var_os("HOME").unwrap());
            let xdg = PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").unwrap());
            assert_attr_invalidations(&repo, &home, &xdg);
            return;
        }

        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let xdg = tmp.path().join("xdg");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&xdg).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        git(&repo, &home, &["init", "-q"]);
        fs::write(repo.join("src/crlf.rs"), "line1\r\nline2\r\n").unwrap();
        git(&repo, &home, &["add", "src/crlf.rs"]);
        git(&repo, &home, &["commit", "-q", "-m", "crlf"]);

        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "hooks::ag_git_cache::tests::cache_invalidates_on_clean_nested_gitattributes_xdg_attrs_and_worktree_config",
                "--nocapture",
            ])
            .env("A6_ATTR_TEST_REPO", &repo)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "attr invalidation test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
    }
}
