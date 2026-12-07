//! Git change detection for `engram-lens pack --since <rev>`.
//!
//! Resolves a user-supplied Git revision safely (rejecting flag smuggling) and returns the
//! 1-based line numbers in a target file that changed since that revision. Files absent from
//! `<rev>` (including untracked files) count as changed in full.

use super::fold::check_deadline;
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// A verified Git commit revision anchored to a canonical repository top-level directory.
pub(crate) struct Revision {
    repo_root: PathBuf,
    commit: String,
}

impl Revision {
    /// Validate `rev` and resolve it against the Git repository containing `base_dir`.
    pub(crate) fn resolve(base_dir: &Path, rev: &str, deadline: Instant) -> io::Result<Self> {
        check_deadline(deadline)?;
        validate_rev(rev)?;

        let top_out = run_git(base_dir, &["rev-parse", "--show-toplevel"], deadline)?;
        if !top_out.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "--since requires a Git repository (failed for '{}')",
                    base_dir.display()
                ),
            ));
        }
        let top_raw = String::from_utf8_lossy(&top_out.stdout).trim().to_owned();
        let repo_root = PathBuf::from(top_raw).canonicalize()?;

        let spec = format!("{rev}^{{commit}}");
        let rev_out = run_git(
            &repo_root,
            &["rev-parse", "--verify", "--quiet", &spec],
            deadline,
        )?;
        if !rev_out.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--since revision '{rev}' could not be resolved to a commit"),
            ));
        }
        let commit = String::from_utf8_lossy(&rev_out.stdout).trim().to_owned();
        if commit.is_empty() || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--since revision '{rev}' resolved to an unexpected commit id"),
            ));
        }
        Ok(Self { repo_root, commit })
    }

    /// Return 1-based changed lines in `canon` relative to this revision.
    pub(crate) fn lines(
        &self,
        canon: &Path,
        source: &str,
        deadline: Instant,
    ) -> io::Result<BTreeSet<usize>> {
        check_deadline(deadline)?;
        let Ok(rel) = canon.strip_prefix(&self.repo_root) else {
            return Ok(all_lines(source));
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");

        // Files absent in the base revision (untracked or newly added) count as fully changed.
        let obj = format!("{}:{rel_posix}", self.commit);
        let exists = run_git(&self.repo_root, &["cat-file", "-e", &obj], deadline)?;
        if !exists.status.success() {
            return Ok(all_lines(source));
        }

        let diff = run_git(
            &self.repo_root,
            &[
                "diff",
                "--no-ext-diff",
                "--no-color",
                "--unified=0",
                &self.commit,
                "--",
                &rel_posix,
            ],
            deadline,
        )?;
        if !diff.status.success() {
            let detail = String::from_utf8_lossy(&diff.stderr);
            return Err(io::Error::other(format!(
                "--since git diff failed for {rel_posix}: {}",
                detail.trim()
            )));
        }
        let text = String::from_utf8_lossy(&diff.stdout);
        Ok(parse_unified_zero_hunks(&text, source.lines().count()))
    }
}

fn validate_rev(rev: &str) -> io::Result<()> {
    if rev.is_empty() || rev.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--since revision must be 1..=256 bytes",
        ));
    }
    if rev.starts_with('-') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("--since revision cannot start with '-': '{rev}'"),
        ));
    }
    if rev.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--since revision cannot contain whitespace or control characters",
        ));
    }
    Ok(())
}

fn all_lines(source: &str) -> BTreeSet<usize> {
    let count = source.lines().count();
    if count == 0 {
        BTreeSet::new()
    } else {
        (1..=count).collect()
    }
}

/// Extract 1-based new-file line numbers from `git diff --unified=0` hunk headers.
fn parse_unified_zero_hunks(diff: &str, max_line: usize) -> BTreeSet<usize> {
    let mut changed = BTreeSet::new();
    for line in diff.lines() {
        let Some(rest) = line.strip_prefix("@@ ") else {
            continue;
        };
        let Some(plus_part) = rest.split_whitespace().nth(1) else {
            continue;
        };
        let Some(spec) = plus_part.strip_prefix('+') else {
            continue;
        };
        let (start_s, count_s) = match spec.split_once(',') {
            Some((s, c)) => (s, Some(c)),
            None => (spec, None),
        };
        let Ok(start) = start_s.parse::<usize>() else {
            continue;
        };
        let count = match count_s {
            Some(c) => match c.parse::<usize>() {
                Ok(n) => n,
                Err(_) => continue,
            },
            None => 1,
        };
        if count == 0 {
            if max_line > 0 {
                changed.insert(start.clamp(1, max_line));
            }
        } else {
            let end = start.saturating_add(count).saturating_sub(1);
            let clamped_end = if max_line > 0 { end.min(max_line) } else { end };
            for ln in start.max(1)..=clamped_end {
                changed.insert(ln);
            }
        }
    }
    changed
}

fn run_git(dir: &Path, args: &[&str], deadline: Instant) -> io::Result<Output> {
    check_deadline(deadline)?;
    let mut child = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("--since failed to spawn git: {e}")))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = io::Read::read_to_end(pipe, &mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = io::Read::read_to_end(pipe, &mut buf);
        }
        buf
    });

    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_handle.join();
            let _ = err_handle.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "--since git command timed out",
            ));
        }
        thread::sleep(POLL_INTERVAL);
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rev_rejects_option_smuggling_and_whitespace() {
        assert!(validate_rev("HEAD").is_ok());
        assert!(validate_rev("HEAD~3").is_ok());
        assert!(validate_rev("origin/main").is_ok());
        assert!(validate_rev("--output=/tmp/x").is_err());
        assert!(validate_rev("-n").is_err());
        assert!(validate_rev("").is_err());
        assert!(validate_rev("HEAD main").is_err());
    }

    #[test]
    fn parse_unified_zero_hunks_handles_adds_edits_and_deletions() {
        let diff = "\
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -3,0 +4,2 @@
+line4
+line5
@@ -10,2 +12 @@
-old
+new12
@@ -20,3 +21,0 @@
-del1
";
        let got = parse_unified_zero_hunks(diff, 30);
        let expected: BTreeSet<usize> = [4, 5, 12, 21].into_iter().collect();
        assert_eq!(got, expected);
    }
}
