//! Git change detection for `engram-lens pack --since <rev>`.
//!
//! Resolves a user-supplied Git revision safely (rejecting flag smuggling) and returns the
//! 1-based line numbers in target files that changed since that revision. Files absent from
//! `<rev>` (including untracked files) or differing as binary blobs count as changed in full.

use super::fold::check_deadline;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ffi::{OsStr, OsString},
    io::{self, Read as _},
    path::{Component, Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const MAX_GIT_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 64 * 1024;
const DIFF_BASE_ARGS: &[&str] = &[
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--no-renames",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--unified=0",
];

struct GitOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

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
        let spec = format!("{rev}^{{commit}}");
        let combined = run_git(base_dir, ["rev-parse", "--show-toplevel", &spec], deadline)?;
        if combined.status.success()
            && let Some(resolved) = parse_combined_resolve(&combined.stdout)?
        {
            return Ok(resolved);
        }
        Self::resolve_two_step(base_dir, rev, &spec, deadline)
    }

    fn resolve_two_step(
        base_dir: &Path,
        rev: &str,
        spec: &str,
        deadline: Instant,
    ) -> io::Result<Self> {
        let top_out = run_git(base_dir, ["rev-parse", "--show-toplevel"], deadline)?;
        if !top_out.status.success() {
            return Err(invalid_input(format!(
                "--since requires a Git repository (failed for '{}')",
                myelum_core::safe_path_label(base_dir)
            )));
        }
        let repo_root =
            path_from_git_bytes(trim_trailing_newlines(&top_out.stdout)).canonicalize()?;
        let rev_out = run_git(
            &repo_root,
            ["rev-parse", "--verify", "--quiet", spec],
            deadline,
        )?;
        if !rev_out.status.success() {
            return Err(invalid_input(format!(
                "--since revision '{}' could not be resolved to a commit",
                myelum_core::safe_text_label(rev)
            )));
        }
        let commit = String::from_utf8_lossy(&rev_out.stdout).trim().to_owned();
        if !is_commit_hex(&commit) {
            return Err(invalid_input(format!(
                "--since revision '{}' resolved to an unexpected commit id",
                myelum_core::safe_text_label(rev)
            )));
        }
        Ok(Self { repo_root, commit })
    }

    /// Return 1-based changed lines for every `(canon, source)` pair in minimal Git invocations.
    pub(crate) fn lines_batch(
        &self,
        items: &[(&Path, &str)],
        deadline: Instant,
    ) -> io::Result<Vec<BTreeSet<usize>>> {
        check_deadline(deadline)?;
        let mut results: Vec<Option<BTreeSet<usize>>> = vec![None; items.len()];
        let mut in_repo: Vec<(usize, &Path, OsString)> = Vec::new();
        for (idx, &(canon, source)) in items.iter().enumerate() {
            if let Ok(rel) = canon.strip_prefix(&self.repo_root) {
                in_repo.push((idx, rel, rel_git_os_str(rel)));
            } else {
                results[idx] = Some(all_lines(source));
            }
        }
        if in_repo.is_empty() {
            return Ok(results.into_iter().map(Option::unwrap_or_default).collect());
        }

        let tracked = self.tracked_in_commit(&in_repo, deadline)?;
        let mut batch_safe: Vec<(usize, String)> = Vec::new();
        let mut exotic: Vec<(usize, &Path, OsString)> = Vec::new();
        for (idx, rel, rel_os) in in_repo {
            if !tracked.contains(&rel_os) {
                results[idx] = Some(all_lines(items[idx].1));
            } else if let Some(s) = rel_os.to_str()
                && is_batch_safe_rel(s)
            {
                batch_safe.push((idx, s.to_owned()));
            } else {
                exotic.push((idx, rel, rel_os));
            }
        }

        if !batch_safe.is_empty() {
            let paths: Vec<OsString> = batch_safe.iter().map(|(_, s)| OsString::from(s)).collect();
            let diff = self.run_diff(&paths, None, deadline)?;
            let text = String::from_utf8_lossy(&diff.stdout);
            let parsed = parse_batch_diff(&text, &batch_safe, items);
            for (idx, rel_s) in batch_safe {
                results[idx] = Some(parsed.get(&rel_s).cloned().unwrap_or_default());
            }
        }
        for (idx, rel, rel_os) in exotic {
            let diff = self.run_diff(&[rel_os], Some(rel), deadline)?;
            let text = String::from_utf8_lossy(&diff.stdout);
            results[idx] = Some(parse_single_file_diff(&text, items[idx].1));
        }
        Ok(results.into_iter().map(Option::unwrap_or_default).collect())
    }

    fn tracked_in_commit(
        &self,
        in_repo: &[(usize, &Path, OsString)],
        deadline: Instant,
    ) -> io::Result<HashSet<OsString>> {
        let mut args: Vec<OsString> = [
            "ls-tree",
            "-z",
            "--name-only",
            "-r",
            self.commit.as_str(),
            "--",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        args.extend(in_repo.iter().map(|(_, _, rel)| rel.clone()));
        let out = run_git(&self.repo_root, &args, deadline)?;
        if !out.status.success() {
            return Ok(HashSet::new());
        }
        Ok(out
            .stdout
            .split(|&b| b == 0)
            .filter(|entry| !entry.is_empty())
            .map(os_string_from_git_bytes)
            .collect())
    }

    fn run_diff(
        &self,
        rels: &[OsString],
        single_label: Option<&Path>,
        deadline: Instant,
    ) -> io::Result<GitOutput> {
        let mut args: Vec<OsString> = DIFF_BASE_ARGS.iter().map(OsString::from).collect();
        args.push(OsString::from(&self.commit));
        args.push(OsString::from("--"));
        args.extend(rels.iter().cloned());
        let diff = run_git(&self.repo_root, &args, deadline)?;
        if !diff.status.success() {
            let detail = String::from_utf8_lossy(&diff.stderr);
            let msg = match single_label {
                Some(rel) => format!(
                    "--since git diff failed for {}: {}",
                    myelum_core::safe_path_label(rel),
                    myelum_core::safe_text_label(detail.trim())
                ),
                None => format!(
                    "--since git diff failed: {}",
                    myelum_core::safe_text_label(detail.trim())
                ),
            };
            return Err(io::Error::other(msg));
        }
        Ok(diff)
    }
}

fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn parse_combined_resolve(stdout: &[u8]) -> io::Result<Option<Revision>> {
    let trimmed = trim_trailing_newlines(stdout);
    let mut parts = trimmed.split(|&b| b == b'\n');
    let (Some(top_raw), Some(commit_raw), None) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(None);
    };
    let top_raw = top_raw.strip_suffix(b"\r").unwrap_or(top_raw);
    let commit_raw = commit_raw.strip_suffix(b"\r").unwrap_or(commit_raw);
    let Ok(commit_s) = std::str::from_utf8(commit_raw) else {
        return Ok(None);
    };
    let commit = commit_s.trim();
    if top_raw.is_empty() || !is_commit_hex(commit) {
        return Ok(None);
    }
    Ok(Some(Revision {
        repo_root: path_from_git_bytes(top_raw).canonicalize()?,
        commit: commit.to_owned(),
    }))
}

fn is_commit_hex(s: &str) -> bool {
    (40..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_batch_safe_rel(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.contains(" b/")
        && !rel
            .bytes()
            .any(|b| matches!(b, b'\n' | b'\r' | b'\t' | b'"' | b'\\'))
}

fn validate_rev(rev: &str) -> io::Result<()> {
    if rev.is_empty() || rev.len() > 256 {
        return Err(invalid_input("--since revision must be 1..=256 bytes"));
    }
    if rev.starts_with('-') {
        return Err(invalid_input(format!(
            "--since revision cannot start with '-': '{}'",
            myelum_core::safe_text_label(rev)
        )));
    }
    if rev.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(invalid_input(
            "--since revision cannot contain whitespace or control characters",
        ));
    }
    if myelum_core::detect_secret(rev).is_some() {
        return Err(invalid_input(
            "--since revision rejected by secret screening",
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

fn parse_diff_header_rel(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("diff --git a/")?;
    let rem = rest.len().checked_sub(3)?;
    if !rem.is_multiple_of(2) {
        return None;
    }
    let half = rem / 2;
    (rest.get(half..half + 3) == Some(" b/") && rest.get(..half) == rest.get(half + 3..))
        .then(|| rest.get(..half))
        .flatten()
}

fn is_binary_diff_marker(line: &str) -> bool {
    line.starts_with("Binary files ") || line == "GIT binary patch"
}

fn parse_batch_diff(
    diff: &str,
    batch_safe: &[(usize, String)],
    items: &[(&Path, &str)],
) -> HashMap<String, BTreeSet<usize>> {
    let source_by_rel: HashMap<&str, &str> = batch_safe
        .iter()
        .map(|(idx, rel)| (rel.as_str(), items[*idx].1))
        .collect();
    let mut out: HashMap<String, BTreeSet<usize>> = HashMap::new();
    let mut current: Option<(&str, &str, usize)> = None;
    let mut saw_hunk = false;

    for line in diff.lines() {
        if let Some(rel) = parse_diff_header_rel(line) {
            current = source_by_rel
                .get(rel)
                .map(|&src| (rel, src, src.lines().count()));
            saw_hunk = false;
            continue;
        }
        let Some((rel, src, max_line)) = current else {
            continue;
        };
        if line.starts_with("@@ ") {
            saw_hunk = true;
            parse_hunk_line(line, max_line, out.entry(rel.to_owned()).or_default());
        } else if !saw_hunk && is_binary_diff_marker(line) {
            out.insert(rel.to_owned(), all_lines(src));
        }
    }
    out
}

fn parse_single_file_diff(diff: &str, source: &str) -> BTreeSet<usize> {
    let max_line = source.lines().count();
    let mut changed = BTreeSet::new();
    let mut saw_hunk = false;
    for line in diff.lines() {
        if line.starts_with("@@ ") {
            saw_hunk = true;
            parse_hunk_line(line, max_line, &mut changed);
        } else if !saw_hunk && is_binary_diff_marker(line) {
            return all_lines(source);
        }
    }
    changed
}

fn parse_hunk_line(line: &str, max_line: usize, changed: &mut BTreeSet<usize>) {
    let Some(spec) = line
        .strip_prefix("@@ ")
        .and_then(|r| r.split_whitespace().nth(1))
        .and_then(|p| p.strip_prefix('+'))
    else {
        return;
    };
    let (start_s, count_s) = spec
        .split_once(',')
        .map_or((spec, None), |(s, c)| (s, Some(c)));
    let Ok(start) = start_s.parse::<usize>() else {
        return;
    };
    let count = match count_s {
        Some(c) => match c.parse::<usize>() {
            Ok(n) => n,
            Err(_) => return,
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

fn trim_trailing_newlines(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn os_string_from_git_bytes(bytes: &[u8]) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        OsStr::from_bytes(bytes).to_os_string()
    }
    #[cfg(not(unix))]
    {
        OsString::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

fn path_from_git_bytes(bytes: &[u8]) -> PathBuf {
    PathBuf::from(os_string_from_git_bytes(bytes))
}

fn rel_git_os_str(rel: &Path) -> OsString {
    let mut out = OsString::new();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            if !out.is_empty() {
                out.push("/");
            }
            out.push(seg);
        }
    }
    out
}

fn read_bounded_pipe(pipe: Option<impl io::Read>, limit: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let Some(pipe) = pipe else {
        return (buf, false);
    };
    let _ = pipe.take((limit + 1) as u64).read_to_end(&mut buf);
    let overflowed = buf.len() > limit;
    if overflowed {
        buf.truncate(limit);
    }
    (buf, overflowed)
}

fn run_git<I, S>(dir: &Path, args: I, deadline: Instant) -> io::Result<GitOutput>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    check_deadline(deadline)?;
    let mut cmd = Command::new("git");
    cmd.env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_EXTERNAL_DIFF");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .arg("--literal-pathspecs")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "diff.external=",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "core.quotepath=false",
        ])
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("--since failed to spawn git: {e}")))?;

    let (stdout_pipe, stderr_pipe) = (child.stdout.take(), child.stderr.take());
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(2);
    let out_tx = done_tx.clone();
    let out_handle = thread::spawn(move || {
        let res = read_bounded_pipe(stdout_pipe, MAX_GIT_STDOUT_BYTES);
        let _ = out_tx.send(());
        res
    });
    let err_handle = thread::spawn(move || {
        let res = read_bounded_pipe(stderr_pipe, MAX_GIT_STDERR_BYTES);
        let _ = done_tx.send(());
        res
    });

    let kill_and_timeout = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
        io::Error::new(io::ErrorKind::TimedOut, "--since git command timed out")
    };
    for _ in 0..2 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() || done_rx.recv_timeout(rem).is_err() {
            let err = kill_and_timeout(&mut child);
            let _ = out_handle.join();
            let _ = err_handle.join();
            return Err(err);
        }
    }
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let err = kill_and_timeout(&mut child);
            let _ = out_handle.join();
            let _ = err_handle.join();
            return Err(err);
        }
        thread::sleep(Duration::from_micros(200));
    };
    let (stdout, stdout_overflowed) = out_handle.join().unwrap_or_default();
    let (stderr, _) = err_handle.join().unwrap_or_default();
    if stdout_overflowed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "--since git output exceeded 16 MiB limit",
        ));
    }
    Ok(GitOutput {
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
        assert!(validate_rev(":/ghp_0123456789abcdef0123456789abcdef0123").is_err());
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
        let got = parse_single_file_diff(diff, &"x\n".repeat(30));
        let expected: BTreeSet<usize> = [4, 5, 12, 21].into_iter().collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn parse_single_file_diff_marks_binary_diff_as_all_lines() {
        let diff = "\
diff --git a/src/a.rs b/src/a.rs
index 1111111..2222222 100644
Binary files a/src/a.rs and b/src/a.rs differ
";
        let got = parse_single_file_diff(diff, "line1\nline2\nline3\n");
        let expected: BTreeSet<usize> = [1, 2, 3].into_iter().collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn lines_batch_ignores_repo_diff_noprefix_and_mnemonic_prefix() {
        for (key, val) in [("diff.noprefix", "true"), ("diff.mnemonicPrefix", "true")] {
            let tmp = tempfile::TempDir::new().expect("tempdir");
            let root = tmp.path();
            let git = |args: &[&str]| {
                let st = Command::new("git")
                    .arg("-C")
                    .arg(root)
                    .args(args)
                    .env("GIT_AUTHOR_NAME", "admin")
                    .env("GIT_AUTHOR_EMAIL", "admin@example.com")
                    .env("GIT_COMMITTER_NAME", "admin")
                    .env("GIT_COMMITTER_EMAIL", "admin@example.com")
                    .status()
                    .expect("spawn git");
                assert!(st.success(), "git {args:?} failed");
            };
            git(&["init", "-q"]);
            git(&["config", key, val]);
            let file = root.join("lib.rs");
            std::fs::write(&file, "fn a() {}\nfn b() {}\n").expect("write v1");
            git(&["add", "lib.rs"]);
            git(&["commit", "-q", "-m", "init"]);

            let updated = "fn a() {}\nfn b_changed() {}\n";
            std::fs::write(&file, updated).expect("write v2");
            let canon = file.canonicalize().expect("canon");
            let deadline = Instant::now() + Duration::from_secs(10);
            let rev = Revision::resolve(root, "HEAD", deadline).expect("resolve HEAD");
            let batches = rev
                .lines_batch(&[(canon.as_path(), updated)], deadline)
                .expect("lines_batch");
            assert_eq!(
                batches[0],
                BTreeSet::from([2]),
                "pack --since must report changed lines even with {key}={val}"
            );
        }
    }
}
