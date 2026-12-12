//! Bounded read-only Git history & churn/staleness scar collection for `myelum map`.
//!
//! Spawns `git log` with scrubbed `GIT_*` environment variables, a 2 MiB output cap,
//! and a 5-second wall-clock deadline so maps stay bounded and read-only.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::map_scan::{CommitSnapshot, SCAR_HIGH_CHURN, SCAR_STALE, ScannedFile};

/// Maximum bytes read from `git log` stdout (2 MiB).
const MAX_GIT_LOG_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum commits inspected for churn/staleness signals.
const CHURN_LOG_LIMIT: usize = 64;

/// Collects recent commit snapshots and populates churn/last-touch metadata on `files`.
pub(crate) fn collect_git_history(
    canon_root: &Path,
    files: &mut [ScannedFile],
    max_snapshots: usize,
) -> (Vec<CommitSnapshot>, bool) {
    if max_snapshots == 0 {
        return (Vec::new(), false);
    }
    let Some(output) = run_git_log_bounded(canon_root, CHURN_LOG_LIMIT) else {
        return (Vec::new(), false);
    };
    let path_to_idx: BTreeMap<&str, u32> = files
        .iter()
        .enumerate()
        .filter_map(|(i, f)| u32::try_from(i).ok().map(|idx| (f.rel_path.as_str(), idx)))
        .collect();

    let commits = parse_git_log_commits(&output, &path_to_idx);
    let mut snapshots = Vec::new();
    for (rank, (hash, subject, mut touched)) in commits.into_iter().enumerate() {
        touched.sort_unstable();
        touched.dedup();
        let rank_u16 = u16::try_from(rank).unwrap_or(u16::MAX);
        apply_commit_churn(files, &touched, rank_u16);
        if !touched.is_empty() && snapshots.len() < max_snapshots {
            snapshots.push(CommitSnapshot {
                hash,
                subject,
                touched,
            });
        }
    }
    (snapshots, true)
}

/// Applies high-churn and staleness scar flags when Git history was successfully collected.
pub(crate) fn mark_churn_and_stale_scars(files: &mut [ScannedFile], has_git: bool) {
    if !has_git {
        return;
    }
    for f in files {
        let churn = u8::from(f.churn_commits >= 4) * SCAR_HIGH_CHURN;
        let stale = u8::from(f.last_touch_rank == u16::MAX && f.loc >= 120) * SCAR_STALE;
        f.scar_flags |= churn | stale;
    }
}

fn parse_git_log_commits(
    output: &str,
    path_to_idx: &BTreeMap<&str, u32>,
) -> Vec<(String, String, Vec<u32>)> {
    let mut commits: Vec<(String, String, Vec<u32>)> = Vec::new();
    for line in output.lines() {
        if let Some(header) = line.strip_prefix("COMMIT:") {
            let (hash, subj) = header.split_once('|').unwrap_or((header, ""));
            commits.push((
                hash.chars().take(12).collect(),
                sanitize_subject(subj),
                Vec::new(),
            ));
            continue;
        }
        if let Some(last) = commits.last_mut()
            && let Some(&idx) = path_to_idx.get(line.trim())
        {
            last.2.push(idx);
        }
    }
    commits
}

fn apply_commit_churn(files: &mut [ScannedFile], touched: &[u32], rank_u16: u16) {
    for &idx in touched {
        let Some(f) = files.get_mut(idx as usize) else {
            continue;
        };
        f.churn_commits = f.churn_commits.saturating_add(1);
        f.last_touch_rank = f.last_touch_rank.min(rank_u16);
    }
}

fn run_git_log_bounded(canon_root: &Path, limit: usize) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.env_remove("GIT_DIR").env_remove("GIT_WORK_TREE");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .args(["-c", "core.quotePath=false"])
        .arg("-C")
        .arg(canon_root)
        .args([
            "log",
            "--no-renames",
            "--name-only",
            "--format=COMMIT:%h|%s",
            "-n",
            &limit.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<Option<Vec<u8>>>(1);
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let ok = stdout
            .take(MAX_GIT_LOG_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .is_ok();
        let _ = tx.send(ok.then_some(buf));
    });
    let deadline = std::time::Duration::from_secs(5);
    let buf = match rx.recv_timeout(deadline) {
        Ok(Some(b)) if (b.len() as u64) <= MAX_GIT_LOG_BYTES => b,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return None;
        }
    };
    let _ = reader.join();
    let status = child.wait().ok()?;
    status
        .success()
        .then(|| String::from_utf8(buf).ok())
        .flatten()
}

fn sanitize_subject(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(68)
        .collect::<String>()
        .trim()
        .to_owned()
}
