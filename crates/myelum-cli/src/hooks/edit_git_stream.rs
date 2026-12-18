//! Memory-bounded streaming `git diff` subprocess driver for pre-commit screening.
//!
//! Spawns `git diff`, streams stdout line-by-line into [`GitDiffChunker`], cleans up the child
//! process on early verdicts or read failures, falls back to empty-tree worktree diff when `HEAD`
//! is unborn under `commit_all`, and propagates exhausted diff failures via [`GitDiffVisit::Error`].

use std::collections::HashSet;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::Child;

use crate::guard_lexer::RustLexState;
use crate::hooks::common::{GuardOnError, guard_on_error_policy};
use crate::hooks::edit_git::{
    git_diff_cmd, git_empty_tree_oid, git_head_exists, git_ls_files_paths, resolve_git_toplevel,
};
use crate::hooks::edit_git_chunker::GitDiffChunker;
use crate::hooks::edit_git_commits::{GitCommitScope, GitCommitTarget};
use crate::hooks::edit_git_postimage::{
    MAX_GIT_LINE_BYTES, PostimageSource, RustPostimageSeeder, read_bounded_line,
};
use crate::hooks::edit_git_split::SplitLineCarry;
use crate::hooks::edit_guard::{GitCommitScreenResult, GuardVerdict};

const ERR_GIT_DIFF_DIR: &str = "invalid git directory while screening commit";
const ERR_GIT_DIFF_SPAWN: &str = "failed to spawn git diff while screening commit";
const ERR_GIT_DIFF_READ: &str = "failed to read git diff output while screening commit";
const ERR_GIT_DIFF_EXIT: &str = "git diff exited nonzero while screening commit";

enum DiffStreamErr {
    Spawn,
    Read,
    NonZeroExit,
}

impl DiffStreamErr {
    const fn reason(self) -> &'static str {
        match self {
            Self::Spawn => ERR_GIT_DIFF_SPAWN,
            Self::Read => ERR_GIT_DIFF_READ,
            Self::NonZeroExit => ERR_GIT_DIFF_EXIT,
        }
    }
}

pub(crate) enum GitDiffVisit<T> {
    Allow,
    Verdict(T),
    Error {
        reason: &'static str,
        repo_root: PathBuf,
    },
}

/// Screen one or more `git commit` targets with strict-repo error precedence and explicit
/// review/deny verdicts for unscreenable commit overrides.
pub(crate) fn screen_commit_targets(
    commits: &[GitCommitTarget],
    is_strict: impl Fn(&Path) -> bool,
    screen_diff: impl Fn(&str, bool, Option<&Path>, Option<RustLexState>) -> Option<GuardVerdict>,
) -> GitCommitScreenResult {
    let on_error = guard_on_error_policy();
    let mut first_ask: Option<GuardVerdict> = None;
    let mut best_err: Option<(&'static str, PathBuf, bool)> = None;
    for target in commits {
        if let GitCommitScope::Unsupported(reason) = target.scope {
            let repo_root = resolve_git_toplevel(&target.dir).unwrap_or_else(|| target.dir.clone());
            let strict = is_strict(&repo_root);
            let verdict = GuardVerdict {
                decision: if strict || on_error == GuardOnError::Closed {
                    "deny"
                } else {
                    "ask"
                },
                reason: format!("myelum guard unscreenable commit ({reason})"),
            };
            if verdict.decision == "deny" {
                return GitCommitScreenResult::Verdict(verdict);
            }
            first_ask.get_or_insert(verdict);
            continue;
        }
        let mut strict_cache = None;
        let visit = visit_git_diff_chunks(target, |diff, repo_root, rst| {
            let strict = *strict_cache.get_or_insert_with(|| is_strict(repo_root));
            screen_diff(diff, strict, Some(repo_root), rst)
        });
        match visit {
            GitDiffVisit::Verdict(v) if v.decision == "deny" => {
                return GitCommitScreenResult::Verdict(v);
            }
            GitDiffVisit::Verdict(v) => {
                first_ask.get_or_insert(v);
            }
            GitDiffVisit::Error { reason, repo_root } => {
                let strict = is_strict(&repo_root);
                if best_err.as_ref().is_none_or(|(_, _, prev)| !prev && strict) {
                    best_err = Some((reason, repo_root, strict));
                }
            }
            GitDiffVisit::Allow => {}
        }
    }
    if let Some((reason, repo_root, true)) = best_err {
        return GitCommitScreenResult::Error { reason, repo_root };
    }
    if let Some(ask) = first_ask {
        return GitCommitScreenResult::Verdict(ask);
    }
    best_err.map_or(GitCommitScreenResult::Allow, |(reason, repo_root, _)| {
        GitCommitScreenResult::Error { reason, repo_root }
    })
}

/// Stream prospective `git commit` diff (index, full worktree, or path-limited worktree)
/// in memory-bounded chunks.
pub(crate) fn visit_git_diff_chunks<T>(
    target: &GitCommitTarget,
    mut on_chunk: impl FnMut(&str, &Path, Option<RustLexState>) -> Option<T>,
) -> GitDiffVisit<T> {
    let target_dir = target.dir.as_path();
    let repo_root = resolve_git_toplevel(target_dir).unwrap_or_else(|| target_dir.to_path_buf());
    if let GitCommitScope::Unsupported(reason) = target.scope {
        return GitDiffVisit::Error { reason, repo_root };
    }
    if target_dir.as_os_str().is_empty() || !target_dir.is_dir() {
        return GitDiffVisit::Error {
            reason: ERR_GIT_DIFF_DIR,
            repo_root: target_dir.to_path_buf(),
        };
    }
    match &target.scope {
        GitCommitScope::Unsupported(reason) => GitDiffVisit::Error { reason, repo_root },
        GitCommitScope::Index => stream_index_diff(target_dir, &repo_root, None, &mut on_chunk),
        GitCommitScope::WorktreeAll => {
            stream_worktree_diff(target_dir, &repo_root, &[], &mut on_chunk)
        }
        GitCommitScope::PathLimited {
            pathspecs,
            include_index,
        } => {
            let wt = stream_worktree_diff(target_dir, &repo_root, pathspecs, &mut on_chunk);
            if matches!(wt, GitDiffVisit::Verdict(_)) || !include_index {
                return wt;
            }
            let Some(excluded) = git_ls_files_paths(target_dir, pathspecs) else {
                return GitDiffVisit::Error {
                    reason: ERR_GIT_DIFF_EXIT,
                    repo_root,
                };
            };
            let idx = stream_index_diff(target_dir, &repo_root, Some(&excluded), &mut on_chunk);
            match (wt, idx) {
                (_, v @ GitDiffVisit::Verdict(_)) => v,
                (e @ GitDiffVisit::Error { .. }, _) | (_, e @ GitDiffVisit::Error { .. }) => e,
                _ => GitDiffVisit::Allow,
            }
        }
    }
}

struct DiffStreamSpec<'a> {
    target_dir: &'a Path,
    repo_root: &'a Path,
    mode_arg: &'a str,
    pathspecs: &'a [String],
    excluded: Option<&'a HashSet<String>>,
    source: PostimageSource,
}

fn stream_index_diff<T>(
    target_dir: &Path,
    repo_root: &Path,
    excluded: Option<&HashSet<String>>,
    on_chunk: &mut impl FnMut(&str, &Path, Option<RustLexState>) -> Option<T>,
) -> GitDiffVisit<T> {
    let spec = DiffStreamSpec {
        target_dir,
        repo_root,
        mode_arg: "--cached",
        pathspecs: &[],
        excluded,
        source: PostimageSource::Index,
    };
    match stream_one_git_diff(&spec, on_chunk) {
        Ok(visit) => visit,
        Err(err) => GitDiffVisit::Error {
            reason: err.reason(),
            repo_root: repo_root.to_path_buf(),
        },
    }
}

fn stream_worktree_diff<T>(
    target_dir: &Path,
    repo_root: &Path,
    pathspecs: &[String],
    on_chunk: &mut impl FnMut(&str, &Path, Option<RustLexState>) -> Option<T>,
) -> GitDiffVisit<T> {
    let head_spec = DiffStreamSpec {
        target_dir,
        repo_root,
        mode_arg: "HEAD",
        pathspecs,
        excluded: None,
        source: PostimageSource::Worktree,
    };
    match stream_one_git_diff(&head_spec, on_chunk) {
        Ok(visit) => visit,
        Err(DiffStreamErr::NonZeroExit) if !git_head_exists(target_dir) => {
            let Some(empty_tree) = git_empty_tree_oid(target_dir) else {
                return GitDiffVisit::Error {
                    reason: ERR_GIT_DIFF_EXIT,
                    repo_root: repo_root.to_path_buf(),
                };
            };
            let unborn_spec = DiffStreamSpec {
                mode_arg: &empty_tree,
                ..head_spec
            };
            match stream_one_git_diff(&unborn_spec, on_chunk) {
                Ok(visit) => visit,
                Err(err) => GitDiffVisit::Error {
                    reason: err.reason(),
                    repo_root: repo_root.to_path_buf(),
                },
            }
        }
        Err(err) => GitDiffVisit::Error {
            reason: err.reason(),
            repo_root: repo_root.to_path_buf(),
        },
    }
}

fn kill_and_wait(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn stream_one_git_diff<T>(
    spec: &DiffStreamSpec<'_>,
    on_chunk: &mut impl FnMut(&str, &Path, Option<RustLexState>) -> Option<T>,
) -> Result<GitDiffVisit<T>, DiffStreamErr> {
    let mut child = git_diff_cmd(spec.target_dir, spec.mode_arg, spec.pathspecs)
        .spawn()
        .map_err(|_| DiffStreamErr::Spawn)?;
    let Some(stdout) = child.stdout.take() else {
        kill_and_wait(&mut child);
        return Err(DiffStreamErr::Spawn);
    };
    let mut reader = BufReader::new(stdout);
    let mut chunker = GitDiffChunker::default();
    let mut seeder = RustPostimageSeeder::new(spec.repo_root, spec.source);
    let mut carry = SplitLineCarry::default();
    let mut raw = Vec::new();
    let mut emit = |chunk: &str, rst: Option<RustLexState>| on_chunk(chunk, spec.repo_root, rst);

    loop {
        let Ok((done, hit_cap)) = read_bounded_line(&mut reader, &mut raw, MAX_GIT_LINE_BYTES)
        else {
            drop(seeder);
            drop(reader);
            kill_and_wait(&mut child);
            return Err(DiffStreamErr::Read);
        };
        if done && raw.is_empty() && !carry.is_active() {
            break;
        }
        let hit = if !carry.is_active() && !hit_cap {
            chunker.push_line(
                &String::from_utf8_lossy(&raw),
                &mut seeder,
                spec.excluded,
                &mut emit,
            )
        } else {
            let is_rust = chunker.in_hunk && chunker.is_rust;
            let seg = carry.process_segment(&raw, hit_cap, is_rust, chunker.cur_rust_state);
            chunker.push_split_segment(seg, &mut emit)
        };
        if let Some(hit) = hit {
            drop(seeder);
            drop(reader);
            kill_and_wait(&mut child);
            return Ok(GitDiffVisit::Verdict(hit));
        }
        if done {
            break;
        }
    }
    drop(seeder);
    drop(reader);
    if let Some(hit) = chunker.finish_all(&mut emit) {
        let _ = child.wait();
        return Ok(GitDiffVisit::Verdict(hit));
    }
    if !child
        .wait()
        .map_err(|_| DiffStreamErr::NonZeroExit)?
        .success()
    {
        return Err(DiffStreamErr::NonZeroExit);
    }
    Ok(match chunker.first_seed_error {
        Some(reason) => GitDiffVisit::Error {
            reason,
            repo_root: spec.repo_root.to_path_buf(),
        },
        None => GitDiffVisit::Allow,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn visit_git_diff_chunks_propagates_dir_and_exit_errors_while_keeping_unborn_fallback() {
        let td = TempDir::new().expect("tempdir");
        let missing = td.path().join("does-not-exist");
        assert!(matches!(
            visit_git_diff_chunks(
                &GitCommitTarget {
                    dir: missing,
                    scope: GitCommitScope::Index,
                },
                |_, _, _| None::<()>
            ),
            GitDiffVisit::Error {
                reason: ERR_GIT_DIFF_DIR,
                ..
            }
        ));

        // Non-git directory fails both `--cached` and `HEAD` -> propagates Error!
        let plain = td.path().join("plain");
        fs::create_dir_all(&plain).unwrap();
        for scope in [GitCommitScope::Index, GitCommitScope::WorktreeAll] {
            let target = GitCommitTarget {
                dir: plain.clone(),
                scope: scope.clone(),
            };
            assert!(
                matches!(
                    visit_git_diff_chunks(&target, |_, _, _| None::<()>),
                    GitDiffVisit::Error {
                        reason: ERR_GIT_DIFF_EXIT,
                        ..
                    }
                ),
                "non-git dir must propagate git diff error (scope={scope:?})"
            );
        }

        // Unborn repo (no HEAD commit yet) with `commit_all = true` diffs empty tree vs worktree
        // so newer worktree edits on tracked files are streamed (not stale benign staged copies).
        let unborn = td.path().join("unborn");
        fs::create_dir_all(&unborn).unwrap();
        let st = std::process::Command::new("git")
            .current_dir(&unborn)
            .args(["init", "-q"])
            .status()
            .expect("git init");
        assert!(st.success());
        fs::write(unborn.join("hello.txt"), "benign\n").unwrap();
        let st2 = std::process::Command::new("git")
            .current_dir(&unborn)
            .args(["add", "hello.txt"])
            .status()
            .expect("git add");
        assert!(st2.success());
        fs::write(unborn.join("hello.txt"), "worktree_updated\n").unwrap();
        let mut saw_worktree = false;
        let unborn_target = GitCommitTarget {
            dir: unborn,
            scope: GitCommitScope::WorktreeAll,
        };
        let res = visit_git_diff_chunks(&unborn_target, |diff, _, _| {
            if diff.contains("worktree_updated") {
                saw_worktree = true;
            }
            None::<()>
        });
        assert!(matches!(res, GitDiffVisit::Allow));
        assert!(
            saw_worktree,
            "unborn commit_all fallback must stream prospective worktree content"
        );
    }
}
