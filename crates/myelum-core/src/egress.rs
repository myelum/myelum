//! Shared zero-egress offline guard for all `myelum` crates.
//!
//! Enforces `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, and `ENGRAM_RERANK_OFFLINE`
//! environment flags plus per-repository `.engram/no-egress` sentinels using
//! OS-accurate symlink-before-`..` resolution, lexical ancestry, and Git
//! worktree/submodule `.git` file (`gitdir`/`commondir`) parent resolution,
//! failing closed on indeterminate filesystem or CWD errors.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::egress_fs::{
    DirCompare, GitMarkerKind, classify_git_marker, compare_directories, is_absent_error,
    normalize_lexical, resolve_fs_aware, resolve_git_pointer_parent_roots,
};
use crate::redact::scrub_home_paths;

pub const MYELUM_OFFLINE_ENV: &str = "MYELUM_OFFLINE";
pub const DECIDE_OFFLINE_ENV: &str = "DECIDE_OFFLINE";
pub const ENGRAM_RERANK_OFFLINE_ENV: &str = "ENGRAM_RERANK_OFFLINE";
pub const NO_EGRESS_SENTINEL: &str = ".engram/no-egress";
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_GIT_POINTER_DEPTH: usize = 8;

pub(crate) fn resolve_git_pointer_roots(
    worktree_dir: &Path,
    git_file: &Path,
) -> Result<Vec<PathBuf>, (PathBuf, String)> {
    resolve_git_pointer_parent_roots(worktree_dir, git_file, MAX_SYMLINK_HOPS)
}

/// Result of checking a path's OS-resolved and lexical ancestry for `.engram/no-egress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentinelCheck {
    /// A `.engram/no-egress` sentinel was found at the given path.
    Found(PathBuf),
    /// Filesystem metadata, symlink resolution, or CWD lookup failed (fail closed).
    Indeterminate { path: PathBuf, reason: String },
    /// Both OS-resolved and lexical ancestry up to `.git` root were verified clear.
    Clear,
}

impl SentinelCheck {
    /// Return a human-readable offline reason if this check enforces zero-egress.
    #[must_use]
    pub fn offline_reason(&self) -> Option<String> {
        match self {
            Self::Found(path) => Some(format!(
                "offline mode: zero-egress sentinel found at {}",
                path.display()
            )),
            Self::Indeterminate { path, reason } => Some(format!(
                "offline mode (fail-closed): cannot verify zero-egress boundary at {}: {reason}",
                path.display()
            )),
            Self::Clear => None,
        }
    }

    /// Return the sentinel path if one was found or triggered.
    #[must_use]
    pub fn triggered_path(&self) -> Option<PathBuf> {
        match self {
            Self::Found(path) | Self::Indeterminate { path, .. } => Some(path.clone()),
            Self::Clear => None,
        }
    }

    /// Return `true` when zero-egress is enforced (either Found or Indeterminate).
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        !matches!(self, Self::Clear)
    }
}

/// One step recorded during a `.engram/no-egress` sentinel walk (home-path scrubbed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SentinelTraceStep {
    pub path: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Complete sentinel evaluation paired with its walk trace for `myelum doctor --explain-egress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentinelTrace {
    pub check: SentinelCheck,
    pub steps: Vec<SentinelTraceStep>,
}

/// Return `true` when an environment flag value represents an enabled boolean (`1`, `true`, `yes`, `on`).
#[must_use]
pub fn is_truthy_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Return a human-readable reason if an offline environment variable is enabled or non-UTF-8.
pub fn offline_env_reason_with_env<F>(env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<OsString>,
{
    for var in [
        MYELUM_OFFLINE_ENV,
        DECIDE_OFFLINE_ENV,
        ENGRAM_RERANK_OFFLINE_ENV,
    ] {
        let Some(raw_os) = env_lookup(var) else {
            continue;
        };
        let Some(raw) = raw_os.to_str() else {
            return Some(format!(
                "offline mode (fail-closed): {var} is not valid UTF-8"
            ));
        };
        if is_truthy_flag(raw) {
            return Some(format!("offline mode enabled via {var}=1"));
        }
    }
    None
}

/// Return `true` if `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, or `ENGRAM_RERANK_OFFLINE` is enabled.
#[must_use]
pub fn is_offline_env() -> bool {
    offline_env_reason_with_env(|name| std::env::var_os(name)).is_some()
}

/// Enforce shared zero-egress offline controls before any DNS resolution or HTTP execution.
pub fn check_egress_allowed() -> Result<(), String> {
    check_egress_allowed_with(|name| std::env::var_os(name), std::env::current_dir())
}

/// Check both `cwd` and (when pointing to the same directory) `PWD` for `.engram/no-egress`.
#[must_use]
pub fn check_cwd_and_pwd_sentinel_with<F>(cwd: &Path, env_lookup: F) -> SentinelCheck
where
    F: Fn(&str) -> Option<OsString>,
{
    trace_cwd_and_pwd_sentinel_with(cwd, env_lookup).check
}

/// Traceable variant of `check_cwd_and_pwd_sentinel_with` for `myelum doctor --explain-egress`.
#[must_use]
pub fn trace_cwd_and_pwd_sentinel_with<F>(cwd: &Path, env_lookup: F) -> SentinelTrace
where
    F: Fn(&str) -> Option<OsString>,
{
    let mut trace = trace_no_egress_sentinel(cwd);
    if trace.check.is_blocked() {
        return trace;
    }
    if let Some(pwd_os) = env_lookup("PWD")
        && !pwd_os.is_empty()
    {
        trace_pwd_sentinel(cwd, &pwd_os, &mut trace);
    }
    trace
}

fn trace_pwd_sentinel(cwd: &Path, pwd_os: &OsString, trace: &mut SentinelTrace) {
    if pwd_os.to_str().is_none() {
        record_step(&mut trace.steps, Path::new("PWD"), "pwd_invalid_utf8", None);
        trace.check = SentinelCheck::Indeterminate {
            path: PathBuf::from("PWD"),
            reason: "PWD is not valid UTF-8".to_owned(),
        };
        return;
    }
    let pwd = PathBuf::from(pwd_os);
    if !pwd.is_absolute() {
        record_step(&mut trace.steps, &pwd, "pwd_relative_fail_closed", None);
        trace.check = SentinelCheck::Indeterminate {
            path: pwd,
            reason: "cannot verify relative PWD".to_owned(),
        };
        return;
    }
    match compare_directories(&pwd, cwd) {
        DirCompare::Same => {
            record_step(&mut trace.steps, &pwd, "pwd_matches_cwd", None);
            let mut visited = BTreeSet::new();
            trace.check = check_no_egress_inner(&pwd, 0, &mut visited, Some(&mut trace.steps));
        }
        DirCompare::Different => {
            record_step(&mut trace.steps, &pwd, "pwd_different_ignored", None);
        }
        DirCompare::Indeterminate(reason) => {
            record_step(&mut trace.steps, &pwd, "pwd_indeterminate", Some(&reason));
            trace.check = SentinelCheck::Indeterminate {
                path: pwd,
                reason: format!("cannot verify PWD: {reason}"),
            };
        }
    }
}

/// Check both `cwd` and the process `PWD` environment variable for `.engram/no-egress`.
#[must_use]
pub fn check_cwd_and_pwd_sentinel(cwd: &Path) -> SentinelCheck {
    check_cwd_and_pwd_sentinel_with(cwd, |name| std::env::var_os(name))
}

/// Injectable variant of `check_egress_allowed` for deterministic unit testing.
pub fn check_egress_allowed_with<F>(
    env_lookup: F,
    cwd_result: io::Result<PathBuf>,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(reason) = offline_env_reason_with_env(&env_lookup) {
        return Err(reason);
    }
    let cwd = cwd_result
        .map_err(|err| format!("offline mode (fail-closed): failed to read current_dir: {err}"))?;
    if let Some(reason) = check_cwd_and_pwd_sentinel_with(&cwd, &env_lookup).offline_reason() {
        return Err(reason);
    }
    Ok(())
}

/// Check OS-resolved ancestry, lexical ancestry, and Git worktree/submodule parent roots
/// of `start_path` for `.engram/no-egress`, failing closed on indeterminate errors.
#[must_use]
pub fn check_no_egress_sentinel(start_path: &Path) -> SentinelCheck {
    let mut visited = BTreeSet::new();
    check_no_egress_inner(start_path, 0, &mut visited, None)
}

/// Traceable variant of `check_no_egress_sentinel` for `myelum doctor --explain-egress`.
#[must_use]
pub fn trace_no_egress_sentinel(start_path: &Path) -> SentinelTrace {
    let mut steps = Vec::new();
    let mut visited = BTreeSet::new();
    let check = check_no_egress_inner(start_path, 0, &mut visited, Some(&mut steps));
    SentinelTrace { check, steps }
}

fn check_no_egress_inner(
    start_path: &Path,
    depth: usize,
    visited_roots: &mut BTreeSet<PathBuf>,
    mut trace: Option<&mut Vec<SentinelTraceStep>>,
) -> SentinelCheck {
    let raw_abs = if start_path.is_absolute() {
        start_path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(start_path),
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: start_path.to_path_buf(),
                    reason: format!("failed to read current_dir: {err}"),
                };
            }
        }
    };

    let lexical = normalize_lexical(&raw_abs);
    match walk_ancestors(&lexical, depth, visited_roots, trace.as_deref_mut()) {
        SentinelCheck::Clear => {}
        triggered => return triggered,
    }

    let mut hops = 0usize;
    let mut visited_points = Vec::new();
    let fs_resolved =
        match resolve_fs_aware(&raw_abs, MAX_SYMLINK_HOPS, &mut hops, &mut visited_points) {
            Ok(resolved) => resolved,
            Err((path, reason)) => {
                if let Some(steps) = trace.as_deref_mut() {
                    record_step(steps, &path, "resolve_indeterminate", Some(&reason));
                }
                return SentinelCheck::Indeterminate { path, reason };
            }
        };

    for candidate in visited_points
        .into_iter()
        .chain(std::iter::once(fs_resolved))
    {
        if candidate != lexical {
            let res = walk_ancestors(&candidate, depth, visited_roots, trace.as_deref_mut());
            if res.is_blocked() {
                return res;
            }
        }
    }
    SentinelCheck::Clear
}

fn walk_ancestors(
    start: &Path,
    depth: usize,
    visited_roots: &mut BTreeSet<PathBuf>,
    mut trace: Option<&mut Vec<SentinelTraceStep>>,
) -> SentinelCheck {
    for dir in start.ancestors().filter(|d| !d.as_os_str().is_empty()) {
        let dir_is_symlink = match fs::symlink_metadata(dir) {
            Ok(meta) => meta.file_type().is_symlink(),
            Err(err) if is_absent_error(&err) => false,
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: dir.to_path_buf(),
                    reason: err.to_string(),
                };
            }
        };
        if let Some(triggered) = check_dir_sentinel(dir, trace.as_deref_mut()) {
            return triggered;
        }
        if dir_is_symlink {
            continue;
        }
        match inspect_git_marker(dir, depth, visited_roots, trace.as_deref_mut()) {
            GitWalkAction::Continue => {}
            GitWalkAction::StopAtRepoRoot => break,
            GitWalkAction::Triggered(res) => return res,
        }
    }
    SentinelCheck::Clear
}

fn check_dir_sentinel(
    dir: &Path,
    trace: Option<&mut Vec<SentinelTraceStep>>,
) -> Option<SentinelCheck> {
    let sentinel = dir.join(".engram").join("no-egress");
    match fs::symlink_metadata(&sentinel) {
        Ok(_) => {
            if let Some(steps) = trace {
                record_step(steps, &sentinel, "sentinel_found", None);
            }
            Some(SentinelCheck::Found(sentinel))
        }
        Err(err) if is_absent_error(&err) => {
            if let Some(steps) = trace {
                record_step(steps, dir, "checked_clear", None);
            }
            None
        }
        Err(err) => {
            let reason = err.to_string();
            if let Some(steps) = trace {
                record_step(steps, &sentinel, "sentinel_indeterminate", Some(&reason));
            }
            Some(SentinelCheck::Indeterminate {
                path: sentinel,
                reason,
            })
        }
    }
}

enum GitWalkAction {
    Continue,
    StopAtRepoRoot,
    Triggered(SentinelCheck),
}

fn inspect_git_marker(
    dir: &Path,
    depth: usize,
    visited_roots: &mut BTreeSet<PathBuf>,
    mut trace: Option<&mut Vec<SentinelTraceStep>>,
) -> GitWalkAction {
    let git_marker = dir.join(".git");
    let meta = match fs::symlink_metadata(&git_marker) {
        Ok(m) => m,
        Err(err) if is_absent_error(&err) => return GitWalkAction::Continue,
        Err(err) => {
            return GitWalkAction::Triggered(SentinelCheck::Indeterminate {
                path: git_marker,
                reason: err.to_string(),
            });
        }
    };

    match classify_git_marker(&git_marker, &meta) {
        GitMarkerKind::Dir => {
            if let Some(steps) = trace.as_deref_mut() {
                record_step(steps, &git_marker, "git_dir_boundary", None);
            }
            return GitWalkAction::StopAtRepoRoot;
        }
        GitMarkerKind::SymlinkDir => {
            if let Some(steps) = trace.as_deref_mut() {
                record_step(steps, &git_marker, "git_symlink_dir_continue", None);
            }
            return GitWalkAction::Continue;
        }
        GitMarkerKind::Error(reason) => {
            return GitWalkAction::Triggered(SentinelCheck::Indeterminate {
                path: git_marker,
                reason,
            });
        }
        GitMarkerKind::PointerFile => {}
    }

    // `.git` is a worktree/submodule pointer file: resolve parent repo roots AND continue walking.
    let linked_roots = match resolve_git_pointer_parent_roots(dir, &git_marker, MAX_SYMLINK_HOPS) {
        Ok(roots) => roots,
        Err((path, reason)) => {
            return GitWalkAction::Triggered(SentinelCheck::Indeterminate { path, reason });
        }
    };
    for linked_root in linked_roots {
        if let Some(steps) = trace.as_deref_mut() {
            record_step(steps, &linked_root, "git_pointer_parent_root", None);
        }
        if depth >= MAX_GIT_POINTER_DEPTH {
            return GitWalkAction::Triggered(SentinelCheck::Indeterminate {
                path: linked_root,
                reason: "git worktree/submodule pointer depth exceeded".to_owned(),
            });
        }
        if visited_roots.insert(linked_root.clone()) {
            let check =
                check_no_egress_inner(&linked_root, depth + 1, visited_roots, trace.as_deref_mut());
            if check.is_blocked() {
                return GitWalkAction::Triggered(check);
            }
        }
    }
    GitWalkAction::Continue
}

fn record_step(steps: &mut Vec<SentinelTraceStep>, path: &Path, event: &str, detail: Option<&str>) {
    steps.push(SentinelTraceStep {
        path: scrub_home_paths(&path.display().to_string()),
        event: event.to_owned(),
        detail: detail.map(scrub_home_paths),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress_fs::compare_by_canonicalize;
    use std::io::ErrorKind;
    use tempfile::TempDir;

    #[test]
    fn offline_env_honors_myelum_decide_and_engram_vars() {
        for var in [
            MYELUM_OFFLINE_ENV,
            DECIDE_OFFLINE_ENV,
            ENGRAM_RERANK_OFFLINE_ENV,
        ] {
            for truthy in ["1", "true", "TRUE", " yes ", "On", "\t1\n"] {
                assert!(is_truthy_flag(truthy), "expected truthy: {truthy:?}");
                let lookup = |name: &str| (name == var).then(|| OsString::from(truthy));
                let reason = offline_env_reason_with_env(lookup);
                assert_eq!(
                    reason.as_deref(),
                    Some(format!("offline mode enabled via {var}=1").as_str())
                );
            }
        }
        for falsy in ["", "   ", "0", "false", "FALSE", "no", "off", "enabled"] {
            assert!(!is_truthy_flag(falsy), "expected falsy: {falsy:?}");
            assert!(
                offline_env_reason_with_env(|name| {
                    (name == MYELUM_OFFLINE_ENV).then(|| OsString::from(falsy))
                })
                .is_none()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_offline_env_fails_closed() {
        use std::os::unix::ffi::OsStringExt;
        let reason = offline_env_reason_with_env(|name| {
            (name == DECIDE_OFFLINE_ENV).then(|| OsString::from_vec(vec![0xff]))
        })
        .expect("non-UTF-8 env var must fail closed");
        assert!(reason.contains("fail-closed") && reason.contains(DECIDE_OFFLINE_ENV));
    }

    #[test]
    fn sentinel_walks_ancestors_and_respects_git_dir_boundaries() {
        let tmp = TempDir::new().expect("tempdir");
        let outer = tmp.path().join("outer");
        let nested = outer.join("crates/sub");
        fs::create_dir_all(outer.join(".git")).expect("outer .git");
        fs::create_dir_all(outer.join(".engram")).expect("outer .engram");
        fs::write(outer.join(".engram/no-egress"), "").expect("sentinel");
        fs::create_dir_all(&nested).expect("nested");

        assert!(matches!(
            check_no_egress_sentinel(&outer),
            SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
        ));
        assert!(matches!(
            check_no_egress_sentinel(&nested),
            SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
        ));

        let child_repo = outer.join("independent-repo");
        let child_sub = child_repo.join("src");
        fs::create_dir_all(child_repo.join(".git")).expect("child .git");
        fs::create_dir_all(&child_sub).expect("child src");
        assert_eq!(check_no_egress_sentinel(&child_sub), SentinelCheck::Clear);

        let plain_root = tmp.path().join("plain-root");
        let plain_deep = plain_root.join("a/b/c");
        fs::create_dir_all(plain_root.join(".engram")).expect("plain .engram");
        fs::write(plain_root.join(".engram/no-egress"), "").expect("plain sentinel");
        fs::create_dir_all(&plain_deep).expect("plain deep");
        assert!(matches!(
            check_no_egress_sentinel(&plain_deep),
            SentinelCheck::Found(_)
        ));
    }

    #[test]
    fn missing_cwd_fails_closed() {
        let err = check_egress_allowed_with(
            |_| None,
            Err(io::Error::new(ErrorKind::NotFound, "cwd removed")),
        )
        .expect_err("missing CWD must fail closed");
        assert!(err.contains("fail-closed") && err.contains("current_dir"));
    }

    #[cfg(unix)]
    #[test]
    fn sentinel_detects_direct_nested_symlink_loop_and_eacces() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().expect("tempdir");
        let open = tmp.path().join("open");
        let protected = tmp.path().join("protected");
        let prot_sub = protected.join("sub");
        fs::create_dir_all(open.join(".git")).expect("open .git");
        fs::create_dir_all(protected.join(".git")).expect("prot .git");
        fs::create_dir_all(protected.join(".engram")).expect("prot .engram");
        fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
        fs::create_dir_all(&prot_sub).expect("prot sub");

        assert!(check_no_egress_sentinel(&prot_sub).is_blocked());
        assert!(!check_no_egress_sentinel(&open).is_blocked());

        let link_in = open.join("link-in");
        symlink(&prot_sub, &link_in).expect("symlink in");
        assert!(check_no_egress_sentinel(&link_in.join("..").join("sibling")).is_blocked());

        let nested_open = open.join("nested-repo/src");
        fs::create_dir_all(open.join("nested-repo/.git")).expect("nested .git");
        fs::create_dir_all(&nested_open).expect("nested src");
        let link_out = protected.join("link-out");
        symlink(&open, &link_out).expect("symlink out");
        assert!(check_no_egress_sentinel(&link_out).is_blocked());
        assert!(check_no_egress_sentinel(&link_out.join("nested-repo/src")).is_blocked());
        assert_eq!(compare_by_canonicalize(&link_out, &open), DirCompare::Same);

        let dangling_repo = tmp.path().join("dangling");
        fs::create_dir_all(dangling_repo.join(".engram")).expect("dangling .engram");
        symlink(
            "/nonexistent/target",
            dangling_repo.join(".engram/no-egress"),
        )
        .expect("dangling");
        assert!(matches!(
            check_no_egress_sentinel(&dangling_repo),
            SentinelCheck::Found(_)
        ));

        let loop_a = tmp.path().join("loop-a");
        let loop_b = tmp.path().join("loop-b");
        symlink(&loop_b, &loop_a).expect("loop a");
        symlink(&loop_a, &loop_b).expect("loop b");
        assert!(matches!(
            check_no_egress_sentinel(&loop_a),
            SentinelCheck::Indeterminate { .. }
        ));

        let locked_repo = tmp.path().join("locked");
        let locked_engram = locked_repo.join(".engram");
        fs::create_dir_all(&locked_engram).expect("locked .engram");
        fs::set_permissions(&locked_engram, fs::Permissions::from_mode(0o000)).expect("chmod 0");
        let check = check_no_egress_sentinel(&locked_repo);
        fs::set_permissions(&locked_engram, fs::Permissions::from_mode(0o755)).expect("restore");
        if std::env::var("USER").as_deref() != Ok("root") {
            assert!(matches!(check, SentinelCheck::Indeterminate { .. }));
        }
    }

    #[test]
    fn pwd_validation_and_canonicalize_compare_fail_closed() {
        let tmp = TempDir::new().expect("tempdir");
        let open = tmp.path().join("open");
        let other_open = tmp.path().join("other-open");
        let protected = tmp.path().join("protected");
        let regular_file = tmp.path().join("plain-file");
        fs::create_dir_all(open.join(".git")).expect("open .git");
        fs::create_dir_all(other_open.join(".git")).expect("other .git");
        fs::create_dir_all(protected.join(".git")).expect("prot .git");
        fs::create_dir_all(protected.join(".engram")).expect("prot .engram");
        fs::write(protected.join(".engram/no-egress"), "").expect("sentinel");
        fs::write(&regular_file, "x").expect("regular file");

        assert!(
            check_egress_allowed_with(
                |name| (name == "PWD").then(|| OsString::from("")),
                Ok(other_open.clone()),
            )
            .is_ok()
        );
        assert!(
            check_egress_allowed_with(
                |name| (name == "PWD").then(|| protected.as_os_str().to_os_string()),
                Ok(other_open.clone()),
            )
            .is_ok()
        );

        let missing = tmp.path().join("does-not-exist-pwd");
        for bad_pwd in [
            OsString::from("relative/pwd"),
            missing.as_os_str().to_os_string(),
            regular_file.as_os_str().to_os_string(),
        ] {
            let err = check_egress_allowed_with(
                |name| (name == "PWD").then(|| bad_pwd.clone()),
                Ok(other_open.clone()),
            )
            .expect_err("indeterminate PWD must fail closed");
            assert!(err.contains("fail-closed") && err.contains("PWD"), "{err}");
        }

        assert_eq!(compare_by_canonicalize(&open, &open), DirCompare::Same);
        assert_eq!(
            compare_by_canonicalize(&open, &other_open),
            DirCompare::Different
        );
        assert!(matches!(
            compare_by_canonicalize(&missing, &open),
            DirCompare::Indeterminate(_)
        ));
    }

    #[test]
    fn worktree_and_submodule_git_files_cannot_escape_parent_no_egress() {
        let tmp = TempDir::new().expect("tempdir");

        let parent_repo = tmp.path().join("parent-repo");
        let wt_gitdir = parent_repo.join(".git/worktrees/w1");
        let in_repo_wt = parent_repo.join(".crew/w1");
        let in_repo_wt_sub = in_repo_wt.join("crates/app");
        fs::create_dir_all(&wt_gitdir).expect("wt gitdir");
        fs::write(wt_gitdir.join("commondir"), "../..\n").expect("commondir");
        fs::create_dir_all(parent_repo.join(".engram")).expect("engram");
        fs::write(parent_repo.join(".engram/no-egress"), "").expect("sentinel");
        fs::create_dir_all(&in_repo_wt_sub).expect("wt sub");
        fs::write(
            in_repo_wt.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .expect("wt .git file");

        assert!(
            matches!(
                check_no_egress_sentinel(&in_repo_wt_sub),
                SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
            ),
            "in-repo worktree must inherit parent repo .engram/no-egress"
        );

        let sibling_wt = tmp.path().join("sibling-wt");
        let sibling_sub = sibling_wt.join("src");
        fs::create_dir_all(&sibling_sub).expect("sibling sub");
        fs::write(
            sibling_wt.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .expect("sibling .git file");

        let traced = trace_no_egress_sentinel(&sibling_sub);
        assert!(
            matches!(
                traced.check,
                SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
            ),
            "out-of-repo worktree must follow gitdir/commondir to parent .engram/no-egress"
        );
        assert!(
            traced
                .steps
                .iter()
                .any(|s| s.event == "git_pointer_parent_root")
        );

        let submod_gitdir = parent_repo.join(".git/modules/vendor/sub");
        let submod_dir = parent_repo.join("vendor/sub");
        let submod_src = submod_dir.join("src");
        fs::create_dir_all(&submod_gitdir).expect("submod gitdir");
        fs::create_dir_all(&submod_src).expect("submod src");
        fs::write(
            submod_dir.join(".git"),
            "gitdir: ../../.git/modules/vendor/sub\n",
        )
        .expect("submod .git file");

        assert!(
            matches!(
                check_no_egress_sentinel(&submod_src),
                SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
            ),
            "submodule must inherit parent repo .engram/no-egress"
        );

        let broken_wt = tmp.path().join("broken-wt");
        fs::create_dir_all(&broken_wt).expect("broken wt");
        fs::write(broken_wt.join(".git"), "not-a-gitdir-line\n").expect("broken .git");
        assert!(
            matches!(
                check_no_egress_sentinel(&broken_wt),
                SentinelCheck::Indeterminate { .. }
            ),
            "malformed .git file must fail closed"
        );
    }
}
