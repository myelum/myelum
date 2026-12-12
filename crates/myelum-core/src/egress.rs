//! Shared zero-egress offline guard for all `myelum` crates.
//!
//! Enforces `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, and `ENGRAM_RERANK_OFFLINE`
//! environment flags plus per-repository `.engram/no-egress` and `.myelum/no-egress`
//! sentinels using OS-accurate symlink-before-`..` resolution, lexical ancestry, and Git
//! worktree/submodule `.git` file (`gitdir`/`commondir`) parent resolution,
//! failing closed on indeterminate filesystem or CWD errors.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::egress_fs::{
    DirCompare, GitFileVisitAction, GitMarkerKind, WalkState, check_dir_sentinel,
    classify_git_marker, compare_directories, is_absent_error, normalize_lexical,
    record_trace_step, resolve_fs_aware, resolve_git_pointer_parent_roots,
    resolve_git_symlink_dir_parent_roots,
};

pub const MYELUM_OFFLINE_ENV: &str = "MYELUM_OFFLINE";
pub const DECIDE_OFFLINE_ENV: &str = "DECIDE_OFFLINE";
pub const ENGRAM_RERANK_OFFLINE_ENV: &str = "ENGRAM_RERANK_OFFLINE";
pub const NO_EGRESS_SENTINEL: &str = ".engram/no-egress";
pub const MYELUM_NO_EGRESS_SENTINEL: &str = ".myelum/no-egress";
pub const NO_EGRESS_PATHS: [&str; 2] = [NO_EGRESS_SENTINEL, MYELUM_NO_EGRESS_SENTINEL];
pub(crate) const NO_EGRESS_COMPONENTS: [(&str, &str); 2] =
    [(".engram", "no-egress"), (".myelum", "no-egress")];
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_GIT_POINTER_DEPTH: usize = 8;

pub(crate) fn resolve_git_pointer_roots(
    worktree_dir: &Path,
    git_file: &Path,
) -> Result<Vec<PathBuf>, (PathBuf, String)> {
    resolve_git_pointer_parent_roots(worktree_dir, git_file, MAX_SYMLINK_HOPS)
}

pub(crate) fn resolve_git_symlink_roots(
    worktree_dir: &Path,
    git_symlink: &Path,
) -> Result<Vec<PathBuf>, (PathBuf, String)> {
    resolve_git_symlink_dir_parent_roots(worktree_dir, git_symlink, MAX_SYMLINK_HOPS)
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

    fn indeterminate(path: PathBuf, reason: impl Into<String>) -> Self {
        Self::Indeterminate {
            path,
            reason: reason.into(),
        }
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
        record_trace_step(&mut trace.steps, Path::new("PWD"), "pwd_invalid_utf8", None);
        trace.check = SentinelCheck::indeterminate(PathBuf::from("PWD"), "PWD is not valid UTF-8");
        return;
    }
    let pwd = PathBuf::from(pwd_os);
    if !pwd.is_absolute() {
        record_trace_step(&mut trace.steps, &pwd, "pwd_relative_fail_closed", None);
        trace.check = SentinelCheck::indeterminate(pwd, "cannot verify relative PWD");
        return;
    }
    match compare_directories(&pwd, cwd) {
        DirCompare::Same => {
            record_trace_step(&mut trace.steps, &pwd, "pwd_matches_cwd", None);
            let mut state = WalkState::new(Some(&mut trace.steps));
            trace.check = check_no_egress_inner(&pwd, 0, &mut state);
        }
        DirCompare::Different => {
            record_trace_step(&mut trace.steps, &pwd, "pwd_different_ignored", None);
        }
        DirCompare::Indeterminate(reason) => {
            record_trace_step(&mut trace.steps, &pwd, "pwd_indeterminate", Some(&reason));
            trace.check = SentinelCheck::indeterminate(pwd, format!("cannot verify PWD: {reason}"));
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
    let mut state = WalkState::new(None);
    check_no_egress_inner(start_path, 0, &mut state)
}

/// Traceable variant of `check_no_egress_sentinel` for `myelum doctor --explain-egress`.
#[must_use]
pub fn trace_no_egress_sentinel(start_path: &Path) -> SentinelTrace {
    let mut steps = Vec::new();
    let mut state = WalkState::new(Some(&mut steps));
    let check = check_no_egress_inner(start_path, 0, &mut state);
    SentinelTrace { check, steps }
}

fn check_no_egress_inner(
    start_path: &Path,
    depth: usize,
    state: &mut WalkState<'_>,
) -> SentinelCheck {
    let raw_abs = if start_path.is_absolute() {
        start_path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(start_path),
            Err(err) => {
                return SentinelCheck::indeterminate(
                    start_path.to_path_buf(),
                    format!("failed to read current_dir: {err}"),
                );
            }
        }
    };

    let lexical = normalize_lexical(&raw_abs);
    match walk_ancestors(&lexical, depth, depth > 0, state) {
        SentinelCheck::Clear => {}
        triggered => return triggered,
    }

    let mut hops = 0usize;
    let mut visited_points = Vec::new();
    let fs_resolved =
        match resolve_fs_aware(&raw_abs, MAX_SYMLINK_HOPS, &mut hops, &mut visited_points) {
            Ok(resolved) => resolved,
            Err((path, reason)) => {
                state.record(&path, "resolve_indeterminate", Some(&reason));
                return SentinelCheck::Indeterminate { path, reason };
            }
        };

    for (candidate, is_direct) in visited_points
        .into_iter()
        .map(|p| (p, false))
        .chain(std::iter::once((fs_resolved, depth > 0)))
    {
        if candidate != lexical {
            let res = walk_ancestors(&candidate, depth, is_direct, state);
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
    check_direct_target: bool,
    state: &mut WalkState<'_>,
) -> SentinelCheck {
    for (idx, dir) in start
        .ancestors()
        .filter(|d| !d.as_os_str().is_empty())
        .enumerate()
    {
        let dir_is_symlink = match fs::symlink_metadata(dir) {
            Ok(meta) => meta.file_type().is_symlink(),
            Err(err) if is_absent_error(&err) => false,
            Err(err) => return SentinelCheck::indeterminate(dir.to_path_buf(), err.to_string()),
        };
        if let Some(triggered) = check_dir_sentinel(dir, state) {
            return triggered;
        }
        if dir_is_symlink {
            continue;
        }
        match inspect_git_marker(dir, depth, check_direct_target && idx == 0, state) {
            GitWalkAction::Continue => {}
            GitWalkAction::StopAtRepoRoot => break,
            GitWalkAction::Triggered(res) => return res,
        }
    }
    SentinelCheck::Clear
}

enum GitWalkAction {
    Continue,
    StopAtRepoRoot,
    Triggered(SentinelCheck),
}

fn inspect_git_marker(
    dir: &Path,
    depth: usize,
    is_direct_target: bool,
    state: &mut WalkState<'_>,
) -> GitWalkAction {
    let git_marker = dir.join(".git");
    let meta = match fs::symlink_metadata(&git_marker) {
        Ok(m) => m,
        Err(err) if is_absent_error(&err) => return GitWalkAction::Continue,
        Err(err) => {
            return GitWalkAction::Triggered(SentinelCheck::indeterminate(
                git_marker,
                err.to_string(),
            ));
        }
    };

    let is_symlink_dir = match classify_git_marker(&git_marker, &meta) {
        GitMarkerKind::Dir => {
            state.record(&git_marker, "git_dir_boundary", None);
            return GitWalkAction::StopAtRepoRoot;
        }
        GitMarkerKind::SymlinkDir => {
            state.record(&git_marker, "git_symlink_dir_follow", None);
            true
        }
        GitMarkerKind::Error(reason) => {
            return GitWalkAction::Triggered(SentinelCheck::indeterminate(git_marker, reason));
        }
        GitMarkerKind::PointerFile => false,
    };

    let canon_marker = fs::canonicalize(&git_marker).unwrap_or_else(|_| git_marker.clone());
    match state.classify_git_file_visit(&canon_marker, is_direct_target) {
        GitFileVisitAction::Skip(event) => {
            state.record(&git_marker, event, None);
            return GitWalkAction::Continue;
        }
        GitFileVisitAction::Cycle => {
            return GitWalkAction::Triggered(SentinelCheck::indeterminate(
                git_marker,
                "cyclic .git pointer detected",
            ));
        }
        GitFileVisitAction::Follow => {}
    }

    let linked_roots = match if is_symlink_dir {
        resolve_git_symlink_dir_parent_roots(dir, &git_marker, MAX_SYMLINK_HOPS)
    } else {
        resolve_git_pointer_parent_roots(dir, &git_marker, MAX_SYMLINK_HOPS)
    } {
        Ok(roots) => roots,
        Err((path, reason)) => {
            return GitWalkAction::Triggered(SentinelCheck::indeterminate(path, reason));
        }
    };
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    state
        .active_git_files
        .push((canon_marker.clone(), canon_dir));
    let outcome = walk_linked_roots(linked_roots, depth, state);
    state.active_git_files.pop();
    if matches!(outcome, GitWalkAction::Continue) {
        state.visited_git_files.insert(canon_marker);
    }
    outcome
}

fn walk_linked_roots(
    linked_roots: Vec<PathBuf>,
    depth: usize,
    state: &mut WalkState<'_>,
) -> GitWalkAction {
    for linked_root in linked_roots {
        state.record(&linked_root, "git_pointer_parent_root", None);
        if depth >= MAX_GIT_POINTER_DEPTH {
            return GitWalkAction::Triggered(SentinelCheck::indeterminate(
                linked_root,
                "git worktree/submodule pointer depth exceeded",
            ));
        }
        if state.visited_roots.contains(&linked_root) {
            continue;
        }
        let check = check_no_egress_inner(&linked_root, depth + 1, state);
        if check.is_blocked() {
            return GitWalkAction::Triggered(check);
        }
        state.visited_roots.insert(linked_root);
    }
    GitWalkAction::Continue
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

    #[test]
    fn broken_and_nondir_git_pointers_return_indeterminate() {
        let tmp = TempDir::new().expect("tempdir");
        let regular_file = tmp.path().join("plain-file");
        fs::write(&regular_file, "not a directory").expect("write regular file");

        // 1. Missing gitdir, `..` through missing dir, and non-directory gitdir all fail closed.
        for (name, line) in [
            (
                "missing-gitdir-wt",
                "../does-not-exist/worktrees/w1".to_owned(),
            ),
            ("dotdot-missing-wt", "missing-sub/..".to_owned()),
            ("file-gitdir-wt", regular_file.display().to_string()),
        ] {
            let wt = tmp.path().join(name);
            fs::create_dir_all(&wt).expect("mkdir wt");
            fs::write(wt.join(".git"), format!("gitdir: {line}\n")).expect("write .git");
            let check = check_no_egress_sentinel(&wt);
            assert!(
                matches!(check, SentinelCheck::Indeterminate { .. }),
                "{name} must return Indeterminate, got: {check:?}"
            );
        }

        // 2. Broken (missing) and non-directory commondir targets both return Indeterminate.
        for (name, commondir_target) in [
            ("bad-common", "../nonexistent-common".to_owned()),
            ("file-common", regular_file.display().to_string()),
        ] {
            let wt = tmp.path().join(format!("{name}-wt"));
            let gitdir = tmp.path().join(format!("{name}-gitdir"));
            fs::create_dir_all(&wt).expect("mkdir wt");
            fs::create_dir_all(&gitdir).expect("mkdir gitdir");
            fs::write(gitdir.join("commondir"), format!("{commondir_target}\n"))
                .expect("write commondir");
            fs::write(wt.join(".git"), format!("gitdir: {}\n", gitdir.display()))
                .expect("write .git");
            let check = check_no_egress_sentinel(&wt);
            assert!(
                matches!(check, SentinelCheck::Indeterminate { .. }),
                "{name} must return Indeterminate, got: {check:?}"
            );
        }

        // 3. Valid clean worktree with existing gitdir + commondir dirs remains Clear.
        let clean_repo = tmp.path().join("clean-repo");
        let clean_wt_gitdir = clean_repo.join(".git/worktrees/w1");
        let clean_wt = tmp.path().join("clean-wt");
        fs::create_dir_all(&clean_wt_gitdir).expect("clean wt gitdir");
        fs::write(clean_wt_gitdir.join("commondir"), "../..\n").expect("clean commondir");
        fs::create_dir_all(&clean_wt).expect("clean wt");
        fs::write(
            clean_wt.join(".git"),
            format!("gitdir: {}\n", clean_wt_gitdir.display()),
        )
        .expect("clean wt .git");
        assert_eq!(check_no_egress_sentinel(&clean_wt), SentinelCheck::Clear);
    }

    #[test]
    fn cyclic_git_pointers_return_indeterminate() {
        let tmp = TempDir::new().expect("tempdir");

        let self_cycle = tmp.path().join("self-cycle");
        fs::create_dir_all(&self_cycle).expect("self cycle");
        fs::write(self_cycle.join(".git"), "gitdir: .\n").expect("write self cycle");
        assert!(matches!(
            check_no_egress_sentinel(&self_cycle),
            SentinelCheck::Indeterminate { .. }
        ));

        let cyc_a = tmp.path().join("cyc-a");
        let cyc_b = tmp.path().join("cyc-b");
        let lasso = tmp.path().join("lasso-start");
        fs::create_dir_all(&cyc_a).expect("cyc a");
        fs::create_dir_all(&cyc_b).expect("cyc b");
        fs::create_dir_all(&lasso).expect("lasso");
        fs::write(cyc_a.join(".git"), "gitdir: ../cyc-b\n").expect("cyc a .git");
        fs::write(cyc_b.join(".git"), "gitdir: ../cyc-a\n").expect("cyc b .git");
        fs::write(lasso.join(".git"), "gitdir: ../cyc-a\n").expect("lasso .git");
        assert!(matches!(
            check_no_egress_sentinel(&cyc_a),
            SentinelCheck::Indeterminate { .. }
        ));
        assert!(matches!(
            check_no_egress_sentinel(&lasso),
            SentinelCheck::Indeterminate { .. }
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let loop_a = tmp.path().join("gitdir-loop-a");
            let loop_b = tmp.path().join("gitdir-loop-b");
            symlink(&loop_b, &loop_a).expect("loop a");
            symlink(&loop_a, &loop_b).expect("loop b");
            let sym_loop_wt = tmp.path().join("sym-loop-wt");
            fs::create_dir_all(&sym_loop_wt).expect("sym loop wt");
            fs::write(
                sym_loop_wt.join(".git"),
                format!("gitdir: {}\n", loop_a.display()),
            )
            .expect("sym loop .git");
            assert!(matches!(
                check_no_egress_sentinel(&sym_loop_wt),
                SentinelCheck::Indeterminate { .. }
            ));
        }

        // Indirect two-hop cycle via subdirectories must still return Indeterminate.
        let ind_a = tmp.path().join("ind-a");
        let ind_a_sub = ind_a.join("sub");
        let ind_b = tmp.path().join("ind-b");
        let ind_b_sub = ind_b.join("sub");
        fs::create_dir_all(&ind_a_sub).expect("ind a sub");
        fs::create_dir_all(&ind_b_sub).expect("ind b sub");
        fs::write(ind_a.join(".git"), "gitdir: ../ind-b/sub\n").expect("ind a .git");
        fs::write(ind_b.join(".git"), "gitdir: ../ind-a/sub\n").expect("ind b .git");
        assert!(matches!(
            check_no_egress_sentinel(&ind_a),
            SentinelCheck::Indeterminate { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn linked_worktree_through_symlinked_dot_git_enforces_parent_no_egress() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let ext_gitdata = tmp.path().join("ext/gitdata");
        let ext_wt_gitdir = ext_gitdata.join("worktrees/w1");
        fs::create_dir_all(&ext_wt_gitdir).expect("ext wt gitdir");
        fs::write(ext_wt_gitdir.join("commondir"), "../..\n").expect("commondir");

        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).expect("repo");
        symlink(&ext_gitdata, repo.join(".git")).expect("symlink repo/.git -> ext/gitdata");
        fs::create_dir_all(repo.join(".engram")).expect("repo .engram");
        fs::write(repo.join(".engram/no-egress"), "").expect("repo sentinel");

        let wt = tmp.path().join("wt");
        let wt_sub = wt.join("src");
        fs::create_dir_all(&wt_sub).expect("wt sub");
        fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", repo.join(".git/worktrees/w1").display()),
        )
        .expect("wt .git");

        let check = check_no_egress_sentinel(&wt);
        assert!(
            matches!(check, SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")),
            "linked worktree through symlinked repo/.git must find repo/.engram/no-egress, got: {check:?}"
        );
        assert!(check.is_blocked());

        let sub_check = check_no_egress_sentinel(&wt_sub);
        assert!(
            matches!(sub_check, SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")),
            "subdir in linked worktree must find repo/.engram/no-egress, got: {sub_check:?}"
        );

        // Relative gitdir through symlinked repo/.git must also enforce repo/.engram/no-egress.
        let rel_wt = tmp.path().join("rel-wt");
        fs::create_dir_all(&rel_wt).expect("rel wt");
        fs::write(rel_wt.join(".git"), "gitdir: ../repo/.git/worktrees/w1\n").expect("rel wt .git");
        let rel_check = check_no_egress_sentinel(&rel_wt);
        assert!(
            matches!(rel_check, SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")),
            "relative linked worktree through symlinked repo/.git must block, got: {rel_check:?}"
        );
    }

    #[test]
    fn separate_git_dir_inside_worktree_is_clear_and_enforces_sentinel() {
        let tmp = TempDir::new().expect("tempdir");
        let repo = tmp.path().join("sep-repo");
        let metadata = repo.join("metadata");
        let src = repo.join("src");
        fs::create_dir_all(&metadata).expect("metadata");
        fs::create_dir_all(&src).expect("src");
        fs::write(repo.join(".git"), "gitdir: metadata\n").expect("sep .git");

        assert_eq!(
            check_no_egress_sentinel(&repo),
            SentinelCheck::Clear,
            "valid separate-git-dir inside worktree must not be flagged as cyclic"
        );
        assert_eq!(
            check_no_egress_sentinel(&src),
            SentinelCheck::Clear,
            "subdir of separate-git-dir repo must be Clear"
        );

        // Linked worktree attached to separate-git-dir repo fails closed until core.worktree is set.
        let wt_gitdir = metadata.join("worktrees/w1");
        let wt = tmp.path().join("sep-wt");
        fs::create_dir_all(&wt_gitdir).expect("wt gitdir");
        fs::write(wt_gitdir.join("commondir"), "../..\n").expect("wt commondir");
        fs::create_dir_all(&wt).expect("wt");
        fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .expect("wt .git");
        assert!(
            matches!(
                check_no_egress_sentinel(&wt),
                SentinelCheck::Indeterminate { .. }
            ),
            "linked worktree of separate-git-dir repo without core.worktree must fail closed"
        );

        // Once metadata/config declares core.worktree, the linked worktree resolves the main repo cleanly.
        fs::write(metadata.join("config"), "[core]\n\tworktree = ..\n")
            .expect("write core.worktree");
        assert_eq!(
            check_no_egress_sentinel(&wt),
            SentinelCheck::Clear,
            "linked worktree of separate-git-dir repo with core.worktree must be Clear without sentinel"
        );

        // Adding repo/.engram/no-egress must block both repo and its linked worktree.
        fs::create_dir_all(repo.join(".engram")).expect("engram");
        fs::write(repo.join(".engram/no-egress"), "").expect("sentinel");
        assert!(matches!(
            check_no_egress_sentinel(&repo),
            SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
        ));
        assert!(matches!(
            check_no_egress_sentinel(&src),
            SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
        ));
        assert!(matches!(
            check_no_egress_sentinel(&wt),
            SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn external_moved_symlinked_dot_git_linked_worktree_fails_closed_unless_core_worktree_configured()
     {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let external_gitdata = tmp.path().join("external/gitdata");
        let wt_gitdir = external_gitdata.join("worktrees/wt");
        fs::create_dir_all(&wt_gitdir).expect("external wt gitdir");
        fs::write(wt_gitdir.join("commondir"), "../..\n").expect("commondir");
        fs::write(
            external_gitdata.join("config"),
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n",
        )
        .expect("git config without core.worktree");

        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).expect("repo");
        symlink(&external_gitdata, repo.join(".git")).expect("symlink repo/.git");
        fs::create_dir_all(repo.join(".engram")).expect("repo .engram");
        fs::write(repo.join(".engram/no-egress"), "").expect("repo sentinel");

        // Exact Git behavior: `git -C repo worktree add` resolves the symlink and writes
        // `wt/.git` pointing directly to `external/gitdata/worktrees/wt` (no `.git` in path).
        let wt = tmp.path().join("wt");
        fs::create_dir_all(&wt).expect("wt");
        fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .expect("wt .git");

        let check = check_no_egress_sentinel(&wt);
        assert!(
            matches!(check, SentinelCheck::Indeterminate { .. }),
            "linked worktree with non-.git commondir and no core.worktree must fail closed (Indeterminate), got: {check:?}"
        );
        assert!(check.is_blocked());

        // When external/gitdata/config explicitly sets `core.worktree = <repo>`, the main repo
        // sentinel is resolved and returns Found (Blocked).
        fs::write(
            external_gitdata.join("config"),
            format!(
                "[core]\n\trepositoryformatversion = 0\n\tworktree = {}\n",
                repo.display()
            ),
        )
        .expect("git config with absolute core.worktree");
        let blocked_abs = check_no_egress_sentinel(&wt);
        assert!(
            matches!(blocked_abs, SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")),
            "linked worktree with core.worktree pointing to protected repo must return Found, got: {blocked_abs:?}"
        );
        assert!(blocked_abs.is_blocked());

        // Relative core.worktree (resolved relative to commondir) must also enforce parent sentinel.
        fs::write(
            external_gitdata.join("config"),
            "[core]\n\tworktree = ../../repo\n",
        )
        .expect("git config with relative core.worktree");
        let blocked_rel = check_no_egress_sentinel(&wt);
        assert!(
            matches!(blocked_rel, SentinelCheck::Found(ref p) if p.ends_with(".engram/no-egress")),
            "linked worktree with relative core.worktree must return Found, got: {blocked_rel:?}"
        );

        // Broken core.worktree must fail closed (Indeterminate).
        fs::write(
            external_gitdata.join("config"),
            "[core]\n\tworktree = ../../nonexistent-repo\n",
        )
        .expect("git config with broken core.worktree");
        let broken_check = check_no_egress_sentinel(&wt);
        assert!(
            matches!(broken_check, SentinelCheck::Indeterminate { .. }),
            "broken core.worktree must fail closed, got: {broken_check:?}"
        );
    }

    #[test]
    fn myelum_no_egress_sentinel_enforced_across_ancestors_and_linked_worktrees() {
        let tmp = TempDir::new().expect("tempdir");
        let parent_repo = tmp.path().join("parent-repo");
        let nested = parent_repo.join("crates/core/src");
        let git_wt_dir = parent_repo.join(".git/worktrees/feature-a");
        fs::create_dir_all(&nested).expect("nested");
        fs::create_dir_all(&git_wt_dir).expect("git_wt_dir");
        fs::write(git_wt_dir.join("commondir"), "../..\n").expect("commondir");
        fs::create_dir_all(parent_repo.join(".myelum")).expect(".myelum");
        fs::write(parent_repo.join(".myelum/no-egress"), "").expect("myelum sentinel");

        let nested_check = check_no_egress_sentinel(&nested);
        assert!(
            matches!(nested_check, SentinelCheck::Found(ref p) if p.ends_with(".myelum/no-egress")),
            "nested dir must find ancestor .myelum/no-egress, got: {nested_check:?}"
        );

        let wt = tmp.path().join("linked-wt");
        let wt_sub = wt.join("sub");
        fs::create_dir_all(&wt_sub).expect("wt_sub");
        fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", git_wt_dir.display()),
        )
        .expect("wt .git");
        let wt_check = check_no_egress_sentinel(&wt_sub);
        assert!(
            matches!(wt_check, SentinelCheck::Found(ref p) if p.ends_with(".myelum/no-egress")),
            "linked worktree must inherit parent repo .myelum/no-egress, got: {wt_check:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_myelum_sentinel_dir_and_symlink_target_fail_closed() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = TempDir::new().expect("tempdir");
        let protected = tmp.path().join("protected");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(protected.join(".git")).expect("protected .git");
        fs::create_dir_all(protected.join(".myelum")).expect("protected .myelum");
        fs::write(protected.join(".myelum/no-egress"), "").expect("sentinel");
        fs::create_dir_all(&outside).expect("outside");

        let link = outside.join("alias");
        symlink(&protected, &link).expect("symlink");
        let sym_check = check_no_egress_sentinel(&link);
        assert!(
            matches!(sym_check, SentinelCheck::Found(ref p) if p.ends_with(".myelum/no-egress")),
            "symlink to .myelum/no-egress repo must block, got: {sym_check:?}"
        );

        // Unreadable `.myelum` directory fails closed as Indeterminate (skipped if running as root).
        let locked_repo = tmp.path().join("locked");
        let locked_myelum = locked_repo.join(".myelum");
        fs::create_dir_all(locked_repo.join(".git")).expect("locked .git");
        fs::create_dir_all(&locked_myelum).expect("locked .myelum");
        fs::set_permissions(&locked_myelum, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let res = check_no_egress_sentinel(&locked_repo);
        let _ = fs::set_permissions(&locked_myelum, fs::Permissions::from_mode(0o700));
        if unsafe_is_non_root(&locked_myelum) {
            assert!(
                matches!(res, SentinelCheck::Indeterminate { .. }),
                "unreadable .myelum dir must fail closed as Indeterminate, got: {res:?}"
            );
        }
    }

    #[cfg(unix)]
    fn unsafe_is_non_root(dir: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt as _;
        let probe = dir.join("probe-perm-test");
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o000));
        let denied = fs::symlink_metadata(&probe)
            .err()
            .is_some_and(|e| e.kind() == ErrorKind::PermissionDenied);
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        denied
    }
}
