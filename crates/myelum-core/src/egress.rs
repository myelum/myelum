//! Shared zero-egress offline guard for all `myelum` crates.
//!
//! Enforces `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, and `ENGRAM_RERANK_OFFLINE`
//! environment flags plus per-repository `.engram/no-egress` sentinels using
//! OS-accurate symlink-before-`..` resolution and lexical ancestry up to the
//! enclosing `.git` root, failing closed on indeterminate filesystem or CWD errors.

use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

/// Unified environment variable forcing zero-egress offline mode across all `myelum` commands.
pub const MYELUM_OFFLINE_ENV: &str = "MYELUM_OFFLINE";

/// Environment variable forcing zero-egress offline mode across Engram and Decide tools.
pub const DECIDE_OFFLINE_ENV: &str = "DECIDE_OFFLINE";

/// Alias environment variable used by Engram hooks to force zero-egress offline mode.
pub const ENGRAM_RERANK_OFFLINE_ENV: &str = "ENGRAM_RERANK_OFFLINE";

/// Relative per-repo sentinel path that automatically enforces zero-egress offline mode.
pub const NO_EGRESS_SENTINEL: &str = ".engram/no-egress";

/// Maximum symlink hops followed during filesystem-aware path resolution (matches Linux SYMLOOP_MAX).
const MAX_SYMLINK_HOPS: usize = 40;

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

/// Return `true` if `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, or `ENGRAM_RERANK_OFFLINE` is enabled
/// (or non-UTF-8, failing closed).
#[must_use]
pub fn is_offline_env() -> bool {
    offline_env_reason_with_env(|name| std::env::var_os(name)).is_some()
}

/// Enforce shared zero-egress offline controls before any DNS resolution or HTTP execution.
pub fn check_egress_allowed() -> Result<(), String> {
    check_egress_allowed_with(|name| std::env::var_os(name), std::env::current_dir())
}

/// Check both `cwd` and (when pointing to the same directory) `PWD` for `.engram/no-egress`,
/// failing closed on invalid or unverifiable `PWD` values so symlink-out shells cannot bypass
/// an enclosing repository's zero-egress sentinel.
#[must_use]
pub fn check_cwd_and_pwd_sentinel_with<F>(cwd: &Path, env_lookup: F) -> SentinelCheck
where
    F: Fn(&str) -> Option<OsString>,
{
    match check_no_egress_sentinel(cwd) {
        SentinelCheck::Clear => {}
        triggered => return triggered,
    }
    if let Some(pwd_os) = env_lookup("PWD")
        && !pwd_os.is_empty()
    {
        if pwd_os.to_str().is_none() {
            return SentinelCheck::Indeterminate {
                path: PathBuf::from("PWD"),
                reason: "PWD is not valid UTF-8".to_owned(),
            };
        }
        let pwd = PathBuf::from(pwd_os);
        if !pwd.is_absolute() {
            return SentinelCheck::Indeterminate {
                path: pwd,
                reason: "cannot verify relative PWD".to_owned(),
            };
        }
        match compare_directories(&pwd, cwd) {
            DirCompare::Same => return check_no_egress_sentinel(&pwd),
            DirCompare::Different => {}
            DirCompare::Indeterminate(reason) => {
                return SentinelCheck::Indeterminate {
                    path: pwd,
                    reason: format!("cannot verify PWD: {reason}"),
                };
            }
        }
    }
    SentinelCheck::Clear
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

/// Check BOTH OS-accurate component-by-component resolved ancestry (following symlinks
/// before collapsing `..`) AND lexical ancestry of `start_path` for `.engram/no-egress`,
/// stopping at `.git` root and failing closed on indeterminate filesystem errors.
#[must_use]
pub fn check_no_egress_sentinel(start_path: &Path) -> SentinelCheck {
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
    match walk_ancestors_for_sentinel(&lexical) {
        SentinelCheck::Clear => {}
        triggered => return triggered,
    }

    let mut hops = 0usize;
    let mut visited_points = Vec::new();
    let fs_resolved = match resolve_fs_aware(&raw_abs, &mut hops, &mut visited_points) {
        Ok(resolved) => resolved,
        Err((path, reason)) => return SentinelCheck::Indeterminate { path, reason },
    };

    for candidate in visited_points
        .into_iter()
        .chain(std::iter::once(fs_resolved))
    {
        match walk_ancestors_for_sentinel(&candidate) {
            SentinelCheck::Clear => {}
            triggered => return triggered,
        }
    }

    SentinelCheck::Clear
}

fn resolve_fs_aware(
    path: &Path,
    hops: &mut usize,
    visited: &mut Vec<PathBuf>,
) -> Result<PathBuf, (PathBuf, String)> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.as_os_str().is_empty() {
                    visited.push(cur.clone());
                }
                let _ = cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                cur = resolve_normal_component(cur, hops, visited)?;
            }
        }
    }
    Ok(cur)
}

fn resolve_normal_component(
    cur: PathBuf,
    hops: &mut usize,
    visited: &mut Vec<PathBuf>,
) -> Result<PathBuf, (PathBuf, String)> {
    match fs::symlink_metadata(&cur) {
        Ok(meta) if meta.file_type().is_symlink() => {
            *hops += 1;
            if *hops > MAX_SYMLINK_HOPS {
                return Err((cur, "symlink loop detected (too many hops)".to_owned()));
            }
            visited.push(cur.clone());
            let target = fs::read_link(&cur)
                .map_err(|err| (cur.clone(), format!("read_link failed: {err}")))?;
            let next_path = if target.is_absolute() {
                target
            } else {
                cur.parent().unwrap_or_else(|| Path::new("")).join(target)
            };
            let resolved = resolve_fs_aware(&next_path, hops, visited)?;
            visited.push(resolved.clone());
            Ok(resolved)
        }
        Ok(_) => Ok(cur),
        Err(err) if is_absent_error(&err) => Ok(cur),
        Err(err) => Err((cur, err.to_string())),
    }
}

fn walk_ancestors_for_sentinel(start: &Path) -> SentinelCheck {
    for dir in start.ancestors() {
        if dir.as_os_str().is_empty() {
            continue;
        }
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
        let sentinel = dir.join(".engram").join("no-egress");
        match fs::symlink_metadata(&sentinel) {
            Ok(_) => return SentinelCheck::Found(sentinel),
            Err(err) if is_absent_error(&err) => {}
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: sentinel,
                    reason: err.to_string(),
                };
            }
        }

        if dir_is_symlink {
            continue;
        }
        let git_marker = dir.join(".git");
        match fs::symlink_metadata(&git_marker) {
            Ok(_) => break,
            Err(err) if is_absent_error(&err) => {}
            Err(err) => {
                return SentinelCheck::Indeterminate {
                    path: git_marker,
                    reason: err.to_string(),
                };
            }
        }
    }
    SentinelCheck::Clear
}

fn is_absent_error(err: &io::Error) -> bool {
    matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum DirCompare {
    Same,
    Different,
    Indeterminate(String),
}

fn compare_directories(pwd: &Path, cwd: &Path) -> DirCompare {
    let mp = match fs::metadata(pwd) {
        Ok(m) => m,
        Err(err) => return DirCompare::Indeterminate(format!("metadata failed: {err}")),
    };
    if !mp.is_dir() {
        return DirCompare::Indeterminate("path is not a directory".to_owned());
    }
    let mc = match fs::metadata(cwd) {
        Ok(m) => m,
        Err(err) => {
            return DirCompare::Indeterminate(format!(
                "metadata failed for current_dir {}: {err}",
                cwd.display()
            ));
        }
    };
    if !mc.is_dir() {
        return DirCompare::Indeterminate(format!(
            "current_dir {} is not a directory",
            cwd.display()
        ));
    }
    compare_verified_dirs(pwd, &mp, cwd, &mc)
}

#[cfg(unix)]
fn compare_verified_dirs(
    _pwd: &Path,
    mp: &fs::Metadata,
    _cwd: &Path,
    mc: &fs::Metadata,
) -> DirCompare {
    use std::os::unix::fs::MetadataExt;
    if mp.dev() == mc.dev() && mp.ino() == mc.ino() {
        DirCompare::Same
    } else {
        DirCompare::Different
    }
}

#[cfg(not(unix))]
fn compare_verified_dirs(
    pwd: &Path,
    _mp: &fs::Metadata,
    cwd: &Path,
    _mc: &fs::Metadata,
) -> DirCompare {
    compare_by_canonicalize(pwd, cwd)
}

#[cfg(any(not(unix), test))]
fn compare_by_canonicalize(pwd: &Path, cwd: &Path) -> DirCompare {
    let cp = match fs::canonicalize(pwd) {
        Ok(p) => p,
        Err(err) => return DirCompare::Indeterminate(format!("canonicalize failed: {err}")),
    };
    let cc = match fs::canonicalize(cwd) {
        Ok(p) => p,
        Err(err) => {
            return DirCompare::Indeterminate(format!(
                "canonicalize failed for current_dir {}: {err}",
                cwd.display()
            ));
        }
    };
    if cp == cc {
        DirCompare::Same
    } else {
        DirCompare::Different
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn offline_env_honors_myelum_decide_and_engram_vars() {
        for var in [
            MYELUM_OFFLINE_ENV,
            DECIDE_OFFLINE_ENV,
            ENGRAM_RERANK_OFFLINE_ENV,
        ] {
            let reason =
                offline_env_reason_with_env(|name| (name == var).then(|| OsString::from("1")));
            assert_eq!(
                reason.as_deref(),
                Some(format!("offline mode enabled via {var}=1").as_str())
            );
        }
        assert!(
            offline_env_reason_with_env(|name| {
                (name == MYELUM_OFFLINE_ENV).then(|| OsString::from("false"))
            })
            .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn sentinel_detects_direct_nested_and_symlinked_no_egress() {
        use std::os::unix::fs::symlink;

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

        let link_out = protected.join("link-out");
        symlink(&open, &link_out).expect("symlink out");
        assert!(check_no_egress_sentinel(&link_out).is_blocked());
        assert_eq!(compare_by_canonicalize(&link_out, &open), DirCompare::Same);
    }
}
