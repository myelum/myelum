//! Root-confined file opening (`openat` + `O_NOFOLLOW` + `O_NONBLOCK` on Unix), uniform
//! `.gitignore` + non-overridable exclusion enforcement, OS directory-entry `pathKey` recovery,
//! and before/after handle-identity verification (`ARCHITECTURE.md:159, 176`).

#[cfg(unix)]
use std::fs::File;
use std::fs::Metadata;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::contract::{DomainError, ErrorCode, SkippedCounts, limits};
pub use crate::source::policy::{
    IgnoreDecision, RepoIgnoreCache, SourceLanguage, is_excluded_relative_path,
    is_ignored_by_repo_policy, language_for_path,
};
pub(crate) use crate::source::policy::{MAX_IGNORE_FILE_BYTES, is_excluded_dir_name};
#[cfg(not(unix))]
use crate::store::path_fs_identity;
#[cfg(not(unix))]
mod fallback;
#[cfg(unix)]
mod unix_walk;
#[cfg(not(unix))]
use fallback::{read_confined_fallback, resolve_confined_fallback, stat_confined_fallback};
#[cfg(unix)]
use unix_walk::walk_to_parent_unix;

/// Hard file input cap for L2 hashing and tree-sitter parsing (1 MiB).
pub const MAX_SOURCE_FILE_BYTES: u64 = 1_048_576;

/// Reason a candidate file was skipped during inspection or indexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileSkipReason {
    Missing,
    Denied,
    TooLarge,
    NonUtf8,
    Secret,
    ParseError,
    Raced,
    Unsupported,
}

impl FileSkipReason {
    /// Increments the matching counter on a wire `SkippedCounts` breakdown.
    pub fn record(self, skipped: &mut SkippedCounts) {
        match self {
            Self::Denied => skipped.denied += 1,
            Self::TooLarge => skipped.too_large += 1,
            Self::NonUtf8 => skipped.non_utf8 += 1,
            Self::Secret => skipped.secret += 1,
            Self::ParseError => skipped.parse_error += 1,
            Self::Raced => skipped.busy += 1,
            Self::Missing | Self::Unsupported => {}
        }
    }
}

/// Verified working-file bytes and stable handle identity read under a registered root.
#[derive(Debug, Clone)]
pub struct VerifiedFileRead {
    pub path_key: String,
    pub handle_identity: String,
    pub size: u64,
    pub mtime_ns: i64,
    pub bytes: Vec<u8>,
}

/// Verified root-confined metadata for a regular file whose exact OS spelling matches `rel_path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfinedFileStat {
    pub size: u64,
    pub mtime_ns: i64,
    pub handle_identity: String,
}

/// Verified handle bound to a registered worktree root directory for the lifetime of `SourceEngine`.
pub struct RootHandle {
    path: PathBuf,
    fs_identity: String,
    #[cfg(unix)]
    dir_fd: rustix::fd::OwnedFd,
}

impl RootHandle {
    /// Opens the registered root directory descriptor (no symlink follow on Unix) and
    /// authenticates the opened descriptor directly against the ledger's stored `expected_fs_identity`.
    pub fn open(root_path: PathBuf, expected_fs_identity: &str) -> Result<Self, DomainError> {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, fstat, open};
            let fd = open(
                &root_path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|_| {
                DomainError::new(
                    ErrorCode::UnregisteredRoot,
                    "failed opening registered root directory handle",
                )
            })?;
            let st = fstat(&fd).map_err(|_| {
                DomainError::new(ErrorCode::IoError, "failed stating registered root handle")
            })?;
            let fd_id = format!("unix:{}:{}", st.st_dev, st.st_ino);
            if fd_id != expected_fs_identity {
                return Err(DomainError::new(
                    ErrorCode::UnregisteredRoot,
                    "opened root directory descriptor does not match registered root identity",
                ));
            }
            Ok(Self {
                path: root_path,
                fs_identity: fd_id,
                dir_fd: fd,
            })
        }
        #[cfg(not(unix))]
        {
            let fs_identity = path_fs_identity(&root_path)?;
            if fs_identity != expected_fs_identity {
                return Err(DomainError::new(
                    ErrorCode::UnregisteredRoot,
                    "root directory identity does not match registered root",
                ));
            }
            Ok(Self {
                path: root_path,
                fs_identity,
            })
        }
    }

    /// Returns the registered canonical root path (for `gix` and walker configuration).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the bound filesystem identity observed when the root handle opened.
    #[must_use]
    pub fn fs_identity(&self) -> &str {
        &self.fs_identity
    }

    /// Borrows the authenticated root directory file descriptor on Unix for confined `openat`.
    #[cfg(unix)]
    #[must_use]
    pub(crate) fn dir_fd(&self) -> rustix::fd::BorrowedFd<'_> {
        use rustix::fd::AsFd;
        self.dir_fd.as_fd()
    }
}

enum IgnoreCheck<'a> {
    Skip,
    Direct(Option<&'a Path>),
    Cached(&'a mut RepoIgnoreCache),
}

impl<'a> IgnoreCheck<'a> {
    fn from_option(opt: Option<Option<&'a Path>>) -> Self {
        match opt {
            Some(common) => Self::Direct(common),
            None => Self::Skip,
        }
    }

    fn is_ignored(&mut self, root: &Path, exact_key: &str) -> bool {
        match self {
            Self::Skip => false,
            Self::Direct(common) => is_ignored_by_repo_policy(root, *common, exact_key),
            Self::Cached(cache) => cache.is_ignored(exact_key),
        }
    }
}

/// Reads and verifies a root-confined source file from an open `RootHandle`, enforcing uniform
/// ignore policy (when `ignore_policy` is `Some`), symlink/FIFO/reparse rejection,
/// 1 MiB cap, and before/after handle identity checks (`ARCHITECTURE.md:159, 176`).
pub fn read_confined_file(
    root: &RootHandle,
    rel_path: &str,
    require_utf8: bool,
    ignore_policy: Option<Option<&Path>>,
) -> Result<VerifiedFileRead, FileSkipReason> {
    read_confined_file_inner(
        root,
        rel_path,
        require_utf8,
        IgnoreCheck::from_option(ignore_policy),
    )
}

/// Reads and verifies a root-confined source file using a per-operation `RepoIgnoreCache`.
pub(crate) fn read_confined_file_with_cache(
    root: &RootHandle,
    rel_path: &str,
    require_utf8: bool,
    ignore_cache: &mut RepoIgnoreCache,
) -> Result<VerifiedFileRead, FileSkipReason> {
    read_confined_file_inner(
        root,
        rel_path,
        require_utf8,
        IgnoreCheck::Cached(ignore_cache),
    )
}

fn read_confined_file_inner(
    root: &RootHandle,
    rel_path: &str,
    require_utf8: bool,
    ignore_check: IgnoreCheck<'_>,
) -> Result<VerifiedFileRead, FileSkipReason> {
    validate_rel_path_syntax(rel_path)?;

    #[cfg(unix)]
    {
        read_confined_unix(root, rel_path, require_utf8, ignore_check)
    }
    #[cfg(not(unix))]
    {
        read_confined_fallback(root, rel_path, require_utf8, ignore_check)
    }
}

/// Resolves exact OS directory-entry spelling relative to an open `RootHandle`.
pub fn resolve_confined_spelling(
    root: &RootHandle,
    rel_path: &str,
    ignore_policy: Option<Option<&Path>>,
) -> Result<String, FileSkipReason> {
    resolve_confined_spelling_inner(root, rel_path, IgnoreCheck::from_option(ignore_policy))
}

/// Resolves exact OS directory-entry spelling using a per-operation `RepoIgnoreCache`.
pub(crate) fn resolve_confined_spelling_with_cache(
    root: &RootHandle,
    rel_path: &str,
    ignore_cache: &mut RepoIgnoreCache,
) -> Result<String, FileSkipReason> {
    resolve_confined_spelling_inner(root, rel_path, IgnoreCheck::Cached(ignore_cache))
}

/// Walks from `root`'s authenticated directory handle component-by-component without following
/// symlinks/junctions, verifies exact OS directory-entry spelling (`exact_key == rel_path`) and
/// regular-file type, and returns `(size, mtime_ns, handle_identity)` without reading file bytes.
pub(crate) fn stat_confined_regular_file(
    root: &RootHandle,
    rel_path: &str,
) -> Result<ConfinedFileStat, FileSkipReason> {
    validate_rel_path_syntax(rel_path)?;

    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, FileType, statat};
        let (parent_fd, leaf_name, exact_key) = walk_to_parent_unix(&root.dir_fd, rel_path)?;
        if exact_key != rel_path {
            return Err(FileSkipReason::Denied);
        }
        let st = statat(&parent_fd, leaf_name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(map_errno_to_skip)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(FileSkipReason::Denied);
        }
        let size = u64::try_from(st.st_size).map_err(|_| FileSkipReason::Denied)?;
        Ok(ConfinedFileStat {
            size,
            mtime_ns: stat_mtime_ns(&st),
            handle_identity: format!("unix:{}:{}", st.st_dev, st.st_ino),
        })
    }
    #[cfg(not(unix))]
    {
        stat_confined_fallback(root.path(), rel_path)
    }
}

fn resolve_confined_spelling_inner(
    root: &RootHandle,
    rel_path: &str,
    mut ignore_check: IgnoreCheck<'_>,
) -> Result<String, FileSkipReason> {
    validate_rel_path_syntax(rel_path)?;

    #[cfg(unix)]
    {
        let (_, _, exact_key) = walk_to_parent_unix(&root.dir_fd, rel_path)?;
        check_resolved_key(&exact_key, root.path(), &mut ignore_check)?;
        Ok(exact_key)
    }
    #[cfg(not(unix))]
    {
        let (_, exact_key) = resolve_confined_fallback(root.path(), rel_path)?;
        check_resolved_key(&exact_key, root.path(), &mut ignore_check)?;
        Ok(exact_key)
    }
}

pub(crate) fn validate_rel_path_syntax(rel_path: &str) -> Result<(), FileSkipReason> {
    if rel_path.is_empty()
        || rel_path.len() > limits::PATH
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
        || rel_path.contains(':')
    {
        return Err(FileSkipReason::Denied);
    }
    if is_excluded_relative_path(rel_path) {
        return Err(FileSkipReason::Denied);
    }
    for comp in rel_path.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(FileSkipReason::Denied);
        }
    }
    Ok(())
}

fn check_resolved_key(
    exact_key: &str,
    root: &Path,
    ignore_check: &mut IgnoreCheck<'_>,
) -> Result<(), FileSkipReason> {
    if exact_key.len() > limits::PATH || is_excluded_relative_path(exact_key) {
        return Err(FileSkipReason::Denied);
    }
    if ignore_check.is_ignored(root, exact_key) {
        return Err(FileSkipReason::Denied);
    }
    Ok(())
}

#[cfg(unix)]
fn read_confined_unix(
    root: &RootHandle,
    rel_path: &str,
    require_utf8: bool,
    mut ignore_check: IgnoreCheck<'_>,
) -> Result<VerifiedFileRead, FileSkipReason> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, statat};

    let (parent_fd, leaf_name, exact_key) = walk_to_parent_unix(&root.dir_fd, rel_path)?;
    check_resolved_key(&exact_key, root.path(), &mut ignore_check)?;

    // Open leaf relative to opened parent directory FD: never follow symlinks, never block on FIFO.
    let leaf_fd = openat(
        &parent_fd,
        leaf_name.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_errno_to_skip)?;

    let before = fstat(&leaf_fd).map_err(map_errno_to_skip)?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile {
        return Err(FileSkipReason::Denied);
    }
    let before_size = u64::try_from(before.st_size).map_err(|_| FileSkipReason::Denied)?;
    if before_size > MAX_SOURCE_FILE_BYTES {
        return Err(FileSkipReason::TooLarge);
    }
    let before_id = format!("unix:{}:{}", before.st_dev, before.st_ino);
    let before_mtime = stat_mtime_ns(&before);

    let file = File::from(leaf_fd);
    let mut buf = Vec::with_capacity(usize::try_from(before_size).unwrap_or(0).min(65_536));
    let mut handle = file.take(MAX_SOURCE_FILE_BYTES + 1);
    handle.read_to_end(&mut buf).map_err(map_io_to_skip)?;
    if (buf.len() as u64) > MAX_SOURCE_FILE_BYTES {
        return Err(FileSkipReason::TooLarge);
    }
    let file = handle.into_inner();

    let after = fstat(&file).map_err(map_errno_to_skip)?;
    // Revalidate the full root-relative binding from the authenticated root FD to detect mid-read dir swaps.
    let (recheck_parent_fd, recheck_leaf, recheck_key) =
        walk_to_parent_unix(&root.dir_fd, &exact_key)?;
    if recheck_key != exact_key {
        return Err(FileSkipReason::Raced);
    }
    let path_after = statat(
        &recheck_parent_fd,
        recheck_leaf.as_str(),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(map_errno_to_skip)?;
    if FileType::from_raw_mode(path_after.st_mode) != FileType::RegularFile {
        return Err(FileSkipReason::Denied);
    }
    let after_id = format!("unix:{}:{}", after.st_dev, after.st_ino);
    let path_id = format!("unix:{}:{}", path_after.st_dev, path_after.st_ino);
    let after_size = u64::try_from(after.st_size).unwrap_or(u64::MAX);
    if after_id != before_id
        || path_id != before_id
        || after_size != before_size
        || (buf.len() as u64) != before_size
        || stat_mtime_ns(&after) != before_mtime
    {
        return Err(FileSkipReason::Raced);
    }

    if require_utf8 && std::str::from_utf8(&buf).is_err() {
        return Err(FileSkipReason::NonUtf8);
    }

    Ok(VerifiedFileRead {
        path_key: exact_key,
        handle_identity: before_id,
        size: before_size,
        mtime_ns: before_mtime,
        bytes: buf,
    })
}

#[cfg(unix)]
fn stat_mtime_ns(st: &rustix::fs::Stat) -> i64 {
    let sec = st.st_mtime;
    let nsec = i64::try_from(st.st_mtime_nsec).unwrap_or(0);
    sec.saturating_mul(1_000_000_000).saturating_add(nsec)
}

#[cfg(unix)]
fn map_errno_to_skip(err: rustix::io::Errno) -> FileSkipReason {
    if err == rustix::io::Errno::NOENT {
        FileSkipReason::Missing
    } else {
        FileSkipReason::Denied
    }
}

/// Stable file handle identity string (`unix:<dev>:<ino>` on Unix).
#[must_use]
pub fn handle_identity(meta: &Metadata, fallback_path: &str) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = fallback_path;
        format!("unix:{}:{}", meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        format!(
            "win:{}:{}:{}",
            fallback_path,
            meta.len(),
            metadata_mtime_ns(meta)
        )
    }
}

/// Extracts modification timestamp in UTC nanoseconds.
#[must_use]
pub fn metadata_mtime_ns(meta: &Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn map_io_to_skip(err: std::io::Error) -> FileSkipReason {
    match err.kind() {
        std::io::ErrorKind::NotFound => FileSkipReason::Missing,
        _ => FileSkipReason::Denied,
    }
}
