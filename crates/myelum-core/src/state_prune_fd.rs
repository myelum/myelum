//! Descriptor-confined directory verification and flock coordination for `state_prune`.

use std::ffi::{CStr, CString};
use std::path::{Component, Path};

use rustix::fd::{AsFd as _, BorrowedFd, OwnedFd};
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, Stat, flock, fstat, openat, statat,
};
use rustix::io::Errno;

/// Max leaf byte length for sibling parent markers `.{leaf}.prune-stamp.tmp.{pid}.{seq}`
/// and `.{leaf}.prune-stamp.lock` so filenames always stay well below POSIX 255-byte `NAME_MAX`.
const MAX_PARENT_LEAF_BYTES: usize = 185;

pub(crate) struct VerifiedTarget {
    pub(crate) dir_fd: OwnedFd,
    pub(crate) parent_dir: Option<(OwnedFd, String)>,
    pub(crate) parent_writable: bool,
}

pub(crate) struct PrunerLockGuard {
    _guards: [Option<OwnedFd>; 2],
}

pub(crate) struct DirExclusiveGuard<'a>(&'a OwnedFd);

impl Drop for DirExclusiveGuard<'_> {
    fn drop(&mut self) {
        let _ = flock(self.0, FlockOperation::Unlock);
    }
}

pub(crate) enum DirLockAttempt<'a> {
    Acquired(DirExclusiveGuard<'a>),
    Busy,
    Error,
}

pub(crate) struct SiblingLockGuards {
    _guards: [Option<OwnedFd>; 2],
}

pub(crate) fn open_verified_target(path: &Path) -> Option<VerifiedTarget> {
    if path.as_os_str().is_empty() {
        return None;
    }
    let abs: std::borrow::Cow<'_, Path> = if path.is_absolute() {
        std::borrow::Cow::Borrowed(path)
    } else {
        std::borrow::Cow::Owned(std::env::current_dir().ok()?.join(path))
    };
    let mut is_abs = false;
    let mut parts = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::Normal(p) => parts.push(p),
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    let (leaf, ancestors) = parts.split_last()?;
    if !is_abs {
        return None;
    }
    let euid = crate::private_fs::current_euid();
    let flags =
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let mut cur_fd = openat(rustix::fs::CWD, "/", flags, Mode::empty()).ok()?;
    let mut cur_st = fstat(&cur_fd).ok()?;
    if !is_valid_ancestor(&cur_st, euid) {
        return None;
    }
    for part in ancestors {
        let next_fd = openat(&cur_fd, *part, flags, Mode::empty()).ok()?;
        let next_st = fstat(&next_fd).ok()?;
        if !is_valid_ancestor(&next_st, euid) {
            return None;
        }
        cur_fd = next_fd;
        cur_st = next_st;
    }
    let leaf_fd = openat(&cur_fd, *leaf, flags, Mode::empty()).ok()?;
    let leaf_st = fstat(&leaf_fd).ok()?;
    if FileType::from_raw_mode(leaf_st.st_mode) != FileType::Directory
        || leaf_st.st_uid != euid
        || (leaf_st.st_mode & 0o077) != 0
    {
        return None;
    }
    let parent_owned_private = cur_st.st_uid == euid && (cur_st.st_mode & 0o022) == 0;
    let parent_writable = parent_owned_private && (cur_st.st_mode & 0o200) != 0;
    let parent_dir = parent_owned_private
        .then(|| {
            leaf.to_str()
                .filter(|s| !s.is_empty() && s.len() <= MAX_PARENT_LEAF_BYTES)
        })
        .flatten()
        .map(|n| (cur_fd, format!(".{n}.prune-stamp")));
    Some(VerifiedTarget {
        dir_fd: leaf_fd,
        parent_dir,
        parent_writable,
    })
}

pub(crate) fn is_valid_ancestor(st: &Stat, euid: u32) -> bool {
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return false;
    }
    if st.st_uid != 0 && st.st_uid != euid {
        return false;
    }
    if (st.st_mode & 0o022) != 0 {
        let sticky_root = st.st_uid == 0 && (st.st_mode & 0o1000) != 0;
        if !sticky_root {
            return false;
        }
    }
    true
}

fn flock_retry_intr(fd: &OwnedFd, op: FlockOperation) -> Result<(), Errno> {
    loop {
        match flock(fd, op) {
            Ok(()) => return Ok(()),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn lock_dir_writer_unix(dir: &Path) -> Option<OwnedFd> {
    let target = open_verified_target(dir)?;
    flock_retry_intr(&target.dir_fd, FlockOperation::LockShared).ok()?;
    Some(target.dir_fd)
}

pub(crate) fn try_lock_dir_exclusive(dir_fd: &OwnedFd) -> DirLockAttempt<'_> {
    match flock_retry_intr(dir_fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => DirLockAttempt::Acquired(DirExclusiveGuard(dir_fd)),
        Err(Errno::WOULDBLOCK) => DirLockAttempt::Busy,
        Err(_) => DirLockAttempt::Error,
    }
}

/// Probe optional sibling `<stem>.lock` and `.<stem>.lock` files with non-blocking `LOCK_EX`.
/// Keeps any acquired sibling locks alive in the returned guard until after `unlinkat`.
/// Returns `None` (fail closed) if a sibling lock is held, non-regular, wrong-uid, or unreadable.
pub(crate) fn try_lock_siblings(dir_fd: &OwnedFd, cname: &CStr) -> Option<SiblingLockGuards> {
    let bytes = cname.to_bytes();
    let stem = match bytes.iter().rposition(|&b| b == b'.') {
        Some(pos) if pos > 0 => &bytes[..pos],
        _ => bytes,
    };
    if stem.is_empty() {
        return Some(SiblingLockGuards {
            _guards: [None, None],
        });
    }
    let euid = crate::private_fs::current_euid();
    let mut g0 = None;
    let mut g1 = None;

    let mut plain = Vec::with_capacity(stem.len() + 5);
    plain.extend_from_slice(stem);
    plain.extend_from_slice(b".lock");
    if let Ok(lock_name) = CString::new(plain) {
        g0 = probe_one_sibling_lock(dir_fd, &lock_name, euid)?;
    }

    if stem[0] != b'.' {
        let mut hidden = Vec::with_capacity(stem.len() + 6);
        hidden.push(b'.');
        hidden.extend_from_slice(stem);
        hidden.extend_from_slice(b".lock");
        if let Ok(lock_name) = CString::new(hidden) {
            g1 = probe_one_sibling_lock(dir_fd, &lock_name, euid)?;
        }
    }

    Some(SiblingLockGuards { _guards: [g0, g1] })
}

fn same_regular_owned(st: &Stat, euid: u32) -> bool {
    FileType::from_raw_mode(st.st_mode) == FileType::RegularFile && st.st_uid == euid
}

enum LockOpenOutcome {
    Acquired(OwnedFd),
    Busy,
    Fallback,
    Blocked,
}

/// Serialize concurrent pruner read-modify-write cycles using a stable non-unlinked lockfile
/// (`.<leaf>.prune-stamp.lock` in parent or `.prune-stamp.lock` inside the target directory)
/// without taking `LOCK_EX` on `dir_fd` (so concurrent `LOCK_SH` writers never block).
pub(crate) fn try_lock_pruner_exclusive(
    target: &VerifiedTarget,
    inside_lock: &str,
) -> Option<PrunerLockGuard> {
    let euid = crate::private_fs::current_euid();
    if target.parent_writable
        && let Some((pfd, pname)) = &target.parent_dir
    {
        let plock = format!("{pname}.lock");
        match try_open_pruner_lock(pfd.as_fd(), &plock, euid) {
            LockOpenOutcome::Acquired(p_fd) => {
                let i_opt = probe_existing_pruner_lock(target.dir_fd.as_fd(), inside_lock, euid)?;
                return Some(PrunerLockGuard {
                    _guards: [Some(p_fd), i_opt],
                });
            }
            LockOpenOutcome::Busy | LockOpenOutcome::Blocked => return None,
            LockOpenOutcome::Fallback => {}
        }
    }
    let p_opt = if let Some((pfd, pname)) = &target.parent_dir {
        let plock = format!("{pname}.lock");
        probe_existing_pruner_lock(pfd.as_fd(), &plock, euid)?
    } else {
        None
    };
    match try_open_pruner_lock(target.dir_fd.as_fd(), inside_lock, euid) {
        LockOpenOutcome::Acquired(i_fd) => {
            let p_guard = match p_opt {
                Some(fd) => Some(fd),
                None => match &target.parent_dir {
                    Some((pfd, pname)) => {
                        let plock = format!("{pname}.lock");
                        probe_existing_pruner_lock(pfd.as_fd(), &plock, euid)?
                    }
                    None => None,
                },
            };
            Some(PrunerLockGuard {
                _guards: [p_guard, Some(i_fd)],
            })
        }
        LockOpenOutcome::Busy | LockOpenOutcome::Blocked | LockOpenOutcome::Fallback => None,
    }
}

fn try_open_pruner_lock(dir_fd: BorrowedFd<'_>, name: &str, euid: u32) -> LockOpenOutcome {
    let flags =
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match openat(dir_fd, name, flags, Mode::from_raw_mode(0o600)) {
        Ok(fd) => fd,
        Err(Errno::ACCESS | Errno::ROFS | Errno::PERM | Errno::NAMETOOLONG) => {
            if let Ok(st) = statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
                && !same_regular_owned(&st, euid)
            {
                return LockOpenOutcome::Blocked;
            }
            return LockOpenOutcome::Fallback;
        }
        Err(_) => return LockOpenOutcome::Blocked,
    };
    let Ok(st) = fstat(&fd) else {
        return LockOpenOutcome::Blocked;
    };
    if !same_regular_owned(&st, euid) {
        return LockOpenOutcome::Blocked;
    }
    match flock_retry_intr(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(Errno::WOULDBLOCK) => return LockOpenOutcome::Busy,
        Err(_) => return LockOpenOutcome::Blocked,
    }
    let Ok(st2) = statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) else {
        return LockOpenOutcome::Blocked;
    };
    if !same_regular_owned(&st2, euid) || st2.st_dev != st.st_dev || st2.st_ino != st.st_ino {
        return LockOpenOutcome::Blocked;
    }
    LockOpenOutcome::Acquired(fd)
}

fn probe_existing_pruner_lock(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    euid: u32,
) -> Option<Option<OwnedFd>> {
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    let access = OFlags::RDWR;
    #[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
    let access = OFlags::RDONLY;

    let flags = access | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match openat(dir_fd, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NAMETOOLONG) => return Some(None),
        Err(_) => return None,
    };
    let st = fstat(&fd).ok()?;
    if !same_regular_owned(&st, euid) {
        return None;
    }
    flock_retry_intr(&fd, FlockOperation::NonBlockingLockExclusive).ok()?;
    let st2 = statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    if !same_regular_owned(&st2, euid) || st2.st_dev != st.st_dev || st2.st_ino != st.st_ino {
        return None;
    }
    Some(Some(fd))
}

/// Returns `Some(None)` if the sibling lock does not exist, `Some(Some(fd))` if unlocked & now
/// held exclusively by the pruner, or `None` if busy / symlink / wrong-uid / error (fail closed).
fn probe_one_sibling_lock(
    dir_fd: &OwnedFd,
    lock_name: &CStr,
    euid: u32,
) -> Option<Option<OwnedFd>> {
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    let access = OFlags::RDWR;
    #[cfg(not(any(target_os = "solaris", target_os = "illumos")))]
    let access = OFlags::RDONLY;

    let flags = access | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match openat(dir_fd, lock_name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NAMETOOLONG) => return Some(None),
        Err(_) => return None,
    };
    let st = fstat(&fd).ok()?;
    if !same_regular_owned(&st, euid) {
        return None;
    }
    flock_retry_intr(&fd, FlockOperation::NonBlockingLockExclusive).ok()?;
    Some(Some(fd))
}
