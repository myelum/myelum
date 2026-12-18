//! Confined `O_NOFOLLOW` filesystem checks for local opt-out sentinels and private runtime dirs.
//!
//! Zero `unsafe` code. Uses `rustix::fs::openat` on Unix to prevent symlink traversal and TOCTOU
//! parent swaps on local opt-outs and Unix socket directories.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::egress::is_truthy_flag;
#[cfg(unix)]
pub use crate::unix_ancestor::verify_ancestor_dir_stat;
pub use crate::unix_ancestor::{
    AncestorDirError, AncestorDirStat, DEFAULT_OVERFLOW_UID, DirDevIno, UnmappedRootTrust,
    check_ancestor_dir_policy, mountinfo_has_mountpoint, parse_overflow_uid,
    parse_passwd_home_for_uid, parse_uid_map_maps_root, unmapped_root_overflow_uid,
};

/// Environment variable that disables local automatic `brief --engine` context injection.
pub const MYELUM_BRIEF_DISABLE_ENV: &str = "MYELUM_BRIEF_DISABLE";

/// Returns `true` when local automatic `brief --engine` is opted out via `MYELUM_BRIEF_DISABLE`
/// or an ancestor `.myelum/no-auto-brief` sentinel (failing closed on symlinks or I/O errors).
#[must_use]
pub fn check_no_auto_brief(cwd: &Path) -> bool {
    check_no_auto_brief_with_env(cwd, |name| std::env::var_os(name))
}

/// Testable variant of [`check_no_auto_brief`] with injected environment lookup.
#[must_use]
pub fn check_no_auto_brief_with_env<F>(cwd: &Path, env_lookup: F) -> bool
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(raw_os) = env_lookup(MYELUM_BRIEF_DISABLE_ENV) {
        let Some(raw) = raw_os.to_str() else {
            return true;
        };
        if is_truthy_flag(raw) {
            return true;
        }
    }
    if ancestors_have_no_auto_brief(cwd) {
        return true;
    }
    match fs::canonicalize(cwd) {
        Ok(canon) if canon != cwd => ancestors_have_no_auto_brief(&canon),
        Ok(_) => false,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn ancestors_have_no_auto_brief(start: &Path) -> bool {
    start.ancestors().any(dir_has_no_auto_brief)
}

#[cfg(unix)]
fn dir_has_no_auto_brief(dir: &Path) -> bool {
    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat};
    use rustix::io::Errno;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir_fd = match openat(CWD, dir, dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR) => return false,
        Err(_) => return true,
    };
    match statat(&dir_fd, ".myelum", AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT | Errno::NOTDIR) => return false,
        Err(_) => return true,
        Ok(st) => match FileType::from_raw_mode(st.st_mode) {
            FileType::Symlink => return true,
            FileType::Directory => {}
            _ => return false,
        },
    }
    let nofollow_dir = dir_flags | OFlags::NOFOLLOW;
    let Ok(myelum_fd) = openat(&dir_fd, ".myelum", nofollow_dir, Mode::empty()) else {
        return true;
    };
    match statat(&myelum_fd, "no-auto-brief", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => true,
        Err(Errno::NOENT | Errno::NOTDIR) => false,
        Err(_) => true,
    }
}

#[cfg(not(unix))]
fn dir_has_no_auto_brief(dir: &Path) -> bool {
    let myelum = dir.join(".myelum");
    match fs::symlink_metadata(&myelum) {
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return false;
        }
        Err(_) => return true,
        Ok(meta) if meta.file_type().is_symlink() => return true,
        Ok(meta) if !meta.is_dir() => return false,
        Ok(_) => {}
    }
    match fs::symlink_metadata(myelum.join("no-auto-brief")) {
        Ok(_) => true,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            false
        }
        Err(_) => true,
    }
}

/// Returns the current effective Unix user ID.
#[cfg(unix)]
#[must_use]
pub fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Verifies every component of `path` with `O_NOFOLLOW` and requires the leaf directory to be
/// owned by the current effective user with owner-only (`0700`) permissions.
#[cfg(unix)]
pub fn verify_private_dir_nofollow(path: &Path) -> io::Result<()> {
    let _ = open_verified_dir_nofollow(path, true)?;
    Ok(())
}

/// Ensures `parent/child` exists as an owner-only (`0700`) non-symlink directory owned by the
/// current effective user. When `allow_sticky_parent` is `false`, `parent` must itself be private
/// (`0700`, owned by current user); when `true`, `parent` may be a sticky root directory (`/tmp`).
#[cfg(unix)]
pub fn ensure_private_subdir_nofollow(
    parent: &Path,
    child: &str,
    allow_sticky_parent: bool,
) -> io::Result<PathBuf> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, mkdirat, openat};
    use rustix::io::Errno;

    validate_single_name(child)?;
    let parent_fd = open_verified_dir_nofollow(parent, !allow_sticky_parent)?;
    match mkdirat(&parent_fd, child, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(err) => return Err(io::Error::from_raw_os_error(err.raw_os_error())),
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let child_fd = openat(&parent_fd, child, flags, Mode::empty())
        .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let st = fstat(&child_fd).map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let euid = current_euid();
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != euid
        || (st.st_mode & 0o077) != 0
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(parent.join(child))
}

/// Opens or creates a private (`0600`) regular lock file inside a verified private directory
/// without following symlinks on any ancestor or the lock file itself.
#[cfg(unix)]
pub fn open_private_lock_nofollow(dir: &Path, filename: &str) -> io::Result<fs::File> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};

    validate_single_name(filename)?;
    let dir_fd = open_verified_dir_nofollow(dir, true)?;
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(&dir_fd, filename, flags, Mode::from_raw_mode(0o600))
        .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let st = fstat(&fd).map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let euid = current_euid();
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != euid
        || (st.st_mode & 0o077) != 0
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(fs::File::from(fd))
}

/// Reads a bounded private regular file (`0600`, owned by `euid`) inside a verified private
/// directory (`0700`) without following symlinks on any ancestor or the file itself.
#[cfg(unix)]
pub fn read_private_file_nofollow(
    dir: &Path,
    filename: &str,
    max_bytes: u64,
) -> io::Result<Option<Vec<u8>>> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use rustix::io::Errno;
    use std::io::Read as _;

    validate_single_name(filename)?;
    let dir_fd = open_verified_dir_nofollow(dir, true)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match openat(&dir_fd, filename, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(io::Error::from_raw_os_error(err.raw_os_error())),
    };
    let st = fstat(&fd).map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let euid = current_euid();
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != euid
        || (st.st_mode & 0o077) != 0
        || (st.st_size as u64) > max_bytes
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let mut buf = Vec::with_capacity(usize::try_from(st.st_size).unwrap_or(0));
    fs::File::from(fd)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(Some(buf))
}

/// Atomically writes a private regular file (`0600`) inside a verified private directory (`0700`)
/// using `O_NOFOLLOW | O_EXCL` temp creation + `renameat` with zero symlink traversal.
#[cfg(unix)]
pub fn write_private_file_atomic_nofollow(
    dir: &Path,
    filename: &str,
    bytes: &[u8],
) -> io::Result<()> {
    use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
    use std::io::Write as _;

    validate_single_name(filename)?;
    let dir_fd = open_verified_dir_nofollow(dir, true)?;
    let pid = std::process::id();
    let tmp_name = format!(".tmp-{pid}-{filename}");
    validate_single_name(&tmp_name)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(&dir_fd, &tmp_name, flags, Mode::from_raw_mode(0o600))
        .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let write_res = {
        let mut f = fs::File::from(fd);
        f.write_all(bytes)
    };
    if let Err(err) = write_res {
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(err);
    }
    if let Err(err) = renameat(&dir_fd, &tmp_name, &dir_fd, filename) {
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(io::Error::from_raw_os_error(err.raw_os_error()));
    }
    Ok(())
}

/// Evicts oldest regular files matching `suffix` in a verified private directory (`0700`)
/// so at most `keep_max` entries remain (never following symlinks).
#[cfg(unix)]
pub fn prune_private_files_to_limit(dir: &Path, suffix: &str, keep_max: usize) -> io::Result<()> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, unlinkat};

    let dir_fd = open_verified_dir_nofollow(dir, true)?;
    let mut entries: Vec<(i64, u64, String)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(suffix) || validate_single_name(name_str).is_err() {
            continue;
        }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let Ok(fd) = openat(&dir_fd, name_str, flags, Mode::empty()) else {
            continue;
        };
        let Ok(st) = fstat(&fd) else { continue };
        if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile {
            entries.push((st.st_mtime, st.st_mtime_nsec, name_str.to_owned()));
        }
    }
    if entries.len() <= keep_max {
        return Ok(());
    }
    entries.sort_unstable();
    let drop_count = entries.len() - keep_max;
    for (_, _, name) in entries.into_iter().take(drop_count) {
        let _ = unlinkat(&dir_fd, &name, AtFlags::empty());
    }
    Ok(())
}

#[cfg(unix)]
fn validate_single_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(())
}

#[cfg(unix)]
fn open_verified_dir_nofollow(
    path: &Path,
    require_private_leaf: bool,
) -> io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    use std::path::Component;

    let mut is_abs = false;
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::Normal(p) => parts.push(p),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
        }
    }
    if !is_abs {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let euid = current_euid();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur_fd = openat(CWD, "/", flags, Mode::empty())
        .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let root_st = fstat(&cur_fd).map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    verify_ancestor_stat(&root_st, euid)?;
    if parts.is_empty() && require_private_leaf {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    for (idx, part) in parts.iter().enumerate() {
        let next_fd = openat(&cur_fd, *part, flags, Mode::empty())
            .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
        let st = fstat(&next_fd).map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let is_leaf = idx + 1 == parts.len();
        if is_leaf && require_private_leaf {
            if !is_private_dir_stat(&st, euid) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
        } else {
            verify_ancestor_stat(&st, euid)?;
        }
        cur_fd = next_fd;
    }
    Ok(cur_fd)
}

#[cfg(unix)]
fn verify_ancestor_stat(st: &rustix::fs::Stat, euid: u32) -> io::Result<()> {
    verify_ancestor_dir_stat(st, euid, true)
        .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))
}

#[cfg(unix)]
fn is_private_dir_stat(st: &rustix::fs::Stat, euid: u32) -> bool {
    rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory
        && st.st_uid == euid
        && (st.st_mode & 0o077) == 0
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn no_auto_brief_honors_env_and_ancestor_file_and_ignores_no_egress() {
        let dir = TempDir::new().expect("tempdir");
        let nested = dir.path().join("a/b");
        fs::create_dir_all(&nested).expect("mkdir");
        fs::create_dir_all(dir.path().join(".engram")).expect("engram");
        fs::write(dir.path().join(".engram/no-egress"), "").expect("no-egress");

        assert!(!check_no_auto_brief_with_env(&nested, |_| None));
        assert!(check_no_auto_brief_with_env(&nested, |k| {
            (k == MYELUM_BRIEF_DISABLE_ENV).then(|| OsString::from("1"))
        }));
        assert!(!check_no_auto_brief_with_env(&nested, |k| {
            (k == MYELUM_BRIEF_DISABLE_ENV).then(|| OsString::from("0"))
        }));

        fs::create_dir_all(dir.path().join(".myelum")).expect("myelum");
        fs::write(dir.path().join(".myelum/no-auto-brief"), "").expect("sentinel");
        assert!(check_no_auto_brief_with_env(&nested, |_| None));
    }

    #[cfg(unix)]
    #[test]
    fn no_auto_brief_fails_closed_on_symlinks_and_private_dir_rejects_public_or_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = TempDir::new().expect("tempdir");
        let r = dir.path();
        fs::set_permissions(r, fs::Permissions::from_mode(0o700)).expect("chmod 700");

        // Symlink .myelum/no-auto-brief fails closed (treated as disabled without following).
        let target = r.join("nonexistent-target");
        fs::create_dir_all(r.join(".myelum")).expect("mkdir");
        symlink(&target, r.join(".myelum/no-auto-brief")).expect("symlink sentinel");
        assert!(check_no_auto_brief_with_env(r, |_| None));

        // Symlink .myelum dir also fails closed.
        let dir2 = TempDir::new().expect("tempdir2");
        let real = dir2.path().join("real");
        fs::create_dir(&real).expect("real");
        symlink(&real, dir2.path().join(".myelum")).expect("symlink dir");
        assert!(check_no_auto_brief_with_env(dir2.path(), |_| None));

        // Private dir checks accept 0700 and reject 0755 or symlink.
        assert!(verify_private_dir_nofollow(r).is_ok());
        let sub = ensure_private_subdir_nofollow(r, "sub", false).expect("subdir");
        assert!(verify_private_dir_nofollow(&sub).is_ok());

        let pub_dir = r.join("public");
        fs::create_dir(&pub_dir).expect("pub");
        fs::set_permissions(&pub_dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert!(verify_private_dir_nofollow(&pub_dir).is_err());

        let sym = r.join("sym");
        symlink(&sub, &sym).expect("sym");
        assert!(verify_private_dir_nofollow(&sym).is_err());

        // Leaf private 0700 directory check MUST ALWAYS reject overflowuid (65534).
        let f = fs::File::open(&sub).expect("open sub");
        let mut st = rustix::fs::fstat(&f).expect("fstat sub");
        let euid = current_euid();
        assert!(is_private_dir_stat(&st, euid));
        st.st_uid = DEFAULT_OVERFLOW_UID;
        assert!(
            !is_private_dir_stat(&st, euid),
            "private 0700 leaf dir must always reject overflowuid"
        );
    }
}
