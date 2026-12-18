//! Linux executable identity capture and strict security checks for MCP hot reload.
//!
//! Captures `std::env::current_exe()` once at startup, tracks replacement solely by `(dev, ino)`
//! on that exact canonical absolute executable path (atomic rename upgrades only), and rejects
//! symlinks, wrong owners, group/world-writable files or directories, setuid/setgid bits, and
//! unsafe ancestor directories.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Environment variable controlling transparent MCP hot reload on Linux (default-on;
/// set to `0`, `false`, or `off` to opt out).
pub(crate) const ENV_HOT_RELOAD: &str = "MYELUM_MCP_HOT_RELOAD";

/// Private environment marker instructing a spawned child to run as an internal MCP worker.
pub(crate) const ENV_HOT_RELOAD_WORKER: &str = "MYELUM_MCP_HOT_RELOAD_WORKER";

/// Returns true when this process was launched as an internal hot-reload worker.
#[must_use]
pub(crate) fn is_worker_mode() -> bool {
    std::env::var_os(ENV_HOT_RELOAD_WORKER).as_deref() == Some(OsStr::new("1"))
}

/// Returns true when hot-reload supervision is enabled (default-on on Linux unless opted out via
/// `MYELUM_MCP_HOT_RELOAD=0|false|off`) and this process is not an internal worker.
#[must_use]
pub(crate) fn is_hot_reload_enabled() -> bool {
    if is_worker_mode() {
        return false;
    }
    parse_hot_reload_env(std::env::var(ENV_HOT_RELOAD))
}

fn parse_hot_reload_env(var: Result<String, std::env::VarError>) -> bool {
    match var {
        Ok(val) => {
            let norm = val.trim();
            !(norm == "0" || norm.eq_ignore_ascii_case("false") || norm.eq_ignore_ascii_case("off"))
        }
        Err(std::env::VarError::NotPresent) => true,
        Err(std::env::VarError::NotUnicode(_)) => false,
    }
}

/// Returns the process effective UID via `rustix` (safe, zero `unsafe`).
#[must_use]
pub(crate) fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Device and inode identity of a regular executable file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileId {
    pub dev: u64,
    pub ino: u64,
}

/// Content-sensitive executable identity catching both atomic renames (`dev`, `ino`) and
/// in-place overwrites (`size`, `mtime`, `mtime_nsec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    pub id: FileId,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
}

/// Full stat fingerprint of a candidate binary so failed candidates are not retried until changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CandidateStamp {
    pub id: FileId,
    pub mode: u32,
    pub uid: u32,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
}

impl CandidateStamp {
    fn from_meta(meta: &fs::Metadata) -> Self {
        Self {
            id: FileId {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            mode: meta.mode(),
            uid: meta.uid(),
            size: meta.size(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        }
    }

    #[must_use]
    pub(crate) const fn file_identity(&self) -> FileIdentity {
        FileIdentity {
            id: self.id,
            size: self.size,
            mtime: self.mtime,
            mtime_nsec: self.mtime_nsec,
        }
    }
}

/// Outcome of checking the original canonical executable path between complete MCP requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CheckOutcome {
    Unchanged,
    Ready(CandidateStamp),
    Rejected {
        stamp: Option<CandidateStamp>,
        reason: String,
    },
}

/// Tracks the canonical executable path captured once at startup and detects both atomic
/// replacements and in-place overwrites.
#[derive(Debug, Clone)]
pub(crate) struct ExeWatch {
    exe_path: PathBuf,
    supervisor_identity: FileIdentity,
    active_identity: FileIdentity,
    rejected: Option<CandidateStamp>,
}

impl ExeWatch {
    /// Captures and validates the current executable path once at launch.
    pub(crate) fn capture_current_exe() -> Result<Self, String> {
        let raw = std::env::current_exe()
            .map_err(|err| format!("failed to capture current_exe: {err}"))?;
        let canon = fs::canonicalize(&raw)
            .map_err(|err| format!("failed to canonicalize current_exe: {err}"))?;
        let stamp = validate_executable_path(&canon, current_euid())?;
        let identity = stamp.file_identity();
        Ok(Self {
            exe_path: canon,
            supervisor_identity: identity,
            active_identity: identity,
            rejected: None,
        })
    }

    /// Constructs a watcher for an explicit path and active `CandidateStamp` (used by tests).
    #[cfg(test)]
    pub(crate) fn from_parts(exe_path: PathBuf, active: CandidateStamp) -> Self {
        let identity = active.file_identity();
        Self {
            exe_path,
            supervisor_identity: identity,
            active_identity: identity,
            rejected: None,
        }
    }

    #[must_use]
    pub(crate) fn exe_path(&self) -> &Path {
        &self.exe_path
    }

    /// Cheap single `lstat` check between requests; full validation runs when `(dev, ino, size,
    /// mtime, mtime_nsec)` changes.
    #[must_use]
    pub(crate) fn check_replacement(&self) -> CheckOutcome {
        self.check_replacement_as(current_euid())
    }

    #[must_use]
    pub(crate) fn check_replacement_as(&self, euid: u32) -> CheckOutcome {
        let meta = match fs::symlink_metadata(&self.exe_path) {
            Ok(m) => m,
            Err(err) => {
                return CheckOutcome::Rejected {
                    stamp: None,
                    reason: format!("executable unavailable: {err}"),
                };
            }
        };
        let stamp = CandidateStamp::from_meta(&meta);
        if !meta.file_type().is_symlink() && stamp.file_identity() == self.active_identity {
            return CheckOutcome::Unchanged;
        }
        if self.rejected == Some(stamp) {
            return CheckOutcome::Unchanged;
        }
        match validate_executable_path(&self.exe_path, euid) {
            Ok(valid) => CheckOutcome::Ready(valid),
            Err(reason) => CheckOutcome::Rejected {
                stamp: Some(stamp),
                reason,
            },
        }
    }

    /// Records a newly adopted candidate as the active executable identity.
    pub(crate) fn mark_adopted(&mut self, stamp: CandidateStamp) {
        self.active_identity = stamp.file_identity();
        self.rejected = None;
    }

    /// The supervisor serves requests again. A dead worker no longer pins its identity.
    pub(crate) fn worker_exited(&mut self, failed: CandidateStamp) {
        self.active_identity = self.supervisor_identity;
        self.mark_rejected(failed);
    }

    /// Remembers a failed candidate stamp so it is not re-spawned on every subsequent request.
    pub(crate) fn mark_rejected(&mut self, stamp: CandidateStamp) {
        self.rejected = Some(stamp);
    }
}

/// Validates that `path` is a safe canonical regular executable owned by `euid` or root,
/// with no symlinks anywhere along the path and safe directory permissions.
pub(crate) fn validate_executable_path(path: &Path, euid: u32) -> Result<CandidateStamp, String> {
    if !path.is_absolute() {
        return Err("executable path must be absolute".to_owned());
    }
    let Some(parent) = path.parent() else {
        return Err("executable path has no parent directory".to_owned());
    };
    if path.file_name().is_none() {
        return Err("executable path has no file name".to_owned());
    }

    validate_directory_chain(parent, euid)?;

    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat executable candidate: {err}"))?;
    if meta.file_type().is_symlink() {
        return Err("executable candidate must not be a symlink".to_owned());
    }
    if !meta.file_type().is_file() {
        return Err("executable candidate must be a regular file".to_owned());
    }
    if meta.size() == 0 {
        return Err("executable candidate is empty".to_owned());
    }
    check_owner(meta.uid(), euid, "executable candidate")?;
    let mode = meta.mode();
    if mode & 0o022 != 0 {
        return Err("executable candidate is writable by group or others".to_owned());
    }
    if mode & 0o6000 != 0 {
        return Err("executable candidate has setuid/setgid bits set".to_owned());
    }
    if mode & 0o111 == 0 {
        return Err("executable candidate is not executable".to_owned());
    }

    let canon = fs::canonicalize(path)
        .map_err(|err| format!("failed to canonicalize executable candidate: {err}"))?;
    if canon != path {
        return Err("executable path is not canonical".to_owned());
    }

    Ok(CandidateStamp::from_meta(&meta))
}

fn validate_directory_chain(parent: &Path, euid: u32) -> Result<(), String> {
    let mut cur = PathBuf::new();
    let mut dirs = Vec::new();
    for comp in parent.components() {
        match comp {
            Component::RootDir => {
                cur.push(comp.as_os_str());
                dirs.push(cur.clone());
            }
            Component::Normal(part) => {
                cur.push(part);
                dirs.push(cur.clone());
            }
            _ => return Err("executable path contains non-canonical components".to_owned()),
        }
    }
    let Some((immediate_parent, ancestors)) = dirs.split_last() else {
        return Err("executable parent directory chain is empty".to_owned());
    };
    for ancestor in ancestors {
        validate_dir(ancestor, euid, false)?;
    }
    validate_dir(immediate_parent, euid, true)?;
    Ok(())
}

fn validate_dir(dir: &Path, euid: u32, is_immediate_parent: bool) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|err| format!("failed to stat directory in executable path: {err}"))?;
    if meta.file_type().is_symlink() {
        return Err("directory in executable path must not be a symlink".to_owned());
    }
    if !meta.file_type().is_dir() {
        return Err("path component in executable path is not a directory".to_owned());
    }
    check_owner(meta.uid(), euid, "directory in executable path")?;
    let mode = meta.mode();
    if mode & 0o022 != 0 {
        // Immediate parent directory may never be group- or world-writable.
        // Higher ancestors (such as `/tmp`) are only permitted when root-owned with sticky bit.
        let allowed_sticky = !is_immediate_parent && meta.uid() == 0 && (mode & 0o1000 != 0);
        if !allowed_sticky {
            return Err("directory in executable path is writable by group or others".to_owned());
        }
    }
    Ok(())
}

fn check_owner(uid: u32, euid: u32, label: &str) -> Result<(), String> {
    if uid == euid || uid == 0 {
        Ok(())
    } else {
        Err(format!("{label} has unexpected owner uid {uid}"))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests for hot-reload executable validation"
)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::TempDir;

    use super::*;

    fn make_exec(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn accepts_safe_regular_executable_and_detects_atomic_rename() {
        let tmp = TempDir::new().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap().join("bin");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let exe = dir.join("myelum");
        make_exec(&exe, b"#!/bin/sh\nexit 0\n", 0o700);

        let euid = current_euid();
        let initial = validate_executable_path(&exe, euid).unwrap();
        let mut watch = ExeWatch::from_parts(exe.clone(), initial);
        assert_eq!(watch.check_replacement_as(euid), CheckOutcome::Unchanged);

        // Atomic rename onto the same canonical path changes inode and triggers Ready.
        let staged = dir.join("myelum.new");
        make_exec(&staged, b"#!/bin/sh\nexit 0\n# v2\n", 0o755);
        fs::rename(&staged, &exe).unwrap();

        let CheckOutcome::Ready(next) = watch.check_replacement_as(euid) else {
            unreachable!("expected Ready after atomic rename");
        };
        assert_ne!(next.id, initial.id);

        watch.mark_adopted(next);
        assert_eq!(watch.check_replacement_as(euid), CheckOutcome::Unchanged);

        // In-place overwrite preserves (dev, ino) while changing size/mtime and triggers Ready.
        fs::write(&exe, b"#!/bin/sh\nexit 0\n# v3 in-place overwrite\n").unwrap();
        let CheckOutcome::Ready(in_place) = watch.check_replacement_as(euid) else {
            unreachable!("expected Ready after in-place overwrite");
        };
        assert_eq!(in_place.id, next.id);
        assert_ne!(in_place.size, next.size);
        watch.mark_adopted(in_place);
        assert_eq!(watch.check_replacement_as(euid), CheckOutcome::Unchanged);
    }

    #[test]
    fn hot_reload_env_defaults_on_and_honors_opt_out() {
        assert!(parse_hot_reload_env(Err(std::env::VarError::NotPresent)));
        assert!(parse_hot_reload_env(Ok("1".to_owned())));
        assert!(parse_hot_reload_env(Ok("true".to_owned())));
        assert!(!parse_hot_reload_env(Ok("0".to_owned())));
        assert!(!parse_hot_reload_env(Ok("false".to_owned())));
        assert!(!parse_hot_reload_env(Ok("FALSE".to_owned())));
        assert!(!parse_hot_reload_env(Ok("off".to_owned())));
    }

    #[test]
    fn rejects_symlink_target_and_symlink_parent() {
        let tmp = TempDir::new().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let real_dir = base.join("real");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let real_bin = real_dir.join("real_bin");
        make_exec(&real_bin, b"elf", 0o700);
        let link_bin = real_dir.join("link_bin");
        symlink(&real_bin, &link_bin).unwrap();

        let euid = current_euid();
        assert!(validate_executable_path(&link_bin, euid).is_err());

        let link_dir = base.join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();
        assert!(validate_executable_path(&link_dir.join("real_bin"), euid).is_err());
    }

    #[test]
    fn rejects_wrong_owner_writable_modes_and_unsafe_directories() {
        let tmp = TempDir::new().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let dir = base.join("bin");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let exe = dir.join("myelum");
        make_exec(&exe, b"elf", 0o700);
        let euid = current_euid();

        // Wrong owner (simulated different euid).
        if euid != 0 {
            let fake_euid = euid.saturating_add(1);
            assert!(validate_executable_path(&exe, fake_euid).is_err());
        }

        // Group-writable executable.
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(validate_executable_path(&exe, euid).is_err());

        // World-writable executable.
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o702)).unwrap();
        assert!(validate_executable_path(&exe, euid).is_err());

        // Non-executable file.
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_executable_path(&exe, euid).is_err());

        // Restore executable mode, make immediate parent group-writable.
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(validate_executable_path(&exe, euid).is_err());

        // Unsafe ancestor directory (world-writable without sticky bit).
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        let nested_exe = sub.join("myelum");
        make_exec(&nested_exe, b"elf", 0o700);
        assert!(validate_executable_path(&nested_exe, euid).is_err());
    }

    #[test]
    fn new_binary_can_reuse_a_dead_workers_inode() {
        let tmp = TempDir::new().unwrap();
        let exe = fs::canonicalize(tmp.path()).unwrap().join("myelum");
        make_exec(&exe, b"supervisor", 0o700);
        let _running = fs::File::open(&exe).unwrap();
        let original = validate_executable_path(&exe, current_euid()).unwrap();
        let mut watch = ExeWatch::from_parts(exe.clone(), original);

        let next = exe.with_extension("new");
        make_exec(&next, b"replacement", 0o700);
        fs::rename(next, &exe).unwrap();
        let good = validate_executable_path(&exe, current_euid()).unwrap();
        // Simulate inode reuse deterministically, regardless of the filesystem allocator.
        let dead = CandidateStamp {
            size: good.size + 1,
            ..good
        };
        watch.mark_adopted(dead);
        watch.worker_exited(dead);
        assert_eq!(watch.active_identity, original.file_identity());
        assert_eq!(watch.check_replacement(), CheckOutcome::Ready(good));
    }

    #[test]
    fn rejected_candidate_is_not_retried_until_stamp_changes() {
        let tmp = TempDir::new().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap().join("bin");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let exe = dir.join("myelum");
        make_exec(&exe, b"v1", 0o700);
        let euid = current_euid();
        // A running supervisor pins its executable across renames. Keep the fixture
        // open too, so the allocator cannot recycle v1's inode when creating v3.
        let _running = fs::File::open(&exe).unwrap();
        let v1 = validate_executable_path(&exe, euid).unwrap();
        let mut watch = ExeWatch::from_parts(exe.clone(), v1);

        let v2_stage = dir.join("v2");
        make_exec(&v2_stage, b"v2-bad", 0o700);
        fs::rename(&v2_stage, &exe).unwrap();

        let CheckOutcome::Ready(v2) = watch.check_replacement_as(euid) else {
            unreachable!("expected Ready for v2");
        };
        watch.mark_rejected(v2);
        assert_eq!(watch.check_replacement_as(euid), CheckOutcome::Unchanged);

        let v3_stage = dir.join("v3");
        make_exec(&v3_stage, b"v3-good", 0o700);
        fs::rename(&v3_stage, &exe).unwrap();
        assert!(matches!(
            watch.check_replacement_as(euid),
            CheckOutcome::Ready(_)
        ));
    }
}
