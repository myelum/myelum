//! Confined Unix loader and process-lifetime cache for external `.mbt` v1 tables (`gemma4.mbt`).
//!
//! Uses `rustix::fs::openat` ancestor-to-leaf `O_NOFOLLOW` traversal (`#![forbid(unsafe_code)]`)
//! and enforces strict ownership, mode, size, concurrent-modification, and optional SHA-256 pin checks.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::bpe_table::{MbtError, MbtMode, MbtTable, Pretokenizer};
use crate::sha256::sha256_hex;

/// Maximum permitted byte size for an external `.mbt` v1 file (32 MiB).
pub const MAX_EXTERNAL_MBT_BYTES: usize = 32 * 1024 * 1024;

pub const ENV_TOKENIZER_DIR: &str = "MYELUM_TOKENIZER_DIR";
pub const ENV_GEMMA4_SHA256: &str = "MYELUM_GEMMA4_SHA256";

/// Validated immutable external `.mbt` table held for the process lifetime.
#[derive(Debug, Clone)]
pub struct LoadedExternal {
    pub path: PathBuf,
    pub full_sha256: String,
    pub table_rev: String,
    pub table: Arc<MbtTable>,
}

/// Process-lifetime cache: never caches `Err`, re-verifies `MYELUM_GEMMA4_SHA256` on every reuse.
pub(crate) struct ExternalCache {
    slot: Mutex<Option<LoadedExternal>>,
}

impl ExternalCache {
    pub(crate) const fn new() -> Self {
        Self {
            slot: Mutex::new(None),
        }
    }

    pub(crate) fn get_or_load_with<F>(&self, get_env: F) -> Result<LoadedExternal, MbtError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let pin = parse_sha256_pin(&get_env)?;
        {
            let guard = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = guard.as_ref() {
                verify_pin(pin.as_deref(), &cached.full_sha256)?;
                return Ok(cached.clone());
            }
        }

        let loaded = load_gemma4_uncached_with(&get_env, pin.as_deref())?;
        let mut guard = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            verify_pin(pin.as_deref(), &existing.full_sha256)?;
            return Ok(existing.clone());
        }
        *guard = Some(loaded.clone());
        Ok(loaded)
    }
}

static GEMMA4_CACHE: ExternalCache = ExternalCache::new();

/// Load (or reuse process-cached) external `gemma4.mbt` from the standard search path.
pub fn load_gemma4() -> Result<LoadedExternal, MbtError> {
    GEMMA4_CACHE.get_or_load_with(|name| std::env::var_os(name))
}

/// Load and strictly validate an external `.mbt` v1 file from an explicit absolute path.
pub fn load_external_mbt(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<LoadedExternal, MbtError> {
    if let Some(pin) = expected_sha256 {
        validate_pin_format(pin)?;
    }
    let bytes = read_confined_mbt_bytes(path)?;
    let full_sha256 = sha256_hex(&bytes);
    verify_pin(expected_sha256, &full_sha256)?;
    let table = MbtTable::from_owned(bytes)?;
    let table_rev = full_sha256.get(..12).unwrap_or(&full_sha256).to_owned();
    Ok(LoadedExternal {
        path: path.to_path_buf(),
        full_sha256,
        table_rev,
        table: Arc::new(table),
    })
}

fn load_gemma4_uncached_with<F>(get_env: &F, pin: Option<&str>) -> Result<LoadedExternal, MbtError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let candidates = resolve_gemma4_candidates(get_env)?;
    let mut last_missing: Option<MbtError> = None;
    for candidate in candidates {
        match load_external_mbt(&candidate, pin) {
            Ok(loaded) => {
                let h = loaded.table.header();
                if h.mode != MbtMode::PairMerge || h.pretokenizer != Pretokenizer::Gemma4Sp {
                    return Err(MbtError::CorruptTable(
                        "gemma4.mbt must be Mode 1 (PairMerge) with Gemma4Sp pretokenizer",
                    ));
                }
                return Ok(loaded);
            }
            Err(err @ MbtError::NotFound(_)) => {
                last_missing = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_missing.unwrap_or_else(|| {
        MbtError::NotFound("no gemma4.mbt found in tokenizer search paths".to_owned())
    }))
}

fn resolve_gemma4_candidates<F>(get_env: &F) -> Result<Vec<PathBuf>, MbtError>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(dir) = non_empty_env(get_env, ENV_TOKENIZER_DIR) {
        let p = PathBuf::from(dir);
        validate_candidate_dir(&p)?;
        return Ok(vec![p.join("gemma4.mbt")]);
    }
    let mut out = Vec::new();
    if let Some(xdg) = non_empty_env(get_env, "XDG_DATA_HOME") {
        let p = PathBuf::from(xdg).join("myelum/tokenizers");
        validate_candidate_dir(&p)?;
        out.push(p.join("gemma4.mbt"));
    }
    if let Some(home) = non_empty_env(get_env, "HOME") {
        let p = PathBuf::from(home).join(".local/share/myelum/tokenizers");
        validate_candidate_dir(&p)?;
        let candidate = p.join("gemma4.mbt");
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    if out.is_empty() {
        return Err(MbtError::NotFound(
            "MYELUM_TOKENIZER_DIR, XDG_DATA_HOME, and HOME are unset".to_owned(),
        ));
    }
    Ok(out)
}

fn validate_candidate_dir(path: &Path) -> Result<(), MbtError> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err(MbtError::UntrustedPath(
            "tokenizer directory must be absolute",
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::Prefix(_)) {
            return Err(MbtError::UntrustedPath(
                "parent traversal not allowed in tokenizer path",
            ));
        }
    }
    Ok(())
}

fn non_empty_env<F>(get_env: &F, key: &str) -> Option<OsString>
where
    F: Fn(&str) -> Option<OsString>,
{
    get_env(key).filter(|v| !v.is_empty())
}

fn parse_sha256_pin<F>(get_env: &F) -> Result<Option<String>, MbtError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let Some(raw) = non_empty_env(get_env, ENV_GEMMA4_SHA256) else {
        return Ok(None);
    };
    let s = raw.into_string().map_err(|_| MbtError::InvalidSha256Pin)?;
    validate_pin_format(&s)?;
    Ok(Some(s))
}

fn validate_pin_format(pin: &str) -> Result<(), MbtError> {
    if pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(MbtError::InvalidSha256Pin)
    }
}

fn verify_pin(pin: Option<&str>, actual: &str) -> Result<(), MbtError> {
    if let Some(expected) = pin
        && !expected.eq_ignore_ascii_case(actual)
    {
        return Err(MbtError::Sha256PinMismatch);
    }
    Ok(())
}

#[cfg(unix)]
fn read_confined_mbt_bytes(path: &Path) -> Result<Vec<u8>, MbtError> {
    use std::fs::File;
    use std::io::Read as _;
    use std::os::fd::AsFd as _;

    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use rustix::io::Errno;

    let (dir_parts, leaf) = split_absolute_path(path)?;
    let euid = rustix::process::geteuid().as_raw();
    let parent_fd = open_verified_ancestors(&dir_parts, euid, false)?;

    let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = openat(&parent_fd, leaf, file_flags, Mode::empty()).map_err(|err| match err {
        Errno::NOENT => MbtError::NotFound("gemma4.mbt missing".to_owned()),
        Errno::LOOP => MbtError::UntrustedPath("tokenizer file is a symlink"),
        other => MbtError::Io(other.to_string()),
    })?;

    let st1 = fstat(&fd).map_err(|e| MbtError::Io(e.to_string()))?;
    verify_regular_file_stat(&st1, euid)?;
    let expected_size = usize::try_from(st1.st_size).map_err(|_| MbtError::FileTooLarge)?;
    if expected_size > MAX_EXTERNAL_MBT_BYTES {
        return Err(MbtError::FileTooLarge);
    }

    let file = File::from(fd);
    let mut buf = Vec::with_capacity(expected_size);
    (&file)
        .take((MAX_EXTERNAL_MBT_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| MbtError::Io(e.to_string()))?;
    if buf.len() > MAX_EXTERNAL_MBT_BYTES {
        return Err(MbtError::FileTooLarge);
    }

    let st2 = fstat(file.as_fd()).map_err(|e| MbtError::Io(e.to_string()))?;
    let unchanged = st1.st_dev == st2.st_dev
        && st1.st_ino == st2.st_ino
        && st1.st_size == st2.st_size
        && st1.st_mtime == st2.st_mtime
        && st1.st_mtime_nsec == st2.st_mtime_nsec
        && st1.st_ctime == st2.st_ctime
        && st1.st_ctime_nsec == st2.st_ctime_nsec
        && FileType::from_raw_mode(st2.st_mode) == FileType::RegularFile
        && buf.len() == expected_size;
    if !unchanged {
        return Err(MbtError::ConcurrentModification);
    }
    Ok(buf)
}

#[cfg(not(unix))]
fn read_confined_mbt_bytes(_path: &Path) -> Result<Vec<u8>, MbtError> {
    Err(MbtError::UnsupportedPlatform)
}

#[cfg(unix)]
fn split_absolute_path(path: &Path) -> Result<(Vec<&std::ffi::OsStr>, &std::ffi::OsStr), MbtError> {
    use std::path::Component;
    let mut is_abs = false;
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::Normal(p) => parts.push(p),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(MbtError::UntrustedPath("parent traversal not allowed"));
            }
        }
    }
    if !is_abs {
        return Err(MbtError::UntrustedPath("path must be absolute"));
    }
    let Some(leaf) = parts.pop() else {
        return Err(MbtError::UntrustedPath("path has no file name"));
    };
    Ok((parts, leaf))
}

#[cfg(unix)]
fn open_verified_ancestors(
    dir_parts: &[&std::ffi::OsStr],
    euid: u32,
    allow_sticky_leaf_dir: bool,
) -> Result<rustix::fd::OwnedFd, MbtError> {
    use rustix::fs::{CWD, Mode, OFlags, fstat, openat};
    use rustix::io::Errno;

    let flags =
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let mut cur_fd =
        openat(CWD, "/", flags, Mode::empty()).map_err(|e| MbtError::Io(e.to_string()))?;
    let root_st = fstat(&cur_fd).map_err(|e| MbtError::Io(e.to_string()))?;
    verify_dir_stat(
        &root_st,
        euid,
        dir_parts.is_empty() && !allow_sticky_leaf_dir,
    )?;

    for (idx, part) in dir_parts.iter().enumerate() {
        let next_fd = openat(&cur_fd, *part, flags, Mode::empty()).map_err(|err| match err {
            Errno::NOENT => MbtError::NotFound("tokenizer ancestor directory missing".to_owned()),
            Errno::LOOP | Errno::NOTDIR => {
                MbtError::UntrustedPath("symlink or non-directory in ancestor path")
            }
            other => MbtError::Io(other.to_string()),
        })?;
        let st = fstat(&next_fd).map_err(|e| MbtError::Io(e.to_string()))?;
        let is_immediate_parent = idx + 1 == dir_parts.len();
        let strict = is_immediate_parent && !allow_sticky_leaf_dir;
        verify_dir_stat(&st, euid, strict)?;
        cur_fd = next_fd;
    }
    Ok(cur_fd)
}

#[cfg(unix)]
fn verify_dir_stat(
    st: &rustix::fs::Stat,
    euid: u32,
    strict_no_sticky: bool,
) -> Result<(), MbtError> {
    use crate::private_fs::{AncestorDirError, verify_ancestor_dir_stat};
    verify_ancestor_dir_stat(st, euid, !strict_no_sticky).map_err(|err| match err {
        AncestorDirError::NotDirectory => MbtError::UntrustedPath("ancestor is not a directory"),
        AncestorDirError::UntrustedOwner => {
            MbtError::InsecurePermissions("ancestor directory not owned by root or current user")
        }
        AncestorDirError::WritableByOthers => {
            MbtError::InsecurePermissions("ancestor directory is group/world-writable")
        }
    })
}

#[cfg(unix)]
fn verify_regular_file_stat(st: &rustix::fs::Stat, euid: u32) -> Result<(), MbtError> {
    use rustix::fs::FileType;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(MbtError::UntrustedPath(
            "tokenizer path is not a regular file",
        ));
    }
    if st.st_uid != euid {
        return Err(MbtError::InsecurePermissions(
            "tokenizer file is not owned by current user",
        ));
    }
    if (st.st_mode & 0o022) != 0 {
        return Err(MbtError::InsecurePermissions(
            "tokenizer file is group/world-writable",
        ));
    }
    Ok(())
}

/// Atomically write a compiled `.mbt` file with `0600` permissions without following symlinks.
#[cfg(unix)]
pub fn write_atomic_private_mbt(out_path: &Path, bytes: &[u8]) -> Result<String, MbtError> {
    use std::fs::File;
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fsync, openat, renameat, statat, unlinkat};
    use rustix::io::Errno;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let abs = if out_path.is_absolute() {
        out_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| MbtError::Io(e.to_string()))?
            .join(out_path)
    };
    let (dir_parts, leaf) = split_absolute_path(&abs)?;
    let euid = rustix::process::geteuid().as_raw();
    let dir_fd = open_verified_ancestors(&dir_parts, euid, true)?;

    match statat(&dir_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
            return Err(MbtError::UntrustedPath("refusing to overwrite symlink"));
        }
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            return Err(MbtError::UntrustedPath(
                "output target is not a regular file",
            ));
        }
        Ok(_) | Err(Errno::NOENT) => {}
        Err(err) => return Err(MbtError::Io(err.to_string())),
    }

    let pid = std::process::id();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".mbt-compile-{pid}-{seq}.tmp");
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let tmp_fd = openat(&dir_fd, &tmp_name, flags, Mode::from_raw_mode(0o600))
        .map_err(|e| MbtError::Io(e.to_string()))?;

    let write_res = (|| -> Result<(), MbtError> {
        let mut file = File::from(tmp_fd);
        file.write_all(bytes)
            .map_err(|e| MbtError::Io(e.to_string()))?;
        file.sync_all().map_err(|e| MbtError::Io(e.to_string()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(err);
    }

    if let Err(err) = renameat(&dir_fd, &tmp_name, &dir_fd, leaf) {
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(MbtError::Io(err.to_string()));
    }
    let _ = fsync(&dir_fd);
    Ok(sha256_hex(bytes))
}

#[cfg(not(unix))]
pub fn write_atomic_private_mbt(_out_path: &Path, _bytes: &[u8]) -> Result<String, MbtError> {
    Err(MbtError::UnsupportedPlatform)
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::bpe_build::{Mode1Spec, build_mode1_mbt};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    fn sample_gemma4_bytes() -> Vec<u8> {
        let mut bf = [u32::MAX; 256];
        for (b, slot) in bf.iter_mut().enumerate() {
            *slot = b as u32;
        }
        build_mode1_mbt(&Mode1Spec {
            vocab_count: 262,
            max_piece_len: 16,
            byte_fallback: &bf,
            byte_fallback_sp: true,
            chars: &[('\u{2581}', 256), ('a', 257), ('b', 258)],
            merges: &[(257, 258, 259, 0)],
            added_tokens: &[(260, "<bos>")],
        })
        .expect("build mode1")
    }

    #[test]
    fn confined_loader_accepts_private_valid_file_and_enforces_pin() {
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod dir");
        let target = dir.path().join("gemma4.mbt");
        let bytes = sample_gemma4_bytes();
        let digest = write_atomic_private_mbt(&target, &bytes).expect("write");

        let meta = fs::metadata(&target).expect("meta");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let loaded = load_external_mbt(&target, Some(&digest)).expect("load with pin");
        assert_eq!(loaded.full_sha256, digest);
        assert_eq!(loaded.table_rev, digest[..12]);

        let wrong_pin = "0".repeat(64);
        assert_eq!(
            load_external_mbt(&target, Some(&wrong_pin)).unwrap_err(),
            MbtError::Sha256PinMismatch
        );
        assert_eq!(
            load_external_mbt(&target, Some("not-hex")).unwrap_err(),
            MbtError::InvalidSha256Pin
        );
    }

    #[test]
    fn rejects_symlink_file_and_symlink_ancestor() {
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        let real_dir = dir.path().join("real");
        fs::create_dir(&real_dir).expect("mkdir");
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        let real_file = real_dir.join("gemma4.mbt");
        write_atomic_private_mbt(&real_file, &sample_gemma4_bytes()).expect("write");

        let sym_file = dir.path().join("link.mbt");
        symlink(&real_file, &sym_file).expect("symlink file");
        assert!(matches!(
            load_external_mbt(&sym_file, None),
            Err(MbtError::UntrustedPath(_))
        ));

        let sym_dir = dir.path().join("symdir");
        symlink(&real_dir, &sym_dir).expect("symlink dir");
        assert!(matches!(
            load_external_mbt(&sym_dir.join("gemma4.mbt"), None),
            Err(MbtError::UntrustedPath(_))
        ));
    }

    #[test]
    fn rejects_world_writable_file_and_dir_and_oversized_file() {
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        let target = dir.path().join("gemma4.mbt");
        write_atomic_private_mbt(&target, &sample_gemma4_bytes()).expect("write");

        fs::set_permissions(&target, fs::Permissions::from_mode(0o666)).expect("chmod 666");
        assert!(matches!(
            load_external_mbt(&target, None),
            Err(MbtError::InsecurePermissions(_))
        ));

        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).expect("chmod 777");
        assert!(matches!(
            load_external_mbt(&target, None),
            Err(MbtError::InsecurePermissions(_))
        ));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("restore 700");

        let big = dir.path().join("big.mbt");
        let f = fs::File::create(&big).expect("create big");
        fs::set_permissions(&big, fs::Permissions::from_mode(0o600)).expect("chmod big");
        f.set_len((MAX_EXTERNAL_MBT_BYTES + 1) as u64)
            .expect("sparse >32MiB");
        assert_eq!(
            load_external_mbt(&big, None).unwrap_err(),
            MbtError::FileTooLarge
        );
    }

    #[test]
    fn cache_never_caches_err_and_rechecks_pin_on_reuse() {
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        let cache = ExternalCache::new();
        let dir_os = dir.path().as_os_str().to_os_string();

        // Missing file -> Err, must NOT be cached.
        let first = cache.get_or_load_with(|k| (k == ENV_TOKENIZER_DIR).then(|| dir_os.clone()));
        assert!(matches!(first, Err(MbtError::NotFound(_))));

        // Install valid gemma4.mbt -> next call succeeds immediately!
        let target = dir.path().join("gemma4.mbt");
        let digest = write_atomic_private_mbt(&target, &sample_gemma4_bytes()).expect("write");
        let loaded = cache
            .get_or_load_with(|k| (k == ENV_TOKENIZER_DIR).then(|| dir_os.clone()))
            .expect("load after install");
        assert_eq!(loaded.full_sha256, digest);

        // Delete file on disk: process-lifetime cache still reuses Arc<MbtTable> with matching pin.
        fs::remove_file(&target).expect("remove");
        let reused = cache
            .get_or_load_with(|k| match k {
                ENV_TOKENIZER_DIR => Some(dir_os.clone()),
                ENV_GEMMA4_SHA256 => Some(OsString::from(&digest)),
                _ => None,
            })
            .expect("reused from cache");
        assert!(Arc::ptr_eq(&loaded.table, &reused.table));

        // Different pin on cache reuse MUST fail closed!
        let bad_pin = OsString::from("f".repeat(64));
        let err = cache
            .get_or_load_with(|k| match k {
                ENV_TOKENIZER_DIR => Some(dir_os.clone()),
                ENV_GEMMA4_SHA256 => Some(bad_pin.clone()),
                _ => None,
            })
            .unwrap_err();
        assert_eq!(err, MbtError::Sha256PinMismatch);
    }

    #[test]
    fn rejects_sticky_tmp_as_immediate_parent_directory() {
        let path = PathBuf::from(format!(
            "/tmp/myelum-test-sticky-{}.mbt",
            std::process::id()
        ));
        write_atomic_private_mbt(&path, &sample_gemma4_bytes()).expect("write");
        let res = load_external_mbt(&path, None);
        let _ = fs::remove_file(&path);
        assert!(matches!(res, Err(MbtError::InsecurePermissions(_))));
    }

    #[test]
    fn rejects_fifo_at_tokenizer_path_without_blocking() {
        use rustix::fs::{CWD, FileType, Mode, mknodat};
        use std::sync::mpsc;
        use std::thread;
        use std::time::{Duration, Instant};

        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let fifo = dir.path().join("gemma4.mbt");
        mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("mkfifo");

        let fifo_clone = fifo.clone();
        let (tx, rx) = mpsc::channel();
        let started = Instant::now();
        thread::spawn(move || {
            let _ = tx.send(load_external_mbt(&fifo_clone, None));
        });

        let res = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("load_external_mbt blocked on FIFO instead of failing closed immediately");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "FIFO rejection must complete well under 1s"
        );
        assert!(matches!(res, Err(MbtError::UntrustedPath(_))));
    }

    #[test]
    fn leaf_file_always_rejects_overflowuid_even_with_strict_mode() {
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let target = dir.path().join("gemma4.mbt");
        write_atomic_private_mbt(&target, &sample_gemma4_bytes()).expect("write");

        let f = fs::File::open(&target).expect("open mbt");
        let mut st = rustix::fs::fstat(&f).expect("fstat mbt");
        let euid = rustix::process::geteuid().as_raw();
        assert!(verify_regular_file_stat(&st, euid).is_ok());

        st.st_uid = crate::private_fs::DEFAULT_OVERFLOW_UID;
        assert!(matches!(
            verify_regular_file_stat(&st, euid),
            Err(MbtError::InsecurePermissions(_))
        ));
    }
}
