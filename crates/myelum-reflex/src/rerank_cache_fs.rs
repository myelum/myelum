//! Hardened, private, atomic filesystem persistence for the bounded rerank cache.
//!
//! Unix operations are anchored on a verified directory `OwnedFd` walked component-by-component
//! with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, rejecting `..`, symlinked or writable non-sticky
//! ancestors, wrong owners, and permissive modes. All file I/O uses `*at`/`fstat`/`Dir::read_from`.
//!
//! Non-Unix platforms fail closed with persistent disk caching disabled until verified private
//! ACLs and handle-relative, reparse-safe operations are implemented.

use std::io;
use std::path::Path;

#[cfg(unix)]
use {
    rustix::fd::OwnedFd,
    rustix::fs::{
        AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fstat, fsync, mkdirat, openat, renameat,
        statat, unlinkat,
    },
    rustix::io::Errno,
    std::ffi::OsStr,
    std::fs::File,
    std::io::{Read as _, Write as _},
    std::path::Component,
    std::sync::atomic::{AtomicU64, Ordering},
    std::thread,
    std::time::{Duration, Instant},
};

use crate::rerank_cache::{CachedRerankEntry, MAX_CACHE_ENTRIES};

#[cfg(unix)]
const MAX_CACHE_ENTRY_BYTES: u64 = 64 * 1024;
#[cfg(unix)]
const LOCK_FILENAME: &str = ".cache.lock";
#[cfg(unix)]
const LOCK_TIMEOUT: Duration = Duration::from_millis(50);
#[cfg(unix)]
const LOCK_POLL: Duration = Duration::from_millis(2);
#[cfg(unix)]
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn is_valid_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn is_valid_cache_filename(name: &str) -> bool {
    name.len() == 69 && name.ends_with(".json") && is_valid_key(&name[..64])
}

#[cfg(unix)]
fn perm_denied(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

#[cfg(unix)]
fn try_lock_with_timeout(file: File) -> io::Result<File> {
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        if file.try_lock().is_ok() {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "cache lock busy"));
        }
        thread::sleep(LOCK_POLL);
    }
}

#[cfg(unix)]
fn read_bounded_entry(file: File, candidate_count: usize) -> Option<CachedRerankEntry> {
    let mut raw = Vec::new();
    file.take(MAX_CACHE_ENTRY_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_CACHE_ENTRY_BYTES {
        return None;
    }
    let entry: CachedRerankEntry = serde_json::from_slice(&raw).ok()?;
    entry.is_valid_for(candidate_count).then_some(entry)
}

#[cfg(unix)]
fn write_sync_and_commit(
    mut file: File,
    bytes: &[u8],
    commit: impl FnOnce() -> io::Result<()>,
    cleanup: impl FnOnce(),
) -> io::Result<()> {
    let res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let res = res.and_then(|()| commit());
    if res.is_err() {
        cleanup();
    }
    res
}

#[cfg(unix)]
fn evict_oldest_entries<K: Ord>(
    mut entries: Vec<(K, String)>,
    dst: &str,
    overwrite: bool,
    max: usize,
    remove_name: impl Fn(&str) -> io::Result<()>,
) -> io::Result<()> {
    let present_dst = overwrite && entries.iter().any(|(_, name)| name == dst);
    let target_max = if present_dst {
        max
    } else {
        max.saturating_sub(1)
    };
    if entries.len() <= target_max {
        return Ok(());
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let need_remove = entries.len() - target_max;
    let mut removed = 0usize;
    for (_, name) in &entries {
        if removed >= need_remove {
            break;
        }
        if !(present_dst && name == dst) && remove_name(name).is_ok() {
            removed += 1;
        }
    }
    if entries.len().saturating_sub(removed) > target_max {
        return Err(perm_denied("failed to evict oldest cache entries"));
    }
    Ok(())
}

/// Atomically store a validated rerank selection and enforce the bounded entry limit.
/// Fails closed as a no-op on non-Unix platforms.
pub(crate) fn store_entry(dir: &Path, key: &str, entry: &CachedRerankEntry) {
    let _ = store_entry_with_limit(dir, key, entry, MAX_CACHE_ENTRIES);
}

#[cfg(unix)]
pub(crate) fn store_entry_with_limit(
    dir: &Path,
    key: &str,
    entry: &CachedRerankEntry,
    max_entries: usize,
) -> io::Result<()> {
    if !is_valid_key(key) || max_entries == 0 {
        return Ok(());
    }
    let bytes =
        serde_json::to_vec(entry).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CACHE_ENTRY_BYTES {
        return Ok(());
    }
    let dst = format!("{key}.json");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = format!(".tmp.{}.{seq}.json", std::process::id());
    store_entry_platform(dir, &dst, &tmp, &bytes, max_entries)
}

#[cfg(unix)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn ensure_private_cache_dir(dir: &Path) -> io::Result<()> {
    open_verified_cache_dir(dir, true).map(|_| ())
}

#[cfg(unix)]
fn verify_stat_owner_and_mode(st: &Stat, expected_euid: u32, expect_dir: bool) -> io::Result<()> {
    let want = if expect_dir {
        FileType::Directory
    } else {
        FileType::RegularFile
    };
    if FileType::from_raw_mode(st.st_mode) != want {
        return Err(perm_denied("invalid cache entry type or symlink"));
    }
    if st.st_uid != expected_euid || (st.st_mode & 0o077) != 0 {
        return Err(perm_denied(
            "cache path owner or permissions are not private",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_ancestor_stat(st: &Stat, expected_euid: u32) -> io::Result<()> {
    use myelum_core::private_fs::{AncestorDirError, verify_ancestor_dir_stat};
    verify_ancestor_dir_stat(st, expected_euid, true).map_err(|err| match err {
        AncestorDirError::NotDirectory => perm_denied("cache ancestor path is not a directory"),
        AncestorDirError::UntrustedOwner => {
            perm_denied("cache ancestor directory has unexpected owner")
        }
        AncestorDirError::WritableByOthers => {
            perm_denied("cache ancestor directory is writable by others")
        }
    })
}

#[cfg(unix)]
fn open_verified_cache_dir(dir: &Path, create: bool) -> io::Result<OwnedFd> {
    if dir.as_os_str().is_empty() {
        return Err(perm_denied("empty cache directory path"));
    }
    let mut is_abs = false;
    let mut parts: Vec<&OsStr> = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::Normal(part) => parts.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(perm_denied("parent traversal not allowed in cache path"));
            }
        }
    }
    let map_err = |err: Errno| {
        if err == Errno::LOOP || err == Errno::NOTDIR {
            perm_denied("cache path contains symlink or non-directory")
        } else {
            io::Error::from(err)
        }
    };
    let euid = rustix::process::geteuid().as_raw();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let start = if is_abs { "/" } else { "." };
    let mut cur_fd = openat(CWD, start, flags, Mode::empty()).map_err(map_err)?;
    let start_st = fstat(&cur_fd).map_err(io::Error::from)?;
    if parts.is_empty() {
        verify_stat_owner_and_mode(&start_st, euid, true)?;
        return Ok(cur_fd);
    }
    verify_ancestor_stat(&start_st, euid)?;
    for (idx, part) in parts.iter().enumerate() {
        let next_fd = match openat(&cur_fd, *part, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if create => {
                match mkdirat(&cur_fd, *part, Mode::from_raw_mode(0o700)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(err) => return Err(io::Error::from(err)),
                }
                openat(&cur_fd, *part, flags, Mode::empty()).map_err(map_err)?
            }
            Err(err) => return Err(map_err(err)),
        };
        let st = fstat(&next_fd).map_err(io::Error::from)?;
        if idx + 1 < parts.len() {
            verify_ancestor_stat(&st, euid)?;
        } else {
            verify_stat_owner_and_mode(&st, euid, true)?;
        }
        cur_fd = next_fd;
    }
    Ok(cur_fd)
}

/// Load and validate a cached rerank selection if present, private, and intact (`O_NOFOLLOW`).
#[cfg(unix)]
pub(crate) fn load_entry(
    dir: &Path,
    key: &str,
    candidate_count: usize,
) -> Option<CachedRerankEntry> {
    if !is_valid_key(key) {
        return None;
    }
    let dir_fd = open_verified_cache_dir(dir, false).ok()?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = openat(&dir_fd, format!("{key}.json"), flags, Mode::empty()).ok()?;
    let st = fstat(&fd).ok()?;
    verify_stat_owner_and_mode(&st, rustix::process::geteuid().as_raw(), false).ok()?;
    if u64::try_from(st.st_size).ok()? > MAX_CACHE_ENTRY_BYTES {
        return None;
    }
    read_bounded_entry(File::from(fd), candidate_count)
}

#[cfg(unix)]
fn store_entry_platform(
    dir: &Path,
    dst: &str,
    tmp: &str,
    bytes: &[u8],
    max: usize,
) -> io::Result<()> {
    let dir_fd = open_verified_cache_dir(dir, true)?;
    let euid = rustix::process::geteuid().as_raw();
    let _lock = acquire_cache_lock_fd(&dir_fd, euid)?;
    let overwrite = match statat(&dir_fd, dst, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            verify_stat_owner_and_mode(&st, euid, false)?;
            true
        }
        Err(Errno::NOENT) => false,
        Err(err) => return Err(io::Error::from(err)),
    };
    enforce_entry_cap_fd(&dir_fd, dst, overwrite, max, |name| {
        unlinkat(&dir_fd, name, AtFlags::empty()).map_err(io::Error::from)
    })?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(&dir_fd, tmp, flags, Mode::from_raw_mode(0o600)).map_err(io::Error::from)?;
    write_sync_and_commit(
        File::from(fd),
        bytes,
        || renameat(&dir_fd, tmp, &dir_fd, dst).map_err(io::Error::from),
        || {
            let _ = unlinkat(&dir_fd, tmp, AtFlags::empty());
        },
    )?;
    let _ = fsync(&dir_fd);
    Ok(())
}

#[cfg(unix)]
fn acquire_cache_lock_fd(dir_fd: &OwnedFd, euid: u32) -> io::Result<File> {
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(dir_fd, LOCK_FILENAME, flags, Mode::from_raw_mode(0o600))
        .map_err(io::Error::from)?;
    let st = fstat(&fd).map_err(io::Error::from)?;
    verify_stat_owner_and_mode(&st, euid, false)?;
    try_lock_with_timeout(File::from(fd))
}

#[cfg(unix)]
fn enforce_entry_cap_fd(
    dir_fd: &OwnedFd,
    dst: &str,
    overwrite: bool,
    max: usize,
    remove_name: impl Fn(&str) -> io::Result<()>,
) -> io::Result<()> {
    let scan_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let scan_fd = openat(dir_fd, ".", scan_flags, Mode::empty()).map_err(io::Error::from)?;
    let mut reader = Dir::read_from(&scan_fd).map_err(io::Error::from)?;
    let mut entries = Vec::new();
    for item in reader.by_ref() {
        let entry = item.map_err(io::Error::from)?;
        if let Ok(name) = entry.file_name().to_str()
            && is_valid_cache_filename(name)
            && let Ok(st) = statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
        {
            entries.push(((st.st_mtime, st.st_mtime_nsec), name.to_owned()));
        }
    }
    evict_oldest_entries(entries, dst, overwrite, max, remove_name)
}

/// Persistent disk caching fails closed on non-Unix platforms until verified private ACLs
/// and handle-relative, reparse-safe operations are implemented.
#[cfg(not(unix))]
pub(crate) fn load_entry(
    _dir: &Path,
    _key: &str,
    _candidate_count: usize,
) -> Option<CachedRerankEntry> {
    None
}

#[cfg(not(unix))]
pub(crate) fn store_entry_with_limit(
    _dir: &Path,
    _key: &str,
    _entry: &CachedRerankEntry,
    _max_entries: usize,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "persistent rerank cache requires Unix directory-handle ACL protections",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cache_keys_and_filenames() {
        let valid_key = "0123456789abcdef".repeat(4);
        assert!(is_valid_key(&valid_key));
        assert!(is_valid_cache_filename(&format!("{valid_key}.json")));
        assert!(!is_valid_key("short"));
        assert!(!is_valid_key(&"G".repeat(64)));
        assert!(!is_valid_key(&"A".repeat(64)));
        assert!(!is_valid_cache_filename("other.json"));
        assert!(!is_valid_cache_filename(&format!("{valid_key}.tmp")));
        assert!(!is_valid_cache_filename(&format!("../{valid_key}.json")));
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_persistent_cache_fails_closed_as_noop() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let dir = tmp.path().join("unsupported-cache");
        let key = "a".repeat(64);
        let entry = CachedRerankEntry::new(2, &[(0, 1.5)], &[(1, 0.0)], None);
        let err = store_entry_with_limit(&dir, &key, &entry, 4)
            .expect_err("non-Unix cache store must fail closed with Unsupported");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        store_entry(&dir, &key, &entry);
        assert!(load_entry(&dir, &key, 2).is_none());
        assert!(
            !dir.exists(),
            "non-Unix fail-closed cache must not create directories or files"
        );
    }

    #[cfg(unix)]
    use {
        crate::rerank_cache::{CacheKeyInput, compute_cache_key},
        serde_json::json,
        std::fs,
        std::sync::Arc,
        std::sync::atomic::{AtomicUsize, Ordering},
        tempfile::TempDir,
    };

    #[cfg(unix)]
    #[test]
    fn store_enforces_bounds_preserves_unrelated_json_and_rejects_corrupt_or_world_readable() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("rerank-cache");
        ensure_private_cache_dir(&dir).expect("mkdir");
        fs::write(dir.join("other.json"), "{\"keep\":true}").expect("unrelated");

        for i in 0..8usize {
            let key = compute_cache_key(&CacheKeyInput {
                route_scope: "local:offline-bm25-struct",
                top_k: 2,
                min_score: 0.0,
                snapshot: &format!("snap-{i}"),
                candidates: &[json!({"id": "A"}), json!({"id": "B"})],
                task_bytes: b"task",
            });
            let entry = CachedRerankEntry::new(2, &[(0, 1.5)], &[(1, 0.0)], None);
            store_entry_with_limit(&dir, &key, &entry, 4).expect("store");
        }
        assert!(dir.join("other.json").is_file());
        let valid_count = fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(Result::ok)
            .filter(|e| is_valid_cache_filename(&e.file_name().to_string_lossy()))
            .count();
        assert_eq!(valid_count, 4);

        let bad_key = "a".repeat(64);
        let bad_path = dir.join(format!("{bad_key}.json"));
        fs::write(&bad_path, "{not valid json").expect("write bad");
        fs::set_permissions(&bad_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        assert!(load_entry(&dir, &bad_key, 2).is_none());

        let perm_key = "b".repeat(64);
        let entry = CachedRerankEntry::new(2, &[(0, 1.5)], &[(1, 0.0)], None);
        store_entry_with_limit(&dir, &perm_key, &entry, 8).expect("store perm");
        let perm_path = dir.join(format!("{perm_key}.json"));
        fs::set_permissions(&perm_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        assert!(
            load_entry(&dir, &perm_key, 2).is_none(),
            "0644 cache file must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn failed_eviction_fails_closed_without_exceeding_cap() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("cap-cache");
        ensure_private_cache_dir(&dir).expect("mkdir");
        for i in 0..2usize {
            let key = format!("{i:064x}");
            let entry = CachedRerankEntry::new(1, &[(0, 1.0)], &[], None);
            store_entry_with_limit(&dir, &key, &entry, 2).expect("seed");
        }
        let new_name = format!("{:064x}.json", 99usize);
        let dir_fd = open_verified_cache_dir(&dir, false).expect("open dir");
        let err = enforce_entry_cap_fd(&dir_fd, &new_name, false, 2, |_| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"))
        })
        .expect_err("failed eviction must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn verify_stat_owner_and_mode_rejects_mismatched_uid_and_permissive_modes() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("owner-check");
        ensure_private_cache_dir(&dir).expect("mkdir");
        let file_path = dir.join("entry.json");
        fs::write(&file_path, "{}").expect("write file");
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");

        let euid = rustix::process::geteuid().as_raw();
        let wrong_uid = euid.wrapping_add(1);
        let dir_fd = open_verified_cache_dir(&dir, false).expect("open dir");
        let dir_st = fstat(&dir_fd).expect("fstat dir");
        let file = File::open(&file_path).expect("open file");
        let file_st = fstat(&file).expect("fstat file");

        assert!(verify_stat_owner_and_mode(&dir_st, euid, true).is_ok());
        assert!(verify_stat_owner_and_mode(&file_st, euid, false).is_ok());

        let dir_uid_err = verify_stat_owner_and_mode(&dir_st, wrong_uid, true)
            .expect_err("mismatched dir uid must fail closed");
        assert_eq!(dir_uid_err.kind(), io::ErrorKind::PermissionDenied);

        let file_uid_err = verify_stat_owner_and_mode(&file_st, wrong_uid, false)
            .expect_err("mismatched file uid must fail closed");
        assert_eq!(file_uid_err.kind(), io::ErrorKind::PermissionDenied);

        let mut ov_dir_st = dir_st;
        ov_dir_st.st_uid = myelum_core::private_fs::DEFAULT_OVERFLOW_UID;
        assert_eq!(
            verify_stat_owner_and_mode(&ov_dir_st, euid, true)
                .expect_err("private cache dir must always reject overflowuid")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let mut ov_file_st = file_st;
        ov_file_st.st_uid = myelum_core::private_fs::DEFAULT_OVERFLOW_UID;
        assert_eq!(
            verify_stat_owner_and_mode(&ov_file_st, euid, false)
                .expect_err("private cache file must always reject overflowuid")
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let wrong_type_err = verify_stat_owner_and_mode(&dir_st, euid, false)
            .expect_err("dir must fail regular-file check");
        assert_eq!(wrong_type_err.kind(), io::ErrorKind::PermissionDenied);

        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o640)).expect("chmod 640");
        let perm_st = fstat(&file).expect("fstat permissive file");
        let mode_err = verify_stat_owner_and_mode(&perm_st, euid, false)
            .expect_err("group-readable file must fail closed");
        assert_eq!(mode_err.kind(), io::ErrorKind::PermissionDenied);

        // Non-sticky group-writable ancestor directory must fail closed.
        let bad_ancestor = tmp.path().join("bad-ancestor");
        fs::create_dir(&bad_ancestor).expect("mkdir ancestor");
        fs::set_permissions(&bad_ancestor, fs::Permissions::from_mode(0o775)).expect("chmod 775");
        let anc_file = File::open(&bad_ancestor).expect("open ancestor");
        let anc_st = fstat(&anc_file).expect("fstat ancestor");
        let anc_err = verify_ancestor_stat(&anc_st, euid)
            .expect_err("group-writable non-sticky ancestor must fail closed");
        assert_eq!(anc_err.kind(), io::ErrorKind::PermissionDenied);

        // Symlinked .cache.lock inside a valid 0700 cache dir must fail closed.
        let lock_dir = tmp.path().join("symlink-lock-cache");
        ensure_private_cache_dir(&lock_dir).expect("mkdir lock dir");
        let decoy = tmp.path().join("decoy.lock");
        fs::write(&decoy, "").expect("write decoy");
        symlink(&decoy, lock_dir.join(LOCK_FILENAME)).expect("symlink lock");
        let entry = CachedRerankEntry::new(1, &[(0, 1.0)], &[], None);
        let key = "c".repeat(64);
        assert!(
            store_entry_with_limit(&lock_dir, &key, &entry, 4).is_err(),
            "symlinked .cache.lock must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_store_with_small_cap_never_exceeds_limit_or_leaks_temps() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("conc-small-cap");
        let succeeded = Arc::new(AtomicUsize::new(0));
        let cap = 8usize;
        let threads = 8usize;
        let per_thread = 16usize;

        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let dir = dir.clone();
            let succeeded = Arc::clone(&succeeded);
            handles.push(thread::spawn(move || {
                for seq in 0..per_thread {
                    let key = format!("{:032x}{:032x}", tid, seq);
                    let entry = CachedRerankEntry::new(1, &[(0, 1.5)], &[], None);
                    for _ in 0..8 {
                        match store_entry_with_limit(&dir, &key, &entry, cap) {
                            Ok(()) => {
                                succeeded.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                thread::yield_now();
                            }
                            Err(err) => panic!("unexpected concurrent store error: {err}"),
                        }
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().expect("thread join");
        }

        assert!(
            succeeded.load(Ordering::Relaxed) >= cap * 2,
            "expected heavy concurrent writes to exercise bounded eviction"
        );
        let mut valid_count = 0usize;
        let mut temp_count = 0usize;
        for item in fs::read_dir(&dir).expect("read_dir").flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp.") {
                temp_count += 1;
            } else if is_valid_cache_filename(&name) {
                valid_count += 1;
            }
        }
        assert!(valid_count > 0 && valid_count <= cap);
        assert_eq!(temp_count, 0, "no temp files may leak after concurrent cap");
    }
}
