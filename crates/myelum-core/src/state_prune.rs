//! Opportunistic bounded TTL pruning for local private state directories.
//! Runs at most once per 6h (marker mtime) or when entry count > 512, scanning <= 2,048 entries.
//! Never follows symlinks on any ancestor or leaf component and never prunes `.lock` files.

use std::path::Path;
use std::time::Duration;

pub const SWEEP_INTERVAL_SECS: u64 = 6 * 3600;
pub const HIGH_WATER_ENTRIES: usize = 512;
pub const MAX_SCAN_ENTRIES: usize = 2_048;
pub const DEFAULT_TTL_SECS: u64 = 14 * 86_400;
const INSIDE_MARKER: &str = ".prune-stamp";
const INSIDE_LOCK: &str = ".prune-stamp.lock";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PruneReport {
    pub ran: bool,
    pub scanned: usize,
    pub deleted: usize,
    pub skipped_non_regular: usize,
}

/// Shared directory write guard coordinating state writers (`LOCK_SH`) with opportunistic
/// TTL pruning (`LOCK_EX | LOCK_NB`). Keep alive across atomic `rename` or `append`.
#[must_use = "keep DirWriteGuard alive across the state write/rename/append operation"]
pub struct DirWriteGuard {
    #[cfg(unix)]
    _fd: rustix::fd::OwnedFd,
}

/// Acquire a shared advisory write guard on a verified private state directory so concurrent
/// opportunistic pruning cannot unlink a file being replaced or appended.
#[must_use = "keep DirWriteGuard alive across the state write/rename/append operation"]
pub fn lock_dir_writer(dir: &Path) -> Option<DirWriteGuard> {
    #[cfg(unix)]
    {
        crate::state_prune_fd::lock_dir_writer_unix(dir).map(|_fd| DirWriteGuard { _fd })
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

pub fn prune_opportunistic(dir: &Path) -> PruneReport {
    let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
    prune_dir_with(dir, ttl, Duration::from_secs(SWEEP_INTERVAL_SECS))
}

pub fn prune_dir_with(dir: &Path, ttl: Duration, sweep_interval: Duration) -> PruneReport {
    #[cfg(unix)]
    {
        unix_impl::prune_dir_unix(dir, ttl, sweep_interval)
    }
    #[cfg(not(unix))]
    {
        // Fail closed on platforms without descriptor-confined no-follow traversal.
        let _ = (dir, ttl, sweep_interval);
        PruneReport::default()
    }
}

#[cfg(unix)]
mod unix_impl {
    use super::{HIGH_WATER_ENTRIES, INSIDE_LOCK, INSIDE_MARKER, MAX_SCAN_ENTRIES, PruneReport};
    use crate::state_prune_fd::{
        DirLockAttempt, open_verified_target, try_lock_dir_exclusive, try_lock_pruner_exclusive,
        try_lock_siblings,
    };
    use crate::state_prune_marker::{
        ScanCursor, ScanOutcome, read_marker_with_fallback, stat_mtime_age,
        write_marker_with_fallback,
    };
    pub(super) use crate::state_prune_scan::ScanRequest;
    #[cfg(test)]
    pub(super) use crate::state_prune_scan::{DirCursorStream, collect_from_stream};
    use crate::state_prune_scan::{collect_from_dir_fd, is_internal_marker_name};
    use std::ffi::CString;
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use rustix::fd::{AsFd as _, OwnedFd};
    use rustix::fs::{AtFlags, FileType, statat, unlinkat};

    const MAX_RAW_DIRENTS: usize = 65_536;

    #[derive(Debug, Clone, Copy)]
    pub(super) struct ScanLimits {
        pub(super) high_water: usize,
        pub(super) max_scan: usize,
        pub(super) max_raw_dirents: usize,
    }

    pub(super) fn prune_dir_unix(
        dir: &Path,
        ttl: Duration,
        sweep_interval: Duration,
    ) -> PruneReport {
        prune_dir_unix_with_limits(
            dir,
            ttl,
            sweep_interval,
            ScanLimits {
                high_water: HIGH_WATER_ENTRIES,
                max_scan: MAX_SCAN_ENTRIES,
                max_raw_dirents: MAX_RAW_DIRENTS,
            },
        )
    }

    pub(super) fn prune_dir_unix_with_limits(
        dir: &Path,
        ttl: Duration,
        sweep_interval: Duration,
        limits: ScanLimits,
    ) -> PruneReport {
        let mut report = PruneReport::default();
        let Some(target) = open_verified_target(dir) else {
            return report;
        };
        let Some(_prune_lock) = try_lock_pruner_exclusive(&target, INSIDE_LOCK) else {
            return report;
        };
        let now = SystemTime::now();
        let parent_ref = target
            .parent_writable
            .then_some(target.parent_dir.as_ref())
            .flatten()
            .map(|(pfd, name)| (pfd.as_fd(), name.as_str()));
        let Ok((marker, inside_present)) =
            read_marker_with_fallback(parent_ref, target.dir_fd.as_fd(), INSIDE_MARKER)
        else {
            return report;
        };
        let fresh = marker.is_fresh(now, sweep_interval);
        let (start_cursor, start_acc, start_in_progress) = if !fresh && !marker.in_progress {
            (ScanCursor::Start, 0, false)
        } else {
            (
                marker.cursor.clone(),
                marker.acc_non_lock,
                marker.in_progress,
            )
        };
        let req = ScanRequest {
            max_candidates: limits.max_scan,
            max_raw_dirents: limits.max_raw_dirents.max(1),
            high_water: limits.high_water,
            start_acc,
            start_cursor: start_cursor.clone(),
            sweep_active: !fresh || start_in_progress,
        };
        let Some(col) = collect_from_dir_fd(&target.dir_fd, req) else {
            return report;
        };
        let base_acc =
            if col.restarted_from_start || matches!(start_cursor, ScanCursor::AfterName(_)) {
                0
            } else {
                start_acc
            };
        let outcome = ScanOutcome {
            start_cursor,
            finish: col.finish,
            restarted_from_start: col.restarted_from_start,
            candidates_truncated: col.candidates_truncated,
            total_non_lock: base_acc.saturating_add(col.non_lock_seen),
        };
        let save = |st: &_| {
            write_marker_with_fallback(
                parent_ref,
                target.dir_fd.as_fd(),
                INSIDE_MARKER,
                inside_present,
                st,
                now,
            );
        };
        if fresh && !start_in_progress && outcome.total_non_lock <= limits.high_water {
            if let Some(next) = marker.next_idle(&outcome) {
                save(&next);
            }
            return report;
        }
        let saw_inc = sweep_candidates(&target.dir_fd, &col.candidates, now, ttl, &mut report);
        save(&marker.next_after_sweep(start_in_progress, &outcome, saw_inc, now));
        report
    }

    fn sweep_candidates(
        dir_fd: &OwnedFd,
        candidates: &[CString],
        now: SystemTime,
        ttl: Duration,
        report: &mut PruneReport,
    ) -> bool {
        report.ran = true;
        let mut saw_incomplete = false;
        for cname in candidates {
            let bytes = cname.as_bytes();
            if is_internal_marker_name(bytes) || bytes.ends_with(b".lock") {
                continue;
            }
            report.scanned += 1;
            let st = match statat(dir_fd, cname.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(_) => {
                    saw_incomplete = true;
                    continue;
                }
            };
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                report.skipped_non_regular += 1;
                continue;
            }
            if stat_mtime_age(&st, now) < Some(ttl) {
                continue;
            }
            let _dir_guard = match try_lock_dir_exclusive(dir_fd) {
                DirLockAttempt::Acquired(g) => g,
                DirLockAttempt::Busy => {
                    saw_incomplete = true;
                    continue;
                }
                DirLockAttempt::Error => {
                    saw_incomplete = true;
                    break;
                }
            };
            let Some(_sib_guards) = try_lock_siblings(dir_fd, cname.as_c_str()) else {
                saw_incomplete = true;
                continue;
            };
            let re_st = match statat(dir_fd, cname.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(_) => {
                    saw_incomplete = true;
                    continue;
                }
            };
            if FileType::from_raw_mode(re_st.st_mode) != FileType::RegularFile {
                continue;
            }
            if stat_mtime_age(&re_st, SystemTime::now()) < Some(ttl) {
                continue;
            }
            match unlinkat(dir_fd, cname.as_c_str(), AtFlags::empty()) {
                Ok(()) => report.deleted += 1,
                Err(rustix::io::Errno::NOENT) => {}
                Err(_) => saw_incomplete = true,
            }
        }
        saw_incomplete
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::time::SystemTime;
    use tempfile::TempDir;

    #[cfg(unix)]
    fn make_private(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 700");
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_prune_fails_closed_as_noop() {
        let dir = TempDir::new().expect("tempdir");
        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);
        let victim = dir.path().join("old.json");
        File::create(&victim)
            .expect("create")
            .set_modified(old_time)
            .expect("age");
        assert_eq!(prune_opportunistic(dir.path()), PruneReport::default());
        assert!(victim.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn prunes_600_expired_files_keeps_recent_and_symlink_untouched() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("state");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);

        let now = SystemTime::now();
        let old_time = now - Duration::from_secs(DEFAULT_TTL_SECS + 3600);
        for i in 0..600 {
            let f = File::create(target.join(format!("old-{i:04}.json"))).expect("create old");
            f.set_modified(old_time).expect("set old mtime");
        }
        let recent = target.join("recent.json");
        fs::write(&recent, "keep").expect("write recent");

        let outside = dir.path().join("outside-target.txt");
        fs::write(&outside, "secret").expect("write outside");
        File::open(&outside)
            .expect("open outside")
            .set_modified(old_time)
            .expect("age outside");

        let link = target.join("symlink.json");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink");

        let report = prune_opportunistic(&target);
        assert!(report.ran);
        assert_eq!(report.deleted, 600);
        assert!(recent.is_file());
        assert!(outside.is_file());
        assert!(
            fs::symlink_metadata(&link)
                .expect("link meta")
                .file_type()
                .is_symlink()
        );
        assert_eq!(report.skipped_non_regular, 1);

        let second = prune_opportunistic(&target);
        assert!(!second.ran);
        assert_eq!(second.scanned, 0);
        assert_eq!(second.deleted, 0);
    }

    #[cfg(unix)]
    #[test]
    fn high_water_mark_triggers_sweep_even_when_marker_is_fresh() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("reads-v1");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);

        assert!(prune_opportunistic(&target).ran);
        assert!(!prune_opportunistic(&target).ran);

        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);
        for i in 0..520 {
            let f = File::create(target.join(format!("item-{i:04}"))).expect("create");
            f.set_modified(old_time).expect("age");
        }
        let rep = prune_opportunistic(&target);
        assert!(rep.ran);
        assert_eq!(rep.deleted, 520);
    }

    #[cfg(unix)]
    #[test]
    fn lock_files_are_never_pruned_while_expired_regular_files_are_pruned() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("sync-v1");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);

        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);
        let active_lock = target.join("sess1.lock");
        let lock_file = File::create(&active_lock).expect("lock");
        lock_file.set_modified(old_time).expect("age lock");
        lock_file.try_lock().expect("hold exclusive lock");

        let idle_expired_lock = target.join("sess2.lock");
        File::create(&idle_expired_lock)
            .expect("idle lock")
            .set_modified(old_time)
            .expect("age idle lock");

        let expired_data = target.join("sess2.json");
        File::create(&expired_data)
            .expect("expired data")
            .set_modified(old_time)
            .expect("age expired data");

        let rep = prune_opportunistic(&target);
        assert!(rep.ran);
        assert_eq!(rep.deleted, 1);
        assert!(active_lock.is_file(), "active .lock must remain untouched");
        assert!(
            idle_expired_lock.is_file(),
            "expired idle .lock must never be pruned"
        );
        assert!(
            !expired_data.exists(),
            "expired non-lock regular file must be pruned"
        );
        drop(lock_file);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_directory_and_public_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().expect("tempdir");
        make_private(dir.path());
        let real = dir.path().join("real");
        fs::create_dir(&real).expect("mkdir");
        make_private(&real);
        let sym = dir.path().join("sym");
        std::os::unix::fs::symlink(&real, &sym).expect("symlink");

        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);
        let f = real.join("old");
        File::create(&f)
            .expect("file")
            .set_modified(old_time)
            .expect("age");

        assert!(!prune_opportunistic(&sym).ran);
        assert!(f.is_file());

        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert!(!prune_opportunistic(&real).ran);
        assert!(f.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_ancestor_directory_leaving_all_files_untouched() {
        let dir = TempDir::new().expect("tempdir");
        make_private(dir.path());

        let outside_root = dir.path().join("outside");
        let outside_leaf = outside_root.join("private-leaf");
        fs::create_dir_all(&outside_leaf).expect("mkdir outside");
        make_private(&outside_root);
        make_private(&outside_leaf);

        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);
        let victim_a = outside_leaf.join("a.json");
        let victim_b = outside_leaf.join("b.json");
        for v in [&victim_a, &victim_b] {
            File::create(v)
                .expect("create victim")
                .set_modified(old_time)
                .expect("age victim");
        }

        let sym_ancestor = dir.path().join("symlinked-ancestor");
        std::os::unix::fs::symlink(&outside_root, &sym_ancestor).expect("symlink ancestor");

        let aliased_leaf = sym_ancestor.join("private-leaf");
        let rep = prune_opportunistic(&aliased_leaf);
        assert!(!rep.ran, "must refuse traversal across symlinked ancestor");
        assert_eq!(rep.deleted, 0);
        assert!(victim_a.is_file(), "victim_a must not be deleted");
        assert!(victim_b.is_file(), "victim_b must not be deleted");
    }

    #[cfg(unix)]
    #[test]
    fn retained_lock_files_do_not_trigger_high_water_sweep_every_call() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("locks-high-water");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);

        for i in 0..600 {
            File::create(target.join(format!("sess-{i:04}.lock"))).expect("create lock");
        }
        for i in 0..5 {
            fs::write(target.join(format!("recent-{i}.json")), "ok").expect("write recent");
        }

        let first = prune_opportunistic(&target);
        assert!(first.ran, "first sweep should run when marker is absent");
        assert_eq!(first.deleted, 0);

        let second = prune_opportunistic(&target);
        assert!(
            !second.ran,
            "600 retained .lock files + 5 recent .json files must stay gated by 6h marker"
        );
    }

    #[cfg(unix)]
    #[test]
    fn retained_lock_files_over_scan_cap_do_not_starve_expired_json_pruning() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("locks-starvation");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);

        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);
        for i in 0..5 {
            let f = File::create(target.join(format!("expired-{i:02}.json"))).expect("create json");
            f.set_modified(old_time).expect("age json");
        }
        for i in 0..2_500 {
            let f = File::create(target.join(format!("sess-{i:04}.lock"))).expect("create lock");
            f.set_modified(old_time).expect("age lock");
        }
        for i in 5..10 {
            let f = File::create(target.join(format!("expired-{i:02}.json"))).expect("create json");
            f.set_modified(old_time).expect("age json");
        }

        let rep = prune_opportunistic(&target);
        assert!(rep.ran);
        assert_eq!(
            rep.deleted, 10,
            "all 10 expired .json files must be pruned in one sweep despite 2,500 .lock files"
        );
        for i in 0..10 {
            assert!(!target.join(format!("expired-{i:02}.json")).exists());
        }
        for i in [0, 100, 1_250, 2_499] {
            assert!(target.join(format!("sess-{i:04}.lock")).is_file());
        }
    }

    #[cfg(unix)]
    #[test]
    fn persisted_cursor_makes_progress_across_raw_dirent_cap_for_sweep_and_high_water() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("cursor-progress");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);

        let limits = unix_impl::ScanLimits {
            high_water: 4,
            max_scan: 64,
            max_raw_dirents: 16,
        };
        let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
        let interval = Duration::from_secs(SWEEP_INTERVAL_SECS);
        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);

        for i in 0..4 {
            let f = File::create(target.join(format!("expired-{i:02}.json"))).expect("json");
            f.set_modified(old_time).expect("age");
        }
        for i in 0..48 {
            let f = File::create(target.join(format!("sess-{i:04}.lock"))).expect("lock");
            f.set_modified(old_time).expect("age");
        }
        for i in 4..8 {
            let f = File::create(target.join(format!("expired-{i:02}.json"))).expect("json");
            f.set_modified(old_time).expect("age");
        }

        let mut total_deleted = 0usize;
        let mut calls = 0usize;
        for _ in 0..10 {
            calls += 1;
            let rep = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
            total_deleted += rep.deleted;
            if !rep.ran {
                break;
            }
        }
        assert_eq!(
            total_deleted, 8,
            "all 8 expired .json files past the raw-dirent cap must be pruned across bounded calls (calls={calls})"
        );
        for i in 0..8 {
            assert!(!target.join(format!("expired-{i:02}.json")).exists());
        }
        for i in [0, 23, 47] {
            assert!(target.join(format!("sess-{i:04}.lock")).is_file());
        }

        for _ in 0..6 {
            let quiet = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
            assert!(
                !quiet.ran,
                "fresh directory with only retained .lock files must not spam sweeps"
            );
        }

        for i in 0..8 {
            let f = File::create(target.join(format!("late-{i:02}.json"))).expect("late json");
            f.set_modified(old_time).expect("age late");
        }
        let mut hw_deleted = 0usize;
        for _ in 0..12 {
            let rep = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
            hw_deleted += rep.deleted;
            if 8 - hw_deleted <= limits.high_water {
                break;
            }
        }
        assert!(
            hw_deleted >= 8 - limits.high_water,
            "fresh high-water scan must advance past retained locks and prune until <= high_water (deleted={hw_deleted})"
        );

        let mut final_deleted = hw_deleted;
        for _ in 0..10 {
            let rep = unix_impl::prune_dir_unix_with_limits(&target, ttl, Duration::ZERO, limits);
            final_deleted += rep.deleted;
            if final_deleted == 8 {
                break;
            }
        }
        assert_eq!(
            final_deleted, 8,
            "full sweep after interval expiry must prune all remaining expired files"
        );
    }

    #[cfg(unix)]
    #[test]
    fn marker_legacy_corrupt_symlink_and_inside_dir_safety() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("state");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);
        let marker_path = dir.path().join(".state.prune-stamp");

        let limits = unix_impl::ScanLimits {
            high_water: 4,
            max_scan: 64,
            max_raw_dirents: 16,
        };
        let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
        let interval = Duration::from_secs(SWEEP_INTERVAL_SECS);
        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);

        File::create(&marker_path).expect("legacy empty marker");
        let expired = target.join("legacy-check.json");
        File::create(&expired)
            .expect("expired")
            .set_modified(old_time)
            .expect("age");
        assert!(!unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits).ran);
        assert!(expired.is_file());

        fs::write(&marker_path, "corrupted marker bytes\n").expect("write corrupt");
        for i in 0..40 {
            let f = File::create(target.join(format!("l-{i:03}.lock"))).expect("lock");
            f.set_modified(old_time).expect("age lock");
        }
        for i in 0..6 {
            let f = File::create(target.join(format!("e-{i:02}.json"))).expect("json");
            f.set_modified(old_time).expect("age json");
        }
        let mut deleted = 0usize;
        for _ in 0..8 {
            let rep = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
            deleted += rep.deleted;
            if !rep.ran {
                break;
            }
        }
        assert_eq!(
            deleted, 7,
            "corrupted marker must recover and prune all 7 expired files past 40 locks"
        );
        assert!(marker_path.is_file());

        let victim = dir.path().join("victim.txt");
        fs::write(&victim, "keep-me").expect("write victim");
        fs::remove_file(&marker_path).expect("rm marker");
        std::os::unix::fs::symlink(&victim, &marker_path).expect("symlink marker");
        let late = target.join("symlink-guard.json");
        File::create(&late)
            .expect("late")
            .set_modified(old_time)
            .expect("age");
        let blocked = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
        assert!(!blocked.ran);
        assert_eq!(fs::read_to_string(&victim).expect("read victim"), "keep-me");
        assert!(late.is_file());

        let Ok(inside_dir) = tempfile::tempdir_in("/tmp") else {
            return;
        };
        make_private(inside_dir.path());
        for i in 0..32 {
            let f = File::create(inside_dir.path().join(format!("k-{i:03}.lock"))).expect("lk");
            f.set_modified(old_time).expect("age");
        }
        for i in 0..4 {
            let f = File::create(inside_dir.path().join(format!("x-{i:02}.json"))).expect("js");
            f.set_modified(old_time).expect("age");
        }
        let mut inside_del = 0usize;
        for _ in 0..8 {
            let rep =
                unix_impl::prune_dir_unix_with_limits(inside_dir.path(), ttl, interval, limits);
            inside_del += rep.deleted;
            if !rep.ran {
                break;
            }
        }
        assert_eq!(inside_del, 4);
        assert!(inside_dir.path().join(INSIDE_MARKER).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn readonly_parent_and_long_leaf_name_fallback_preserve_cursor_progress() {
        use std::os::unix::fs::PermissionsExt;

        let limits = unix_impl::ScanLimits {
            high_water: 4,
            max_scan: 64,
            max_raw_dirents: 16,
        };
        let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
        let interval = Duration::from_secs(SWEEP_INTERVAL_SECS);
        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);

        let dir = TempDir::new().expect("tempdir");
        let ro_parent = dir.path().join("ro-parent");
        let target = ro_parent.join("state");
        fs::create_dir_all(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&ro_parent);
        make_private(&target);
        for i in 0..4 {
            let f = File::create(target.join(format!("e-{i:02}.json"))).expect("json");
            f.set_modified(old_time).expect("age");
        }
        for i in 0..48 {
            let f = File::create(target.join(format!("l-{i:03}.lock"))).expect("lock");
            f.set_modified(old_time).expect("age");
        }
        for i in 4..8 {
            let f = File::create(target.join(format!("e-{i:02}.json"))).expect("json");
            f.set_modified(old_time).expect("age");
        }
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o500)).expect("chmod 500");

        let mut deleted = 0usize;
        for _ in 0..10 {
            let rep = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
            deleted += rep.deleted;
            if !rep.ran {
                break;
            }
        }
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        assert_eq!(
            deleted, 8,
            "owned non-writable parent must fall back to inside marker and prune all 8 expired files"
        );
        assert!(target.join(INSIDE_MARKER).is_file());

        let long_name = "a".repeat(230);
        let long_target = dir.path().join(&long_name);
        fs::create_dir(&long_target).expect("mkdir long");
        make_private(&long_target);
        for i in 0..4 {
            let f = File::create(long_target.join(format!("e-{i:02}.json"))).expect("json");
            f.set_modified(old_time).expect("age");
        }
        for i in 0..48 {
            let f = File::create(long_target.join(format!("l-{i:03}.lock"))).expect("lock");
            f.set_modified(old_time).expect("age");
        }
        for i in 4..8 {
            let f = File::create(long_target.join(format!("e-{i:02}.json"))).expect("json");
            f.set_modified(old_time).expect("age");
        }
        let mut long_deleted = 0usize;
        for _ in 0..10 {
            let rep = unix_impl::prune_dir_unix_with_limits(&long_target, ttl, interval, limits);
            long_deleted += rep.deleted;
            if !rep.ran {
                break;
            }
        }
        assert_eq!(
            long_deleted, 8,
            "long leaf name must fall back to inside marker and prune all 8 expired files"
        );
        assert!(long_target.join(INSIDE_MARKER).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn active_sibling_locks_and_dir_write_guard_protect_expired_files_and_race_stress() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("sync-coord");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);

        let old_time = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 120);
        let lock1 = File::create(target.join("sess1.lock")).expect("lock1");
        lock1.try_lock().expect("hold lock1");
        let data1 = target.join("sess1.json");
        File::create(&data1)
            .expect("data1")
            .set_modified(old_time)
            .expect("age1");

        let lock2 = File::create(target.join(".sess2.lock")).expect("lock2");
        lock2.try_lock().expect("hold lock2");
        let data2 = target.join("sess2.json");
        File::create(&data2)
            .expect("data2")
            .set_modified(old_time)
            .expect("age2");

        let data3 = target.join("sess3.json");
        File::create(&data3)
            .expect("data3")
            .set_modified(old_time)
            .expect("age3");

        // While DirWriteGuard is held, NO expired files may be pruned and sweep stays incomplete.
        {
            let _wg = lock_dir_writer(&target).expect("acquire LOCK_SH");
            let blocked = prune_opportunistic(&target);
            assert!(blocked.ran);
            assert_eq!(blocked.deleted, 0);
            assert!(data1.is_file() && data2.is_file() && data3.is_file());
        }

        // After DirWriteGuard drops, sibling locks still protect sess1/sess2 while sess3 is pruned.
        let rep1 = prune_opportunistic(&target);
        assert!(rep1.ran);
        assert_eq!(rep1.deleted, 1, "only unlocked sess3.json may be pruned");
        assert!(data1.is_file());
        assert!(data2.is_file());
        assert!(!data3.exists());

        drop(lock1);
        drop(lock2);

        // Contention kept sweep incomplete, so next call immediately prunes sess1/sess2.
        let rep2 = prune_opportunistic(&target);
        assert!(rep2.ran, "sweep with contention must remain incomplete");
        assert_eq!(rep2.deleted, 2);
        assert!(!data1.exists() && !data2.exists());

        // Stress test: 250 concurrent writer replacements under lock_dir_writer vs aggressive pruner.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let target_bg = target.clone();
        let pruner = std::thread::spawn(move || {
            let ttl = Duration::from_secs(60);
            while !stop_bg.load(Ordering::Relaxed) {
                let _ = prune_dir_with(&target_bg, ttl, Duration::ZERO);
            }
        });

        let state_path = target.join("race-state.json");
        let tmp_path = target.join("race-state.tmp");
        for iter in 0..250u32 {
            // Seed an expired file, then atomically replace it under lock_dir_writer with fresh payload.
            {
                let _wg = lock_dir_writer(&target).expect("seed guard");
                let f = File::create(&state_path).expect("seed");
                f.set_modified(old_time).expect("age seed");
            }
            let payload = format!("fresh-{iter}");
            fs::write(&tmp_path, &payload).expect("write tmp");
            {
                let _wg = lock_dir_writer(&target).expect("replace guard");
                fs::rename(&tmp_path, &state_path).expect("rename fresh");
            }
            // Newly replaced fresh file must NEVER be deleted by the concurrent pruner!
            assert_eq!(
                fs::read_to_string(&state_path).expect("fresh replacement survived"),
                payload,
                "newly replaced state file must survive concurrent pruning (iter={iter})"
            );
        }
        stop.store(true, Ordering::Relaxed);
        pruner.join().expect("join pruner");
    }

    #[cfg(unix)]
    struct MockDirStream {
        entries: Vec<(std::ffi::CString, Option<u64>)>,
        pos: usize,
        reads: usize,
        supports_seek: bool,
        fail_seek: bool,
        error_at: Option<usize>,
    }

    #[cfg(unix)]
    impl unix_impl::DirCursorStream for MockDirStream {
        fn supports_seek(&self) -> bool {
            self.supports_seek
        }

        fn seek(&mut self, offset: u64) -> Result<(), ()> {
            if !self.supports_seek || self.fail_seek {
                return Err(());
            }
            self.pos = self
                .entries
                .iter()
                .position(|(_, off)| *off == Some(offset))
                .map_or(0, |idx| idx + 1);
            Ok(())
        }

        fn rewind(&mut self) {
            self.pos = 0;
        }

        fn read_next(
            &mut self,
            on_entry: &mut dyn FnMut(&std::ffi::CStr, Option<u64>),
        ) -> Result<bool, ()> {
            if self.error_at == Some(self.pos) {
                return Err(());
            }
            let Some((name, off)) = self.entries.get(self.pos) else {
                return Ok(false);
            };
            self.reads += 1;
            self.pos += 1;
            on_entry(name.as_c_str(), *off);
            Ok(true)
        }
    }

    #[cfg(unix)]
    fn mock_lock_heavy_entries(
        cookie_fn: fn(usize) -> Option<u64>,
    ) -> Vec<(std::ffi::CString, Option<u64>)> {
        let mut v = Vec::new();
        for i in 0..40 {
            v.push((
                std::ffi::CString::new(format!("l-{i:03}.lock")).unwrap(),
                cookie_fn(i),
            ));
        }
        for i in 0..6 {
            v.push((
                std::ffi::CString::new(format!("late-{i:02}.json")).unwrap(),
                cookie_fn(40 + i),
            ));
        }
        v
    }

    #[cfg(unix)]
    fn mock_scan_req(
        start_cursor: crate::state_prune_marker::ScanCursor,
        sweep_active: bool,
    ) -> unix_impl::ScanRequest {
        unix_impl::ScanRequest {
            max_candidates: 8,
            max_raw_dirents: 16,
            high_water: 4,
            start_acc: 0,
            start_cursor,
            sweep_active,
        }
    }

    #[cfg(unix)]
    #[test]
    fn unusable_cookies_and_unseekable_streams_stay_strictly_bounded_and_never_claim_eof() {
        use crate::state_prune_marker::{MarkerState, ScanCursor, ScanFinish, ScanOutcome};

        let now = SystemTime::now();
        let old_complete = now - Duration::from_secs(SWEEP_INTERVAL_SECS + 60);
        let initial = MarkerState {
            last_complete: Some(old_complete),
            ..MarkerState::default()
        };

        // 1. Zero cookies (d_off == 0) stop at max_raw_dirents+1, returning CapUnseekable (never EOF).
        let mut zero_stream = MockDirStream {
            entries: mock_lock_heavy_entries(|_| Some(0)),
            pos: 0,
            reads: 0,
            supports_seek: true,
            fail_seek: false,
            error_at: None,
        };
        let zero_col = unix_impl::collect_from_stream(
            &mut zero_stream,
            mock_scan_req(ScanCursor::Start, true),
        );
        assert_eq!(zero_col.finish, ScanFinish::CapUnseekable);
        assert_eq!(zero_stream.reads, 17);
        let next_zero = initial.next_after_sweep(
            false,
            &ScanOutcome {
                start_cursor: ScanCursor::Start,
                finish: zero_col.finish,
                restarted_from_start: zero_col.restarted_from_start,
                candidates_truncated: zero_col.candidates_truncated,
                total_non_lock: zero_col.non_lock_seen,
            },
            false,
            now,
        );
        assert!(next_zero.in_progress);
        assert_eq!(next_zero.last_complete, Some(old_complete));
        assert_eq!(next_zero.cursor, ScanCursor::Start);

        // 2. Failed seek rewinds, stays bounded at max_raw_dirents+1, and does not re-persist broken cookie.
        let mut fail_seek = MockDirStream {
            entries: mock_lock_heavy_entries(|i| Some((i + 1) as u64)),
            pos: 0,
            reads: 0,
            supports_seek: true,
            fail_seek: true,
            error_at: None,
        };
        let fs_col = unix_impl::collect_from_stream(
            &mut fail_seek,
            mock_scan_req(ScanCursor::Offset(16), true),
        );
        assert!(fs_col.restarted_from_start);
        assert_eq!(fs_col.finish, ScanFinish::CapUnseekable);
        assert_eq!(fail_seek.reads, 17);

        // 3. Unchanged/stuck cookie (d_off == sought) stays bounded and returns CapUnseekable.
        let mut stuck = MockDirStream {
            entries: mock_lock_heavy_entries(|_| Some(99)),
            pos: 0,
            reads: 0,
            supports_seek: true,
            fail_seek: false,
            error_at: None,
        };
        let stuck_col =
            unix_impl::collect_from_stream(&mut stuck, mock_scan_req(ScanCursor::Offset(99), true));
        assert_eq!(stuck_col.finish, ScanFinish::CapUnseekable);
        assert_eq!(stuck.reads, 17);
    }

    #[cfg(unix)]
    #[test]
    fn unseekable_stream_caps_per_call_reads_on_large_dir() {
        use crate::state_prune_marker::{ScanCursor, ScanFinish};

        let huge: Vec<(std::ffi::CString, Option<u64>)> = (0..1_000)
            .map(|i| {
                (
                    std::ffi::CString::new(format!("e-{i:04}.json")).unwrap(),
                    None,
                )
            })
            .collect();
        let mut non_linux = MockDirStream {
            entries: huge,
            pos: 0,
            reads: 0,
            supports_seek: false,
            fail_seek: false,
            error_at: None,
        };
        let nls_col =
            unix_impl::collect_from_stream(&mut non_linux, mock_scan_req(ScanCursor::Start, true));
        assert_eq!(nls_col.finish, ScanFinish::CapUnseekable);
        assert!(nls_col.candidates_truncated);
        assert_eq!(non_linux.reads, 17);
    }

    #[cfg(unix)]
    #[test]
    fn candidate_cap_keeps_sweep_incomplete_until_every_eligible_entry_is_examined() {
        // 1. Real seekable directory with max_scan + 1 expired files (9 > 8) within max_raw_dirents.
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("cand-cap");
        fs::create_dir(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&target);

        let old_ts = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 3600);
        for i in 0..9 {
            let p = target.join(format!("expired-{i:02}.json"));
            File::create(&p)
                .expect("create")
                .set_modified(old_ts)
                .expect("mtime");
        }
        let limits = unix_impl::ScanLimits {
            high_water: 4,
            max_scan: 8,
            max_raw_dirents: 64,
        };
        let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
        let interval = Duration::from_secs(SWEEP_INTERVAL_SECS);

        // Call 1 sweeps 8 expired files, hits candidate cap, and must NOT mark sweep complete.
        let r1 = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
        assert!(r1.ran);
        assert_eq!(r1.deleted, 8);

        // Call 2 MUST still run immediately (even though only 1 file <= high_water remains) and delete #9.
        let r2 = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
        assert!(r2.ran);
        assert_eq!(r2.deleted, 1);

        // Call 3 is now truly complete and fresh -> idle no-op.
        let r3 = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
        assert!(!r3.ran);
        assert_eq!(r3.deleted, 0);
    }

    #[cfg(unix)]
    #[test]
    fn unseekable_above_candidate_cap_paginates_via_after_name_and_completes() {
        use crate::state_prune_marker::{MarkerState, ScanCursor, ScanFinish, ScanOutcome};

        // Unseekable stream with 9 fresh files (> max_candidates=8, <= max_raw_dirents=16)
        // paginates deterministically via ScanCursor::AfterName and advances last_complete on call 2.
        let nine: Vec<(std::ffi::CString, Option<u64>)> = (0..9)
            .rev()
            .map(|i| {
                (
                    std::ffi::CString::new(format!("f-{i:02}.json")).unwrap(),
                    None,
                )
            })
            .collect();
        let mut unseek = MockDirStream {
            entries: nine.clone(),
            pos: 0,
            reads: 0,
            supports_seek: false,
            fail_seek: false,
            error_at: None,
        };
        let col1 =
            unix_impl::collect_from_stream(&mut unseek, mock_scan_req(ScanCursor::Start, true));
        assert_eq!(
            col1.finish,
            ScanFinish::HitCap(ScanCursor::AfterName(b"f-07.json".to_vec()))
        );
        assert_eq!(col1.candidates.len(), 8);
        assert!(!col1.candidates_truncated);

        let now = SystemTime::now();
        let old_complete = now - Duration::from_secs(SWEEP_INTERVAL_SECS + 60);
        let initial = MarkerState {
            last_complete: Some(old_complete),
            ..MarkerState::default()
        };
        let next1 = initial.next_after_sweep(
            false,
            &ScanOutcome {
                start_cursor: ScanCursor::Start,
                finish: col1.finish,
                restarted_from_start: col1.restarted_from_start,
                candidates_truncated: col1.candidates_truncated,
                total_non_lock: col1.non_lock_seen,
            },
            false,
            now,
        );
        assert!(next1.in_progress);
        assert_eq!(next1.last_complete, Some(old_complete));
        assert_eq!(next1.cursor, ScanCursor::AfterName(b"f-07.json".to_vec()));
        assert_eq!(next1.acc_non_lock, 0);

        let mut unseek2 = MockDirStream {
            entries: nine,
            pos: 0,
            reads: 0,
            supports_seek: false,
            fail_seek: false,
            error_at: None,
        };
        let col2 =
            unix_impl::collect_from_stream(&mut unseek2, mock_scan_req(next1.cursor.clone(), true));
        assert_eq!(col2.finish, ScanFinish::ReachedEof);
        assert!(!col2.candidates_truncated);
        assert_eq!(
            col2.candidates,
            vec![std::ffi::CString::new("f-08.json").unwrap()]
        );
        let next2 = next1.next_after_sweep(
            true,
            &ScanOutcome {
                start_cursor: next1.cursor.clone(),
                finish: col2.finish,
                restarted_from_start: col2.restarted_from_start,
                candidates_truncated: col2.candidates_truncated,
                total_non_lock: col2.non_lock_seen,
            },
            false,
            now,
        );
        assert!(!next2.in_progress);
        assert_eq!(next2.last_complete, Some(now));
        assert_eq!(next2.cursor, ScanCursor::Start);
    }

    #[cfg(unix)]
    #[test]
    fn read_errors_preserve_incomplete_sweep_state_without_advancing_last_complete() {
        use crate::state_prune_marker::{MarkerState, ScanCursor, ScanFinish, ScanOutcome};

        let now = SystemTime::now();
        let old_complete = now - Duration::from_secs(SWEEP_INTERVAL_SECS + 60);
        let initial = MarkerState {
            last_complete: Some(old_complete),
            ..MarkerState::default()
        };

        // Cap-boundary peek error at index 16 preserves advancing cursor and in_progress=true.
        let mut peek_err = MockDirStream {
            entries: mock_lock_heavy_entries(|i| Some((i + 1) as u64)),
            pos: 0,
            reads: 0,
            supports_seek: true,
            fail_seek: false,
            error_at: Some(16),
        };
        let pe_col =
            unix_impl::collect_from_stream(&mut peek_err, mock_scan_req(ScanCursor::Start, true));
        assert_eq!(pe_col.finish, ScanFinish::ReadError(ScanCursor::Offset(16)));
        let next_pe = initial.next_after_sweep(
            false,
            &ScanOutcome {
                start_cursor: ScanCursor::Start,
                finish: pe_col.finish,
                restarted_from_start: pe_col.restarted_from_start,
                candidates_truncated: pe_col.candidates_truncated,
                total_non_lock: pe_col.non_lock_seen,
            },
            false,
            now,
        );
        assert!(next_pe.in_progress);
        assert_eq!(next_pe.last_complete, Some(old_complete));
        assert_eq!(next_pe.cursor, ScanCursor::Offset(16));

        // Persistent error at sought offset resets cursor to Start while keeping in_progress=true.
        let mut stuck_err = MockDirStream {
            entries: mock_lock_heavy_entries(|i| Some((i + 1) as u64)),
            pos: 0,
            reads: 0,
            supports_seek: true,
            fail_seek: false,
            error_at: Some(16),
        };
        let se_col = unix_impl::collect_from_stream(
            &mut stuck_err,
            mock_scan_req(ScanCursor::Offset(16), true),
        );
        assert_eq!(se_col.finish, ScanFinish::ReadError(ScanCursor::Start));
        let next_se = next_pe.next_after_sweep(
            true,
            &ScanOutcome {
                start_cursor: ScanCursor::Offset(16),
                finish: se_col.finish,
                restarted_from_start: se_col.restarted_from_start,
                candidates_truncated: se_col.candidates_truncated,
                total_non_lock: se_col.non_lock_seen,
            },
            false,
            now,
        );
        assert!(next_se.in_progress);
        assert_eq!(next_se.last_complete, Some(old_complete));
        assert_eq!(next_se.cursor, ScanCursor::Start);
    }

    #[cfg(unix)]
    #[test]
    fn partial_high_water_sweep_expiring_mid_sweep_never_marks_complete_early() {
        use crate::state_prune_marker::{MarkerState, ScanCursor, ScanFinish, ScanOutcome};

        let t0 = SystemTime::now() - Duration::from_secs(60);
        let initial = MarkerState {
            last_complete: Some(t0),
            ..MarkerState::default()
        };
        // Idle page 1 scans Start..Offset(10) without sweeping candidates.
        let after_idle = initial
            .next_idle(&ScanOutcome {
                start_cursor: ScanCursor::Start,
                finish: ScanFinish::HitCap(ScanCursor::Offset(10)),
                restarted_from_start: false,
                candidates_truncated: false,
                total_non_lock: 3,
            })
            .expect("idle marker persists cursor");
        assert!(!after_idle.in_progress);
        assert_eq!(after_idle.cursor, ScanCursor::Offset(10));

        // Page 2 crosses high_water from nonzero idle cursor and hits cap at Offset(20).
        let t1 = t0 + Duration::from_secs(SWEEP_INTERVAL_SECS - 10);
        let after_hw_page = after_idle.next_after_sweep(
            false,
            &ScanOutcome {
                start_cursor: ScanCursor::Offset(10),
                finish: ScanFinish::HitCap(ScanCursor::Offset(20)),
                restarted_from_start: false,
                candidates_truncated: false,
                total_non_lock: 6,
            },
            false,
            t1,
        );
        assert!(after_hw_page.in_progress);
        assert!(after_hw_page.had_incomplete);
        assert_eq!(after_hw_page.last_complete, Some(t0));

        // Page 3 runs after the sweep interval has expired (!fresh) and reaches EOF.
        // Because earlier idle page Start..Offset(10) was never swept, last_complete must NOT advance.
        let t2 = t0 + Duration::from_secs(SWEEP_INTERVAL_SECS + 60);
        let after_eof = after_hw_page.next_after_sweep(
            true,
            &ScanOutcome {
                start_cursor: ScanCursor::Offset(20),
                finish: ScanFinish::ReachedEof,
                restarted_from_start: false,
                candidates_truncated: false,
                total_non_lock: 8,
            },
            false,
            t2,
        );
        assert!(after_eof.in_progress);
        assert!(!after_eof.had_incomplete);
        assert_eq!(after_eof.cursor, ScanCursor::Start);
        assert_eq!(after_eof.last_complete, Some(t0));

        // Page 4 runs a complete clean sweep from Start..EOF -> NOW last_complete advances to t3.
        let t3 = t2 + Duration::from_secs(5);
        let done = after_eof.next_after_sweep(
            true,
            &ScanOutcome {
                start_cursor: ScanCursor::Start,
                finish: ScanFinish::ReachedEof,
                restarted_from_start: false,
                candidates_truncated: false,
                total_non_lock: 8,
            },
            false,
            t3,
        );
        assert!(!done.in_progress);
        assert!(!done.had_incomplete);
        assert_eq!(done.cursor, ScanCursor::Start);
        assert_eq!(done.last_complete, Some(t3));
    }

    #[cfg(unix)]
    #[test]
    fn failed_unlinkat_keeps_sweep_incomplete_and_retries_without_waiting_interval() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().expect("tempdir");
        let parent = dir.path().join("p");
        let target = parent.join("ro-leaf");
        fs::create_dir_all(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&parent);
        make_private(&target);

        let old_ts = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 3600);
        let stale = target.join("expired.json");
        File::create(&stale)
            .expect("create")
            .set_modified(old_ts)
            .expect("mtime");

        // Make target 0500 so directory enumeration + flock succeed, parent marker writes,
        // and unlinkat fails with EACCES.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o500)).expect("chmod 500");
        let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
        let interval = Duration::from_secs(SWEEP_INTERVAL_SECS);
        let r1 = prune_dir_with(&target, ttl, interval);
        assert!(r1.ran);
        assert_eq!(r1.deleted, 0);
        assert!(stale.exists());

        // Restore write permission; next call MUST immediately retry and delete without waiting 6h.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let r2 = prune_dir_with(&target, ttl, interval);
        assert!(r2.ran);
        assert_eq!(r2.deleted, 1);
        assert!(!stale.exists());

        // Subsequent call sees clean completed fresh marker -> idle no-op.
        let r3 = prune_dir_with(&target, ttl, interval);
        assert!(!r3.ran);
        assert_eq!(r3.deleted, 0);
    }

    #[cfg(unix)]
    #[test]
    fn runtime_parent_write_fallback_prefers_inside_marker_and_cleans_up_on_recovery() {
        use crate::state_prune_marker::{
            MarkerState, ScanCursor, read_marker_with_fallback, write_marker_with_fallback,
        };
        use rustix::fd::AsFd as _;
        use rustix::fs::{Mode, OFlags, openat};
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().expect("tempdir");
        let parent = dir.path().join("p");
        let target = parent.join("leaf");
        fs::create_dir_all(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&parent);
        make_private(&target);

        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let pfd = openat(rustix::fs::CWD, &parent, flags, Mode::empty()).expect("open parent");
        let dfd = openat(rustix::fs::CWD, &target, flags, Mode::empty()).expect("open target");
        let p_arg = Some((pfd.as_fd(), ".leaf.prune-stamp"));
        let now = SystemTime::now();

        let stale = MarkerState {
            last_complete: Some(now - Duration::from_secs(SWEEP_INTERVAL_SECS + 60)),
            in_progress: true,
            acc_non_lock: 1,
            cursor: ScanCursor::Offset(10),
            ..MarkerState::default()
        };
        write_marker_with_fallback(p_arg, dfd.as_fd(), INSIDE_MARKER, false, &stale, now);
        assert!(parent.join(".leaf.prune-stamp").is_file());

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).expect("chmod 500");
        let advanced = MarkerState {
            cursor: ScanCursor::Offset(25),
            acc_non_lock: 2,
            ..stale
        };
        write_marker_with_fallback(p_arg, dfd.as_fd(), INSIDE_MARKER, false, &advanced, now);
        assert!(target.join(INSIDE_MARKER).is_file());
        let (loaded, inside_present) =
            read_marker_with_fallback(p_arg, dfd.as_fd(), INSIDE_MARKER).expect("read fallback");
        assert!(inside_present);
        assert_eq!(loaded.cursor, ScanCursor::Offset(25));

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let done = MarkerState {
            last_complete: Some(now),
            ..MarkerState::default()
        };
        write_marker_with_fallback(
            p_arg,
            dfd.as_fd(),
            INSIDE_MARKER,
            inside_present,
            &done,
            now,
        );
        assert!(!target.join(INSIDE_MARKER).exists());
        let (final_state, final_inside) =
            read_marker_with_fallback(p_arg, dfd.as_fd(), INSIDE_MARKER).expect("read recovered");
        assert!(
            !final_inside && !final_state.in_progress && final_state.cursor == ScanCursor::Start
        );
    }

    #[cfg(unix)]
    #[test]
    fn pruner_lock_blocks_busy_inside_and_symlink_lock() {
        use crate::state_prune_marker::{
            MarkerState, ScanCursor, read_marker_with_fallback, write_marker_with_fallback,
        };
        use rustix::fd::AsFd as _;
        use rustix::fs::{Mode, OFlags, openat};
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().expect("tempdir");
        let parent = dir.path().join("p");
        let target = parent.join("state");
        fs::create_dir_all(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&parent);
        make_private(&target);

        let limits = unix_impl::ScanLimits {
            high_water: 4,
            max_scan: 64,
            max_raw_dirents: 16,
        };
        let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
        let interval = Duration::from_secs(SWEEP_INTERVAL_SECS);
        let old_ts = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 3600);
        let stale = target.join("stale.json");
        File::create(&stale)
            .expect("create stale")
            .set_modified(old_ts)
            .expect("age stale");

        // 1. Busy parent `.state.prune-stamp.lock` makes concurrent call a no-op without clobbering marker.
        let lock_path = parent.join(".state.prune-stamp.lock");
        let held = File::create(&lock_path).expect("create lock");
        held.try_lock().expect("lock exclusive");

        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let pfd = openat(rustix::fs::CWD, &parent, flags, Mode::empty()).expect("open parent");
        let dfd = openat(rustix::fs::CWD, &target, flags, Mode::empty()).expect("open target");
        let p_arg = Some((pfd.as_fd(), ".state.prune-stamp"));
        let now = SystemTime::now();
        let in_prog = MarkerState {
            last_complete: Some(now - Duration::from_secs(60)),
            in_progress: true,
            had_incomplete: true,
            acc_non_lock: 5,
            cursor: ScanCursor::Offset(12),
        };
        write_marker_with_fallback(p_arg, dfd.as_fd(), INSIDE_MARKER, false, &in_prog, now);

        assert_eq!(
            unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits),
            PruneReport::default()
        );
        assert!(stale.is_file());
        let (after_busy, _) =
            read_marker_with_fallback(p_arg, dfd.as_fd(), INSIDE_MARKER).expect("read marker");
        assert!(after_busy.in_progress && after_busy.had_incomplete);
        assert_eq!(after_busy.cursor, ScanCursor::Offset(12));
        drop(held);

        let retry_rep = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
        assert!(retry_rep.ran && retry_rep.deleted == 1 && !stale.exists());

        // 2. Inside lockfile fallback on 0500 parent also serializes concurrent pruners.
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).expect("chmod 500");
        let held_inside = File::create(target.join(INSIDE_LOCK)).expect("create inside lock");
        held_inside.try_lock().expect("lock inside");
        let stale2 = target.join("stale2.json");
        File::create(&stale2)
            .expect("create stale2")
            .set_modified(old_ts)
            .expect("age stale2");
        assert_eq!(
            unix_impl::prune_dir_unix_with_limits(&target, ttl, Duration::ZERO, limits),
            PruneReport::default()
        );
        drop(held_inside);
        let after_inside =
            unix_impl::prune_dir_unix_with_limits(&target, ttl, Duration::ZERO, limits);
        assert!(after_inside.ran && after_inside.deleted == 1);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("chmod 700");
    }

    #[cfg(unix)]
    #[test]
    fn pruner_lock_fails_closed_on_symlink_lock() {
        let dir = TempDir::new().expect("tempdir");
        let parent = dir.path().join("p");
        let target = parent.join("state");
        fs::create_dir_all(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&parent);
        make_private(&target);

        let limits = unix_impl::ScanLimits {
            high_water: 4,
            max_scan: 64,
            max_raw_dirents: 16,
        };
        let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
        let old_ts = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 3600);
        let victim = dir.path().join("lock-victim.txt");
        fs::write(&victim, "intact").expect("write victim");
        std::os::unix::fs::symlink(&victim, parent.join(".state.prune-stamp.lock"))
            .expect("symlink lock");
        let stale = target.join("stale3.json");
        File::create(&stale)
            .expect("create stale")
            .set_modified(old_ts)
            .expect("age stale");
        assert_eq!(
            unix_impl::prune_dir_unix_with_limits(&target, ttl, Duration::ZERO, limits),
            PruneReport::default()
        );
        assert!(stale.is_file());
        assert_eq!(fs::read_to_string(&victim).expect("read victim"), "intact");
    }

    #[cfg(unix)]
    #[test]
    fn pruner_lock_concurrent_rmw_stress_preserves_incomplete_sweep() {
        use crate::state_prune_marker::{
            MarkerState, read_marker_with_fallback, write_marker_with_fallback,
        };
        use rustix::fd::AsFd as _;
        use rustix::fs::{Mode, OFlags, openat};
        use std::sync::{Arc, Barrier};

        let dir = TempDir::new().expect("tempdir");
        let parent = dir.path().join("p");
        let target = parent.join("race-rmw");
        fs::create_dir_all(&target).expect("mkdir");
        make_private(dir.path());
        make_private(&parent);
        make_private(&target);

        let limits = unix_impl::ScanLimits {
            high_water: 4,
            max_scan: 64,
            max_raw_dirents: 16,
        };
        let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
        let interval = Duration::from_secs(SWEEP_INTERVAL_SECS);
        let old_ts = SystemTime::now() - Duration::from_secs(DEFAULT_TTL_SECS + 3600);

        let pinned_lock = File::create(target.join("pinned.lock")).expect("pinned lock");
        pinned_lock.try_lock().expect("hold pinned sibling lock");
        let pinned_data = target.join("pinned.json");
        File::create(&pinned_data)
            .expect("pinned data")
            .set_modified(old_ts)
            .expect("age pinned data");

        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let pfd = openat(rustix::fs::CWD, &parent, flags, Mode::empty()).expect("open parent");
        let dfd = openat(rustix::fs::CWD, &target, flags, Mode::empty()).expect("open target");
        let p_arg = Some((pfd.as_fd(), ".race-rmw.prune-stamp"));
        let fresh_ts = SystemTime::now();
        write_marker_with_fallback(
            p_arg,
            dfd.as_fd(),
            INSIDE_MARKER,
            false,
            &MarkerState {
                last_complete: Some(fresh_ts),
                ..MarkerState::default()
            },
            fresh_ts,
        );
        for i in 0..8 {
            File::create(target.join(format!("extra-{i:02}.json")))
                .expect("extra")
                .set_modified(old_ts)
                .expect("age extra");
        }

        let barrier = Arc::new(Barrier::new(4));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let b = Arc::clone(&barrier);
                let t = target.clone();
                std::thread::spawn(move || run_pruner_burst(&b, &t, ttl, interval, limits))
            })
            .collect();
        for th in threads {
            th.join().expect("join thread");
        }
        let (post_race, _) =
            read_marker_with_fallback(p_arg, dfd.as_fd(), INSIDE_MARKER).expect("read post race");
        assert!(
            post_race.in_progress,
            "incomplete sweep marker must never be overwritten by concurrent pruner: {post_race:?}"
        );
        assert!(pinned_data.is_file());
        drop(pinned_lock);

        let mut deleted = 0usize;
        for _ in 0..4 {
            let rep = unix_impl::prune_dir_unix_with_limits(&target, ttl, interval, limits);
            deleted += rep.deleted;
            if !rep.ran {
                break;
            }
        }
        assert!(!pinned_data.exists() && deleted >= 1);
    }

    #[cfg(unix)]
    fn run_pruner_burst(
        barrier: &std::sync::Barrier,
        target: &Path,
        ttl: Duration,
        interval: Duration,
        limits: unix_impl::ScanLimits,
    ) {
        barrier.wait();
        for _ in 0..60 {
            let _ = unix_impl::prune_dir_unix_with_limits(target, ttl, interval, limits);
        }
    }

    #[cfg(unix)]
    #[test]
    fn unseekable_2049_fresh_files_and_unusable_cookies_complete_via_after_name_keyset() {
        use crate::state_prune_marker::{
            MarkerState, ScanCursor, ScanFinish, ScanOutcome, format_marker_state,
            parse_marker_bytes,
        };

        // 1. 2,049 fresh files on unseekable stream (realistic default limits: max_scan=2048, raw=65536).
        let entries_2049: Vec<(std::ffi::CString, Option<u64>)> = (0..2_049)
            .rev()
            .map(|i| {
                (
                    std::ffi::CString::new(format!("item-{i:04}.json")).unwrap(),
                    None,
                )
            })
            .collect();
        let now = SystemTime::now();
        let old_ts = now - Duration::from_secs(SWEEP_INTERVAL_SECS + 60);
        let mut marker = MarkerState {
            last_complete: Some(old_ts),
            ..MarkerState::default()
        };
        let mut seen = std::collections::BTreeSet::new();
        for step in 0..2 {
            let mut s = MockDirStream {
                entries: entries_2049.clone(),
                pos: 0,
                reads: 0,
                supports_seek: false,
                fail_seek: false,
                error_at: None,
            };
            let start_in_prog = marker.in_progress;
            let start_cursor = marker.cursor.clone();
            let col = unix_impl::collect_from_stream(
                &mut s,
                unix_impl::ScanRequest {
                    max_candidates: MAX_SCAN_ENTRIES,
                    max_raw_dirents: 65_536,
                    high_water: HIGH_WATER_ENTRIES,
                    start_acc: marker.acc_non_lock,
                    start_cursor: start_cursor.clone(),
                    sweep_active: true,
                },
            );
            assert!(!col.candidates_truncated);
            for c in &col.candidates {
                assert!(seen.insert(c.clone()), "duplicate candidate across batches");
            }
            if step == 0 {
                assert_eq!(col.candidates.len(), MAX_SCAN_ENTRIES);
                assert_eq!(
                    col.finish,
                    ScanFinish::HitCap(ScanCursor::AfterName(b"item-2047.json".to_vec()))
                );
            } else {
                assert_eq!(col.candidates.len(), 1);
                assert_eq!(col.finish, ScanFinish::ReachedEof);
            }
            marker = marker.next_after_sweep(
                start_in_prog,
                &ScanOutcome {
                    start_cursor,
                    finish: col.finish,
                    restarted_from_start: col.restarted_from_start,
                    candidates_truncated: col.candidates_truncated,
                    total_non_lock: col.non_lock_seen,
                },
                false,
                now,
            );
            let encoded = format_marker_state(&marker);
            assert_eq!(parse_marker_bytes(encoded.as_bytes()), Some(marker.clone()));
        }
        assert_eq!(seen.len(), 2_049);
        assert!(!marker.in_progress);
        assert_eq!(marker.cursor, ScanCursor::Start);
        assert_eq!(marker.last_complete, Some(now));
    }

    #[cfg(unix)]
    #[test]
    fn unusable_cookie_seekable_stream_upgrades_to_after_name_keyset_and_completes() {
        use crate::state_prune_marker::{ScanCursor, ScanFinish};

        let zero_nine: Vec<(std::ffi::CString, Option<u64>)> = (0..9)
            .rev()
            .map(|i| {
                (
                    std::ffi::CString::new(format!("z-{i:02}.dat")).unwrap(),
                    Some(0),
                )
            })
            .collect();
        let mut cursor = ScanCursor::Start;
        let mut collected_all = Vec::new();
        for _ in 0..3 {
            let mut s = MockDirStream {
                entries: zero_nine.clone(),
                pos: 0,
                reads: 0,
                supports_seek: true,
                fail_seek: false,
                error_at: None,
            };
            let col = unix_impl::collect_from_stream(
                &mut s,
                unix_impl::ScanRequest {
                    max_candidates: 4,
                    max_raw_dirents: 64,
                    high_water: 2,
                    start_acc: 0,
                    start_cursor: cursor.clone(),
                    sweep_active: true,
                },
            );
            assert!(!col.candidates_truncated);
            collected_all.extend(col.candidates);
            match col.finish {
                ScanFinish::HitCap(next_c) => cursor = next_c,
                ScanFinish::ReachedEof => {
                    cursor = ScanCursor::Start;
                    break;
                }
                other => panic!("unexpected finish: {other:?}"),
            }
        }
        assert_eq!(cursor, ScanCursor::Start);
        assert_eq!(collected_all.len(), 9);
    }

    #[cfg(unix)]
    #[test]
    fn after_name_keyset_handles_idle_below_high_water_dir_shrink_and_invalid_hex() {
        use crate::state_prune_marker::{
            MarkerState, ScanCursor, ScanFinish, ScanOutcome, format_marker_state,
            parse_marker_bytes,
        };

        // Idle unseekable dir <= high_water (even if > max_candidates) stays ReachedEof & idle no-op.
        let eight: Vec<(std::ffi::CString, Option<u64>)> = (0..8)
            .map(|i| {
                (
                    std::ffi::CString::new(format!("k-{i:02}.json")).unwrap(),
                    None,
                )
            })
            .collect();
        let mut s_idle = MockDirStream {
            entries: eight,
            pos: 0,
            reads: 0,
            supports_seek: false,
            fail_seek: false,
            error_at: None,
        };
        let col_idle = unix_impl::collect_from_stream(
            &mut s_idle,
            unix_impl::ScanRequest {
                max_candidates: 4,
                max_raw_dirents: 64,
                high_water: 10,
                start_acc: 0,
                start_cursor: ScanCursor::Start,
                sweep_active: false,
            },
        );
        assert_eq!(col_idle.finish, ScanFinish::ReachedEof);
        assert!(!col_idle.candidates_truncated);
        let fresh_marker = MarkerState {
            last_complete: Some(SystemTime::now()),
            ..MarkerState::default()
        };
        assert!(
            fresh_marker
                .next_idle(&ScanOutcome {
                    start_cursor: ScanCursor::Start,
                    finish: col_idle.finish,
                    restarted_from_start: false,
                    candidates_truncated: col_idle.candidates_truncated,
                    total_non_lock: col_idle.non_lock_seen,
                })
                .is_none()
        );

        // Directory shrinks below AfterName cursor between invocations -> reaches EOF cleanly.
        let mut s_shrunk = MockDirStream {
            entries: vec![(std::ffi::CString::new("a.json").unwrap(), None)],
            pos: 0,
            reads: 0,
            supports_seek: false,
            fail_seek: false,
            error_at: None,
        };
        let col_shrunk = unix_impl::collect_from_stream(
            &mut s_shrunk,
            mock_scan_req(ScanCursor::AfterName(b"m.json".to_vec()), true),
        );
        assert_eq!(col_shrunk.finish, ScanFinish::ReachedEof);
        assert!(col_shrunk.candidates.is_empty());
        assert!(!col_shrunk.candidates_truncated);

        // Non-UTF-8 AfterName round-trips; NUL, slash, odd hex, or unknown cursor kinds fail closed.
        let raw_name = vec![0xff, b'a', 0xfe, b'.', b'j'];
        let st = MarkerState {
            last_complete: None,
            in_progress: true,
            had_incomplete: false,
            acc_non_lock: 0,
            cursor: ScanCursor::AfterName(raw_name.clone()),
        };
        let parsed = parse_marker_bytes(format_marker_state(&st).as_bytes()).expect("roundtrip");
        assert_eq!(parsed.cursor, ScanCursor::AfterName(raw_name));
        assert!(parse_marker_bytes(b"v1 - 0 1 0 name 610062\n").is_none()); // NUL
        assert!(parse_marker_bytes(b"v1 - 0 1 0 name 612f62\n").is_none()); // '/'
        assert!(parse_marker_bytes(b"v1 - 0 1 0 name abc\n").is_none()); // odd length
        assert!(parse_marker_bytes(b"v1 - 0 1 0 bog 1\n").is_none()); // unknown kind
    }

    #[cfg(unix)]
    #[test]
    fn unusable_cookies_after_offset_page_upgrade_to_keyset_and_complete_4097_fresh_files() {
        use crate::state_prune_marker::{MarkerState, ScanCursor, ScanFinish, ScanOutcome};

        // 4,097 fresh files: first 2,048 yield usable cookies (1..=2048), remaining 2,049 yield
        // zero cookies (unusable). Must upgrade from Offset -> AfterName keyset and advance last_complete.
        let entries: Vec<(std::ffi::CString, Option<u64>)> = (0..4_097u64)
            .map(|i| {
                let name = std::ffi::CString::new(format!("f-{:04}.dat", 4_096 - i)).unwrap();
                (name, Some(if i < 2_048 { i + 1 } else { 0 }))
            })
            .collect();

        let now = SystemTime::now();
        let mut marker = MarkerState::default();
        let mut seen = std::collections::BTreeSet::new();
        let mut steps = 0usize;
        while marker.last_complete.is_none() {
            steps += 1;
            assert!(
                steps <= 6,
                "offset->unusable-cookie keyset pagination must finish in <= 6 steps (state={marker:?})"
            );
            let mut s = MockDirStream {
                entries: entries.clone(),
                pos: 0,
                reads: 0,
                supports_seek: true,
                fail_seek: false,
                error_at: None,
            };
            let start_cursor = marker.cursor.clone();
            let start_in_progress = marker.in_progress;
            let start_acc = marker.acc_non_lock;
            let col = unix_impl::collect_from_stream(
                &mut s,
                unix_impl::ScanRequest {
                    max_candidates: MAX_SCAN_ENTRIES,
                    max_raw_dirents: 65_536,
                    high_water: HIGH_WATER_ENTRIES,
                    start_acc,
                    start_cursor: start_cursor.clone(),
                    sweep_active: true,
                },
            );
            assert!(
                !col.candidates_truncated,
                "step={steps} must not drop candidates"
            );
            for c in &col.candidates {
                seen.insert(c.as_bytes().to_vec());
            }
            if steps == 1 {
                assert_eq!(col.finish, ScanFinish::HitCap(ScanCursor::Offset(2_048)));
            } else if steps == 2 {
                assert!(
                    matches!(col.finish, ScanFinish::HitCap(ScanCursor::AfterName(_))),
                    "step 2 after Offset with unusable cookies must upgrade to AfterName, got {:?}",
                    col.finish
                );
            }
            let base_acc =
                if col.restarted_from_start || matches!(start_cursor, ScanCursor::AfterName(_)) {
                    0
                } else {
                    start_acc
                };
            let outcome = ScanOutcome {
                start_cursor,
                finish: col.finish,
                restarted_from_start: col.restarted_from_start,
                candidates_truncated: col.candidates_truncated,
                total_non_lock: base_acc.saturating_add(col.non_lock_seen),
            };
            marker = marker.next_after_sweep(start_in_progress, &outcome, false, now);
        }
        assert_eq!(seen.len(), 4_097, "every file must be scanned before EOF");
        assert!(marker.last_complete.is_some());
        assert!(!marker.in_progress);
        assert_eq!(marker.cursor, ScanCursor::Start);
    }

    #[cfg(unix)]
    #[test]
    fn mid_stream_idle_offset_crossing_high_water_with_unusable_cookies_paginates_keyset() {
        use crate::state_prune_marker::{ScanCursor, ScanFinish};

        let small: Vec<(std::ffi::CString, Option<u64>)> = (0..205)
            .map(|i| {
                (
                    std::ffi::CString::new(format!("g-{i:03}.dat")).unwrap(),
                    if i < 5 { Some(i as u64 + 1) } else { None },
                )
            })
            .collect();
        let mut s_hw = MockDirStream {
            entries: small,
            pos: 0,
            reads: 0,
            supports_seek: true,
            fail_seek: false,
            error_at: None,
        };
        let col_hw = unix_impl::collect_from_stream(
            &mut s_hw,
            unix_impl::ScanRequest {
                max_candidates: 100,
                max_raw_dirents: 65_536,
                high_water: 512,
                start_acc: 400,
                start_cursor: ScanCursor::Offset(5),
                sweep_active: false,
            },
        );
        assert!(
            matches!(col_hw.finish, ScanFinish::HitCap(ScanCursor::AfterName(_))),
            "base_acc + non_lock_seen > high_water must trigger AfterName pagination, got {:?}",
            col_hw.finish
        );
    }
}
