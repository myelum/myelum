//! Warm cache handle checkout/lifecycle and evidence helper methods for [`SourceEngine`].

use std::time::{Duration, Instant};

use crate::contract::{DomainError, ErrorCode, SkippedCounts};
use crate::source::SourceEngine;
use crate::source::discovery::{PublishFileInput, RefreshOutcome};
use crate::source::parser::PARSER_VERSION;
use crate::source::paths::{FileSkipReason, SourceLanguage, VerifiedFileRead};
use crate::source::refresh::publish_verified_read_with_deadline;
use crate::store::cache::{CacheOpenResult, CachedSymbolRow, WorktreeCache};
use crate::store::has_missing_sidecars;

/// Outcome of attempting to resolve verified file symbols through `cache.db`.
pub(super) enum CacheLookupOutcome {
    Hit(Vec<CachedSymbolRow>),
    FallbackParse,
    /// The file already hit a terminal parse/secret/UTF-8/deadline skip recorded in `skipped`.
    TerminalSkip,
}

impl SourceEngine {
    #[expect(
        clippy::too_many_arguments,
        reason = "checks or publishes warm cache connection with pre-IO file_gen and single-tx read"
    )]
    pub(super) fn try_cache_file_symbols(
        &self,
        read: &VerifiedFileRead,
        live_blob: &str,
        lang: SourceLanguage,
        include_calls: bool,
        can_publish: bool,
        pre_io_gen: Option<u64>,
        now_secs: i64,
        deadline: Option<Instant>,
        skipped: &mut SkippedCounts,
    ) -> Result<CacheLookupOutcome, DomainError> {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            skipped.busy += 1;
            return Ok(CacheLookupOutcome::TerminalSkip);
        }
        let mut cache = match self.checkout_cache_until(can_publish, deadline)? {
            CacheOpenResult::Ready(c) => c,
            CacheOpenResult::Busy => {
                skipped.busy += 1;
                return Ok(CacheLookupOutcome::FallbackParse);
            }
            CacheOpenResult::NeedsRebuild | CacheOpenResult::Unreadable(_) => {
                return Ok(CacheLookupOutcome::FallbackParse);
            }
        };
        if let Ok(Some(rows)) = cache.list_verified_file_symbols(
            &read.path_key,
            live_blob,
            PARSER_VERSION,
            include_calls,
        ) {
            self.return_cache(can_publish, cache);
            return Ok(CacheLookupOutcome::Hit(rows));
        }
        if !can_publish {
            self.return_cache(false, cache);
            return Ok(CacheLookupOutcome::FallbackParse);
        }
        let outcome = publish_verified_read_with_deadline(
            PublishFileInput {
                read,
                blob_id: live_blob,
                lang,
                index_oid: None,
                expected_file_gen: pre_io_gen,
                now_secs,
            },
            &mut cache,
            deadline,
            skipped,
        )?;
        let res = match outcome {
            RefreshOutcome::Published(_) | RefreshOutcome::Unchanged => cache
                .list_verified_file_symbols(
                    &read.path_key,
                    live_blob,
                    PARSER_VERSION,
                    include_calls,
                )
                .ok()
                .flatten()
                .map_or(CacheLookupOutcome::FallbackParse, CacheLookupOutcome::Hit),
            RefreshOutcome::Skipped | RefreshOutcome::Removed => CacheLookupOutcome::TerminalSkip,
            RefreshOutcome::CacheBusy => CacheLookupOutcome::FallbackParse,
        };
        self.return_cache(true, cache);
        Ok(res)
    }

    /// Opens the cache in the request's mode (writable also creates or rebuilds it) and keeps the
    /// handle warm. Call it before an interactive clock starts: an open is not service time. A
    /// failure is left for the request's own open to report.
    pub(super) fn prepare_cache(&self, can_publish: bool) {
        if let Ok(CacheOpenResult::Ready(cache)) = self.checkout_cache(can_publish) {
            self.return_cache(can_publish, cache);
        }
    }

    pub(super) fn drop_warm_cache(&self) {
        let _ = self.warm_cache.borrow_mut().take();
    }

    pub(super) fn checkout_cache(&self, writable: bool) -> Result<CacheOpenResult, DomainError> {
        self.checkout_cache_until(writable, None)
    }

    pub(super) fn checkout_cache_until(
        &self,
        writable: bool,
        deadline: Option<Instant>,
    ) -> Result<CacheOpenResult, DomainError> {
        if let Some((was_writable, cache)) = self.warm_cache.borrow_mut().take()
            && (!writable || was_writable)
            && self.cache_db_path.exists()
            && cache.read_meta().is_ok()
        {
            return Ok(CacheOpenResult::Ready(cache));
        }
        self.open_cache_for_recall_until(writable, deadline)
    }

    pub(super) fn return_cache(&self, writable: bool, cache: WorktreeCache) {
        *self.warm_cache.borrow_mut() = Some((writable, cache));
    }

    pub(super) fn rebuild_corrupt_writable_cache(&self) -> Result<WorktreeCache, DomainError> {
        match WorktreeCache::rebuild_if_corrupt_quiesced(
            &self.cache_db_path,
            &self.project_id,
            &self.root_id,
        )? {
            CacheOpenResult::Ready(c) => Ok(c),
            CacheOpenResult::Busy | CacheOpenResult::NeedsRebuild => Err(DomainError::new(
                ErrorCode::Busy,
                "worktree cache is busy; retry index shortly",
            )),
            CacheOpenResult::Unreadable(err) => Err(err),
        }
    }

    pub(super) fn open_writable_cache(&self) -> Result<WorktreeCache, DomainError> {
        match WorktreeCache::open_existing(
            &self.cache_db_path,
            &self.project_id,
            &self.root_id,
            false,
        )? {
            CacheOpenResult::Ready(c) => Ok(c),
            CacheOpenResult::Unreadable(err) => Err(err),
            CacheOpenResult::Busy => Err(DomainError::new(
                ErrorCode::Busy,
                "worktree cache is busy with another operation",
            )),
            CacheOpenResult::NeedsRebuild => match WorktreeCache::open_or_rebuild_quiesced(
                &self.cache_db_path,
                &self.project_id,
                &self.root_id,
            )? {
                CacheOpenResult::Ready(c) => Ok(c),
                CacheOpenResult::Unreadable(err) => Err(err),
                CacheOpenResult::Busy | CacheOpenResult::NeedsRebuild => Err(DomainError::new(
                    ErrorCode::Busy,
                    "worktree cache is busy; retry index shortly",
                )),
            },
        }
    }

    pub(super) fn open_cache_for_recall_until(
        &self,
        allow_cache_refresh: bool,
        deadline: Option<Instant>,
    ) -> Result<CacheOpenResult, DomainError> {
        self.drop_warm_cache();
        if !allow_cache_refresh && self.strict_zero_write {
            let effective_deadline =
                deadline.unwrap_or_else(|| Instant::now() + crate::source::L2_SERVICE_DEADLINE);
            if Instant::now() >= effective_deadline {
                return Ok(CacheOpenResult::Busy);
            }
            return WorktreeCache::open_strict_read_only_until(
                &self.cache_db_path,
                &self.project_id,
                &self.root_id,
                Some(effective_deadline),
            );
        }
        if !allow_cache_refresh
            && self.cache_db_path.exists()
            && has_missing_sidecars(&self.cache_db_path)
            && let Some(early) = wait_for_missing_cache_sidecars(&self.cache_db_path, deadline)
        {
            return Ok(early);
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Ok(CacheOpenResult::Busy);
        }
        match WorktreeCache::open_existing(
            &self.cache_db_path,
            &self.project_id,
            &self.root_id,
            !allow_cache_refresh,
        )? {
            CacheOpenResult::NeedsRebuild if allow_cache_refresh => {
                WorktreeCache::open_or_rebuild_quiesced(
                    &self.cache_db_path,
                    &self.project_id,
                    &self.root_id,
                )
            }
            other => Ok(other),
        }
    }
}

const SIDECAR_RETRY_WAIT: Duration = Duration::from_millis(10);

fn capped_sidecar_retry_wait(now: Instant, deadline: Option<Instant>) -> Option<Duration> {
    match deadline {
        Some(dl) if now >= dl => None,
        Some(dl) => Some(SIDECAR_RETRY_WAIT.min(dl.saturating_duration_since(now))),
        None => Some(SIDECAR_RETRY_WAIT),
    }
}

fn wait_for_missing_cache_sidecars(
    cache_db_path: &std::path::Path,
    deadline: Option<Instant>,
) -> Option<CacheOpenResult> {
    let Some(wait) = capped_sidecar_retry_wait(Instant::now(), deadline) else {
        return Some(CacheOpenResult::Busy);
    };
    // Give a concurrent writable close up to one 10 ms window (capped by caller deadline)
    // to restore `-wal`/`-shm` before failing closed as unreadable.
    std::thread::sleep(wait);
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Some(CacheOpenResult::Busy);
    }
    has_missing_sidecars(cache_db_path).then(|| {
        CacheOpenResult::Unreadable(DomainError::new(
            ErrorCode::IoError,
            "cache.db WAL sidecars (-wal/-shm) are missing; run `engram index` with a writable data directory",
        ))
    })
}

pub(super) fn count_text_lines(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count();
    if bytes.last() == Some(&b'\n') {
        newlines
    } else {
        newlines.saturating_add(1)
    }
}

pub(super) fn map_evidence_skip_reason(reason: FileSkipReason) -> DomainError {
    match reason {
        FileSkipReason::Missing => DomainError::new(ErrorCode::NotFound, "evidence file not found"),
        FileSkipReason::TooLarge => {
            DomainError::new(ErrorCode::InvalidInput, "evidence file exceeds 1 MiB limit")
        }
        FileSkipReason::NonUtf8 => {
            DomainError::new(ErrorCode::InvalidInput, "evidence file must be valid UTF-8")
        }
        FileSkipReason::Denied => DomainError::new(
            ErrorCode::PermissionDenied,
            "evidence path is denied by root confinement or ignore policy",
        ),
        FileSkipReason::Raced => DomainError::new(
            ErrorCode::Busy,
            "evidence file changed during verification; retry",
        ),
        FileSkipReason::Secret | FileSkipReason::ParseError | FileSkipReason::Unsupported => {
            DomainError::new(ErrorCode::InvalidInput, "evidence file cannot be verified")
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests for bounded deadline handling on missing WAL sidecars"
)]
mod tests {
    use super::*;
    use crate::store::path_fs_identity;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn engine_with_missing_cache_sidecars() -> (TempDir, SourceEngine) {
        let dir = TempDir::new().unwrap();
        let root_raw = dir.path().join("repo");
        fs::create_dir_all(&root_raw).unwrap();
        let root = fs::canonicalize(&root_raw).unwrap();
        let fs_id = path_fs_identity(&root).unwrap();
        let cache_dir = dir.path().join("cache");
        fs::create_dir_all(&cache_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cache_db = cache_dir.join("cache.db");
        {
            let _cache =
                WorktreeCache::open_or_rebuild_quiesced(&cache_db, "proj-1", "root-1").unwrap();
        }
        // Remove WAL sidecars so the non-strict RO path hits the missing-sidecar retry branch.
        let mut wal = cache_db.as_os_str().to_os_string();
        wal.push("-wal");
        let mut shm = cache_db.as_os_str().to_os_string();
        shm.push("-shm");
        let _ = fs::remove_file(PathBuf::from(wal));
        let _ = fs::remove_file(PathBuf::from(shm));
        assert!(has_missing_sidecars(&cache_db));
        let engine = SourceEngine::new(
            root,
            cache_db,
            "proj-1".to_owned(),
            "root-1".to_owned(),
            fs_id,
        )
        .unwrap();
        (dir, engine)
    }

    #[test]
    fn missing_sidecar_retry_returns_busy_immediately_on_expired_deadline() {
        let (_dir, engine) = engine_with_missing_cache_sidecars();
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let res = engine
            .open_cache_for_recall_until(false, Some(expired))
            .unwrap();
        assert!(matches!(res, CacheOpenResult::Busy));
    }

    #[test]
    fn capped_sidecar_retry_wait_clamps_deterministically_without_scheduler_timing() {
        let now = Instant::now();
        assert_eq!(
            capped_sidecar_retry_wait(now, None),
            Some(Duration::from_millis(10))
        );
        assert_eq!(capped_sidecar_retry_wait(now, Some(now)), None);
        assert_eq!(
            capped_sidecar_retry_wait(now, now.checked_sub(Duration::from_millis(1))),
            None
        );
        assert_eq!(
            capped_sidecar_retry_wait(now, Some(now + Duration::from_millis(2))),
            Some(Duration::from_millis(2))
        );
        assert_eq!(
            capped_sidecar_retry_wait(now, Some(now + Duration::from_millis(25))),
            Some(Duration::from_millis(10))
        );
    }

    #[test]
    fn missing_sidecar_retry_caps_sleep_and_returns_busy_when_deadline_under_10ms() {
        let (_dir, engine) = engine_with_missing_cache_sidecars();
        let short_dl = Instant::now() + Duration::from_millis(2);
        let res = engine
            .open_cache_for_recall_until(false, Some(short_dl))
            .unwrap();
        assert!(matches!(res, CacheOpenResult::Busy));
    }
}
