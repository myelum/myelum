//! Pure domain freshness and caller-coverage classification for read-only L2 `--blast`.
//!
//! Separates whether the target file itself is fresh in `cache.db` ([`TargetFreshness`]) from
//! whether cross-file caller verification completed within request bounds ([`CallerCoverage`]).
//! Zero SQL, filesystem, harness names, or system clock access.

pub use crate::contract::{CallerCoverage, ImpactCacheStatus, TargetFreshness};

/// Pure snapshot of the cached `files` row metadata needed to judge target freshness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedTargetMeta<'a> {
    pub blob_id: &'a str,
    pub parser_version: i64,
    pub state: &'a str,
}

/// Result of live-validating a single candidate cross-file caller site against `cache.db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteValidation {
    /// Caller file matches `PARSER_VERSION` and live working-byte blob digest.
    Verified,
    /// Caller file changed on disk, was deleted, or has an incompatible `parser_version`.
    StaleOrMissing,
    /// Stopped validating additional distinct caller files at `MAX_FILE_VALIDATIONS_PER_PAGE`.
    VerificationLimit,
}

/// Summary signals collected while scanning cross-file callers for a fresh target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CallerCoverageSignals {
    pub had_query_error: bool,
    pub hit_deadline: bool,
    pub hit_validation_limit: bool,
    pub per_symbol_capped: bool,
    pub display_capped: bool,
}

/// Classifies target-file freshness from an optional cached `files` row and live blob digest.
///
/// Compares content digest (`blob_id`) directly rather than size or mtime so same-size edits are
/// always detected as [`TargetFreshness::Stale`], and absent rows stay distinct as
/// [`TargetFreshness::Missing`].
#[must_use]
pub fn classify_target_freshness(
    cached: Option<CachedTargetMeta<'_>>,
    live_blob: &str,
    expected_parser_version: i64,
) -> TargetFreshness {
    let Some(row) = cached else {
        return TargetFreshness::Missing;
    };
    if row.parser_version != expected_parser_version {
        return TargetFreshness::ParserMismatch;
    }
    if row.state != "ok" || row.blob_id != live_blob {
        return TargetFreshness::Stale;
    }
    TargetFreshness::Fresh
}

/// Maps caller-collection signals into the highest-priority [`CallerCoverage`] status.
#[must_use]
pub const fn classify_caller_coverage(signals: CallerCoverageSignals) -> CallerCoverage {
    if signals.had_query_error {
        CallerCoverage::QueryError
    } else if signals.hit_deadline {
        CallerCoverage::DeadlineReached
    } else if signals.hit_validation_limit {
        CallerCoverage::VerificationLimitReached
    } else if signals.per_symbol_capped || signals.display_capped {
        CallerCoverage::GraphCapped
    } else {
        CallerCoverage::Complete
    }
}

/// Projects structured v2.1 freshness + caller coverage onto legacy v1.8 [`ImpactCacheStatus`].
///
/// Key invariant: hitting `VerificationLimitReached` or `GraphCapped` on a fresh target with zero
/// observed stale callers MUST keep legacy `cacheStatus == Fresh`. Only actual target staleness,
/// unreadable cache, query/deadline failure, or an observed stale/deleted caller file degrades
/// legacy `cacheStatus` to `Stale`.
#[must_use]
pub const fn project_legacy_cache_status(
    target: TargetFreshness,
    coverage: Option<CallerCoverage>,
    had_stale_caller: bool,
) -> ImpactCacheStatus {
    match target {
        TargetFreshness::Missing => ImpactCacheStatus::Missing,
        TargetFreshness::Stale | TargetFreshness::ParserMismatch | TargetFreshness::Unreadable => {
            ImpactCacheStatus::Stale
        }
        TargetFreshness::Fresh => {
            if had_stale_caller
                || matches!(
                    coverage,
                    Some(CallerCoverage::DeadlineReached | CallerCoverage::QueryError)
                )
            {
                ImpactCacheStatus::Stale
            } else {
                ImpactCacheStatus::Fresh
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_target_distinguishes_fresh_stale_missing_and_parser_mismatch() {
        assert_eq!(
            classify_target_freshness(None, "sha1:abc", 4),
            TargetFreshness::Missing
        );
        assert_eq!(
            classify_target_freshness(
                Some(CachedTargetMeta {
                    blob_id: "sha1:abc",
                    parser_version: 3,
                    state: "ok",
                }),
                "sha1:abc",
                4
            ),
            TargetFreshness::ParserMismatch
        );
        assert_eq!(
            classify_target_freshness(
                Some(CachedTargetMeta {
                    blob_id: "sha1:old",
                    parser_version: 4,
                    state: "ok",
                }),
                "sha1:new",
                4
            ),
            TargetFreshness::Stale
        );
        assert_eq!(
            classify_target_freshness(
                Some(CachedTargetMeta {
                    blob_id: "sha1:abc",
                    parser_version: 4,
                    state: "skipped",
                }),
                "sha1:abc",
                4
            ),
            TargetFreshness::Stale
        );
        assert_eq!(
            classify_target_freshness(
                Some(CachedTargetMeta {
                    blob_id: "sha1:abc",
                    parser_version: 4,
                    state: "ok",
                }),
                "sha1:abc",
                4
            ),
            TargetFreshness::Fresh
        );
    }

    #[test]
    fn verification_limit_and_graph_cap_preserve_fresh_legacy_status() {
        assert_eq!(
            project_legacy_cache_status(
                TargetFreshness::Fresh,
                Some(CallerCoverage::VerificationLimitReached),
                false,
            ),
            ImpactCacheStatus::Fresh
        );
        assert_eq!(
            project_legacy_cache_status(
                TargetFreshness::Fresh,
                Some(CallerCoverage::GraphCapped),
                false,
            ),
            ImpactCacheStatus::Fresh
        );
        assert_eq!(
            project_legacy_cache_status(
                TargetFreshness::Fresh,
                Some(CallerCoverage::Complete),
                true,
            ),
            ImpactCacheStatus::Stale
        );
        assert_eq!(
            project_legacy_cache_status(TargetFreshness::Missing, None, false),
            ImpactCacheStatus::Missing
        );
        assert_eq!(
            project_legacy_cache_status(TargetFreshness::Unreadable, None, false),
            ImpactCacheStatus::Stale
        );
    }

    #[test]
    fn caller_coverage_precedence_orders_errors_before_limits_before_caps() {
        assert_eq!(
            classify_caller_coverage(CallerCoverageSignals::default()),
            CallerCoverage::Complete
        );
        assert_eq!(
            classify_caller_coverage(CallerCoverageSignals {
                per_symbol_capped: true,
                ..CallerCoverageSignals::default()
            }),
            CallerCoverage::GraphCapped
        );
        assert_eq!(
            classify_caller_coverage(CallerCoverageSignals {
                per_symbol_capped: true,
                hit_validation_limit: true,
                ..CallerCoverageSignals::default()
            }),
            CallerCoverage::VerificationLimitReached
        );
        assert_eq!(
            classify_caller_coverage(CallerCoverageSignals {
                hit_validation_limit: true,
                hit_deadline: true,
                ..CallerCoverageSignals::default()
            }),
            CallerCoverage::DeadlineReached
        );
        assert_eq!(
            classify_caller_coverage(CallerCoverageSignals {
                hit_deadline: true,
                had_query_error: true,
                ..CallerCoverageSignals::default()
            }),
            CallerCoverage::QueryError
        );
    }
}
