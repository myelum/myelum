//! Additive v2.1 wire response types for honest L2 freshness and caller coverage diagnostics.

use serde::{Deserialize, Serialize};

/// Freshness of the queried target file itself in read-only L2 `cache.db`, independent of
/// cross-file caller verification limits or graph caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetFreshness {
    /// Target file row exists in `cache.db`, `state == "ok"`, `parser_version` matches, and
    /// cached `blob_id` matches live working bytes.
    Fresh,
    /// Target file row exists in `cache.db`, but live bytes or cached row state no longer match.
    Stale,
    /// Either `cache.db` is absent or the target file has no cached row in `files`.
    Missing,
    /// Target file row exists in `cache.db`, but was extracted by a different `PARSER_VERSION`.
    ParserMismatch,
    /// Target file or `cache.db` could not be read (busy, missing WAL sidecars, or I/O error).
    Unreadable,
}

/// Completeness of cross-file caller discovery and live verification for a fresh target file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerCoverage {
    /// Every candidate caller site fetched for the target's queried symbols was checked within budget.
    Complete,
    /// Stopped verifying distinct non-target caller files after hitting `MAX_FILE_VALIDATIONS_PER_PAGE`.
    VerificationLimitReached,
    /// Hit the shared interactive L2 service deadline before finishing caller queries.
    DeadlineReached,
    /// Per-symbol caller fetch cap or emitted blast caller cap truncated the caller list.
    GraphCapped,
    /// A read-only SQLite caller query failed while scanning call sites.
    QueryError,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v21_freshness_enums_serialize_snake_case() {
        let target_cases = [
            (TargetFreshness::Fresh, "fresh"),
            (TargetFreshness::Stale, "stale"),
            (TargetFreshness::Missing, "missing"),
            (TargetFreshness::ParserMismatch, "parser_mismatch"),
            (TargetFreshness::Unreadable, "unreadable"),
        ];
        for (val, expected) in target_cases {
            assert_eq!(
                serde_json::to_value(val).ok(),
                Some(serde_json::json!(expected))
            );
        }

        let coverage_cases = [
            (CallerCoverage::Complete, "complete"),
            (
                CallerCoverage::VerificationLimitReached,
                "verification_limit_reached",
            ),
            (CallerCoverage::DeadlineReached, "deadline_reached"),
            (CallerCoverage::GraphCapped, "graph_capped"),
            (CallerCoverage::QueryError, "query_error"),
        ];
        for (val, expected) in coverage_cases {
            assert_eq!(
                serde_json::to_value(val).ok(),
                Some(serde_json::json!(expected))
            );
        }
    }
}
