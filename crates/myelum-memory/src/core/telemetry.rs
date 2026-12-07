//! Pure domain logic for ELR v2.0 WAL token-savings telemetry.
//!
//! Zero SQL, filesystem, harness names, or system clock access (`AGENTS.md`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contract::fields::{format_utc_timestamp, validate_text};
use crate::contract::{DomainError, ErrorCode};
use crate::core::telemetry_outcomes::summarize_outcomes;
pub use crate::core::telemetry_outcomes::{
    MAX_OUTCOME_ATOM_BYTES, MAX_OUTCOME_NOTE_BYTES, MAX_OUTCOME_PR_BYTES, TelemetryOutcomeInput,
    TelemetryOutcomeKindSummary, TelemetryOutcomeRow, TelemetryOutcomeSummary,
    TelemetryOutcomeView, validate_outcome_input,
};

/// Maximum UTF-8 bytes allowed for telemetry `backend`.
pub const MAX_TELEMETRY_BACKEND_BYTES: usize = 64;
/// Maximum UTF-8 bytes allowed for telemetry `model`.
pub const MAX_TELEMETRY_MODEL_BYTES: usize = 128;
/// Maximum recent events included when `--recent` is requested.
pub const MAX_TELEMETRY_RECENT: usize = 50;

/// ELR v2.0/v2.1 operation kind recorded in the WAL telemetry ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryKind {
    Rerank,
    CiSlice,
    Extract,
    Route,
    BatchPreflight,
    VisualCheck,
    Pack,
    PreflightDiff,
}

impl TelemetryKind {
    /// Canonical snake_case storage and wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rerank => "rerank",
            Self::CiSlice => "ci_slice",
            Self::Extract => "extract",
            Self::Route => "route",
            Self::BatchPreflight => "batch_preflight",
            Self::VisualCheck => "visual_check",
            Self::Pack => "pack",
            Self::PreflightDiff => "preflight_diff",
        }
    }

    /// Parses a telemetry kind string (accepts both snake_case and kebab-case).
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "rerank" => Ok(Self::Rerank),
            "ci_slice" | "ci-slice" => Ok(Self::CiSlice),
            "extract" => Ok(Self::Extract),
            "route" => Ok(Self::Route),
            "batch_preflight" | "batch-preflight" => Ok(Self::BatchPreflight),
            "visual_check" | "visual-check" => Ok(Self::VisualCheck),
            "pack" => Ok(Self::Pack),
            "preflight_diff" | "preflight-diff" => Ok(Self::PreflightDiff),
            _ => Err(DomainError::new(
                ErrorCode::InvalidInput,
                "telemetry kind must be one of: rerank, ci_slice, extract, route, batch_preflight, visual_check, pack, preflight_diff",
            )),
        }
    }
}

/// Validated input for recording one ELR v2.0 telemetry event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryEventInput {
    pub kind: TelemetryKind,
    pub backend: String,
    pub model: Option<String>,
    pub raw_tokens: u64,
    pub emitted_tokens: u64,
    pub latency_ms: u64,
}

/// Persisted telemetry event row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryRow {
    pub id: i64,
    pub at: i64,
    pub kind: TelemetryKind,
    pub backend: String,
    pub model: Option<String>,
    pub raw_tokens: u64,
    pub emitted_tokens: u64,
    pub latency_ms: u64,
}

/// Wire JSON representation of one recorded telemetry event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryEventView {
    pub id: String,
    pub event_id: i64,
    pub at: String,
    pub kind: TelemetryKind,
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub raw_tokens: u64,
    pub emitted_tokens: u64,
    pub saved_tokens: u64,
    pub latency_ms: u64,
}

impl From<&TelemetryRow> for TelemetryEventView {
    fn from(row: &TelemetryRow) -> Self {
        Self {
            id: row.id.to_string(),
            event_id: row.id,
            at: format_utc_timestamp(row.at),
            kind: row.kind,
            backend: row.backend.clone(),
            model: row.model.clone(),
            raw_tokens: row.raw_tokens,
            emitted_tokens: row.emitted_tokens,
            saved_tokens: row.raw_tokens.saturating_sub(row.emitted_tokens),
            latency_ms: row.latency_ms,
        }
    }
}

/// Per-kind aggregated token savings and latency metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryKindSummary {
    pub kind: TelemetryKind,
    pub events: u64,
    pub raw_tokens: u64,
    pub emitted_tokens: u64,
    pub saved_tokens: u64,
    pub reduction_pct: f64,
    pub avg_latency_ms: u64,
}

/// Aggregated ELR v2.0/v2.1 telemetry summary response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetrySummary {
    pub events: u64,
    pub raw_tokens: u64,
    pub emitted_tokens: u64,
    pub saved_tokens: u64,
    pub reduction_pct: f64,
    pub total_latency_ms: u64,
    pub avg_latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    pub by_kind: Vec<TelemetryKindSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub recent: Vec<TelemetryEventView>,
    pub outcomes: TelemetryOutcomeSummary,
}

/// Validates and secret-screens a telemetry event input before persistence.
pub fn validate_telemetry_input(input: &TelemetryEventInput) -> Result<(), DomainError> {
    validate_text(
        &input.backend,
        "telemetry.backend",
        MAX_TELEMETRY_BACKEND_BYTES,
        false,
        true,
    )?;
    if let Some(model) = input.model.as_deref() {
        validate_text(
            model,
            "telemetry.model",
            MAX_TELEMETRY_MODEL_BYTES,
            false,
            true,
        )?;
    }
    let max_i64 = i64::MAX as u64;
    if input.raw_tokens > max_i64 || input.emitted_tokens > max_i64 || input.latency_ms > max_i64 {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "telemetry counters must fit in signed 64-bit integer range",
        ));
    }
    Ok(())
}

/// Pure deterministic aggregation over persisted telemetry rows (no outcomes).
#[must_use]
pub fn summarize_events(
    rows: &[TelemetryRow],
    since_secs: Option<i64>,
    recent_limit: usize,
) -> TelemetrySummary {
    summarize_events_with_outcomes(rows, &[], since_secs, recent_limit)
}

/// Pure deterministic aggregation over persisted telemetry rows and joined outcome rows.
#[must_use]
pub fn summarize_events_with_outcomes(
    rows: &[TelemetryRow],
    outcomes: &[TelemetryOutcomeRow],
    since_secs: Option<i64>,
    recent_limit: usize,
) -> TelemetrySummary {
    let mut overall = BucketAcc::default();
    let mut buckets: BTreeMap<TelemetryKind, BucketAcc> = BTreeMap::new();
    let mut event_kinds: BTreeMap<i64, TelemetryKind> = BTreeMap::new();

    for row in rows {
        event_kinds.insert(row.id, row.kind);
        overall.add(row);
        buckets.entry(row.kind).or_default().add(row);
    }

    let saved_tokens = overall.raw_tokens.saturating_sub(overall.emitted_tokens);
    let by_kind = buckets
        .into_iter()
        .map(|(kind, acc)| {
            let saved = acc.raw_tokens.saturating_sub(acc.emitted_tokens);
            TelemetryKindSummary {
                kind,
                events: acc.events,
                raw_tokens: acc.raw_tokens,
                emitted_tokens: acc.emitted_tokens,
                saved_tokens: saved,
                reduction_pct: compute_reduction_pct(acc.raw_tokens, saved),
                avg_latency_ms: acc.total_latency_ms / acc.events.max(1),
            }
        })
        .collect();

    let cap = recent_limit.min(MAX_TELEMETRY_RECENT);
    let recent = if cap == 0 {
        Vec::new()
    } else {
        let mut sorted: Vec<&TelemetryRow> = rows.iter().collect();
        sorted.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| b.id.cmp(&a.id)));
        sorted
            .into_iter()
            .take(cap)
            .map(TelemetryEventView::from)
            .collect()
    };

    TelemetrySummary {
        events: overall.events,
        raw_tokens: overall.raw_tokens,
        emitted_tokens: overall.emitted_tokens,
        saved_tokens,
        reduction_pct: compute_reduction_pct(overall.raw_tokens, saved_tokens),
        total_latency_ms: overall.total_latency_ms,
        avg_latency_ms: overall
            .total_latency_ms
            .checked_div(overall.events)
            .unwrap_or(0),
        since: since_secs.map(format_utc_timestamp),
        by_kind,
        recent,
        outcomes: summarize_outcomes(outcomes, &event_kinds),
    }
}

#[derive(Default)]
struct BucketAcc {
    events: u64,
    raw_tokens: u64,
    emitted_tokens: u64,
    total_latency_ms: u64,
}

impl BucketAcc {
    fn add(&mut self, row: &TelemetryRow) {
        self.events = self.events.saturating_add(1);
        self.raw_tokens = self.raw_tokens.saturating_add(row.raw_tokens);
        self.emitted_tokens = self.emitted_tokens.saturating_add(row.emitted_tokens);
        self.total_latency_ms = self.total_latency_ms.saturating_add(row.latency_ms);
    }
}

pub(crate) fn compute_reduction_pct(raw_tokens: u64, saved_tokens: u64) -> f64 {
    if raw_tokens == 0 {
        return 0.0;
    }
    ((saved_tokens as f64 / raw_tokens as f64) * 10_000.0).round() / 100.0
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests assert exact telemetry validation and summary invariants"
)]
mod tests {
    use super::*;

    fn sample_input() -> TelemetryEventInput {
        TelemetryEventInput {
            kind: TelemetryKind::Extract,
            backend: "openrouter".to_owned(),
            model: Some("openai/gpt-6-luna".to_owned()),
            raw_tokens: 10_000,
            emitted_tokens: 1_200,
            latency_ms: 340,
        }
    }

    #[test]
    fn kind_parse_accepts_snake_and_kebab_and_rejects_unknown() {
        assert_eq!(
            TelemetryKind::parse("rerank").unwrap(),
            TelemetryKind::Rerank
        );
        assert_eq!(
            TelemetryKind::parse("ci_slice").unwrap(),
            TelemetryKind::CiSlice
        );
        assert_eq!(
            TelemetryKind::parse("ci-slice").unwrap(),
            TelemetryKind::CiSlice
        );
        assert_eq!(
            TelemetryKind::parse("extract").unwrap(),
            TelemetryKind::Extract
        );
        assert_eq!(TelemetryKind::parse("route").unwrap(), TelemetryKind::Route);
        assert_eq!(
            TelemetryKind::parse("other").unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn validate_rejects_secrets_control_chars_and_overflow() {
        assert!(validate_telemetry_input(&sample_input()).is_ok());

        let mut secret_model = sample_input();
        secret_model.model = Some("sk-or-v1-abcdefghijklmnopqrstuvwxyz123456".to_owned());
        assert_eq!(
            validate_telemetry_input(&secret_model).unwrap_err().code,
            ErrorCode::SecretBlocked
        );

        let mut bad_backend = sample_input();
        bad_backend.backend = "bad\nbackend".to_owned();
        assert_eq!(
            validate_telemetry_input(&bad_backend).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        let mut huge = sample_input();
        huge.raw_tokens = u64::MAX;
        assert_eq!(
            validate_telemetry_input(&huge).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn summarize_events_computes_totals_buckets_and_recent_order() {
        let rows = vec![
            TelemetryRow {
                id: 1,
                at: 1_700_000_100,
                kind: TelemetryKind::Rerank,
                backend: "openrouter".to_owned(),
                model: Some("perplexity/pplx-decider-v1.3:free".to_owned()),
                raw_tokens: 3_000,
                emitted_tokens: 1_200,
                latency_ms: 420,
            },
            TelemetryRow {
                id: 2,
                at: 1_700_000_200,
                kind: TelemetryKind::Extract,
                backend: "openrouter".to_owned(),
                model: Some("openai/gpt-6-luna".to_owned()),
                raw_tokens: 10_000,
                emitted_tokens: 1_000,
                latency_ms: 300,
            },
            TelemetryRow {
                id: 3,
                at: 1_700_000_200,
                kind: TelemetryKind::Extract,
                backend: "offline_rust".to_owned(),
                model: None,
                raw_tokens: 2_000,
                emitted_tokens: 200,
                latency_ms: 6,
            },
        ];

        let summary = summarize_events(&rows, Some(1_700_000_000), 2);
        assert_eq!(summary.events, 3);
        assert_eq!(summary.raw_tokens, 15_000);
        assert_eq!(summary.emitted_tokens, 2_400);
        assert_eq!(summary.saved_tokens, 12_600);
        assert_eq!(summary.reduction_pct, 84.0);
        assert_eq!(summary.total_latency_ms, 726);
        assert_eq!(summary.avg_latency_ms, 242);
        assert!(summary.since.is_some());
        assert_eq!(summary.by_kind.len(), 2);
        assert_eq!(summary.recent.len(), 2);
        assert_eq!(summary.recent[0].id, "3");
        assert_eq!(summary.recent[1].id, "2");
    }

    #[test]
    fn empty_summary_is_zeroed() {
        let summary = summarize_events(&[], None, 5);
        assert_eq!(summary.events, 0);
        assert_eq!(summary.reduction_pct, 0.0);
        assert_eq!(summary.avg_latency_ms, 0);
        assert!(summary.by_kind.is_empty());
        assert!(summary.recent.is_empty());
    }
}
