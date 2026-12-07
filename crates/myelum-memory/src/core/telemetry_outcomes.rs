//! Pure domain types, validation, and aggregation for ELR v2.1 closed-loop telemetry outcomes.
//!
//! Zero SQL, filesystem, harness names, or system clock access (`AGENTS.md`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contract::fields::{format_utc_timestamp, validate_text};
use crate::contract::{DomainError, ErrorCode};
use crate::core::telemetry::{TelemetryKind, compute_reduction_pct};

/// Maximum UTF-8 bytes allowed for outcome `atom_id`.
pub const MAX_OUTCOME_ATOM_BYTES: usize = 128;
/// Maximum UTF-8 bytes allowed for outcome `pr_ref`.
pub const MAX_OUTCOME_PR_BYTES: usize = 128;
/// Maximum UTF-8 bytes allowed for outcome `note`.
pub const MAX_OUTCOME_NOTE_BYTES: usize = 512;

/// Validated input for recording one closed-loop review/CI outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryOutcomeInput {
    pub event_id: i64,
    pub atom_id: Option<String>,
    pub pr_ref: Option<String>,
    pub passed_first_gate: bool,
    pub terra_rounds: u32,
    pub ci_failures: u32,
    pub note: Option<String>,
}

/// Persisted telemetry outcome row (optionally joined with `elr_telemetry.kind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryOutcomeRow {
    pub id: i64,
    pub at: i64,
    pub event_id: i64,
    pub event_kind: Option<TelemetryKind>,
    pub atom_id: Option<String>,
    pub pr_ref: Option<String>,
    pub passed_first_gate: bool,
    pub terra_rounds: u32,
    pub ci_failures: u32,
    pub note: Option<String>,
}

/// Wire JSON representation of one recorded outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryOutcomeView {
    pub id: i64,
    pub at: String,
    pub event_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub atom_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_ref: Option<String>,
    pub passed_first_gate: bool,
    pub terra_rounds: u32,
    pub ci_failures: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl From<&TelemetryOutcomeRow> for TelemetryOutcomeView {
    fn from(row: &TelemetryOutcomeRow) -> Self {
        Self {
            id: row.id,
            at: format_utc_timestamp(row.at),
            event_id: row.event_id,
            atom_id: row.atom_id.clone(),
            pr_ref: row.pr_ref.clone(),
            passed_first_gate: row.passed_first_gate,
            terra_rounds: row.terra_rounds,
            ci_failures: row.ci_failures,
            note: row.note.clone(),
        }
    }
}

/// Per-kind aggregated closed-loop outcome lift metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryOutcomeKindSummary {
    pub kind: TelemetryKind,
    pub total: u64,
    pub passed_first_gate: u64,
    pub first_gate_pass_rate_pct: f64,
    pub avg_terra_rounds: f64,
    pub total_ci_failures: u64,
}

/// Aggregated closed-loop outcome lift metrics embedded in `TelemetrySummary`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryOutcomeSummary {
    pub total: u64,
    pub passed_first_gate: u64,
    pub first_gate_pass_rate_pct: f64,
    pub avg_terra_rounds: f64,
    pub total_ci_failures: u64,
    pub by_kind: Vec<TelemetryOutcomeKindSummary>,
}

/// Validates and secret-screens an outcome input before persistence.
pub fn validate_outcome_input(input: &TelemetryOutcomeInput) -> Result<(), DomainError> {
    if input.event_id < 1 {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "outcome.eventId must be a positive integer",
        ));
    }
    if let Some(atom) = input.atom_id.as_deref() {
        validate_text(atom, "outcome.atom", MAX_OUTCOME_ATOM_BYTES, false, true)?;
    }
    if let Some(pr) = input.pr_ref.as_deref() {
        validate_text(pr, "outcome.pr", MAX_OUTCOME_PR_BYTES, false, true)?;
    }
    if let Some(note) = input.note.as_deref() {
        validate_text(note, "outcome.note", MAX_OUTCOME_NOTE_BYTES, false, true)?;
    }
    Ok(())
}

/// Aggregates persisted outcome rows overall and per telemetry kind.
#[must_use]
pub(crate) fn summarize_outcomes(
    outcomes: &[TelemetryOutcomeRow],
    event_kinds: &BTreeMap<i64, TelemetryKind>,
) -> TelemetryOutcomeSummary {
    let mut overall = OutcomeAcc::default();
    let mut by_kind_acc: BTreeMap<TelemetryKind, OutcomeAcc> = BTreeMap::new();

    for row in outcomes {
        overall.add(row);
        if let Some(kind) = row
            .event_kind
            .or_else(|| event_kinds.get(&row.event_id).copied())
        {
            by_kind_acc.entry(kind).or_default().add(row);
        }
    }

    let by_kind = by_kind_acc
        .into_iter()
        .map(|(kind, acc)| acc.into_kind_summary(kind))
        .collect();
    overall.into_summary(by_kind)
}

#[derive(Default)]
struct OutcomeAcc {
    total: u64,
    passed: u64,
    sum_rounds: u64,
    total_ci: u64,
}

impl OutcomeAcc {
    fn add(&mut self, row: &TelemetryOutcomeRow) {
        self.total = self.total.saturating_add(1);
        self.passed = self.passed.saturating_add(u64::from(row.passed_first_gate));
        self.sum_rounds = self.sum_rounds.saturating_add(u64::from(row.terra_rounds));
        self.total_ci = self.total_ci.saturating_add(u64::from(row.ci_failures));
    }

    fn into_kind_summary(self, kind: TelemetryKind) -> TelemetryOutcomeKindSummary {
        TelemetryOutcomeKindSummary {
            kind,
            total: self.total,
            passed_first_gate: self.passed,
            first_gate_pass_rate_pct: compute_reduction_pct(self.total, self.passed),
            avg_terra_rounds: compute_avg_2dp(self.sum_rounds, self.total),
            total_ci_failures: self.total_ci,
        }
    }

    fn into_summary(self, by_kind: Vec<TelemetryOutcomeKindSummary>) -> TelemetryOutcomeSummary {
        TelemetryOutcomeSummary {
            total: self.total,
            passed_first_gate: self.passed,
            first_gate_pass_rate_pct: compute_reduction_pct(self.total, self.passed),
            avg_terra_rounds: compute_avg_2dp(self.sum_rounds, self.total),
            total_ci_failures: self.total_ci,
            by_kind,
        }
    }
}

fn compute_avg_2dp(sum: u64, count: u64) -> f64 {
    if count == 0 {
        return 0.0;
    }
    ((sum as f64 / count as f64) * 100.0).round() / 100.0
}
