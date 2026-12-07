//! Wire response and handoff-baseline types for `engram resume` and structured verification checks.

use serde::{Deserialize, Serialize};

use crate::contract::responses::{BootHotItem, EvidenceFreshness, TicketNeighbor};
use crate::contract::types::{MemoryKind, StoryStatus};

/// Reported outcome of one structured verification check attached to a handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckOutcome {
    Pass,
    Fail,
    Untested,
}

/// Live trust verdict for a recorded verification check against the current worktree and ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftStatus {
    Matching,
    NeedsRecheck,
    Unknown,
}

/// One repo-relative file path and its Git working-byte blob digest captured at handoff time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrackedFileRef {
    pub path: String,
    pub blob: String,
}

/// One structured verification record stored on a handoff checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoffCheck {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub outcome: CheckOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_by: Option<String>,
}

/// Target story metadata and direct dependency neighbors included in `resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeStory {
    pub id: String,
    pub epic: String,
    pub title: String,
    pub status: StoryStatus,
    pub priority: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<TicketNeighbor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unblocks: Vec<TicketNeighbor>,
}

/// Handoff baseline summary and next steps returned by `resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeBaseline {
    pub handoff_id: String,
    pub created_at: String,
    pub snapshot: String,
    pub snapshot_drifted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_head_changed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub summary: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open_questions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Dependency status transition detected between the handoff snapshot and current HEAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyChange {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<StoryStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<StoryStatus>,
}

/// Live worktree freshness status for one file tracked at handoff time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeFileStatus {
    pub path: String,
    pub expected_blob: String,
    pub freshness: EvidenceFreshness,
}

/// Evaluated trust status of one recorded handoff check against live files and dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeCheckStatus {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub outcome: CheckOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_by: Option<String>,
    pub status: DriftStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

/// Story-linked memory item with optional live evidence freshness returned by `resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeMemoryItem {
    pub id: String,
    pub kind: MemoryKind,
    pub text: String,
    pub heat: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness: Option<EvidenceFreshness>,
}

/// Explicit inventory of details omitted due to budget trimming so callers can drill in by ID.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeOmitted {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraint_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notes_truncated: bool,
}

impl ResumeOmitted {
    /// Returns `true` when nothing was omitted from the `resume` response.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.memory_ids.is_empty() && self.constraint_ids.is_empty() && !self.notes_truncated
    }
}

/// Response payload for `engram resume --story ID`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeData {
    pub head: String,
    pub at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_git_head: Option<String>,
    pub story: ResumeStory,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<ResumeBaseline>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependency_changes: Vec<DependencyChange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tracked_files: Vec<ResumeFileStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<ResumeCheckStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<BootHotItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub memories: Vec<ResumeMemoryItem>,
    #[serde(skip_serializing_if = "ResumeOmitted::is_empty")]
    pub omitted: ResumeOmitted,
}

/// One applicable invariant/constraint included in `engram brief` (global or path-scoped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedRuleItem {
    pub id: String,
    pub kind: MemoryKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_paths: Vec<String>,
    pub text: String,
}

/// One concrete piece of evidence expected back from a delegated worker on completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpectedEvidenceItem {
    pub kind: String,
    pub label: String,
    pub reason: String,
}

/// Subagent work brief derived from a parent story's `resume` state (`engram brief --story ID`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BriefData {
    pub head: String,
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_git_head: Option<String>,
    pub story: ResumeStory,
    pub objective: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applicable_rules: Vec<ScopedRuleItem>,
    pub excluded_scoped_rules: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_files: Vec<ResumeFileStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_checks: Vec<ResumeCheckStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_changes: Vec<DependencyChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_questions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_evidence: Vec<ExpectedEvidenceItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memories: Vec<ResumeMemoryItem>,
    #[serde(default, skip_serializing_if = "ResumeOmitted::is_empty")]
    pub omitted: ResumeOmitted,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
}
