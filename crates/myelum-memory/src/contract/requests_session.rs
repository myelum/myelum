//! Session handoff request argument structs (`RequestV1`) and shared handoff check types.

use serde::{Deserialize, Serialize};

use crate::contract::HandoffTier;

/// Reported outcome of one structured verification check attached to a handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckOutcome {
    Pass,
    Fail,
    Untested,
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

/// Arguments for `handoff` (read open or historical structured session handoffs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoffArgs {
    pub id: Option<String>,
    pub story: Option<String>,
    #[serde(default)]
    pub include_resolved: bool,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Arguments for `handoff_save` (persist a bounded gated session handoff for clean-session resume).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoffSaveArgs {
    pub request_id: String,
    #[serde(default)]
    pub story: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub harness: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub token_count: Option<u64>,
    pub summary: String,
    #[serde(default)]
    pub completed: Vec<String>,
    #[serde(default)]
    pub next_steps: Vec<String>,
    #[serde(default)]
    pub touched_files: Vec<String>,
    #[serde(default)]
    pub open_questions: Vec<String>,
    #[serde(default)]
    pub verification: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub git_head: Option<String>,
    #[serde(default)]
    pub tracked_files: Vec<TrackedFileRef>,
    #[serde(default)]
    pub checks: Vec<HandoffCheck>,
    #[serde(default)]
    pub supersedes_id: Option<String>,
    /// Resolves the newest open handoff matching story, branch and session (v1.6, opt-in).
    #[serde(default)]
    pub supersede_latest: bool,
    /// Prior session this checkpoint continues; widens `supersedeLatest` session matching (v1.6).
    #[serde(default)]
    pub continues_session: Option<String>,
    /// Quality tier of this checkpoint; only `auto` joins the request digest (v1.6).
    #[serde(default)]
    pub tier: Option<HandoffTier>,
}
