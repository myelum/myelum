//! Session handoff, resume, and brief request argument structs (`RequestV1`).

use serde::Deserialize;

use crate::contract::{HandoffCheck, HandoffTier, TrackedFileRef};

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

/// Arguments for `resume` (story-scoped resume packet with live worktree and check drift).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResumeArgs {
    pub story: String,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub as_of: Option<String>,
}

/// Arguments for `brief`: a subagent work brief derived from a story's resume state, or one read
/// from the live worktree (for a task, or of the dirty tree). At most one of `story`/`task` is set.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BriefArgs {
    #[serde(default)]
    pub story: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub as_of: Option<String>,
    #[serde(default)]
    pub markdown: bool,
    /// Free-text task of a task brief, 1..=512 UTF-8 bytes (RT5).
    #[serde(default)]
    pub task: Option<String>,
    /// Attach verified source bodies to a task brief's symbols (RT5).
    #[serde(default)]
    pub body: bool,
    /// Add the last commits that touched a task brief's hit files (RT9b).
    #[serde(default)]
    pub commits: bool,
}
