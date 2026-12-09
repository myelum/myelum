//! Clap argument structs extracted from [`crate::transport::cli_args::Command`].

use clap::Args;

use crate::transport::cli_values::{CliMemStatus, CliMemoryKind};

/// Arguments for `engram memory-search`.
#[derive(Debug, Args)]
pub(super) struct CliMemorySearchArgs {
    /// Search terms (or pass --query).
    #[arg(
        value_name = "QUERY",
        required_unless_present = "query_flag",
        conflicts_with = "query_flag"
    )]
    pub(super) query_pos: Option<String>,
    /// Search terms (alternative to positional QUERY).
    #[arg(long = "query", value_name = "QUERY", conflicts_with = "query_pos")]
    pub(super) query_flag: Option<String>,
    /// Snapshot SHA-256 hash (defaults to HEAD).
    #[arg(long)]
    pub(super) snapshot: Option<String>,
    /// Filter by memory kind.
    #[arg(long)]
    pub(super) kind: Option<CliMemoryKind>,
    /// Filter by linked story ID.
    #[arg(long)]
    pub(super) story: Option<String>,
    /// Filter by evidence relative path.
    #[arg(long)]
    pub(super) path: Option<String>,
    /// Memory set status (`active` or `archived`).
    #[arg(long, default_value = "active")]
    pub(super) status: CliMemStatus,
    /// Maximum items per page (1..=100).
    #[arg(long)]
    pub(super) limit: Option<usize>,
    /// Opaque continuation cursor from a prior page.
    #[arg(long)]
    pub(super) cursor: Option<String>,
}

/// Arguments for `engram commit`.
#[derive(Debug, Args)]
pub(super) struct CliCommitArgs {
    /// Commit summary message.
    #[arg(short = 'm', long)]
    pub(super) message: String,
    /// Expected current HEAD snapshot SHA-256 hash.
    #[arg(long)]
    pub(super) expect_head: String,
    /// Optional idempotency UUIDv4 for this commit (auto-generated when omitted, unused with --dry-run).
    #[arg(long)]
    pub(super) request_id: Option<String>,
    /// Optional actor label (defaults to `agent`).
    #[arg(long)]
    pub(super) actor: Option<String>,
    /// Commit zero changes as an explicit checkpoint without reading stdin.
    #[arg(long)]
    pub(super) empty: bool,
    /// Validate CAS, changes, and pins inside a rolled-back transaction without mutating HEAD.
    #[arg(long)]
    pub(super) dry_run: bool,
}

/// Arguments for `engram decay`.
#[derive(Debug, Args)]
pub(super) struct CliDecayArgs {
    /// Snapshot SHA-256 hash (defaults to HEAD).
    #[arg(long)]
    pub(super) snapshot: Option<String>,
    /// Explicit UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    #[arg(long)]
    pub(super) as_of: Option<String>,
    /// Filter by memory kind.
    #[arg(long)]
    pub(super) kind: Option<CliMemoryKind>,
    /// Maximum items per page (1..=100).
    #[arg(long)]
    pub(super) limit: Option<usize>,
    /// Opaque continuation cursor from a prior page.
    #[arg(long)]
    pub(super) cursor: Option<String>,
}

/// Arguments for `engram index`.
#[derive(Debug, Args)]
pub(super) struct CliIndexArgs {
    /// Optional root-relative source path to index directly.
    #[arg(value_name = "PATH", conflicts_with = "path_flag")]
    pub(super) path_pos: Option<String>,
    /// Optional root-relative source path to index directly.
    #[arg(long = "path", value_name = "PATH", conflicts_with = "path_pos")]
    pub(super) path_flag: Option<String>,
    /// Opaque continuation cursor for paged worktree indexing.
    #[arg(long)]
    pub(super) cursor: Option<String>,
    /// Index all eligible files in the worktree in one full sweep.
    #[arg(long)]
    pub(super) all: bool,
}

/// Arguments for `engram rollback`.
#[derive(Debug, Args)]
pub(super) struct CliRollbackArgs {
    #[arg(long)]
    pub(super) expect_head: String,
    #[arg(long)]
    pub(super) request_id: String,
    #[arg(long)]
    pub(super) target: String,
    #[arg(long)]
    pub(super) actor: Option<String>,
}
