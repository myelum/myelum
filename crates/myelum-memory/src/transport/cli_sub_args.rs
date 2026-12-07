//! Clap argument structs extracted from [`crate::transport::cli_args::Command`].

use clap::Args;

use crate::transport::cli_values::{CliClaimState, CliLeaseMode, CliMemStatus, CliMemoryKind};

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
    /// Validate CAS, changes, pins, DAG, and leases inside a rolled-back transaction without mutating HEAD.
    #[arg(long)]
    pub(super) dry_run: bool,
    /// Story ID of active lease to atomically release on commit.
    #[arg(long)]
    pub(super) release_story: Option<String>,
    /// Fence claimId of active lease to release on commit.
    #[arg(long)]
    pub(super) release_claim_id: Option<String>,
    /// Run UUID of active lease to release on commit.
    #[arg(long)]
    pub(super) release_run: Option<String>,
}

/// Arguments for `engram claim`.
#[derive(Debug, Args)]
pub(super) struct CliClaimArgs {
    #[arg(long)]
    pub(super) story: String,
    /// Optional idempotency UUIDv4 (auto-generated when omitted).
    #[arg(long)]
    pub(super) request_id: Option<String>,
    #[arg(long)]
    pub(super) run: String,
    #[arg(long)]
    pub(super) turn: String,
    #[arg(long)]
    pub(super) session: String,
    #[arg(long)]
    pub(super) harness: String,
    #[arg(long)]
    pub(super) model: String,
    #[arg(long, default_value = "timer")]
    pub(super) lease_mode: CliLeaseMode,
    /// Optional lease TTL override in seconds (30..=7200; defaults to lease mode TTL).
    #[arg(long, value_name = "SECONDS")]
    pub(super) ttl: Option<i64>,
}

/// Arguments for `engram heartbeat`.
#[derive(Debug, Args)]
pub(super) struct CliHeartbeatArgs {
    #[arg(long)]
    pub(super) story: String,
    #[arg(long)]
    pub(super) claim_id: String,
    #[arg(long)]
    pub(super) run: String,
    #[arg(long)]
    pub(super) beat_seq: u64,
    #[arg(long)]
    pub(super) model: Option<String>,
    /// Optional lease TTL override in seconds (30..=7200; defaults to the claim's lease mode TTL).
    #[arg(long, value_name = "SECONDS")]
    pub(super) ttl: Option<i64>,
}

/// Arguments for `engram release`.
#[derive(Debug, Args)]
pub(super) struct CliReleaseArgs {
    #[arg(long)]
    pub(super) story: String,
    #[arg(long)]
    pub(super) claim_id: String,
    #[arg(long)]
    pub(super) run: String,
    /// Optional idempotency UUIDv4 (auto-generated when omitted).
    #[arg(long)]
    pub(super) request_id: Option<String>,
}

/// Arguments for `engram claims`.
#[derive(Debug, Args)]
pub(super) struct CliClaimsArgs {
    #[arg(long)]
    pub(super) story: Option<String>,
    #[arg(long)]
    pub(super) state: Option<CliClaimState>,
    /// Return only active (unexpired) claims while still surfacing `staleCount`.
    #[arg(long, conflicts_with = "prune")]
    pub(super) active: bool,
    /// Prune expired/stale claims in the current epoch (logs `expired` transitions and clears `claim_heads`).
    #[arg(long, conflicts_with_all = ["state", "limit", "cursor", "active"])]
    pub(super) prune: bool,
    /// With `--prune`, only remove claims expired for at least SECONDS seconds (default 0).
    #[arg(long, requires = "prune", value_name = "SECONDS")]
    pub(super) older_than: Option<i64>,
    #[arg(long)]
    pub(super) limit: Option<usize>,
    #[arg(long)]
    pub(super) cursor: Option<String>,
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

/// Arguments for `engram ready`.
#[derive(Debug, Args)]
pub(super) struct CliReadyArgs {
    /// Snapshot SHA-256 hash (defaults to HEAD).
    #[arg(long)]
    pub(super) snapshot: Option<String>,
    /// Filter to stories under one epic ID.
    #[arg(long)]
    pub(super) epic: Option<String>,
    /// Dependency graph depth (0..=2).
    #[arg(long)]
    pub(super) depth: Option<u8>,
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
