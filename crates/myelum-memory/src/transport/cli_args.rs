//! Clap argument and subcommand definitions for the `engram` CLI.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::transport::cli_admin_ops::AdminCommand;
pub(super) use crate::transport::cli_io::{
    CliHandoffSaveArgs, CliImpactArgs, CliInspectKind, CliMemStatus, CliMemoryKind, CliRememberArgs,
};

#[derive(Debug, Parser)]
#[command(
    name = "engram",
    version,
    about = "Local project memory and verified code outlines"
)]
pub(super) struct Cli {
    /// Explicit bound worktree root directory (defaults to registered root containing cwd).
    #[arg(long, global = true)]
    pub(super) root: Option<PathBuf>,

    /// Response budget (v1 bytes/4 by default, alias `--max-tokens`).
    #[arg(long, alias = "max-tokens", global = true)]
    pub(super) budget: Option<usize>,

    /// UTF-8 byte response budget (alias `--max-bytes`).
    #[arg(long, alias = "max-bytes", global = true)]
    pub(super) budget_bytes: Option<usize>,

    /// Launch CLI in strict read-only mode (disables ledger writes and cache refresh).
    #[arg(long, global = true)]
    pub(super) read_only: bool,

    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Consume one UTF-8 JSON RequestV1 on stdin and write one compact JSON envelope + LF.
    #[command(hide = true)]
    Request,
    /// Run stdio MCP (2025-06-18) server bound to one registered root.
    #[command(hide = true)]
    Mcp {
        /// Enable bounded derived L2 cache refresh and `engram_index`.
        #[arg(long)]
        allow_cache_refresh: bool,
        /// Enable authoritative ledger and lease write tools.
        #[arg(long)]
        allow_write: bool,
    },
    /// Poll for decision changes or establish the starting snapshot.
    Sync {
        /// Checkpoint automatically for this unique session (local CLI only).
        #[arg(long, conflicts_with_all = ["since", "cursor", "exclude_session", "read_only"])]
        session: Option<String>,
        /// Wait for "ack" followed by a newline on stdin before advancing the checkpoint.
        #[arg(long, requires = "session")]
        ack_stdin: bool,
        /// Earlier snapshot from boot or sync.
        #[arg(long)]
        since: Option<String>,
        /// Continue the same snapshot pair.
        #[arg(long, requires = "since")]
        cursor: Option<String>,
        /// Hide decisions written with this exact session label.
        #[arg(long)]
        exclude_session: Option<String>,
        /// Maximum decisions per page (default 4).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Deterministic bounded boot packet.
    #[command(hide = true)]
    Boot {
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long)]
        as_of: Option<String>,
        /// Optional active topic/task hint for context-aware project-tag scoping.
        #[arg(long)]
        focus: Option<String>,
        /// Optional active project/domain tags (comma-separated or repeatable).
        #[arg(long = "tags", alias = "tag", value_delimiter = ',')]
        tags: Vec<String>,
    },
    /// Search ledger memory text at a snapshot.
    #[command(name = "memory-search", alias = "memory_search", hide = true)]
    MemorySearch(Box<CliMemorySearchArgs>),
    /// Explain deterministic memory heat scores.
    #[command(hide = true)]
    Decay(Box<CliDecayArgs>),
    /// Verified symbol outline for one source file.
    #[command(hide = true)]
    Outline {
        /// Root-relative source path (or pass --path).
        #[arg(
            value_name = "PATH",
            conflicts_with = "path_flag",
            required_unless_present = "path_flag"
        )]
        path_pos: Option<String>,
        /// Root-relative source path (alternative to positional PATH).
        #[arg(
            long = "path",
            value_name = "PATH",
            conflicts_with = "path_pos",
            alias = "file"
        )]
        path_flag: Option<String>,
        /// Include syntactic call sites alongside declarations.
        #[arg(long)]
        include_calls: bool,
        /// Maximum symbols per page (1..=100).
        #[arg(long)]
        limit: Option<usize>,
        /// Opaque continuation cursor from a prior page.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Active memories anchored, scoped or checked at one file path.
    #[command(hide = true)]
    Match {
        /// Root-relative file path.
        #[arg(long)]
        path: String,
        /// Memory revision to leave out (repeatable).
        #[arg(long, value_name = "REV")]
        exclude: Vec<String>,
    },
    /// Test commands and optional `--blast` pre-flight radar for changed paths (never executed).
    #[command(hide = true)]
    Impact(CliImpactArgs),
    /// Refresh derived L2 cache for one path, one discovery page, or the full worktree (`--all`).
    #[command(hide = true)]
    Index(Box<CliIndexArgs>),
    /// Ergonomic shorthand to persist one verified memory entry via an atomic commit.
    Remember(Box<CliRememberArgs>),
    /// Unpin one active memory entry via an atomic commit (no raw JSON stdin needed).
    #[command(hide = true)]
    Unpin {
        /// Memory ID to unpin (or pass --id).
        #[arg(
            value_name = "ID",
            conflicts_with = "id_flag",
            required_unless_present = "id_flag"
        )]
        id_pos: Option<String>,
        /// Memory ID to unpin (alternative to positional ID).
        #[arg(long = "id", value_name = "ID", conflicts_with = "id_pos")]
        id_flag: Option<String>,
        /// Optional commit message (defaults to `unpin <ID>`).
        #[arg(short = 'm', long)]
        message: Option<String>,
        /// Optional expected HEAD snapshot SHA-256 hash (defaults to live HEAD).
        #[arg(long)]
        expect_head: Option<String>,
        /// Optional idempotency UUIDv4 (auto-generated when omitted).
        #[arg(long)]
        request_id: Option<String>,
    },
    /// Atomic ledger commit (reads structured `changes[]` JSON array from stdin).
    #[command(
        hide = true,
        after_help = "Stdin JSON examples:\n  [{\"type\":\"memory.put\",\"id\":\"D1\",\"kind\":\"decision\",\"text\":\"...\",\"origin\":\"agent\"}]\n  [{\"type\":\"memory.touch\",\"id\":\"D1\"}]\n  [{\"type\":\"memory.archive\",\"id\":\"D1\"}]"
    )]
    Commit(Box<CliCommitArgs>),
    /// Append rollback snapshot restoring a prior snapshot state.
    #[command(hide = true)]
    Rollback(Box<CliRollbackArgs>),
    /// List snapshot history newest-first.
    #[command(hide = true)]
    History {
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Structural diff between two snapshots.
    #[command(hide = true)]
    Diff {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Inspect a memory revision.
    #[command(hide = true)]
    Inspect {
        /// Item kind (defaults to `memory`).
        #[arg(long)]
        kind: Option<CliInspectKind>,
        /// Memory ID (or pass --id).
        #[arg(
            value_name = "ID",
            conflicts_with = "id_flag",
            required_unless_present = "id_flag"
        )]
        id_pos: Option<String>,
        /// Memory ID (alternative to positional ID).
        #[arg(long = "id", value_name = "ID", conflicts_with = "id_pos")]
        id_flag: Option<String>,
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long)]
        verify_evidence: bool,
    },
    /// Read latest open or specific structured session handoffs.
    Handoff {
        /// Specific handoff ID to inspect across epochs.
        #[arg(long)]
        id: Option<String>,
        /// Filter to handoffs for one story or epic ID.
        #[arg(long)]
        story: Option<String>,
        /// Include already-resolved or superseded handoffs.
        #[arg(long)]
        include_resolved: bool,
        /// Maximum handoffs per page (1..=100, default 5).
        #[arg(long)]
        limit: Option<usize>,
        /// Opaque continuation cursor from a prior page.
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Operator commands (run `engram admin` to list them).
    // Listed for top-level help only: `cli_admin::rewrite_argv` removes `admin` before parsing.
    Admin,
    /// Hidden `engram admin` operator commands (AW2b); gated on the `admin` prefix.
    #[command(flatten)]
    Ops(AdminCommand),
    /// Save a bounded structured session handoff for clean-session resume (flags or --stdin JSON).
    #[command(name = "handoff-save", alias = "handoff_save", hide = true)]
    HandoffSave(Box<CliHandoffSaveArgs>),
    /// Close one open session handoff by id (idempotent; `handoff resolve ID` rewrites here).
    #[command(name = "handoff-resolve", alias = "handoff_resolve", hide = true)]
    HandoffResolve {
        /// Handoff ID to resolve (decimal string, 1..=20 digits).
        #[arg(long, value_name = "ID")]
        id: String,
        /// Optional idempotency UUIDv4 (auto-generated when omitted).
        #[arg(long)]
        request_id: Option<String>,
    },
    // --- Operator-only CLI commands (never exposed as MCP tools) ---
    /// Initialize project ledger and register trusted worktree root.
    #[command(hide = true)]
    Init {
        /// Register the enclosing Git worktree only when eligible; otherwise skip (exit 0).
        #[arg(long)]
        auto: bool,
    },
    /// Show ledger/cache sizes, HEAD, counts, and registered roots.
    #[command(hide = true)]
    Status,
    /// Deep integrity, foreign-key, FTS5, and full hash chain check.
    #[command(hide = true)]
    Check,
    /// Create verified ledger-only SQLite online backup.
    #[command(hide = true)]
    Backup {
        #[arg(long)]
        out: PathBuf,
    },
    /// Validate and restore backup into a brand-new private directory with fresh epoch.
    #[command(hide = true)]
    Restore {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        dest_dir: PathBuf,
    },
    /// Exclusively lock, back up, and migrate ledger schema.
    #[command(hide = true)]
    Migrate {
        #[arg(long)]
        backup_dir: PathBuf,
    },
}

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
