//! Clap argument and subcommand definitions for the `engram` CLI.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::transport::cli_admin_ops::AdminCommand;
use crate::transport::cli_sub_args::{
    CliCommitArgs, CliDecayArgs, CliIndexArgs, CliMemorySearchArgs, CliRollbackArgs,
};
pub(super) use crate::transport::cli_values::{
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

    /// Reference-token response budget (`cl100k_base`; alias `--max-tokens`).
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
    /// Deterministic bounded boot packet.
    #[command(hide = true)]
    Boot {
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long)]
        as_of: Option<String>,
    },
    /// Search ledger memory text at a snapshot.
    #[command(name = "memory-search", alias = "memory_search", hide = true)]
    MemorySearch(Box<CliMemorySearchArgs>),
    /// Explain deterministic memory heat scores.
    #[command(hide = true)]
    Decay(Box<CliDecayArgs>),
    /// Search verified working-tree code symbols.
    Recall {
        /// Symbol name or query terms (or pass --query).
        #[arg(
            value_name = "QUERY",
            required_unless_present_any = ["query_flag", "path"],
            conflicts_with = "query_flag"
        )]
        query_pos: Option<String>,
        /// Symbol name or query terms (alternative to positional QUERY).
        #[arg(long = "query", value_name = "QUERY", conflicts_with = "query_pos")]
        query_flag: Option<String>,
        /// Restrict recall to one root-relative file path.
        #[arg(long, alias = "file")]
        path: Option<String>,
        /// Include syntactic call sites alongside declarations.
        #[arg(long)]
        include_calls: bool,
        /// Attach callers, siblings and tests to each symbol hit.
        #[arg(long)]
        graph: bool,
        /// Attach the verified source body to each symbol hit.
        #[arg(long)]
        body: bool,
        /// Maximum symbol hits per page (1..=100).
        #[arg(long)]
        limit: Option<usize>,
        /// Opaque continuation cursor from a prior page.
        #[arg(long)]
        cursor: Option<String>,
        /// Search ledger memory text instead of code symbols.
        #[arg(long, conflicts_with_all = ["path", "include_calls", "graph", "body"])]
        memories: bool,
        /// Filter by memory kind (with --memories).
        #[arg(long, requires = "memories")]
        kind: Option<CliMemoryKind>,
    },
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
