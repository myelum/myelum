//! Clap argument and subcommand definitions for the `engram` CLI.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::transport::cli_admin_ops::AdminCommand;
use crate::transport::cli_preflight::PreflightDiffArgs;
use crate::transport::cli_sub_args::{
    CliClaimArgs, CliClaimsArgs, CliCommitArgs, CliDecayArgs, CliHeartbeatArgs, CliIndexArgs,
    CliMemorySearchArgs, CliReadyArgs, CliReleaseArgs, CliRollbackArgs,
};
use crate::transport::cli_telemetry::TelemetryArgs;
use crate::transport::cli_ticket::TicketArgs;
pub(super) use crate::transport::cli_values::{
    CliClaimState, CliHandoffSaveArgs, CliImpactArgs, CliInspectKind, CliInspectView, CliLeaseMode,
    CliMemStatus, CliMemoryKind, CliRememberArgs,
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

/// What `brief` prints: the JSON envelope, or only its Markdown (v1.6 RT6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliBriefFormat {
    Json,
    Md,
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
        #[arg(long)]
        story: Option<String>,
        #[arg(long)]
        epic: Option<String>,
    },
    /// Story-scoped resume packet with handoff baseline, dependency diffs, and live check drift.
    #[command(hide = true)]
    Resume {
        /// Target story ID to resume.
        #[arg(long)]
        story: String,
        /// Optional snapshot SHA-256 hash (defaults to HEAD).
        #[arg(long)]
        snapshot: Option<String>,
        /// Optional explicit UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
        #[arg(long)]
        as_of: Option<String>,
    },
    /// Brief the dirty worktree or a free-text task, or delegate a story with its resume state.
    Brief {
        /// Task text: verified symbols, linked memories and one test (instead of --story).
        #[arg(value_name = "TASK")]
        task: Option<String>,
        /// Target story ID to delegate; with neither it nor TASK, summarise the dirty worktree.
        #[arg(long)]
        story: Option<String>,
        /// Optional snapshot SHA-256 hash (defaults to HEAD).
        #[arg(long)]
        snapshot: Option<String>,
        /// Optional explicit UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
        #[arg(long)]
        as_of: Option<String>,
        /// Include a compact ready-to-dispatch Markdown brief in `data.markdown`.
        #[arg(long, hide = true)]
        markdown: bool,
        /// Return the story's resume packet instead of the delegation brief.
        #[arg(long, requires = "story", conflicts_with_all = ["markdown", "task", "commits"])]
        resume: bool,
        /// Print the JSON envelope, or only the brief's Markdown.
        #[arg(long, value_enum, default_value = "json")]
        format: CliBriefFormat,
        /// Add the last 5 commits that touched the files TASK names.
        #[arg(long)]
        commits: bool,
    },
    /// Search ledger memory text at a snapshot.
    #[command(name = "memory-search", alias = "memory_search", hide = true)]
    MemorySearch(Box<CliMemorySearchArgs>),
    /// Explain deterministic memory heat scores.
    #[command(hide = true)]
    Decay(Box<CliDecayArgs>),
    /// List actionable unblocked todo stories.
    #[command(hide = true, alias = "stories")]
    Ready(Box<CliReadyArgs>),
    /// Search verified working-tree code symbols.
    Recall {
        /// Symbol name or query terms (or pass --query).
        #[arg(
            value_name = "QUERY",
            required_unless_present_any = ["query_flag", "path", "story"],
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
        /// Story ID: brief that story when bare, search its files first with a query, or filter --memories.
        #[arg(long, hide = true)]
        story: Option<String>,
    },
    /// Verified symbol outline for one source file, or the dirty-tree brief when bare.
    #[command(hide = true)]
    Outline {
        /// Root-relative source path (or pass --path).
        #[arg(value_name = "PATH", conflicts_with = "path_flag")]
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
        /// Story ID: behave like `engram brief --story <ID>` when no file is given.
        #[arg(long, hide = true)]
        story: Option<String>,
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
        after_help = "Stdin JSON examples:\n  [{\"type\":\"memory.put\",\"id\":\"D1\",\"kind\":\"decision\",\"text\":\"...\",\"origin\":\"agent\"}]\n  [{\"type\":\"ticket.put\",\"id\":\"S1\",\"kind\":\"story\",\"epic\":\"E1\",\"title\":\"...\",\"status\":\"todo\",\"priority\":1}]\n  [{\"type\":\"ticket.patch\",\"id\":\"S1\",\"status\":\"done\",\"acceptance\":\"...\"}]\n  [{\"type\":\"edge.add\",\"story\":\"S2\",\"requires\":\"S1\"}]"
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
    /// Acquire an exclusive fenced claim on an eligible story.
    #[command(hide = true)]
    Claim(Box<CliClaimArgs>),
    /// Renew an active fenced claim monotonically.
    #[command(hide = true)]
    Heartbeat(Box<CliHeartbeatArgs>),
    /// Release an active fenced claim.
    #[command(hide = true)]
    Release(Box<CliReleaseArgs>),
    /// List current-epoch live/stale claims, or prune expired claims with `--prune`.
    #[command(hide = true)]
    Claims(Box<CliClaimsArgs>),
    /// Prune expired/stale claims in the current epoch (shorthand for `claims --prune`).
    #[command(name = "prune-claims", alias = "prune_claims", hide = true)]
    PruneClaims {
        #[arg(long)]
        story: Option<String>,
        /// Only remove claims expired for at least SECONDS seconds (default 0).
        #[arg(long, value_name = "SECONDS")]
        older_than: Option<i64>,
    },
    /// Read ascending committed activity events.
    #[command(hide = true)]
    Activity {
        #[arg(long)]
        after_event_id: Option<String>,
        #[arg(long)]
        story: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Inspect a memory or ticket revision.
    #[command(hide = true)]
    Inspect {
        /// Item kind; omit to try memory first, then ticket (`story` expands dependencies, linked memories, and live claim unless `--view default` is passed).
        #[arg(long)]
        kind: Option<CliInspectKind>,
        /// Memory or ticket ID (or pass --id).
        #[arg(
            value_name = "ID",
            conflicts_with = "id_flag",
            required_unless_present = "id_flag"
        )]
        id_pos: Option<String>,
        /// Memory or ticket ID (alternative to positional ID).
        #[arg(long = "id", value_name = "ID", conflicts_with = "id_pos")]
        id_flag: Option<String>,
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long)]
        verify_evidence: bool,
        /// View mode (`default` or `story`; defaults to `story` when `--kind story` is passed, otherwise `default`).
        #[arg(long)]
        view: Option<CliInspectView>,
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
    /// Read and update epic and story tickets.
    Ticket(TicketArgs),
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
    /// Operator force-revoke matching an exact current fence.
    #[command(hide = true)]
    Revoke {
        #[arg(long)]
        story: String,
        #[arg(long)]
        expect_claim: String,
        #[arg(long)]
        confirm: bool,
    },
    /// Record or summarize local ELR v2.0/v2.1 WAL token-savings telemetry and outcomes.
    #[command(hide = true)]
    Telemetry(TelemetryArgs),
    /// Deterministic anti-R18 unified-diff preflight gate (strictly read-only on telemetry.db).
    #[command(name = "preflight-diff", alias = "preflight_diff", hide = true)]
    PreflightDiff(PreflightDiffArgs),
}
