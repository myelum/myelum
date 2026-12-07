//! Value enums and flag groups (`remember`, `handoff-save`) parsed by the `engram` CLI.

use std::path::PathBuf;

use clap::{Args, ValueEnum};

use crate::contract::{MemoryKind, MemoryOutcome};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum CliMemoryKind {
    Invariant,
    Decision,
    Blocker,
    Finding,
    File,
    DeadEnd,
}

impl From<CliMemoryKind> for MemoryKind {
    fn from(v: CliMemoryKind) -> Self {
        match v {
            CliMemoryKind::Invariant => Self::Invariant,
            CliMemoryKind::Decision => Self::Decision,
            CliMemoryKind::Blocker => Self::Blocker,
            CliMemoryKind::Finding => Self::Finding,
            CliMemoryKind::File => Self::File,
            CliMemoryKind::DeadEnd => Self::DeadEnd,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum CliMemStatus {
    Active,
    Archived,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum CliLeaseMode {
    Timer,
    Event,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum CliClaimState {
    Active,
    Stale,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum CliInspectKind {
    Memory,
    Ticket,
    /// Friendly CLI alias for `ticket`.
    Story,
    /// Friendly CLI alias for `ticket`.
    Epic,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum CliInspectView {
    Default,
    Story,
}

#[derive(Debug, Args)]
pub(super) struct CliRememberArgs {
    /// Memory category (`finding`, `decision`, `invariant`, `blocker`, `file`, or `dead-end`;
    /// `dead-end` needs `--evidence` or `--anchor`).
    #[arg(long, required_unless_present = "outcome")]
    pub(super) kind: Option<CliMemoryKind>,
    /// Short summary title (<= 160 bytes).
    #[arg(long, required_unless_present = "outcome")]
    pub(super) title: Option<String>,
    /// Memory body text (<= 4096 bytes combined; mutually exclusive with --text-file).
    #[arg(
        long,
        required_unless_present_any = ["text_file", "outcome"],
        conflicts_with = "text_file"
    )]
    pub(super) text: Option<String>,
    /// Read memory body text from a UTF-8 file (<= 4096 bytes before secret screening).
    #[arg(
        long = "text-file",
        required_unless_present_any = ["text", "outcome"],
        conflicts_with = "text"
    )]
    pub(super) text_file: Option<PathBuf>,
    /// Optional explicit logical memory ID (defaults to `<KIND_PREFIX>-<8-hex>`).
    #[arg(long)]
    pub(super) id: Option<String>,
    /// Optional story ID linked to this memory (included in `engram resume --story`).
    #[arg(long)]
    pub(super) story: Option<String>,
    /// Pin this memory into the mandatory boot prefix tier (or matching stories when `--scope` is set).
    #[arg(long)]
    pub(super) pin: bool,
    /// Optional repo-relative path prefix scoping this invariant to matching stories (repeatable, max 16).
    #[arg(long = "scope")]
    pub(super) scope: Vec<String>,
    /// Optional comma-separated tags (e.g. `--tags sqlite,perf`).
    #[arg(long, value_delimiter = ',')]
    pub(super) tags: Vec<String>,
    /// Live-verified source evidence pointer (`PATH:START-END`, repeatable, max 8).
    #[arg(long = "evidence")]
    pub(super) evidence: Vec<String>,
    /// Expected current HEAD snapshot SHA-256 hash (defaults to live HEAD).
    #[arg(long)]
    pub(super) expect_head: Option<String>,
    /// Optional idempotency UUIDv4 (auto-generated when omitted).
    #[arg(long)]
    pub(super) request_id: Option<String>,
    /// Optional commit summary message (defaults to `remember <ID>: <TITLE>`).
    #[arg(short = 'm', long)]
    pub(super) message: Option<String>,
    /// Session label stored with the memory (defaults to env `ENGRAM_SESSION`).
    #[arg(long)]
    pub(super) session: Option<String>,
    /// Record `used`, `ignored` or `contradicted` on the memory named by `--id`.
    #[arg(
        long,
        value_parser = MemoryOutcome::parse_str,
        requires = "id",
        conflicts_with_all = [
            "kind", "title", "text", "text_file", "story", "pin", "scope", "tags", "evidence",
            "anchor", "predicate", "session",
        ]
    )]
    pub(super) outcome: Option<MemoryOutcome>,
    /// Make a symbol span the primary evidence: `PATH#SYMBOL[@LINE]`.
    #[arg(long)]
    pub(super) anchor: Option<String>,
    /// Invariant check: `TYPE:PATH[#SYMBOL]` or `literal_absent:PATH=LITERAL`.
    #[arg(long)]
    pub(super) predicate: Option<String>,
}

#[derive(Debug, Args)]
pub(super) struct CliHandoffSaveArgs {
    /// Read full handoff JSON object from stdin instead of flags.
    #[arg(long)]
    pub(super) stdin: bool,
    /// Write a tier-auto checkpoint of the dirty worktree; summary and touched files are derived
    /// from the Git index (v1.6). Clean trees skip with `{skipped:"clean"}`.
    #[arg(long, conflicts_with = "stdin")]
    pub(super) auto: bool,
    /// Optional idempotency UUIDv4 for this handoff (auto-generated when omitted).
    #[arg(long)]
    pub(super) request_id: Option<String>,
    /// Current-state summary (<= 4096 bytes).
    #[arg(long, required_unless_present_any = ["stdin", "auto"])]
    pub(super) summary: Option<String>,
    /// Optional story or epic ID linked to this handoff.
    #[arg(long)]
    pub(super) story: Option<String>,
    /// Optional Git branch name.
    #[arg(long)]
    pub(super) branch: Option<String>,
    /// Optional harness session identifier.
    #[arg(long)]
    pub(super) session: Option<String>,
    /// Optional harness name.
    #[arg(long)]
    pub(super) harness: Option<String>,
    /// Optional model name.
    #[arg(long)]
    pub(super) model: Option<String>,
    /// Optional approximate context token count at handoff time (e.g. 250000).
    #[arg(long)]
    pub(super) token_count: Option<u64>,
    /// Completed milestone bullet (repeatable, max 24, <= 512 bytes each).
    #[arg(long = "completed")]
    pub(super) completed: Vec<String>,
    /// Concrete next step (repeatable, max 24, <= 512 bytes each).
    #[arg(long = "next-step")]
    pub(super) next_step: Vec<String>,
    /// Root-relative touched file path (repeatable, max 64, <= 1024 bytes each).
    #[arg(long = "file")]
    pub(super) file: Vec<String>,
    /// Open question or decision needed (repeatable, max 12, <= 512 bytes each).
    #[arg(long = "open-question")]
    pub(super) open_question: Vec<String>,
    /// Verification / test gate output (multiline allowed, <= 2048 bytes).
    #[arg(long)]
    pub(super) verification: Option<String>,
    /// Optional multiline Markdown debug/evidence notes (<= 16384 bytes).
    #[arg(long, conflicts_with_all = ["notes_file", "notes_stdin"])]
    pub(super) notes: Option<String>,
    /// Read optional multiline Markdown notes from a UTF-8 file (<= 16384 bytes).
    #[arg(long = "notes-file", conflicts_with_all = ["notes", "notes_stdin"])]
    pub(super) notes_file: Option<PathBuf>,
    /// Read optional multiline Markdown notes from stdin (<= 16384 bytes).
    #[arg(long = "notes-stdin", conflicts_with_all = ["notes", "notes_file", "stdin"])]
    pub(super) notes_stdin: bool,
    /// Structured verification check: `name|pass|platform|file1,file2|coverage` (repeatable).
    #[arg(long = "check")]
    pub(super) check: Vec<String>,
    /// Structured verification checks as a JSON array of HandoffCheck objects.
    #[arg(long = "checks-json")]
    pub(super) checks_json: Option<String>,
    /// Prior handoff ID superseded by this checkpoint.
    #[arg(long)]
    pub(super) supersedes_id: Option<String>,
    /// Resolve the newest open handoff matching story, branch and session (v1.6).
    #[arg(long, conflicts_with_all = ["supersedes_id", "stdin"])]
    pub(super) supersede_latest: bool,
    /// Prior session this checkpoint continues; widens --supersede-latest session matching (v1.6).
    #[arg(
        long = "continues-session",
        value_name = "SESSION",
        conflicts_with = "stdin"
    )]
    pub(super) continues_session: Option<String>,
}

/// CLI arguments for `engram impact [--blast] [--json] <PATH...>`.
#[derive(Debug, Args)]
pub(super) struct CliImpactArgs {
    /// Emit full pre-flight blast-radius & gate radar (`lineBudget`, `symbols`, `callers`, `coChanged`, `memories`, `gates`).
    #[arg(long)]
    pub(super) blast: bool,
    /// Explicit JSON output flag (accepted for compatibility; `engram` always emits JSON).
    #[arg(long)]
    pub(super) json: bool,
    /// Root-relative changed paths.
    #[arg(value_name = "PATH", required = true)]
    pub(super) paths: Vec<String>,
}
