//! Bounded stdin/file readers, `--check` spec parsing, and Clap value enums/flag groups for CLI operations.

use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};

use crate::contract::{
    ChangeOp, CheckOutcome, DomainError, ErrorCode, HandoffCheck, HandoffSaveArgs, MAX_INPUT_BYTES,
    MemoryKind, MemoryOutcome, canonical_to_serde_value, limits, parse_strict_json,
};

/// Reads bounded stdin bytes up to `MAX_INPUT_BYTES + 1` (rejects oversize payloads cleanly).
pub fn read_bounded_stdin() -> Result<Vec<u8>, DomainError> {
    let mut buf = Vec::new();
    let stdin = io::stdin();
    let mut handle = stdin.lock().take((MAX_INPUT_BYTES + 1) as u64);
    handle
        .read_to_end(&mut buf)
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed reading stdin"))?;
    if buf.len() > MAX_INPUT_BYTES {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "stdin input exceeds 2 MiB limit",
        ));
    }
    Ok(buf)
}

/// Reads a bounded UTF-8 notes file up to `limits::HANDOFF_NOTES` bytes (size-checked before screening).
pub fn read_bounded_notes_file(path: &Path) -> Result<String, DomainError> {
    read_bounded_utf8_file(path, "--notes-file", "handoff.notes", limits::HANDOFF_NOTES)
}

/// Reads bounded UTF-8 notes from stdin up to `limits::HANDOFF_NOTES` bytes (size-checked before screening).
pub fn read_bounded_notes_stdin() -> Result<String, DomainError> {
    let stdin = io::stdin();
    read_bounded_utf8_reader(
        stdin.lock(),
        "--notes-stdin",
        "handoff.notes",
        limits::HANDOFF_NOTES,
    )
}

/// Reads a bounded UTF-8 memory text file up to `limits::MEMORY_TEXT` bytes (size-checked before screening).
pub fn read_bounded_memory_text_file(path: &Path) -> Result<String, DomainError> {
    read_bounded_utf8_file(path, "--text-file", "memory.text", limits::MEMORY_TEXT)
}

fn read_bounded_utf8_file(
    path: &Path,
    flag_name: &str,
    field_name: &str,
    max_bytes: usize,
) -> Result<String, DomainError> {
    let file = fs::File::open(path).map_err(|_| {
        DomainError::new(ErrorCode::NotFound, format!("failed opening {flag_name}"))
    })?;
    read_bounded_utf8_reader(file, flag_name, field_name, max_bytes)
}

fn read_bounded_utf8_reader<R: Read>(
    reader: R,
    source_name: &str,
    field_name: &str,
    max_bytes: usize,
) -> Result<String, DomainError> {
    let mut buf = Vec::new();
    let mut handle = reader.take((max_bytes + 1) as u64);
    handle.read_to_end(&mut buf).map_err(|_| {
        DomainError::new(ErrorCode::IoError, format!("failed reading {source_name}"))
    })?;
    if buf.len() > max_bytes {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{field_name} must be <= {max_bytes} UTF-8 bytes"),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        DomainError::new(
            ErrorCode::InvalidInput,
            format!("{source_name} must be valid UTF-8"),
        )
    })
}

/// Reads optional `changes[]` JSON array from stdin for `engram commit` (empty if TTY or blank).
pub fn read_commit_changes_stdin(empty_flag: bool) -> Result<Vec<ChangeOp>, DomainError> {
    if empty_flag || io::stdin().is_terminal() {
        return Ok(Vec::new());
    }
    let bytes = read_bounded_stdin()?;
    let trimmed = bytes
        .iter()
        .copied()
        .skip_while(u8::is_ascii_whitespace)
        .count();
    if trimmed == 0 {
        return Ok(Vec::new());
    }
    let ast = parse_strict_json(&bytes).map_err(|_| {
        DomainError::new(
            ErrorCode::InvalidInput,
            "stdin changes must be valid strict JSON (no duplicate keys, depth <= 12)",
        )
    })?;
    let val = canonical_to_serde_value(&ast);
    serde_json::from_value::<Vec<ChangeOp>>(val).map_err(|_| {
        DomainError::new(
            ErrorCode::InvalidInput,
            "stdin changes must be a JSON array of valid change objects",
        )
    })
}

/// Reads a full `HandoffSaveArgs` JSON object from stdin for `engram handoff-save --stdin`.
pub fn read_handoff_save_stdin() -> Result<HandoffSaveArgs, DomainError> {
    let bytes = read_bounded_stdin()?;
    let ast = parse_strict_json(&bytes).map_err(|_| {
        DomainError::new(
            ErrorCode::InvalidInput,
            "stdin handoff must be valid strict JSON (no duplicate keys, depth <= 12)",
        )
    })?;
    let val = canonical_to_serde_value(&ast);
    serde_json::from_value::<HandoffSaveArgs>(val).map_err(|_| {
        DomainError::new(
            ErrorCode::InvalidInput,
            "stdin handoff must be a valid handoff_save JSON object",
        )
    })
}

/// Parses `--check name|outcome[|platform[|file1,file2[|coverage]]]` flags and optional `--checks-json`.
pub fn parse_cli_handoff_checks(
    raw_flags: &[String],
    raw_json: Option<&str>,
) -> Result<Vec<HandoffCheck>, DomainError> {
    let mut out = Vec::new();
    if let Some(json_str) = raw_json {
        let canonical = parse_strict_json(json_str.as_bytes()).map_err(|_| {
            DomainError::new(
                ErrorCode::InvalidInput,
                "invalid JSON passed to --checks-json",
            )
        })?;
        let val = canonical_to_serde_value(&canonical);
        let parsed: Vec<HandoffCheck> = serde_json::from_value(val).map_err(|_| {
            DomainError::new(
                ErrorCode::InvalidInput,
                "--checks-json must be an array of HandoffCheck objects",
            )
        })?;
        out.extend(parsed);
    }
    for spec in raw_flags {
        out.push(parse_one_check_spec(spec)?);
    }
    Ok(out)
}

fn parse_one_check_spec(spec: &str) -> Result<HandoffCheck, DomainError> {
    let parts: Vec<&str> = spec.splitn(5, '|').collect();
    if parts.len() < 2 || parts[0].trim().is_empty() {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "--check requires `name|pass|fail|untested[|platform[|file1,file2[|coverage]]]`",
        ));
    }
    let outcome = match parts[1].trim() {
        "pass" => CheckOutcome::Pass,
        "fail" => CheckOutcome::Fail,
        "untested" => CheckOutcome::Untested,
        _ => {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "--check outcome must be one of pass, fail, or untested",
            ));
        }
    };
    let opt = |idx: usize| -> Option<String> {
        parts
            .get(idx)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let files = parts
        .get(3)
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Ok(HandoffCheck {
        name: parts[0].trim().to_owned(),
        platform: opt(2),
        command: None,
        outcome,
        coverage: opt(4),
        files,
        reported_by: None,
    })
}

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
    All,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum CliInspectKind {
    #[value(
        alias = "invariant",
        alias = "decision",
        alias = "blocker",
        alias = "finding",
        alias = "file",
        alias = "dead_end",
        alias = "dead-end"
    )]
    Memory,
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
    /// Optional story ID linked to this memory.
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
            "anchor", "session",
        ]
    )]
    pub(super) outcome: Option<MemoryOutcome>,
    /// Make a symbol span the primary evidence: `PATH#SYMBOL[@LINE]`.
    #[arg(long)]
    pub(super) anchor: Option<String>,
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

/// CLI arguments for `engram impact [--blast] [--reverse] [--error-symbol SYM] [--json] <PATH...>`.
#[derive(Debug, Args)]
pub(super) struct CliImpactArgs {
    /// Emit full pre-flight blast-radius & gate radar (`lineBudget`, `symbols`, `callers`, `coChanged`, `memories`, `gates`).
    #[arg(long)]
    pub(super) blast: bool,
    /// Reverse Q16 fault localization: rank candidate root-cause files into `data.rootCandidates`.
    #[arg(long)]
    pub(super) reverse: bool,
    /// Repeatable failing/panic symbol name(s) seeding reverse fault localization.
    #[arg(long = "error-symbol", value_name = "SYM")]
    pub(super) error_symbols: Vec<String>,
    /// Explicit JSON output flag (accepted for compatibility; `engram` always emits JSON).
    #[arg(long)]
    pub(super) json: bool,
    /// Root-relative changed or candidate paths.
    #[arg(value_name = "PATH", required = true)]
    pub(super) paths: Vec<String>,
}
