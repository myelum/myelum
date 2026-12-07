//! Operator CLI subcommand `engram preflight-diff`: deterministic anti-R18 unified-diff gate.
//!
//! Strictly read-only on `telemetry.db` when evaluating diffs (merges DB-stored `review_antipatterns`
//! with the 3 universal Terra R16/R18 built-in rules plus opt-in `--include-sidecar-lock`, and works
//! even before `telemetry.db` exists).

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode, Stdio};

use clap::Args;

use crate::app::{Clock, SystemClock};
use crate::contract::{DomainError, EnvelopeOk, ErrorCode, WIRE_VERSION, encode_envelope_with_lf};
use crate::core::preflight_diff::{
    AntipatternKind, AntipatternRule, AntipatternSeverity, evaluate_preflight_diff,
    opt_in_sidecar_lock_rule,
};
use crate::store::outcomes::{load_review_antipatterns, upsert_review_antipattern};
use crate::transport::cli_ops::{
    emit_domain_error, emit_ok_json, resolve_bound_paths, write_stdout,
};

const MAX_DIFF_BYTES: usize = 8 * 1024 * 1024;
const PREFLIGHT_BLOCKED_EXIT_CODE: u8 = 2;

/// CLI arguments for `engram preflight-diff`.
#[derive(Debug, Args)]
pub(super) struct PreflightDiffArgs {
    /// Git base ref to diff against (defaults to `HEAD`).
    #[arg(long, conflicts_with = "diff_file")]
    pub(super) base: Option<String>,
    /// Read unified diff from a file path, or `-` for stdin.
    #[arg(long, conflicts_with = "base")]
    pub(super) diff_file: Option<PathBuf>,
    /// Opt into the built-in `MISSING_CLOSE_LOCK` rule enforcing `close.lock` SQLite sidecar fencing.
    #[arg(long)]
    pub(super) include_sidecar_lock: bool,
    /// Register or update a custom `review_antipatterns` rule code in `telemetry.db`.
    #[arg(long, requires_all = ["rule_add_pattern", "rule_add_message"])]
    pub(super) rule_add_code: Option<String>,
    #[arg(long, default_value = "**/*", requires = "rule_add_code")]
    pub(super) rule_add_glob: String,
    #[arg(long, default_value = "custom", requires = "rule_add_code")]
    pub(super) rule_add_tag: String,
    #[arg(long, default_value = "blocking", requires = "rule_add_code")]
    pub(super) rule_add_severity: String,
    #[arg(long, default_value = "literal", requires = "rule_add_code")]
    pub(super) rule_add_kind: String,
    #[arg(long, requires = "rule_add_code")]
    pub(super) rule_add_pattern: Option<String>,
    #[arg(long, requires = "rule_add_code")]
    pub(super) rule_add_message: Option<String>,
    #[arg(long, default_value = "manual", requires = "rule_add_code")]
    pub(super) rule_add_source_round: String,
}

/// Executes `engram preflight-diff`.
pub(super) fn cmd_preflight_diff(
    root: Option<&Path>,
    read_only: bool,
    args: PreflightDiffArgs,
) -> ExitCode {
    if let Some(code) = args.rule_add_code {
        if read_only {
            return emit_domain_error(&DomainError::new(
                ErrorCode::PermissionDenied,
                "preflight-diff --rule-add-code is disabled under --read-only",
            ));
        }
        let add_res = (|| -> Result<serde_json::Value, DomainError> {
            let rule = AntipatternRule {
                code,
                path_glob: args.rule_add_glob,
                tag: args.rule_add_tag,
                severity: AntipatternSeverity::parse(&args.rule_add_severity)?,
                pattern_kind: AntipatternKind::parse(&args.rule_add_kind)?,
                pattern: args.rule_add_pattern.unwrap_or_default(),
                message: args.rule_add_message.unwrap_or_default(),
                source_round: args.rule_add_source_round,
            };
            persist_rule(root, &rule)
        })();
        if args.diff_file.is_none() && args.base.is_none() {
            return match add_res {
                Ok(val) => emit_ok_json(val),
                Err(err) => emit_domain_error(&err),
            };
        }
        if let Err(err) = add_res {
            return emit_domain_error(&err);
        }
    }

    match run_diff_gate(
        root,
        args.diff_file.as_deref(),
        args.base.as_deref(),
        args.include_sidecar_lock,
    ) {
        Ok((val, passed)) => emit_preflight_envelope(val, passed),
        Err(err) => emit_domain_error(&err),
    }
}

fn persist_rule(
    root: Option<&Path>,
    rule: &AntipatternRule,
) -> Result<serde_json::Value, DomainError> {
    let paths = resolve_bound_paths(root)?;
    upsert_review_antipattern(&paths.project_dir, rule, SystemClock.now_utc_secs())?;
    serde_json::to_value(rule)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "preflight rule serialize failed"))
}

fn run_diff_gate(
    root: Option<&Path>,
    diff_file: Option<&Path>,
    base_ref: Option<&str>,
    include_sidecar_lock: bool,
) -> Result<(serde_json::Value, bool), DomainError> {
    let diff_text = load_diff_text(root, diff_file, base_ref)?;
    let mut extra_rules = Vec::new();
    if include_sidecar_lock {
        extra_rules.push(opt_in_sidecar_lock_rule());
    }
    extra_rules.extend(load_db_rules_readonly(root)?);
    let report = evaluate_preflight_diff(&diff_text, &extra_rules);
    let passed = report.passed;
    let val = serde_json::to_value(&report).map_err(|_| {
        DomainError::new(
            ErrorCode::InternalError,
            "preflight report serialize failed",
        )
    })?;
    Ok((val, passed))
}

fn emit_preflight_envelope(data: serde_json::Value, passed: bool) -> ExitCode {
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data,
        truncated: false,
    };
    match encode_envelope_with_lf(&env) {
        Ok((s, _)) if write_stdout(&s).is_ok() => {
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(PREFLIGHT_BLOCKED_EXIT_CODE)
            }
        }
        Ok(_) => ExitCode::from(ErrorCode::IoError.exit_code()),
        Err(_) => emit_domain_error(&DomainError::new(
            ErrorCode::InternalError,
            "failed encoding preflight-diff response",
        )),
    }
}

fn load_db_rules_readonly(root: Option<&Path>) -> Result<Vec<AntipatternRule>, DomainError> {
    let paths = match resolve_bound_paths(root) {
        Ok(p) => p,
        Err(err) if matches!(err.code, ErrorCode::UnregisteredRoot | ErrorCode::NotFound) => {
            return Ok(Vec::new());
        }
        Err(err) => return Err(err),
    };
    load_review_antipatterns(&paths.project_dir, true)
}

fn load_diff_text(
    root: Option<&Path>,
    diff_file: Option<&Path>,
    base_ref: Option<&str>,
) -> Result<String, DomainError> {
    if let Some(path) = diff_file {
        if path == Path::new("-") {
            return read_bounded_diff(io::stdin().lock(), "stdin");
        }
        let file = fs::File::open(path)
            .map_err(|_| DomainError::new(ErrorCode::NotFound, "failed opening --diff-file"))?;
        return read_bounded_diff(file, "--diff-file");
    }
    let workdir = match root {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()
            .map_err(|_| DomainError::new(ErrorCode::IoError, "cannot read current directory"))?,
    };
    if let Some(base) = base_ref {
        if base.trim().is_empty() || base.starts_with('-') {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "--base must be a non-empty git ref not starting with '-'",
            ));
        }
        let bytes = run_git_diff_bytes(&workdir, &[base], MAX_DIFF_BYTES)?;
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    if git_head_exists(&workdir)? {
        let bytes = run_git_diff_bytes(&workdir, &["HEAD"], MAX_DIFF_BYTES)?;
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    // Unborn HEAD inside a valid git worktree: combine staged + unstaged within MAX_DIFF_BYTES.
    let mut combined = run_git_diff_bytes(&workdir, &["--cached"], MAX_DIFF_BYTES)?;
    let remaining = MAX_DIFF_BYTES.saturating_sub(combined.len());
    let unstaged = run_git_diff_bytes(&workdir, &[], remaining)?;
    combined.extend_from_slice(&unstaged);
    Ok(String::from_utf8_lossy(&combined).into_owned())
}

fn git_head_exists(workdir: &Path) -> Result<bool, DomainError> {
    let wt = ProcessCommand::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(workdir)
        .args(["rev-parse", "--is-inside-work-tree"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed invoking git"))?;
    if !wt.status.success() || wt.stdout.trim_ascii() != b"true" {
        return Err(DomainError::new(
            ErrorCode::IoError,
            "not a git worktree; pass --diff-file or run inside a git repository",
        ));
    }
    let head = ProcessCommand::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(workdir)
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed invoking git rev-parse"))?;
    Ok(head.success())
}

fn run_git_diff_bytes(
    workdir: &Path,
    extra_args: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    let mut child = ProcessCommand::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(workdir)
        .args(["diff", "--no-color", "--unified=0"])
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed invoking git diff"))?;

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(DomainError::new(
            ErrorCode::IoError,
            "failed capturing git diff stdout",
        ));
    };

    let read_res = read_bounded_bytes(stdout, "git diff output", max_bytes);
    match read_res {
        Ok(bytes) => {
            let status = child
                .wait()
                .map_err(|_| DomainError::new(ErrorCode::IoError, "failed waiting for git diff"))?;
            if !status.success() {
                return Err(DomainError::new(
                    ErrorCode::IoError,
                    "git diff exited with non-zero status",
                ));
            }
            Ok(bytes)
        }
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(err)
        }
    }
}

fn read_bounded_bytes<R: Read>(
    reader: R,
    label: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, DomainError> {
    let mut buf = Vec::new();
    let take_limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    reader
        .take(take_limit)
        .read_to_end(&mut buf)
        .map_err(|_| DomainError::new(ErrorCode::IoError, format!("failed reading {label}")))?;
    if buf.len() > max_bytes {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!("{label} exceeds 8 MiB diff limit"),
        ));
    }
    Ok(buf)
}

fn read_bounded_diff<R: Read>(reader: R, label: &str) -> Result<String, DomainError> {
    let buf = read_bounded_bytes(reader, label, MAX_DIFF_BYTES)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
