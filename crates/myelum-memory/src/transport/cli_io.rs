//! Bounded stdin/file readers and `--check` spec parsing for CLI operations.

use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::Path;

use crate::contract::{
    ChangeOp, CheckOutcome, DomainError, ErrorCode, HandoffCheck, HandoffSaveArgs, MAX_INPUT_BYTES,
    canonical_to_serde_value, limits, parse_strict_json,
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
