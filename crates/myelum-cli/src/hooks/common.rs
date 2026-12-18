//! Shared bounded stdin reading, private filesystem helpers, env/session parsing,
//! and strict Antigravity/Codex JSON emitters for native `myelum hook`.

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// Hard 16 MiB stdin cap across all native lifecycle hooks.
pub(crate) const MAX_HOOK_STDIN_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StdinRead {
    Ok(String),
    Empty,
    Oversized,
    InvalidUtf8,
    IoError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardOnError {
    Open,
    Warn,
    Closed,
}

pub(crate) fn read_bounded_stdin() -> StdinRead {
    read_bounded_stdin_from(io::stdin().lock(), MAX_HOOK_STDIN_BYTES)
}

pub(crate) fn read_bounded_stdin_from(reader: impl Read, limit: u64) -> StdinRead {
    let mut buf = Vec::new();
    if reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return StdinRead::IoError;
    }
    if (buf.len() as u64) > limit {
        return StdinRead::Oversized;
    }
    if buf.iter().all(u8::is_ascii_whitespace) {
        return StdinRead::Empty;
    }
    match String::from_utf8(buf) {
        Ok(s) => StdinRead::Ok(s),
        Err(_) => StdinRead::InvalidUtf8,
    }
}

pub(crate) fn guard_on_error_policy() -> GuardOnError {
    match env::var("MYELUM_GUARD_ON_ERROR")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("closed") => GuardOnError::Closed,
        Some("warn") => GuardOnError::Warn,
        _ => GuardOnError::Open,
    }
}

pub(crate) fn env_is_off(var: &str) -> bool {
    env::var(var).is_ok_and(|v| v.trim().eq_ignore_ascii_case("off"))
}

pub(crate) fn env_non_empty(var: &str) -> Option<String> {
    env::var(var).ok().filter(|v| !v.is_empty())
}

pub(crate) fn guard_disabled() -> bool {
    env_is_off("MYELUM_GUARD") || env_is_off("ENGRAM_GUARD")
}

pub(crate) fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub(crate) fn engram_plugin_data() -> Option<PathBuf> {
    if let Some(p) = env::var_os("PLUGIN_DATA") {
        let pb = PathBuf::from(p);
        if pb.is_absolute() && !pb.to_string_lossy().bytes().any(|b| b < 0x20) {
            return Some(pb);
        }
        return None;
    }
    if let Some(p) = env::var_os("ENGRAM_PLUGIN_DATA")
        && !p.is_empty()
    {
        let pb = PathBuf::from(p);
        if pb.is_absolute() && !pb.to_string_lossy().bytes().any(|b| b < 0x20) {
            return Some(pb);
        }
        return None;
    }
    let home = home_dir();
    home.is_absolute()
        .then(|| home.join(".gemini/antigravity/plugin_data/engram"))
}

pub(crate) fn autopilot_state_dir() -> PathBuf {
    let base = env::var_os("PLUGIN_DATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local/state/engram-autopilot"));
    base.join("state")
}

pub(crate) fn live_hud_path() -> PathBuf {
    let base = env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local/state"));
    base.join("engram-autopilot/live_hud.json")
}

pub(crate) fn telemetry_jsonl_path() -> PathBuf {
    home_dir().join(".local/share/engram-autopilot/telemetry.jsonl")
}

pub(crate) fn plain_str(val: Option<&Value>) -> Option<&str> {
    let s = val?.as_str()?;
    if s.is_empty() || s.bytes().any(|b| b < 0x20) {
        return None;
    }
    Some(s)
}

pub(crate) fn is_valid_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) fn is_valid_sync_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

pub(crate) fn sanitize_id(conv_id: &str) -> String {
    conv_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

pub(crate) fn now_secs_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Howard Hinnant civil calendar from Unix day count.
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Format Unix epoch seconds as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS+00:00`).
pub(crate) fn format_utc_iso8601(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+00:00")
}

/// Format an integer with ASCII comma thousands separators (e.g. `260000` -> `"260,000"`).
pub(crate) fn format_with_commas(n: i64) -> String {
    let neg = n < 0;
    let s = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3 + usize::from(neg));
    if neg {
        out.push('-');
    }
    let rem = s.len() % 3;
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && idx % 3 == rem {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub(crate) fn diag(msg: &str) {
    let _ = writeln!(io::stderr(), "myelum guard: {msg}");
}

pub(crate) fn emit_line(line: &str) -> bool {
    let mut out = io::stdout().lock();
    out.write_all(line.as_bytes()).is_ok() && out.write_all(b"\n").is_ok() && out.flush().is_ok()
}

pub(crate) fn emit_empty_obj() {
    let _ = emit_line("{}");
}

/// Emit Antigravity `injectSteps` (NEVER includes `metadata`: AG 1.5.20 crashes on `metadata.user_markdown`).
pub(crate) fn emit_ag_messages(messages: &[String]) -> bool {
    if messages.is_empty() {
        return emit_line("{}");
    }
    let steps: Vec<Value> = messages
        .iter()
        .map(|msg| json!({"systemMessage": {"systemMessage": msg}}))
        .collect();
    let payload = json!({"injectSteps": steps});
    match serde_json::to_string(&payload) {
        Ok(line) => emit_line(&line),
        Err(_) => emit_line("{}"),
    }
}

pub(crate) fn format_ag_decision(decision: &str, reason: &str) -> String {
    json!({"decision": decision, "reason": reason}).to_string()
}

pub(crate) fn format_codex_deny(reason: &str) -> String {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })
    .to_string()
}

pub(crate) fn format_codex_context(event_name: &str, context: &str) -> String {
    json!({
        "hookSpecificOutput": {
            "hookEventName": event_name,
            "additionalContext": context,
        }
    })
    .to_string()
}

/// Atomically write private `0600` bytes inside `dir/filename` using `O_NOFOLLOW | O_EXCL`.
pub(crate) fn atomic_write_private(dir: &Path, filename: &str, bytes: &[u8]) -> io::Result<()> {
    ensure_private_dir_0700(dir)?;
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, renameat, unlinkat};
        let dflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir_fd = openat(rustix::fs::CWD, dir, dflags, Mode::empty())
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let dst_st = fstat(&dir_fd).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        if FileType::from_raw_mode(dst_st.st_mode) != FileType::Directory
            || dst_st.st_uid != rustix::process::geteuid().as_raw()
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let pid = std::process::id();
        let tmp_name = format!(".{filename}.tmp.{pid}");
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        let fflags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(&dir_fd, &tmp_name, fflags, Mode::from_raw_mode(0o600))
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let mut f = File::from(fd);
        if let Err(err) = f.write_all(bytes).and_then(|()| f.flush()) {
            drop(f);
            let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
            return Err(err);
        }
        drop(f);
        let _write_guard = myelum_core::state_prune::lock_dir_writer(dir);
        if let Err(err) = renameat(&dir_fd, &tmp_name, &dir_fd, filename) {
            let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
            return Err(io::Error::from_raw_os_error(err.raw_os_error()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let tmp = dir.join(format!(".{filename}.tmp.{}", std::process::id()));
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, dir.join(filename))
    }
}

/// Create `dir` (recursively) with `0700` mode on Unix and verify non-symlink ownership.
pub(crate) fn ensure_private_dir_0700(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat};
        use std::os::unix::fs::DirBuilderExt;
        if !dir.exists() {
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir)?;
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(rustix::fs::CWD, dir, flags, Mode::empty())
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let st = fstat(&fd).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || st.st_uid != rustix::process::geteuid().as_raw()
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let _ = fchmod(&fd, Mode::from_raw_mode(0o700));
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Append one UTF-8 line to a private `0600` regular file using `O_NOFOLLOW | O_APPEND`.
pub(crate) fn append_private_line(path: &Path, line: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    ensure_private_dir_0700(parent)?;
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
        let dflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir_fd = openat(rustix::fs::CWD, parent, dflags, Mode::empty())
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let _write_guard = myelum_core::state_prune::lock_dir_writer(parent);
        let fflags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(&dir_fd, name, fflags, Mode::from_raw_mode(0o600))
            .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let st = fstat(&fd).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != rustix::process::geteuid().as_raw()
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let mut f = File::from(fd);
        writeln!(f, "{line}")
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(f, "{line}")
    }
}
