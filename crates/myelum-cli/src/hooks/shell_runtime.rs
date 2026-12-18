//! Remote-mode Europe/Bucharest DST check, private `O_NOFOLLOW` 270s long-call timer,
//! and test/check runner classification.

use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::hooks::common::{civil_from_days, days_from_civil, ensure_private_dir_0700, home_dir};
use crate::hooks::shell_parse::{ParsedShell, basename};

const CHECK_BINS: &[&str] = &[
    "cargo", "pytest", "unittest", "vitest", "jest", "ruff", "mypy", "tsc", "make", "nextest",
    "clippy",
];
const CHECK_RUNNERS: &[&str] = &["npm", "pnpm", "bun", "go"];
const CHECK_WRAPPERS: &[&str] = &["uv", "uvx", "npx"];

pub(crate) const LONG_CALL_SECS: f64 = 270.0;

/// Return true when remote mode is active: explicit state file ("on"/"off") wins;
/// otherwise weekdays 07:00-18:00 Europe/Bucharest count as remote.
pub(crate) fn remote_mode_on(state_file: &Path, now_unix: i64) -> bool {
    if let Ok(raw) = fs::read_to_string(state_file) {
        match raw.trim() {
            "on" => return true,
            "off" => return false,
            _ => {}
        }
    }
    let (weekday, hour) = bucharest_weekday_hour(now_unix);
    (1..=5).contains(&weekday) && (7..18).contains(&hour)
}

pub(crate) fn bucharest_weekday_hour(unix_secs: i64) -> (u8, u8) {
    let offset = if is_eu_dst(unix_secs) {
        3 * 3600
    } else {
        2 * 3600
    };
    let local = unix_secs + offset;
    let days = local.div_euclid(86_400);
    let secs_in_day = local.rem_euclid(86_400);
    let weekday = ((days + 3).rem_euclid(7) + 1) as u8;
    let hour = (secs_in_day / 3600) as u8;
    (weekday, hour)
}

fn is_eu_dst(unix_secs: i64) -> bool {
    let days = unix_secs.div_euclid(86_400);
    let (year, _, _) = civil_from_days(days);
    let start = last_sunday_utc(year, 3) * 86_400 + 3600;
    let end = last_sunday_utc(year, 10) * 86_400 + 3600;
    unix_secs >= start && unix_secs < end
}

fn last_sunday_utc(year: i64, month: u32) -> i64 {
    let d31 = days_from_civil(year, month, 31);
    let dow = (d31 + 4).rem_euclid(7);
    d31 - dow
}

pub(crate) fn timer_dir() -> PathBuf {
    home_dir().join(".cache/agent-hooks/timers")
}

fn is_timer_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn timer_name(session: &str, tool_name: &str, tool_use_id: &str) -> String {
    let mut hash = DefaultHasher::new();
    (session, tool_name, tool_use_id).hash(&mut hash);
    format!("{:016x}", hash.finish())
}

pub(crate) fn is_timer_filename(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    bytes.len() == 16 && bytes.iter().all(u8::is_ascii_hexdigit)
}

pub(crate) fn remember_start(
    session: &str,
    tool_name: &str,
    tool_use_id: &str,
    run_in_background: bool,
    now: f64,
) {
    if run_in_background || !is_timer_id(tool_use_id) {
        return;
    }
    let dir = timer_dir();
    if ensure_private_dir_0700(&dir).is_err() {
        return;
    }
    if (now as u64) & 0xF == 0 {
        prune_old_timers(&dir, now);
    }
    let name = timer_name(session, tool_name, tool_use_id);
    write_timer_file(&dir, &name, now);
}

fn prune_old_timers(dir: &Path, now: f64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !is_timer_filename(&entry.file_name()) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(entry.path())
            && meta.file_type().is_file()
            && let Ok(m) = meta.modified()
            && let Ok(d) = m.duration_since(UNIX_EPOCH)
            && now - d.as_secs_f64() > 86_400.0
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(unix)]
fn write_timer_file(dir: &Path, name: &str, now: f64) {
    use rustix::fs::{Mode, OFlags, openat};
    let dflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(dir_fd) = openat(rustix::fs::CWD, dir, dflags, Mode::empty()) else {
        return;
    };
    let fflags =
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    if let Ok(fd) = openat(&dir_fd, name, fflags, Mode::from_raw_mode(0o600)) {
        let mut f = fs::File::from(fd);
        let _ = write!(f, "{now:.3}");
    }
}

#[cfg(not(unix))]
fn write_timer_file(dir: &Path, name: &str, now: f64) {
    if let Ok(mut f) = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dir.join(name))
    {
        let _ = write!(f, "{now:.3}");
    }
}

pub(crate) fn flag_long_call(
    session: &str,
    tool_name: &str,
    tool_use_id: &str,
    now: f64,
) -> Option<String> {
    if !is_timer_id(tool_use_id) {
        return None;
    }
    let dir = timer_dir();
    let name = timer_name(session, tool_name, tool_use_id);
    let raw = read_and_remove_timer(&dir, &name)?;
    let start = raw.trim().parse::<f64>().ok()?;
    let took = now - start;
    if took > LONG_CALL_SECS {
        Some(format!(
            "Cache guard: that command took {:.1} min, longer than the 4.5-min limit, so the prompt cache \
             has likely expired. Run long commands with run_in_background and wait with wait-runs.sh or a bounded Monitor loop.",
            took / 60.0
        ))
    } else {
        None
    }
}

#[cfg(unix)]
fn read_and_remove_timer(dir: &Path, name: &str) -> Option<String> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, unlinkat};
    let dflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir_fd = openat(rustix::fs::CWD, dir, dflags, Mode::empty()).ok()?;
    let dir_st = fstat(&dir_fd).ok()?;
    let euid = rustix::process::geteuid().as_raw();
    if FileType::from_raw_mode(dir_st.st_mode) != FileType::Directory
        || dir_st.st_uid != euid
        || (dir_st.st_mode & 0o077) != 0
    {
        return None;
    }
    let fflags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(&dir_fd, name, fflags, Mode::empty()).ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != euid
        || st.st_nlink != 1
    {
        return None;
    }
    let mut raw = String::new();
    let ok = fs::File::from(fd).take(65).read_to_string(&mut raw).is_ok() && raw.len() <= 64;
    let _ = unlinkat(&dir_fd, name, AtFlags::empty());
    ok.then_some(raw)
}

#[cfg(not(unix))]
fn read_and_remove_timer(dir: &Path, name: &str) -> Option<String> {
    let path = dir.join(name);
    let mut raw = String::new();
    let ok = fs::File::open(&path)
        .ok()?
        .take(65)
        .read_to_string(&mut raw)
        .is_ok()
        && raw.len() <= 64;
    let _ = fs::remove_file(&path);
    ok.then_some(raw)
}

/// Return `true` if any parsed command executes a build, test, or lint check runner.
pub(crate) fn is_check_command(parsed: &ParsedShell) -> bool {
    for cmd in &parsed.commands {
        let Some(first) = cmd.argv.first() else {
            continue;
        };
        let head = basename(first).to_ascii_lowercase();
        let rest = &cmd.argv[1..];
        let matched = CHECK_BINS.contains(&head.as_str())
            || head.starts_with("test-")
            || (CHECK_RUNNERS.contains(&head.as_str()) && rest.iter().any(|a| a == "test"))
            || (head.starts_with("python")
                && rest.iter().any(|a| a == "unittest" || a == "pytest"))
            || (CHECK_WRAPPERS.contains(&head.as_str())
                && rest
                    .iter()
                    .any(|a| CHECK_BINS.contains(&basename(a).to_ascii_lowercase().as_str())))
            || (matches!(head.as_str(), "sh" | "bash" | "zsh")
                && rest
                    .iter()
                    .any(|a| basename(a).to_ascii_lowercase().starts_with("test-")));
        if matched {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn europe_bucharest_dst_and_remote_mode_schedule() {
        let missing = Path::new("/nonexistent/remote-mode-sentinel");
        // Winter (EET = UTC+2): 2026-01-14 (Wed) 05:00 UTC -> 07:00 Bucharest (remote ON)
        let wed_winter_0500 = days_from_civil(2026, 1, 14) * 86_400 + 5 * 3600;
        assert_eq!(bucharest_weekday_hour(wed_winter_0500), (3, 7));
        assert!(remote_mode_on(missing, wed_winter_0500));
        // 04:59 UTC -> 06:59 Bucharest (remote OFF)
        assert!(!remote_mode_on(missing, wed_winter_0500 - 60));

        // Summer (EEST = UTC+3): 2026-07-15 (Wed) 04:00 UTC -> 07:00 Bucharest (remote ON)
        let wed_summer_0400 = days_from_civil(2026, 7, 15) * 86_400 + 4 * 3600;
        assert_eq!(bucharest_weekday_hour(wed_summer_0400), (3, 7));
        assert!(remote_mode_on(missing, wed_summer_0400));
        // 15:00 UTC -> 18:00 Bucharest (remote OFF)
        let wed_summer_1500 = days_from_civil(2026, 7, 15) * 86_400 + 15 * 3600;
        assert_eq!(bucharest_weekday_hour(wed_summer_1500), (3, 18));
        assert!(!remote_mode_on(missing, wed_summer_1500));

        // Weekend (Sat 2026-07-18 09:00 UTC -> 12:00 Bucharest): remote OFF
        let sat_noon = days_from_civil(2026, 7, 18) * 86_400 + 9 * 3600;
        assert_eq!(bucharest_weekday_hour(sat_noon), (6, 12));
        assert!(!remote_mode_on(missing, sat_noon));
    }
}
