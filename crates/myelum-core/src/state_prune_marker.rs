//! FD-confined `.prune-stamp` persistence for bounded incremental directory sweeps.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rustix::fd::BorrowedFd;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, Stat, fstat, openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;

pub(crate) const MAX_CURSOR_NAME_BYTES: usize = 1024;
const MAX_MARKER_BYTES: usize = 2560;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum ScanCursor {
    #[default]
    Start,
    Offset(u64),
    AfterName(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanFinish {
    ReachedEof,
    HitCap(ScanCursor),
    /// Unseekable stream hit `max_raw_dirents`: capped strictly per call to preserve bounded
    /// hook latency (no unbounded drain or O(N^2) reread); keeps `in_progress=true` so EOF is
    /// never falsely claimed while any deletions shrink the directory toward completion.
    CapUnseekable,
    ReadError(ScanCursor),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MarkerState {
    pub(crate) last_complete: Option<SystemTime>,
    pub(crate) in_progress: bool,
    pub(crate) had_incomplete: bool,
    pub(crate) acc_non_lock: usize,
    pub(crate) cursor: ScanCursor,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanOutcome {
    pub(crate) start_cursor: ScanCursor,
    pub(crate) finish: ScanFinish,
    pub(crate) restarted_from_start: bool,
    pub(crate) candidates_truncated: bool,
    pub(crate) total_non_lock: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum MarkerRead {
    Missing,
    Blocked,
    Present {
        state: MarkerState,
        ctime: (i64, i64),
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteOutcome {
    Written,
    Fallback,
    Blocked,
}

impl MarkerState {
    pub(crate) fn is_fresh(&self, now: SystemTime, sweep_interval: Duration) -> bool {
        self.last_complete
            .and_then(|ts| now.duration_since(ts).ok())
            .is_some_and(|age| age < sweep_interval)
    }

    pub(crate) fn next_idle(&self, outcome: &ScanOutcome) -> Option<Self> {
        let reset = || Self {
            last_complete: self.last_complete,
            ..Self::default()
        };
        match &outcome.finish {
            ScanFinish::ReachedEof
                if outcome.start_cursor == ScanCursor::Start
                    && !self.in_progress
                    && !self.had_incomplete
                    && self.acc_non_lock == 0 =>
            {
                None
            }
            ScanFinish::CapUnseekable
                if outcome.start_cursor == ScanCursor::Start
                    && !self.had_incomplete
                    && self.acc_non_lock == 0 =>
            {
                None
            }
            ScanFinish::ReachedEof | ScanFinish::CapUnseekable => Some(reset()),
            ScanFinish::HitCap(c) | ScanFinish::ReadError(c) => Some(Self {
                last_complete: self.last_complete,
                in_progress: false,
                had_incomplete: false,
                acc_non_lock: cursor_acc(c, outcome.total_non_lock),
                cursor: c.clone(),
            }),
        }
    }

    pub(crate) fn next_after_sweep(
        &self,
        start_in_progress: bool,
        outcome: &ScanOutcome,
        saw_incomplete_sweep: bool,
        now: SystemTime,
    ) -> Self {
        let started_mid_stream = !start_in_progress
            && outcome.start_cursor != ScanCursor::Start
            && !outcome.restarted_from_start;
        let base_incomplete = if outcome.restarted_from_start {
            false
        } else if !start_in_progress {
            started_mid_stream
        } else {
            self.had_incomplete
        };
        let any_incomplete =
            base_incomplete || saw_incomplete_sweep || outcome.candidates_truncated;
        match &outcome.finish {
            ScanFinish::HitCap(cursor) => Self {
                last_complete: self.last_complete,
                in_progress: true,
                had_incomplete: any_incomplete,
                acc_non_lock: cursor_acc(cursor, outcome.total_non_lock),
                cursor: cursor.clone(),
            },
            ScanFinish::ReadError(cursor) => Self {
                last_complete: self.last_complete,
                in_progress: true,
                had_incomplete: true,
                acc_non_lock: cursor_acc(cursor, outcome.total_non_lock),
                cursor: cursor.clone(),
            },
            ScanFinish::CapUnseekable => Self {
                last_complete: self.last_complete,
                in_progress: true,
                had_incomplete: true,
                acc_non_lock: 0,
                cursor: ScanCursor::Start,
            },
            ScanFinish::ReachedEof if any_incomplete => Self {
                last_complete: self.last_complete,
                in_progress: true,
                had_incomplete: false,
                acc_non_lock: 0,
                cursor: ScanCursor::Start,
            },
            ScanFinish::ReachedEof => Self {
                last_complete: Some(now),
                ..Self::default()
            },
        }
    }
}

fn cursor_acc(cursor: &ScanCursor, total_non_lock: usize) -> usize {
    match cursor {
        ScanCursor::Offset(_) => total_non_lock,
        ScanCursor::Start | ScanCursor::AfterName(_) => 0,
    }
}

pub(crate) fn stat_mtime(st: &Stat) -> Option<SystemTime> {
    let secs = u64::try_from(st.st_mtime).ok()?;
    let nanos = u32::try_from(st.st_mtime_nsec).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
}

pub(crate) fn stat_mtime_age(st: &Stat, now: SystemTime) -> Option<Duration> {
    let mtime = stat_mtime(st)?;
    now.duration_since(mtime).ok()
}

pub(crate) fn read_marker_with_fallback(
    parent_marker: Option<(BorrowedFd<'_>, &str)>,
    dir_fd: BorrowedFd<'_>,
    inside_name: &str,
) -> Result<(MarkerState, bool), ()> {
    let inside = read_marker_fd(dir_fd, inside_name);
    let Some((pfd, pname)) = parent_marker else {
        return match inside {
            MarkerRead::Missing => Ok((MarkerState::default(), false)),
            MarkerRead::Present { state, .. } => Ok((state, true)),
            MarkerRead::Blocked => Err(()),
        };
    };
    if matches!(inside, MarkerRead::Blocked) {
        return Err(());
    }
    match (read_marker_fd(pfd, pname), inside) {
        (MarkerRead::Blocked, _) | (_, MarkerRead::Blocked) => Err(()),
        (MarkerRead::Missing, MarkerRead::Missing) => Ok((MarkerState::default(), false)),
        (MarkerRead::Present { state, .. }, MarkerRead::Missing) => Ok((state, false)),
        (MarkerRead::Missing, MarkerRead::Present { state, .. }) => Ok((state, true)),
        (
            MarkerRead::Present {
                state: ps,
                ctime: pc,
            },
            MarkerRead::Present {
                state: is,
                ctime: ic,
            },
        ) => Ok((if ic >= pc { is } else { ps }, true)),
    }
}

pub(crate) fn write_marker_with_fallback(
    parent_marker: Option<(BorrowedFd<'_>, &str)>,
    dir_fd: BorrowedFd<'_>,
    inside_name: &str,
    inside_present: bool,
    state: &MarkerState,
    now: SystemTime,
) {
    if let Some((pfd, pname)) = parent_marker {
        match write_marker_fd(pfd, pname, state, now) {
            WriteOutcome::Written => {
                if inside_present {
                    cleanup_regular_marker(dir_fd, inside_name);
                }
                return;
            }
            WriteOutcome::Blocked => return,
            WriteOutcome::Fallback => {}
        }
    }
    let _ = write_marker_fd(dir_fd, inside_name, state, now);
}

fn cleanup_regular_marker(dir_fd: BorrowedFd<'_>, name: &str) {
    let euid = crate::private_fs::current_euid();
    if let Ok(st) = statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
        && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
        && st.st_uid == euid
    {
        let _ = unlinkat(dir_fd, name, AtFlags::empty());
    }
}

pub(crate) fn read_marker_fd(dir_fd: BorrowedFd<'_>, name: &str) -> MarkerRead {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match openat(dir_fd, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NAMETOOLONG) => return MarkerRead::Missing,
        Err(_) => return MarkerRead::Blocked,
    };
    let Ok(st) = fstat(&fd) else {
        return MarkerRead::Blocked;
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != crate::private_fs::current_euid()
    {
        return MarkerRead::Blocked;
    }
    #[allow(clippy::useless_conversion)]
    let ctime = (
        i64::from(st.st_ctime),
        i64::try_from(st.st_ctime_nsec).unwrap_or(0),
    );
    let state = if st.st_size == 0 {
        MarkerState {
            last_complete: stat_mtime(&st),
            ..MarkerState::default()
        }
    } else if st.st_size < 0 || st.st_size as u64 > MAX_MARKER_BYTES as u64 {
        MarkerState::default()
    } else {
        let mut buf = Vec::new();
        let ok = File::from(fd)
            .take((MAX_MARKER_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .is_ok()
            && buf.len() <= MAX_MARKER_BYTES;
        if ok {
            parse_marker_bytes(&buf).unwrap_or_default()
        } else {
            MarkerState::default()
        }
    };
    MarkerRead::Present { state, ctime }
}

pub(crate) fn write_marker_fd(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    state: &MarkerState,
    now: SystemTime,
) -> WriteOutcome {
    let euid = crate::private_fs::current_euid();
    if let Ok(st) = statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
        && (FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != euid)
    {
        return WriteOutcome::Blocked;
    }
    let tmp = format!(
        "{name}.tmp.{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let flags = OFlags::WRONLY
        | OFlags::CREATE
        | OFlags::EXCL
        | OFlags::NOFOLLOW
        | OFlags::CLOEXEC
        | OFlags::NONBLOCK;
    let Ok(fd) = openat(dir_fd, &tmp, flags, Mode::from_raw_mode(0o600)) else {
        return WriteOutcome::Fallback;
    };
    let mut file = File::from(fd);
    if file
        .write_all(format_marker_state(state).as_bytes())
        .is_err()
    {
        drop(file);
        let _ = unlinkat(dir_fd, &tmp, AtFlags::empty());
        return WriteOutcome::Fallback;
    }
    let _ = file.set_modified(state.last_complete.unwrap_or(now));
    drop(file);
    if renameat(dir_fd, &tmp, dir_fd, name).is_err() {
        let _ = unlinkat(dir_fd, &tmp, AtFlags::empty());
        return WriteOutcome::Fallback;
    }
    WriteOutcome::Written
}

pub(crate) fn parse_marker_bytes(raw: &[u8]) -> Option<MarkerState> {
    let mut parts = std::str::from_utf8(raw)
        .ok()?
        .trim()
        .split_ascii_whitespace();
    if parts.next()? != "v1" {
        return None;
    }
    let last_complete = match parts.next()? {
        "-" => {
            let _ = parts.next()?;
            None
        }
        secs_s => {
            let (secs, nanos): (u64, u32) = (secs_s.parse().ok()?, parts.next()?.parse().ok()?);
            (nanos < 1_000_000_000)
                .then(|| SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos)))
                .flatten()
        }
    };
    let (in_progress, had_incomplete) = match parts.next()? {
        "0" => (false, false),
        "1" => (true, false),
        "2" => (true, true),
        _ => return None,
    };
    let acc_non_lock: usize = parts.next()?.parse().ok()?;
    let cursor = parse_cursor(parts.next()?, parts.next()?)?;
    parts.next().is_none().then_some(MarkerState {
        last_complete,
        in_progress,
        had_incomplete,
        acc_non_lock,
        cursor,
    })
}

fn parse_cursor(kind: &str, val: &str) -> Option<ScanCursor> {
    match kind {
        "start" => Some(ScanCursor::Start),
        "off" => Some(match val.parse::<u64>().ok()? {
            0 => ScanCursor::Start,
            off => ScanCursor::Offset(off),
        }),
        "name" => decode_cursor_name(val).map(ScanCursor::AfterName),
        _ => None,
    }
}

fn decode_cursor_name(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) || bytes.len() > MAX_CURSOR_NAME_BYTES * 2
    {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        let b = (nibble(hi)? << 4) | nibble(lo)?;
        if b == 0 || b == b'/' {
            return None;
        }
        out.push(b);
    }
    Some(out)
}

pub(crate) fn format_marker_state(state: &MarkerState) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let (secs_s, nanos) = state
        .last_complete
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or_else(
            || ("-".to_owned(), 0),
            |d| (d.as_secs().to_string(), d.subsec_nanos()),
        );
    let flag: u8 = if !state.in_progress {
        0
    } else if state.had_incomplete {
        2
    } else {
        1
    };
    let (ckind, cval) = match &state.cursor {
        ScanCursor::Start => ("start", "0".to_owned()),
        ScanCursor::Offset(off) => ("off", off.to_string()),
        ScanCursor::AfterName(bytes) => {
            let mut hex = String::with_capacity(bytes.len() * 2);
            for &b in bytes {
                hex.push(HEX[usize::from(b >> 4)] as char);
                hex.push(HEX[usize::from(b & 0x0f)] as char);
            }
            ("name", hex)
        }
    };
    format!(
        "v1 {secs_s} {nanos} {flag} {} {ckind} {cval}\n",
        state.acc_non_lock
    )
}
