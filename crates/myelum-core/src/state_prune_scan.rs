//! Bounded incremental directory stream scanner with seekable Linux cookies and
//! strictly bounded fallback for unseekable filesystems / non-Linux Unix targets.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};

use rustix::fd::OwnedFd;

use crate::state_prune_marker::{MAX_CURSOR_NAME_BYTES, ScanCursor, ScanFinish};

pub(crate) const INSIDE_MARKER: &str = ".prune-stamp";

pub(crate) struct CollectedEntries {
    pub(crate) candidates: Vec<CString>,
    pub(crate) non_lock_seen: usize,
    pub(crate) candidates_truncated: bool,
    pub(crate) finish: ScanFinish,
    pub(crate) restarted_from_start: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanRequest {
    pub(crate) max_candidates: usize,
    pub(crate) max_raw_dirents: usize,
    pub(crate) high_water: usize,
    pub(crate) start_acc: usize,
    pub(crate) start_cursor: ScanCursor,
    pub(crate) sweep_active: bool,
}

pub(crate) trait DirCursorStream {
    fn supports_seek(&self) -> bool;
    fn seek(&mut self, offset: u64) -> Result<(), ()>;
    fn rewind(&mut self);
    fn read_next(&mut self, on_entry: &mut dyn FnMut(&CStr, Option<u64>)) -> Result<bool, ()>;
}

pub(crate) fn is_internal_marker_name(bytes: &[u8]) -> bool {
    bytes == INSIDE_MARKER.as_bytes()
}

fn is_skippable_dirent(bytes: &[u8]) -> bool {
    bytes == b"." || bytes == b".." || is_internal_marker_name(bytes) || bytes.ends_with(b".lock")
}

fn keyset_push(
    set: &mut BTreeSet<CString>,
    has_more: &mut bool,
    cname: &CStr,
    max_candidates: usize,
) {
    if max_candidates == 0 {
        *has_more = true;
        return;
    }
    if set.len() >= max_candidates
        && let Some(max) = set.last()
        && cname.cmp(max.as_c_str()) != Ordering::Less
    {
        *has_more |= cname > max.as_c_str();
        return;
    }
    if set.insert(cname.to_owned()) && set.len() > max_candidates {
        let _ = set.pop_last();
        *has_more = true;
    }
}

enum ScanMode {
    Seekable(Vec<CString>),
    Keyset {
        after: Option<Vec<u8>>,
        set: BTreeSet<CString>,
        has_more: bool,
    },
}

struct ScanState {
    mode: ScanMode,
    non_lock_seen: usize,
    raw_seen: usize,
    last_offset: Option<u64>,
    seek_usable: bool,
    sought: ScanCursor,
    base_acc: usize,
}

impl ScanState {
    fn init(stream: &mut dyn DirCursorStream, req: &ScanRequest) -> (Self, bool) {
        let mut seek_usable = stream.supports_seek();
        let mk_keyset = |after| ScanMode::Keyset {
            after,
            set: BTreeSet::new(),
            has_more: false,
        };
        let (restarted, sought, mode) = match &req.start_cursor {
            ScanCursor::Start if seek_usable => {
                (false, ScanCursor::Start, ScanMode::Seekable(Vec::new()))
            }
            ScanCursor::Offset(off) if seek_usable && stream.seek(*off).is_ok() => (
                false,
                ScanCursor::Offset(*off),
                ScanMode::Seekable(Vec::new()),
            ),
            ScanCursor::AfterName(p) => {
                seek_usable = false;
                (
                    false,
                    ScanCursor::AfterName(p.clone()),
                    mk_keyset(Some(p.clone())),
                )
            }
            cur => {
                let restarted = !matches!(cur, ScanCursor::Start);
                if restarted {
                    stream.rewind();
                }
                seek_usable = false;
                (restarted, ScanCursor::Start, mk_keyset(None))
            }
        };
        let base_acc = if restarted || matches!(sought, ScanCursor::AfterName(_)) {
            0
        } else {
            req.start_acc
        };
        let state = Self {
            mode,
            non_lock_seen: 0,
            raw_seen: 0,
            last_offset: None,
            seek_usable,
            sought,
            base_acc,
        };
        (state, restarted)
    }

    fn record_entry(&mut self, cname: &CStr, off: Option<u64>, max_candidates: usize) {
        self.raw_seen += 1;
        self.last_offset = off;
        if is_skippable_dirent(cname.to_bytes()) {
            return;
        }
        self.non_lock_seen += 1;
        match &mut self.mode {
            ScanMode::Seekable(candidates) => {
                if candidates.len() < max_candidates {
                    candidates.push(cname.to_owned());
                } else {
                    let mut set: BTreeSet<CString> = candidates.drain(..).collect();
                    let mut has_more = false;
                    keyset_push(&mut set, &mut has_more, cname, max_candidates);
                    self.seek_usable = false;
                    self.mode = ScanMode::Keyset {
                        after: None,
                        set,
                        has_more,
                    };
                }
            }
            ScanMode::Keyset {
                after,
                set,
                has_more,
            } => {
                if after.as_deref().is_none_or(|prev| cname.to_bytes() > prev) {
                    keyset_push(set, has_more, cname, max_candidates);
                }
            }
        }
    }

    fn usable_cookie(&self) -> Option<ScanCursor> {
        let off = self.seek_usable.then_some(self.last_offset).flatten()?;
        (off != 0 && self.sought != ScanCursor::Offset(off)).then_some(ScanCursor::Offset(off))
    }

    fn should_stop_at_cand_cap(&self, req: &ScanRequest) -> bool {
        let ScanMode::Seekable(candidates) = &self.mode else {
            return false;
        };
        req.max_candidates > 0
            && candidates.len() >= req.max_candidates
            && (req.sweep_active
                || self.base_acc.saturating_add(self.non_lock_seen) > req.high_water)
            && self.usable_cookie().is_some()
    }

    fn error_resume_cursor(&self) -> ScanCursor {
        match &self.mode {
            ScanMode::Seekable(_) => self.usable_cookie().unwrap_or(ScanCursor::Start),
            ScanMode::Keyset { after: Some(p), .. } => ScanCursor::AfterName(p.clone()),
            ScanMode::Keyset { after: None, .. } => ScanCursor::Start,
        }
    }

    fn finalize(self, req: &ScanRequest, finish: ScanFinish, restarted: bool) -> CollectedEntries {
        let (candidates, finish, candidates_truncated) = match self.mode {
            ScanMode::Seekable(c) => {
                let truncated = self.non_lock_seen > c.len();
                (c, finish, truncated)
            }
            ScanMode::Keyset { set, has_more, .. } => finalize_keyset(
                set,
                has_more,
                req.sweep_active
                    || self.base_acc.saturating_add(self.non_lock_seen) > req.high_water,
                finish,
            ),
        };
        CollectedEntries {
            candidates,
            non_lock_seen: self.non_lock_seen,
            candidates_truncated,
            finish,
            restarted_from_start: restarted,
        }
    }
}

fn finalize_keyset(
    set: BTreeSet<CString>,
    has_more: bool,
    should_sweep: bool,
    finish: ScanFinish,
) -> (Vec<CString>, ScanFinish, bool) {
    let candidates: Vec<CString> = set.into_iter().collect();
    if !matches!(finish, ScanFinish::ReachedEof) {
        return (candidates, finish, has_more);
    }
    if !(has_more && should_sweep) {
        return (candidates, finish, false);
    }
    match candidates.last().map(|c| c.as_bytes().to_vec()) {
        Some(last) if last.len() <= MAX_CURSOR_NAME_BYTES => (
            candidates,
            ScanFinish::HitCap(ScanCursor::AfterName(last)),
            false,
        ),
        _ => (candidates, finish, true),
    }
}

fn finish_at_cap(stream: &mut dyn DirCursorStream, st: &ScanState) -> ScanFinish {
    match stream.read_next(&mut |_, _| {}) {
        Ok(false) => ScanFinish::ReachedEof,
        Err(()) => ScanFinish::ReadError(st.error_resume_cursor()),
        Ok(true) if matches!(st.mode, ScanMode::Seekable(_)) => st
            .usable_cookie()
            .map_or(ScanFinish::CapUnseekable, ScanFinish::HitCap),
        Ok(true) => ScanFinish::CapUnseekable,
    }
}

pub(crate) fn collect_from_stream(
    stream: &mut dyn DirCursorStream,
    req: ScanRequest,
) -> CollectedEntries {
    let (mut st, restarted) = ScanState::init(stream, &req);
    let finish = loop {
        match stream.read_next(&mut |cname, off| st.record_entry(cname, off, req.max_candidates)) {
            Ok(false) => break ScanFinish::ReachedEof,
            Err(()) => break ScanFinish::ReadError(st.error_resume_cursor()),
            Ok(true) if st.raw_seen >= req.max_raw_dirents || st.should_stop_at_cand_cap(&req) => {
                break finish_at_cap(stream, &st);
            }
            Ok(true) => {}
        }
    };
    st.finalize(&req, finish, restarted)
}

pub(crate) fn collect_from_dir_fd(dir_fd: &OwnedFd, req: ScanRequest) -> Option<CollectedEntries> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let res = linux_dir::with_dir_stream(dir_fd, |stream| collect_from_stream(stream, req));
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let res = unix_dir::with_dir_stream(dir_fd, |stream| collect_from_stream(stream, req));
    res
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_dir {
    use super::{CStr, DirCursorStream, OwnedFd};
    use rustix::fd::{AsFd as _, BorrowedFd};
    use rustix::fs::{Mode, OFlags, RawDir, SeekFrom, openat, seek};
    use std::mem::MaybeUninit;

    enum RawState<'buf> {
        BeforeRead {
            fd: BorrowedFd<'buf>,
            buf: &'buf mut [MaybeUninit<u8>],
        },
        Reading(RawDir<'buf, BorrowedFd<'buf>>),
        Done,
    }

    struct LinuxRawDirStream<'buf>(RawState<'buf>);

    impl DirCursorStream for LinuxRawDirStream<'_> {
        fn supports_seek(&self) -> bool {
            true
        }
        fn seek(&mut self, offset: u64) -> Result<(), ()> {
            let RawState::BeforeRead { fd, .. } = &self.0 else {
                return Err(());
            };
            seek(*fd, SeekFrom::Start(offset))
                .map(|_| ())
                .map_err(|_| ())
        }
        fn rewind(&mut self) {
            if let RawState::BeforeRead { fd, .. } = &self.0 {
                let _ = seek(*fd, SeekFrom::Start(0));
            }
        }
        fn read_next(&mut self, on_entry: &mut dyn FnMut(&CStr, Option<u64>)) -> Result<bool, ()> {
            if matches!(self.0, RawState::BeforeRead { .. })
                && let RawState::BeforeRead { fd, buf } =
                    std::mem::replace(&mut self.0, RawState::Done)
            {
                self.0 = RawState::Reading(RawDir::new(fd, buf));
            }
            let RawState::Reading(raw) = &mut self.0 else {
                return Ok(false);
            };
            let res = read_raw_entry(raw, on_entry);
            if !matches!(res, Ok(true)) {
                self.0 = RawState::Done;
            }
            res
        }
    }

    fn read_raw_entry(
        raw: &mut RawDir<'_, BorrowedFd<'_>>,
        on_entry: &mut dyn FnMut(&CStr, Option<u64>),
    ) -> Result<bool, ()> {
        loop {
            match raw.next() {
                None => return Ok(false),
                Some(Ok(e)) => {
                    on_entry(e.file_name(), Some(e.next_entry_cookie()));
                    return Ok(true);
                }
                Some(Err(rustix::io::Errno::INTR)) => continue,
                Some(Err(_)) => return Err(()),
            }
        }
    }

    pub(super) fn with_dir_stream<T>(
        dir_fd: &OwnedFd,
        f: impl FnOnce(&mut dyn DirCursorStream) -> T,
    ) -> Option<T> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let scan_fd = openat(dir_fd, ".", flags, Mode::empty()).ok()?;
        let mut buf = vec![MaybeUninit::<u8>::uninit(); 32_768];
        let mut s = LinuxRawDirStream(RawState::BeforeRead {
            fd: scan_fd.as_fd(),
            buf: &mut buf,
        });
        Some(f(&mut s))
    }
}

/// Non-Linux Unix stream via `rustix::fs::Dir`: O(1) 64-bit `Dir::seek` + `DirEntry::offset` on
/// OpenBSD/Solaris/Illumos/Fuchsia/Redox; on macOS/FreeBSD/NetBSD and 32-bit Unix (`rustix` 1.1.6
/// exposes no `telldir`/`getdirentries` and `myelum-core` forbids `unsafe`), dirs `<= 65,536`
/// complete via `ScanCursor::AfterName` keyset batches; `> 65,536` is the `CapUnseekable` lower bound.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod unix_dir {
    use super::{CStr, DirCursorStream, OwnedFd};

    #[cfg(all(
        target_pointer_width = "64",
        any(
            target_os = "openbsd",
            target_os = "solaris",
            target_os = "illumos",
            target_os = "fuchsia",
            target_os = "redox"
        )
    ))]
    mod ops {
        pub(super) const SEEK: bool = true;
        pub(super) fn seek(d: &mut rustix::fs::Dir, o: u64) -> Result<(), ()> {
            d.seek(i64::try_from(o).map_err(|_| ())?).map_err(|_| ())
        }
        pub(super) fn off(e: &rustix::fs::DirEntry) -> Option<u64> {
            u64::try_from(e.offset()).ok().filter(|&v| v != 0)
        }
    }

    #[cfg(not(all(
        target_pointer_width = "64",
        any(
            target_os = "openbsd",
            target_os = "solaris",
            target_os = "illumos",
            target_os = "fuchsia",
            target_os = "redox"
        )
    )))]
    mod ops {
        pub(super) const SEEK: bool = false;
        pub(super) fn seek(_: &mut rustix::fs::Dir, _: u64) -> Result<(), ()> {
            Err(())
        }
        pub(super) fn off(_: &rustix::fs::DirEntry) -> Option<u64> {
            None
        }
    }

    struct UnixDirStream(rustix::fs::Dir);

    impl DirCursorStream for UnixDirStream {
        fn supports_seek(&self) -> bool {
            ops::SEEK
        }
        fn seek(&mut self, o: u64) -> Result<(), ()> {
            ops::seek(&mut self.0, o)
        }
        fn rewind(&mut self) {
            self.0.rewind();
        }
        fn read_next(&mut self, on_entry: &mut dyn FnMut(&CStr, Option<u64>)) -> Result<bool, ()> {
            match self.0.read() {
                None => Ok(false),
                Some(Ok(e)) => {
                    on_entry(e.file_name(), ops::off(&e));
                    Ok(true)
                }
                Some(Err(_)) => Err(()),
            }
        }
    }

    pub(super) fn with_dir_stream<T>(
        dir_fd: &OwnedFd,
        f: impl FnOnce(&mut dyn DirCursorStream) -> T,
    ) -> Option<T> {
        Some(f(&mut UnixDirStream(
            rustix::fs::Dir::read_from(dir_fd).ok()?,
        )))
    }
}
