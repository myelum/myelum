//! Bounded `O_NOFOLLOW` file reads, UTF-8 diff truncation, and git commit diff capture.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(crate) const MAX_DIFF_BYTES: usize = 1_500_000;
pub(crate) const MAX_OVERWRITE_PREIMAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_APPEND_PREFIX_TAIL_BYTES: usize = 64 * 1024;
const APPEND_PREFIX_TAIL_LINES: usize = 40;

pub(crate) enum PreimageRead {
    Missing,
    Present(Vec<u8>),
    Oversized,
    Unreadable(&'static str),
}

pub(crate) enum AppendPreimage {
    Missing,
    Full(Vec<u8>),
    TailOnly {
        prefix_tail: Vec<u8>,
        partial_line: Vec<u8>,
    },
    Oversized,
    Unreadable(&'static str),
}

enum OpenPreimage {
    Missing,
    Opened { file: File, size: u64 },
    Unreadable(&'static str),
}

pub(crate) const SCRUB_GIT_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
];

fn open_regular_preimage_file(path: &Path) -> OpenPreimage {
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
        use rustix::io::Errno;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let fd = match openat(rustix::fs::CWD, path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return OpenPreimage::Missing,
            Err(_) => {
                return OpenPreimage::Unreadable("cannot read existing target file before write");
            }
        };
        let Ok(st) = fstat(&fd) else {
            return OpenPreimage::Unreadable("cannot stat existing target file before write");
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return OpenPreimage::Unreadable("non-regular target file before write");
        }
        if st.st_size < 0 {
            return OpenPreimage::Unreadable("invalid target file size before write");
        }
        OpenPreimage::Opened {
            file: File::from(fd),
            size: st.st_size as u64,
        }
    }
    #[cfg(not(unix))]
    {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return OpenPreimage::Missing,
            Err(_) => {
                return OpenPreimage::Unreadable("cannot read existing target file before write");
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return OpenPreimage::Unreadable("non-regular target file before write");
        }
        match File::open(path) {
            Ok(file) => OpenPreimage::Opened {
                file,
                size: meta.len(),
            },
            Err(_) => OpenPreimage::Unreadable("cannot read existing target file before write"),
        }
    }
}

/// Open `path` with `O_NOFOLLOW | O_NONBLOCK`, verify regular file `<= limit`, and read bounded bytes.
pub(crate) fn read_preimage_bounded(path: &Path, limit: usize) -> PreimageRead {
    let (file, size) = match open_regular_preimage_file(path) {
        OpenPreimage::Missing => return PreimageRead::Missing,
        OpenPreimage::Unreadable(reason) => return PreimageRead::Unreadable(reason),
        OpenPreimage::Opened { file, size } => (file, size),
    };
    if size > (limit as u64) {
        return PreimageRead::Oversized;
    }
    let mut buf = Vec::new();
    if file
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return PreimageRead::Unreadable("cannot read existing target file before write");
    }
    if buf.len() > limit {
        PreimageRead::Oversized
    } else {
        PreimageRead::Present(buf)
    }
}

/// Open `path` with `O_NOFOLLOW | O_NONBLOCK` for `Append: true` screening.
/// Files `<= limit` are returned in full; larger regular files read only the final `limit` bytes
/// to recover any incomplete trailing line (plus bounded context), failing closed on >`limit` lines.
pub(crate) fn read_append_preimage_bounded(path: &Path, limit: usize) -> AppendPreimage {
    let (mut file, size) = match open_regular_preimage_file(path) {
        OpenPreimage::Missing => return AppendPreimage::Missing,
        OpenPreimage::Unreadable(reason) => return AppendPreimage::Unreadable(reason),
        OpenPreimage::Opened { file, size } => (file, size),
    };
    if size <= (limit as u64) {
        let mut buf = Vec::new();
        if file
            .take((limit as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            return AppendPreimage::Unreadable("cannot read existing target file before append");
        }
        return if buf.len() > limit {
            AppendPreimage::Oversized
        } else {
            AppendPreimage::Full(buf)
        };
    }
    // Read `limit + 1` bytes from EOF so a trailing line of length exactly `limit` still
    // includes its preceding '\n' delimiter, while any unbroken line > `limit` has no '\n'.
    let Some(window) = limit.checked_add(1) else {
        return AppendPreimage::Oversized;
    };
    let Some(neg_window) = i64::try_from(window).ok().and_then(i64::checked_neg) else {
        return AppendPreimage::Oversized;
    };
    let Ok(seek_pos) = file.seek(SeekFrom::End(neg_window)) else {
        return AppendPreimage::Unreadable("cannot seek existing target file before append");
    };
    let mut buf = Vec::new();
    if file
        .take((window as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return AppendPreimage::Unreadable("cannot read existing target file tail before append");
    }
    if buf.len() > window {
        return AppendPreimage::Oversized;
    }
    if seek_pos == 0 && buf.len() <= limit {
        return AppendPreimage::Full(buf);
    }
    let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
        return AppendPreimage::Oversized;
    };
    let partial_slice = &buf[last_nl + 1..];
    if partial_slice.len() > limit {
        return AppendPreimage::Oversized;
    }
    let prefix_tail = if seek_pos == 0 {
        bounded_tail_lines(&buf[..=last_nl])
    } else if let Some(first_nl) = buf[..=last_nl].iter().position(|&b| b == b'\n')
        && first_nl < last_nl
    {
        bounded_tail_lines(&buf[first_nl + 1..=last_nl])
    } else {
        Vec::new()
    };
    AppendPreimage::TailOnly {
        prefix_tail,
        partial_line: partial_slice.to_vec(),
    }
}

fn bounded_tail_lines(prefix_with_nl: &[u8]) -> Vec<u8> {
    if prefix_with_nl.is_empty() {
        return Vec::new();
    }
    let win_start = prefix_with_nl
        .len()
        .saturating_sub(MAX_APPEND_PREFIX_TAIL_BYTES);
    let win = if win_start == 0 {
        prefix_with_nl
    } else if let Some(rel_nl) = prefix_with_nl[win_start..].iter().position(|&b| b == b'\n') {
        &prefix_with_nl[win_start + rel_nl + 1..]
    } else {
        return Vec::new();
    };
    let trimmed = win.strip_suffix(b"\n").unwrap_or(win);
    let mut seen = 0usize;
    let mut start = 0usize;
    for (idx, &b) in trimmed.iter().enumerate().rev() {
        if b == b'\n' {
            seen += 1;
            if seen >= APPEND_PREFIX_TAIL_LINES {
                start = idx + 1;
                break;
            }
        }
    }
    win[start..].to_vec()
}

/// Open `path` with `O_NOFOLLOW`, verify regular file `<= limit`, and read bounded bytes.
pub(crate) fn read_regular_bounded(path: &Path, limit: usize) -> Option<Vec<u8>> {
    match read_preimage_bounded(path, limit) {
        PreimageRead::Present(buf) => Some(buf),
        _ => None,
    }
}

/// Truncate unified diff to `<= limit` UTF-8 bytes without dropping a single-line hunk body.
pub(crate) fn truncate_utf8_lines(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let raw = text.as_bytes();
    let cut = &raw[..limit];
    if let Some(nl) = cut.iter().rposition(|&b| b == b'\n')
        && nl > 0
    {
        let prefix = &cut[..=nl];
        let tail_start = rfind_bytes(prefix, b"\n@@ ").map_or(0, |p| p + 1);
        let tail = &prefix[tail_start..];
        let mut lines = tail.split(|&b| b == b'\n');
        if tail_start > 0 {
            let _ = lines.next();
        }
        let has_body = lines.any(|ln| {
            (ln.starts_with(b"+") || ln.starts_with(b"-"))
                && !ln.starts_with(b"+++ ")
                && !ln.starts_with(b"--- ")
        });
        if has_body {
            return String::from_utf8_lossy(prefix).into_owned();
        }
    }
    let mut end = limit.saturating_sub(1);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_owned();
    out.push('\n');
    out
}

fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

pub(crate) fn resolve_git_toplevel(target_dir: &Path) -> Option<PathBuf> {
    let mut cmd = git_clean_cmd(target_dir);
    cmd.args(["rev-parse", "--show-toplevel"]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    std::fs::canonicalize(trimmed)
        .ok()
        .or_else(|| Some(PathBuf::from(trimmed)))
}

pub(crate) fn git_head_exists(target_dir: &Path) -> bool {
    let mut cmd = git_clean_cmd(target_dir);
    cmd.args(["rev-parse", "--verify", "-q", "HEAD"])
        .stdout(Stdio::null());
    cmd.status().is_ok_and(|s| s.success())
}

pub(crate) fn git_empty_tree_oid(target_dir: &Path) -> Option<String> {
    let mut cmd = git_clean_cmd(target_dir);
    cmd.args(["hash-object", "-t", "tree", "--stdin"]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!oid.is_empty() && oid.bytes().all(|b| b.is_ascii_hexdigit())).then_some(oid)
}

pub(crate) fn git_ls_files_paths(
    target_dir: &Path,
    pathspecs: &[String],
) -> Option<HashSet<String>> {
    let mut cmd = git_clean_cmd(target_dir);
    cmd.args(["ls-files", "--full-name", "-z", "--"])
        .args(pathspecs);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let mut set = HashSet::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if !raw.is_empty() {
            set.insert(String::from_utf8_lossy(raw).into_owned());
        }
    }
    Some(set)
}

pub(crate) fn git_diff_cmd(target_dir: &Path, mode_arg: &str, pathspecs: &[String]) -> Command {
    let mut cmd = git_clean_cmd(target_dir);
    cmd.args([
        "-c",
        "core.quotepath=false",
        "-c",
        "diff.suppressBlankEmpty=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--text",
        "--no-renames",
        "--no-color",
        "--no-relative",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--unified=3",
        mode_arg,
        "--",
    ]);
    cmd.args(pathspecs);
    cmd
}

pub(crate) fn scrub_all_git_env(cmd: &mut Command) {
    for key in SCRUB_GIT_ENV {
        cmd.env_remove(key);
    }
    for (key, _) in std::env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"GIT_") {
            cmd.env_remove(key);
        }
    }
}

pub(crate) fn git_clean_cmd(target_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    scrub_all_git_env(&mut cmd);
    cmd.arg("-C")
        .arg(target_dir)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd
}
