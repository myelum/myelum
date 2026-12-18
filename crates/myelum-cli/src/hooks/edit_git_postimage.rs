//! Streaming postimage Rust lexical seeder (`git cat-file blob` or confined `O_NOFOLLOW` worktree).

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Component, Path};
use std::process::{Child, ChildStdout};

use crate::guard_diff_header::decode_git_header_path_strict;
use crate::guard_lexer::RustLexState;
use crate::hooks::edit_git::git_clean_cmd;
use crate::hooks::edit_git_rust_step::RustLineStepper;

pub(crate) const MAX_GIT_LINE_BYTES: usize = 256 * 1024;
const MAX_POSTIMAGE_SEED_BYTES: usize = 64 * 1024 * 1024;
const ERR_SEED_UNREADABLE: &str = "cannot read Rust postimage to seed hunk context";
const ERR_SEED_FILTERED: &str =
    "Rust worktree postimage has active git filter/encoding and cannot be seeded raw";
const ERR_SEED_CAP: &str = "Rust postimage exceeds 64 MiB hunk-seeding cap";
const ERR_SEED_ORDER: &str = "non-monotonic git diff hunk order cannot be seeded";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PostimageSource {
    Index,
    Worktree,
}

#[derive(Clone, Copy)]
enum FilterAttrState {
    Unset,
    Unspecified,
}

#[derive(Clone, Copy)]
struct AmbiguousFilterDrivers {
    unset: bool,
    unspecified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlusHeader {
    DevNull,
    Path(String),
    Invalid(&'static str),
}

pub(crate) fn read_bounded_line(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<(bool, bool), ()> {
    out.clear();
    loop {
        let avail = reader.fill_buf().map_err(|_| ())?;
        if avail.is_empty() {
            return Ok((true, false));
        }
        let rem = limit.saturating_sub(out.len());
        if let Some(nl) = avail.iter().take(rem).position(|&b| b == b'\n') {
            out.extend_from_slice(&avail[..nl]);
            reader.consume(nl + 1);
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok((false, false));
        }
        let take = avail.len().min(rem);
        out.extend_from_slice(&avail[..take]);
        reader.consume(take);
        if out.len() >= limit {
            return Ok((false, true));
        }
    }
}

pub(crate) fn parse_plus_header(line: &str) -> PlusHeader {
    let Some(rest) = line.strip_prefix("+++ ") else {
        return PlusHeader::Invalid("malformed git diff +++ header");
    };
    match decode_git_header_path_strict(rest) {
        Ok(None) => PlusHeader::DevNull,
        Ok(Some(rel)) => {
            if is_safe_rel_path(&rel) {
                PlusHeader::Path(rel.into_owned())
            } else {
                PlusHeader::Invalid("unsafe diff path cannot be seeded")
            }
        }
        Err(reason) => PlusHeader::Invalid(reason),
    }
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') || rel.starts_with('/') {
        return false;
    }
    let mut has_part = false;
    for comp in Path::new(rel).components() {
        if !matches!(comp, Component::Normal(_)) {
            return false;
        }
        has_part = true;
    }
    has_part
}

fn open_confined_regular(repo_root: &Path, rel: &str) -> Option<File> {
    if !is_safe_rel_path(rel) {
        return None;
    }
    let parts: Vec<_> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p),
            _ => None,
        })
        .collect();
    let (leaf, dirs) = parts.split_last()?;
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
        let dflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let mut cur = openat(rustix::fs::CWD, repo_root, dflags, Mode::empty()).ok()?;
        let walk_flags = dflags | OFlags::NOFOLLOW;
        for part in dirs {
            cur = openat(&cur, *part, walk_flags, Mode::empty()).ok()?;
        }
        let fflags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let fd = openat(&cur, *leaf, fflags, Mode::empty()).ok()?;
        let st = fstat(&fd).ok()?;
        (FileType::from_raw_mode(st.st_mode) == FileType::RegularFile).then(|| File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let mut cur = repo_root.to_path_buf();
        for part in dirs {
            cur.push(part);
            let m = std::fs::symlink_metadata(&cur).ok()?;
            if m.file_type().is_symlink() || !m.is_dir() {
                return None;
            }
        }
        cur.push(leaf);
        let m = std::fs::symlink_metadata(&cur).ok()?;
        if m.file_type().is_symlink() || !m.is_file() {
            return None;
        }
        File::open(cur).ok()
    }
}

enum PostimageStream {
    Index {
        reader: Option<BufReader<ChildStdout>>,
        child: Child,
    },
    Worktree(BufReader<File>),
}

impl Drop for PostimageStream {
    fn drop(&mut self) {
        if let Self::Index { reader, child } = self {
            let _ = reader.take();
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl PostimageStream {
    fn read_chunk(&mut self, buf: &mut Vec<u8>) -> Result<(bool, bool), ()> {
        match self {
            Self::Index { reader, .. } => {
                let r = reader.as_mut().ok_or(())?;
                read_bounded_line(r, buf, MAX_GIT_LINE_BYTES)
            }
            Self::Worktree(r) => read_bounded_line(r, buf, MAX_GIT_LINE_BYTES),
        }
    }
}

/// Monotonic O(1)-memory postimage reader that seeds [`RustLexState`] at hunk `new_start > 1`.
pub(crate) struct RustPostimageSeeder<'a> {
    repo_root: &'a Path,
    source: PostimageSource,
    seed_cap_bytes: usize,
    rel: Option<String>,
    stream: Option<PostimageStream>,
    failed_reason: Option<&'static str>,
    cur_line: usize,
    state: RustLexState,
    bytes_read: usize,
    buf: Vec<u8>,
    ambiguous_filters: Option<Result<AmbiguousFilterDrivers, &'static str>>,
}

impl<'a> RustPostimageSeeder<'a> {
    pub(crate) fn new(repo_root: &'a Path, source: PostimageSource) -> Self {
        Self {
            repo_root,
            source,
            seed_cap_bytes: MAX_POSTIMAGE_SEED_BYTES,
            rel: None,
            stream: None,
            failed_reason: None,
            cur_line: 1,
            state: RustLexState::default(),
            bytes_read: 0,
            buf: Vec::new(),
            ambiguous_filters: None,
        }
    }

    pub(crate) fn reset_file(&mut self, rel: Option<&str>) {
        self.stream = None;
        self.rel = rel.map(str::to_owned);
        self.failed_reason = None;
        self.cur_line = 1;
        self.state = RustLexState::default();
        self.bytes_read = 0;
    }

    pub(crate) fn seed_for_hunk(
        &mut self,
        target_line: usize,
    ) -> Result<RustLexState, &'static str> {
        if target_line <= 1 {
            return Ok(RustLexState::default());
        }
        if let Some(reason) = self.failed_reason {
            return Err(reason);
        }
        if target_line < self.cur_line {
            self.failed_reason = Some(ERR_SEED_ORDER);
            return Err(ERR_SEED_ORDER);
        }
        if self.cur_line == target_line {
            return Ok(self.state);
        }
        if self.stream.is_none()
            && let Err(reason) = self.open_stream()
        {
            self.failed_reason = Some(reason);
            return Err(reason);
        }
        while self.cur_line < target_line {
            if let Err(reason) = self.advance_one_line() {
                self.failed_reason = Some(reason);
                self.stream = None;
                return Err(reason);
            }
        }
        Ok(self.state)
    }

    fn ambiguous_filter_drivers(&mut self) -> Result<AmbiguousFilterDrivers, &'static str> {
        if let Some(cached) = self.ambiguous_filters {
            return cached;
        }
        let res = query_ambiguous_filter_drivers(self.repo_root);
        self.ambiguous_filters = Some(res);
        res
    }

    fn open_stream(&mut self) -> Result<(), &'static str> {
        let Some(rel) = self.rel.as_deref() else {
            return Err(ERR_SEED_UNREADABLE);
        };
        let stream = match self.source {
            PostimageSource::Worktree => {
                let filter_state = verify_worktree_attrs(self.repo_root, rel)?;
                let drivers = self.ambiguous_filter_drivers()?;
                let ambiguous_active = match filter_state {
                    FilterAttrState::Unset => drivers.unset,
                    FilterAttrState::Unspecified => drivers.unspecified,
                };
                if ambiguous_active {
                    return Err(ERR_SEED_FILTERED);
                }
                let Some(rel) = self.rel.as_deref() else {
                    return Err(ERR_SEED_UNREADABLE);
                };
                let file = open_confined_regular(self.repo_root, rel).ok_or(ERR_SEED_UNREADABLE)?;
                PostimageStream::Worktree(BufReader::new(file))
            }
            PostimageSource::Index => {
                spawn_index_blob(self.repo_root, rel).ok_or(ERR_SEED_UNREADABLE)?
            }
        };
        self.stream = Some(stream);
        Ok(())
    }

    fn advance_one_line(&mut self) -> Result<(), &'static str> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(ERR_SEED_UNREADABLE);
        };
        let (done, hit_cap) = stream
            .read_chunk(&mut self.buf)
            .map_err(|()| ERR_SEED_UNREADABLE)?;
        if done && self.buf.is_empty() {
            return Err(ERR_SEED_UNREADABLE);
        }
        self.bytes_read = self.bytes_read.saturating_add(self.buf.len() + 1);
        if self.bytes_read > self.seed_cap_bytes {
            return Err(ERR_SEED_CAP);
        }
        if !hit_cap {
            let line = String::from_utf8_lossy(&self.buf);
            let _ = self.state.advance_line(&line);
            self.cur_line += 1;
            return Ok(());
        }
        let mut stepper = RustLineStepper::new(self.state);
        let _ = stepper.feed(&self.buf, false);
        loop {
            let (seg_done, seg_cap) = stream
                .read_chunk(&mut self.buf)
                .map_err(|()| ERR_SEED_UNREADABLE)?;
            self.bytes_read = self.bytes_read.saturating_add(self.buf.len());
            if self.bytes_read > self.seed_cap_bytes {
                return Err(ERR_SEED_CAP);
            }
            let _ = stepper.feed(&self.buf, !seg_cap);
            if !seg_cap || seg_done {
                self.state = stepper.finish();
                self.cur_line += 1;
                return Ok(());
            }
        }
    }
}

fn verify_worktree_attrs(repo_root: &Path, rel: &str) -> Result<FilterAttrState, &'static str> {
    let mut cmd = git_clean_cmd(repo_root);
    cmd.args([
        "check-attr",
        "-z",
        "filter",
        "working-tree-encoding",
        "ident",
        "--",
        rel,
    ]);
    let out = cmd.output().map_err(|_| ERR_SEED_FILTERED)?;
    if !out.status.success() {
        return Err(ERR_SEED_FILTERED);
    }
    let Some(body) = out.stdout.strip_suffix(&[0]) else {
        return Err(ERR_SEED_FILTERED);
    };
    let fields: Vec<&[u8]> = body.split(|&b| b == 0).collect();
    let [_, attr0, filter_val, _, attr1, enc_val, _, attr2, ident_val] = fields.as_slice() else {
        return Err(ERR_SEED_FILTERED);
    };
    if *attr0 != b"filter" || *attr1 != b"working-tree-encoding" || *attr2 != b"ident" {
        return Err(ERR_SEED_FILTERED);
    }
    if (*enc_val != b"unspecified" && *enc_val != b"unset")
        || (*ident_val != b"unspecified" && *ident_val != b"unset")
    {
        return Err(ERR_SEED_FILTERED);
    }
    match *filter_val {
        b"unset" => Ok(FilterAttrState::Unset),
        b"unspecified" => Ok(FilterAttrState::Unspecified),
        _ => Err(ERR_SEED_FILTERED),
    }
}

fn query_ambiguous_filter_drivers(
    repo_root: &Path,
) -> Result<AmbiguousFilterDrivers, &'static str> {
    let mut cmd = git_clean_cmd(repo_root);
    cmd.args([
        "config",
        "--null",
        "--get-regexp",
        r"^filter\.(unset|unspecified)\.(clean|process)$",
    ]);
    let out = cmd.output().map_err(|_| ERR_SEED_FILTERED)?;
    match out.status.code() {
        Some(1) if out.stdout.is_empty() => Ok(AmbiguousFilterDrivers {
            unset: false,
            unspecified: false,
        }),
        Some(0) => {
            let Some(body) = out.stdout.strip_suffix(&[0]) else {
                return Err(ERR_SEED_FILTERED);
            };
            if body.is_empty() {
                return Err(ERR_SEED_FILTERED);
            }
            let mut drivers = AmbiguousFilterDrivers {
                unset: false,
                unspecified: false,
            };
            for rec in body.split(|&b| b == 0) {
                let key = rec.split(|&b| b == b'\n').next().unwrap_or(rec);
                if key.starts_with(b"filter.unset.") {
                    drivers.unset = true;
                } else if key.starts_with(b"filter.unspecified.") {
                    drivers.unspecified = true;
                } else {
                    return Err(ERR_SEED_FILTERED);
                }
            }
            Ok(drivers)
        }
        _ => Err(ERR_SEED_FILTERED),
    }
}

fn spawn_index_blob(repo_root: &Path, rel: &str) -> Option<PostimageStream> {
    let mut cmd = git_clean_cmd(repo_root);
    cmd.args(["cat-file", "blob", &format!(":{rel}")]);
    let mut child = cmd.spawn().ok()?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    Some(PostimageStream::Index {
        reader: Some(BufReader::new(stdout)),
        child,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn seeder_reports_explicit_errors_for_cap_filter_and_unreadable_postimage() {
        let td = TempDir::new().expect("tempdir");
        let root = td.path();
        assert!(
            std::process::Command::new("git")
                .current_dir(root)
                .args(["init", "-q"])
                .status()
                .expect("git init")
                .success()
        );
        std::fs::create_dir_all(root.join("src")).unwrap();
        let file = root.join("src/big.rs");
        std::fs::write(&file, "// line\n".repeat(400)).unwrap();

        let mut capped = RustPostimageSeeder::new(root, PostimageSource::Worktree);
        capped.seed_cap_bytes = 512;
        capped.reset_file(Some("src/big.rs"));
        let err = capped.seed_for_hunk(300).expect_err("must hit seed cap");
        assert!(err.contains("64 MiB"), "err={err}");

        let mut missing = RustPostimageSeeder::new(root, PostimageSource::Worktree);
        missing.reset_file(Some("src/nonexistent.rs"));
        let err2 = missing.seed_for_hunk(10).expect_err("missing must fail");
        assert!(err2.contains("cannot read Rust postimage"), "err={err2}");

        std::fs::write(
            root.join(".gitattributes"),
            concat!(
                "src/filtered.rs filter=stripcomment\n",
                "src/utf16.rs working-tree-encoding=UTF-16\n",
                "src/ambig_unset.rs filter=unset\n",
                "src/ambig_unspec.rs filter=unspecified\n",
            ),
        )
        .unwrap();
        std::fs::write(root.join("src/filtered.rs"), "/*\n".repeat(20)).unwrap();
        std::fs::write(root.join("src/utf16.rs"), "// line\n".repeat(20)).unwrap();
        std::fs::write(root.join("src/ambig_unset.rs"), "/*\n".repeat(20)).unwrap();
        std::fs::write(root.join("src/ambig_unspec.rs"), "/*\n".repeat(20)).unwrap();
        let mut filt = RustPostimageSeeder::new(root, PostimageSource::Worktree);
        filt.reset_file(Some("src/filtered.rs"));
        assert_eq!(filt.seed_for_hunk(10), Err(ERR_SEED_FILTERED));
        filt.reset_file(Some("src/utf16.rs"));
        assert_eq!(filt.seed_for_hunk(10), Err(ERR_SEED_FILTERED));
        // Without configured `filter.unset.*` / `filter.unspecified.*` drivers, Git runs no clean filter.
        filt.reset_file(Some("src/ambig_unset.rs"));
        assert!(filt.seed_for_hunk(10).is_ok());
        filt.reset_file(Some("src/ambig_unspec.rs"));
        assert!(filt.seed_for_hunk(10).is_ok());

        // Once `filter.unset.clean` or `filter.unspecified.process` is configured, both fail closed.
        for args in [
            ["config", "filter.unset.clean", "sed 's|/[*]||g'"],
            ["config", "filter.unspecified.process", "cat"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .current_dir(root)
                    .args(args)
                    .status()
                    .expect("git config")
                    .success()
            );
        }
        let mut ambig = RustPostimageSeeder::new(root, PostimageSource::Worktree);
        ambig.reset_file(Some("src/ambig_unset.rs"));
        assert_eq!(ambig.seed_for_hunk(10), Err(ERR_SEED_FILTERED));
        ambig.reset_file(Some("src/ambig_unspec.rs"));
        assert_eq!(ambig.seed_for_hunk(10), Err(ERR_SEED_FILTERED));

        assert_eq!(
            parse_plus_header("+++ \"b/src/a\\t\\\"b.rs\""),
            PlusHeader::Path("src/a\t\"b.rs".to_owned())
        );
        assert!(matches!(
            parse_plus_header("+++ \"b/src/unterminated.rs"),
            PlusHeader::Invalid(_)
        ));
    }
}
