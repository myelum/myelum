//! Bounded, root-confined 4 KiB import/module-mention scanner for Q16 blast coupling.
//!
//! Purely read-only: walks directories relative to `RootHandle` with `O_NOFOLLOW | O_DIRECTORY`
//! (caching opened parent directory descriptors per call), reads at most 4 KiB per file into a
//! stack buffer (never `read_to_end`), and respects the interactive `L2_SERVICE_DEADLINE`.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::core::impact_heat::{SeedImportCoupling, for_each_ident_token};
use crate::source::SourceEngine;
use crate::source::paths::{is_excluded_relative_path, validate_rel_path_syntax};

/// Maximum indexed source files scanned for reverse module-stem mentions per request.
const MAX_IMPORT_SCAN_FILES: usize = 384;
/// Fixed header prefix size scanned per file (covers top-of-file `use`/`mod`/`import` blocks).
const IMPORT_HEADER_BYTES: usize = 2_048;

impl SourceEngine {
    /// Collects forward `use`/`mod` imports from `seed_text` (zero disk I/O) and, when
    /// `scan_reverse` is true, bounded root-confined 2 KiB reverse module-stem mentions.
    #[must_use]
    pub fn collect_seed_import_coupling(
        &self,
        seed_path: &str,
        seed_text: Option<&str>,
        graph_paths: &[String],
        scan_reverse: bool,
        deadline: Instant,
    ) -> SeedImportCoupling {
        let mut out = SeedImportCoupling::default();
        if let Some(text) = seed_text {
            out.forward_imports = extract_forward_imports(seed_path, text, graph_paths);
        }
        if !scan_reverse {
            return out;
        }
        let Some(seed_stem) = non_hub_file_stem(seed_path) else {
            return out;
        };
        if seed_stem.len() < 3 || Instant::now() >= deadline {
            return out;
        }
        out.reverse_mentions =
            self.scan_reverse_stem_mentions(seed_path, seed_stem.as_bytes(), graph_paths, deadline);
        out
    }

    #[cfg(unix)]
    fn scan_reverse_stem_mentions(
        &self,
        seed_path: &str,
        needle: &[u8],
        graph_paths: &[String],
        deadline: Instant,
    ) -> Vec<u32> {
        use rustix::fd::OwnedFd;
        use rustix::fs::{FileType, Mode, OFlags, fstat, openat};

        let mut dir_cache: BTreeMap<&str, Option<OwnedFd>> = BTreeMap::new();
        let mut buf = [0_u8; IMPORT_HEADER_BYTES];
        let mut hits = Vec::new();
        let mut scanned = 0usize;

        for (idx, path) in graph_paths.iter().enumerate() {
            if scanned >= MAX_IMPORT_SCAN_FILES {
                break;
            }
            if scanned & 31 == 0 && Instant::now() >= deadline {
                break;
            }
            if path == seed_path || !same_import_language(seed_path, path) {
                continue;
            }
            if validate_rel_path_syntax(path).is_err() || is_excluded_relative_path(path) {
                continue;
            }
            scanned += 1;

            let (dir, leaf) = match path.rsplit_once('/') {
                Some((d, l)) => (d, l),
                None => ("", path.as_str()),
            };
            let parent_fd = if dir.is_empty() {
                Some(self.root.dir_fd())
            } else {
                dir_cache
                    .entry(dir)
                    .or_insert_with(|| open_confined_dir(self.root.dir_fd(), dir))
                    .as_ref()
                    .map(rustix::fd::AsFd::as_fd)
            };
            let Some(pfd) = parent_fd else {
                continue;
            };
            let Ok(fd) = openat(
                pfd,
                leaf,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                continue;
            };
            let Ok(st) = fstat(&fd) else {
                continue;
            };
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                continue;
            }
            let mut file = std::fs::File::from(fd);
            let n = read_prefix_nonblocking(&mut file, &mut buf);
            if n > 0 && contains_whole_word(&buf[..n], needle) {
                hits.push(u32::try_from(idx).unwrap_or(u32::MAX));
            }
        }
        hits
    }

    #[cfg(not(unix))]
    fn scan_reverse_stem_mentions(
        &self,
        seed_path: &str,
        needle: &[u8],
        graph_paths: &[String],
        deadline: Instant,
    ) -> Vec<u32> {
        use crate::source::paths::read_confined_file;

        let mut hits = Vec::new();
        let mut scanned = 0usize;
        for (idx, path) in graph_paths.iter().enumerate() {
            if scanned >= MAX_IMPORT_SCAN_FILES || Instant::now() >= deadline {
                break;
            }
            if path == seed_path || !same_import_language(seed_path, path) {
                continue;
            }
            scanned += 1;
            if let Ok(read) = read_confined_file(&self.root, path, false, None) {
                let slice = &read.bytes[..read.bytes.len().min(IMPORT_HEADER_BYTES)];
                if contains_whole_word(slice, needle) {
                    hits.push(u32::try_from(idx).unwrap_or(u32::MAX));
                }
            }
        }
        hits
    }
}

#[cfg(unix)]
fn open_confined_dir(
    root_fd: rustix::fd::BorrowedFd<'_>,
    rel_dir: &str,
) -> Option<rustix::fd::OwnedFd> {
    use rustix::fd::AsFd;
    use rustix::fs::{Mode, OFlags, openat};

    let mut cur: Option<rustix::fd::OwnedFd> = None;
    for comp in rel_dir.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return None;
        }
        let parent = cur.as_ref().map_or(root_fd, AsFd::as_fd);
        let next = openat(
            parent,
            comp,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        cur = Some(next);
    }
    cur
}

#[cfg(unix)]
fn read_prefix_nonblocking(file: &mut std::fs::File, buf: &mut [u8]) -> usize {
    use std::io::Read;
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    total
}

fn extract_forward_imports(seed_path: &str, seed_text: &str, graph_paths: &[String]) -> Vec<u32> {
    let prefix = &seed_text.as_bytes()[..seed_text.len().min(IMPORT_HEADER_BYTES * 2)];
    let mut stem_to_idxs: BTreeMap<&[u8], Vec<u32>> = BTreeMap::new();
    for (idx, path) in graph_paths.iter().enumerate() {
        if path == seed_path {
            continue;
        }
        if let Some(stem) = non_hub_file_stem(path)
            && stem.len() >= 3
        {
            stem_to_idxs
                .entry(stem.as_bytes())
                .or_default()
                .push(u32::try_from(idx).unwrap_or(u32::MAX));
        }
    }

    let mut hits = Vec::new();
    let mut in_use_block = false;
    for line in prefix.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_start(line);
        let starts_import = trimmed.starts_with(b"use ")
            || trimmed.starts_with(b"pub use ")
            || trimmed.starts_with(b"pub(crate) use ")
            || trimmed.starts_with(b"pub(super) use ")
            || trimmed.starts_with(b"mod ")
            || trimmed.starts_with(b"pub mod ")
            || trimmed.starts_with(b"pub(crate) mod ")
            || trimmed.starts_with(b"import ")
            || trimmed.starts_with(b"from ");
        if !starts_import && !in_use_block {
            continue;
        }
        if starts_import && !trimmed.contains(&b';') && trimmed.contains(&b'{') {
            in_use_block = true;
        }
        for_each_ident_token(trimmed, |tok| {
            if let Some(idxs) = stem_to_idxs.get(tok)
                && idxs.len() <= 4
            {
                hits.extend_from_slice(idxs);
            }
        });
        if in_use_block && trimmed.contains(&b';') {
            in_use_block = false;
        }
    }
    hits.sort_unstable();
    hits.dedup();
    hits
}

fn trim_ascii_start(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

fn non_hub_file_stem(path: &str) -> Option<&str> {
    let file = path.rsplit('/').next().unwrap_or(path);
    let stem = file.rsplit_once('.').map_or(file, |(s, _)| s);
    if matches!(
        stem,
        "mod" | "lib" | "main" | "index" | "__init__" | "test" | "tests"
    ) {
        None
    } else {
        Some(stem)
    }
}

fn same_import_language(seed_path: &str, candidate: &str) -> bool {
    match (import_lang_family(seed_path), import_lang_family(candidate)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn import_lang_family(path: &str) -> Option<u8> {
    if path.ends_with(".rs") {
        Some(1)
    } else if path.ends_with(".py") {
        Some(2)
    } else if path.ends_with(".ts")
        || path.ends_with(".tsx")
        || path.ends_with(".js")
        || path.ends_with(".jsx")
    {
        Some(3)
    } else if path.ends_with(".go") {
        Some(4)
    } else {
        None
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_whole_word(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let last_pos = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_pos {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            let left_ok = i == 0 || !is_ident_byte(haystack[i - 1]);
            let right_ok =
                i + needle.len() == haystack.len() || !is_ident_byte(haystack[i + needle.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}
