//! Unix parent-directory FD walk and exact OS directory-entry name recovery (`pathKey`
//! provenance): each component is opened without following symlinks and verified against the
//! requested spelling before the leaf is read.

use crate::store::roots::GIT_ENTRY;

use super::{FileSkipReason, map_errno_to_skip};

pub(super) fn walk_to_parent_unix(
    root_fd: &rustix::fd::OwnedFd,
    rel_path: &str,
) -> Result<(rustix::fd::OwnedFd, String, String), FileSkipReason> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
    use rustix::io::dup;

    let mut cur_fd = dup(root_fd).map_err(map_errno_to_skip)?;
    let mut exact_parts = Vec::new();
    let components: Vec<&str> = rel_path.split('/').collect();

    for (idx, comp) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        let st = statat(&cur_fd, *comp, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno_to_skip)?;
        let ftype = FileType::from_raw_mode(st.st_mode);
        if ftype == FileType::Symlink {
            return Err(FileSkipReason::Denied);
        }
        if !is_last && ftype != FileType::Directory {
            return Err(FileSkipReason::Denied);
        }
        let target_id = (i128::from(st.st_dev), u128::from(st.st_ino));
        let exact_name = if is_exact_ascii_case_sensitive_entry(&cur_fd, comp, target_id) {
            (*comp).to_owned()
        } else {
            recover_os_entry_name_fd(&cur_fd, comp, target_id)?
        };
        exact_parts.push(exact_name.clone());
        if is_last {
            return Ok((cur_fd, exact_name, exact_parts.join("/")));
        }
        cur_fd = openat(
            &cur_fd,
            exact_name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno_to_skip)?;
        // A nested `.git` entry marks another repo or worktree; any stat error also denies.
        match statat(&cur_fd, GIT_ENTRY, AtFlags::SYMLINK_NOFOLLOW) {
            Err(e) if e == rustix::io::Errno::NOENT => {}
            _ => return Err(FileSkipReason::Denied),
        }
    }
    Err(FileSkipReason::Denied)
}

/// O(1) dcache-backed exact-spelling proof on case-sensitive Unix filesystems.
///
/// For pure ASCII `comp` containing at least one ASCII letter, flip the first letter's case to
/// form `alt != comp`. On any case-insensitive filesystem, `statat(alt)` resolves to the same
/// `(st_dev, st_ino)` and we fall back to `recover_os_entry_name_fd`. When `statat(alt)` does
/// not match `target_dev_ino`, the directory is provably case-sensitive for `comp` and no
/// Unicode normalization can apply to pure ASCII, so `comp` is guaranteed to be the exact OS name.
fn is_exact_ascii_case_sensitive_entry(
    parent_fd: &rustix::fd::OwnedFd,
    comp: &str,
    target_dev_ino: (i128, u128),
) -> bool {
    use rustix::fs::{AtFlags, statat};

    if !comp.is_ascii() {
        return false;
    }
    let Some(letter_pos) = comp.bytes().position(|b| b.is_ascii_alphabetic()) else {
        return false;
    };
    let mut alt = comp.as_bytes().to_vec();
    alt[letter_pos] ^= 0x20;
    let Ok(alt_str) = std::str::from_utf8(&alt) else {
        return false;
    };
    match statat(parent_fd, alt_str, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => (i128::from(st.st_dev), u128::from(st.st_ino)) != target_dev_ino,
        Err(rustix::io::Errno::NOENT) => true,
        Err(_) => false,
    }
}

#[cfg(test)]
use std::cell::Cell;

#[cfg(test)]
thread_local! {
    static SIBLING_STATS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
fn record_sibling_stat() {
    SIBLING_STATS.with(|count| count.set(count.get().saturating_add(1)));
}

fn recover_os_entry_name_fd(
    parent_fd: &rustix::fd::OwnedFd,
    requested: &str,
    target_dev_ino: (i128, u128),
) -> Result<String, FileSkipReason> {
    use rustix::fs::{AtFlags, Dir, FileType, statat};

    // Exact spelling is the overwhelmingly common case: scan names only, and never stat a
    // preceding sibling. This is also the first `pathKey` candidate when the OS resolved a
    // different spelling on a case-insensitive or normalizing filesystem.
    let mut dir = Dir::read_from(parent_fd).map_err(map_errno_to_skip)?;
    for entry in dir.by_ref() {
        let entry = entry.map_err(map_errno_to_skip)?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name == requested {
            return Ok(name.to_owned());
        }
    }

    // Only a miss needs identity recovery. `Dir::read_from` opens an independent directory
    // description, so the second pass starts at the first entry even though the first reached
    // EOF; keep exact spelling precedence if it appears during the race window.
    let mut dir = Dir::read_from(parent_fd).map_err(map_errno_to_skip)?;
    let mut same_handle: Vec<String> = Vec::new();
    for entry in dir.by_ref() {
        let entry = entry.map_err(map_errno_to_skip)?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name == "." || name == ".." {
            continue;
        }
        if name == requested {
            return Ok(name.to_owned());
        }
        #[cfg(test)]
        record_sibling_stat();
        if let Ok(st) = statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) != FileType::Symlink
            && (i128::from(st.st_dev), u128::from(st.st_ino)) == target_dev_ino
        {
            same_handle.push(name.to_owned());
        }
    }
    if same_handle.len() == 1 {
        return Ok(same_handle.remove(0));
    }
    Err(FileSkipReason::Denied)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup fails loudly")]
mod tests {
    use std::path::Path;

    use rustix::fs::{AtFlags, Mode, OFlags, open, statat};
    use tempfile::TempDir;

    use super::{FileSkipReason, SIBLING_STATS, recover_os_entry_name_fd};

    fn open_dir(path: &Path) -> rustix::fd::OwnedFd {
        open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    fn dev_ino(fd: &rustix::fd::OwnedFd, name: &str) -> (i128, u128) {
        let st = statat(fd, name, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        (i128::from(st.st_dev), u128::from(st.st_ino))
    }

    fn exact_stats() -> usize {
        SIBLING_STATS.with(|count| count.replace(0))
    }

    #[test]
    fn exact_spelling_does_not_stat_preceding_siblings() {
        let tmp = TempDir::new().unwrap();
        for i in 0..128 {
            std::fs::write(tmp.path().join(format!("file_{i:03}.rs")), b"x").unwrap();
        }
        let fd = open_dir(tmp.path());
        let target = dev_ino(&fd, "file_063.rs");

        let found = recover_os_entry_name_fd(&fd, "file_063.rs", target).unwrap();
        assert_eq!(found, "file_063.rs");
        assert_eq!(
            exact_stats(),
            0,
            "an exact OS spelling must not stat preceding siblings"
        );
    }

    #[test]
    #[ignore = "A5 comparison benchmark"]
    fn exact_spelling_scaling_benchmark() {
        let tmp = TempDir::new().unwrap();
        for i in 0..4096 {
            std::fs::write(tmp.path().join(format!("file_{i:04}.rs")), b"x").unwrap();
        }
        let fd = open_dir(tmp.path());
        let target = dev_ino(&fd, "file_2047.rs");
        for _ in 0..200 {
            assert_eq!(
                recover_os_entry_name_fd(&fd, "file_2047.rs", target).unwrap(),
                "file_2047.rs"
            );
        }
    }

    #[test]
    fn alias_spelling_uses_a_fresh_pass_and_keeps_ambiguity_closed() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("actual.rs"), b"x").unwrap();
        std::fs::hard_link(tmp.path().join("actual.rs"), tmp.path().join("alias.rs")).unwrap();
        let fd = open_dir(tmp.path());
        let target = dev_ino(&fd, "actual.rs");

        // The exact name wins even though a second hard link has the same identity.
        assert_eq!(
            recover_os_entry_name_fd(&fd, "actual.rs", target).unwrap(),
            "actual.rs"
        );
        exact_stats();

        // A miss may recover one alias through the second, freshly opened pass.
        std::fs::remove_file(tmp.path().join("alias.rs")).unwrap();
        assert_eq!(
            recover_os_entry_name_fd(&fd, "missing.rs", target).unwrap(),
            "actual.rs"
        );
        assert!(exact_stats() > 0, "the alias pass must inspect candidates");

        // Two aliases are ambiguous and never guessed.
        std::fs::hard_link(tmp.path().join("actual.rs"), tmp.path().join("alias.rs")).unwrap();
        assert_eq!(
            recover_os_entry_name_fd(&fd, "missing.rs", target),
            Err(FileSkipReason::Denied)
        );
    }
}
