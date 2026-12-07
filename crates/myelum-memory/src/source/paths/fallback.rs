//! Non-Unix path-based confinement fallback: exact directory-entry spelling recovery,
//! symlink/reparse rejection, bounded verified reads, and before/after identity checks.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use super::{
    ConfinedFileStat, FileSkipReason, IgnoreCheck, MAX_SOURCE_FILE_BYTES, RootHandle,
    VerifiedFileRead, check_resolved_key, handle_identity, map_io_to_skip, metadata_mtime_ns,
};
use crate::source::policy::is_reparse_or_symlink;
use crate::store::roots::has_git_entry;

pub(super) fn stat_confined_fallback(
    root: &Path,
    rel_path: &str,
) -> Result<ConfinedFileStat, FileSkipReason> {
    let (full_path, exact_key) = resolve_confined_fallback(root, rel_path)?;
    if exact_key != rel_path {
        return Err(FileSkipReason::Denied);
    }
    let meta = fs::symlink_metadata(&full_path).map_err(map_io_to_skip)?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(FileSkipReason::Denied);
    }
    Ok(ConfinedFileStat {
        size: meta.len(),
        mtime_ns: metadata_mtime_ns(&meta),
        handle_identity: handle_identity(&meta, &exact_key),
    })
}

pub(super) fn read_confined_fallback(
    root: &RootHandle,
    rel_path: &str,
    require_utf8: bool,
    mut ignore_check: IgnoreCheck<'_>,
) -> Result<VerifiedFileRead, FileSkipReason> {
    let (full_path, exact_key) = resolve_confined_fallback(root.path(), rel_path)?;
    check_resolved_key(&exact_key, root.path(), &mut ignore_check)?;
    let meta_path = fs::symlink_metadata(&full_path).map_err(map_io_to_skip)?;
    if is_reparse_or_symlink(&meta_path) || !meta_path.is_file() {
        return Err(FileSkipReason::Denied);
    }
    if meta_path.len() > MAX_SOURCE_FILE_BYTES {
        return Err(FileSkipReason::TooLarge);
    }
    let file = File::open(&full_path).map_err(map_io_to_skip)?;
    let before = file.metadata().map_err(map_io_to_skip)?;
    if is_reparse_or_symlink(&before) || !before.is_file() {
        return Err(FileSkipReason::Denied);
    }
    if before.len() > MAX_SOURCE_FILE_BYTES {
        return Err(FileSkipReason::TooLarge);
    }
    let before_id = handle_identity(&before, &exact_key);
    let before_mtime = metadata_mtime_ns(&before);
    let before_size = before.len();

    let mut buf = Vec::with_capacity(usize::try_from(before_size).unwrap_or(0).min(65_536));
    let mut handle = file.take(MAX_SOURCE_FILE_BYTES + 1);
    handle.read_to_end(&mut buf).map_err(map_io_to_skip)?;
    if (buf.len() as u64) > MAX_SOURCE_FILE_BYTES {
        return Err(FileSkipReason::TooLarge);
    }
    let file = handle.into_inner();
    let after = file.metadata().map_err(map_io_to_skip)?;
    let path_after = fs::symlink_metadata(&full_path).map_err(map_io_to_skip)?;
    if is_reparse_or_symlink(&path_after) {
        return Err(FileSkipReason::Denied);
    }
    if handle_identity(&after, &exact_key) != before_id
        || handle_identity(&path_after, &exact_key) != before_id
        || after.len() != before_size
        || (buf.len() as u64) != before_size
        || metadata_mtime_ns(&after) != before_mtime
    {
        return Err(FileSkipReason::Raced);
    }
    if require_utf8 && std::str::from_utf8(&buf).is_err() {
        return Err(FileSkipReason::NonUtf8);
    }
    Ok(VerifiedFileRead {
        path_key: exact_key,
        handle_identity: before_id,
        size: before_size,
        mtime_ns: before_mtime,
        bytes: buf,
    })
}

pub(super) fn resolve_confined_fallback(
    root: &Path,
    rel_path: &str,
) -> Result<(PathBuf, String), FileSkipReason> {
    let mut cur = root.to_path_buf();
    let mut exact_parts = Vec::new();
    let components: Vec<&str> = rel_path.split('/').collect();
    for (idx, comp) in components.iter().enumerate() {
        let candidate = cur.join(comp);
        let lmeta = fs::symlink_metadata(&candidate).map_err(map_io_to_skip)?;
        if is_reparse_or_symlink(&lmeta) {
            return Err(FileSkipReason::Denied);
        }
        let is_last = idx + 1 == components.len();
        if !is_last && !lmeta.is_dir() {
            return Err(FileSkipReason::Denied);
        }
        let exact_name = recover_os_entry_name_path(&cur, comp)?;
        exact_parts.push(exact_name.clone());
        cur.push(exact_name);
        if !is_last && has_git_entry(&cur) {
            return Err(FileSkipReason::Denied);
        }
    }
    Ok((cur, exact_parts.join("/")))
}

fn recover_os_entry_name_path(parent: &Path, requested: &str) -> Result<String, FileSkipReason> {
    let mut ci_matches = Vec::new();
    for entry in fs::read_dir(parent).map_err(map_io_to_skip)? {
        let entry = entry.map_err(map_io_to_skip)?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name == requested {
            return Ok(name);
        }
        if name.eq_ignore_ascii_case(requested) {
            ci_matches.push(name);
        }
    }
    if ci_matches.len() == 1 {
        Ok(ci_matches.remove(0))
    } else {
        Err(FileSkipReason::Denied)
    }
}
