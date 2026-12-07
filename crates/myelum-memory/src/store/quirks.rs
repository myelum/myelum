//! RT10a: owner-maintained machine quirks in `<data_dir>/machine-quirks.json` (private 0600).
//! One list per machine, inert text, written under `<data_dir>/quirks.lock` by atomic replace.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    ensure_private_dir, open_lock_file, open_private_file_create, sync_dir, verify_private_path,
};
use crate::contract::fields::validate_text;
use crate::contract::{
    DomainError, ErrorCode, MAX_QUIRK_TAG_LEN, MAX_QUIRK_TAGS, MAX_QUIRK_TEXT, QuirkItem,
    detect_secret,
};

/// Maximum quirks stored on one machine.
pub const MAX_QUIRKS: usize = 64;

const FILE_NAME: &str = "machine-quirks.json";
/// Fixed temp name: writers hold the lock, so a leftover is from a crash and is replaced.
const TEMP_NAME: &str = ".machine-quirks.json.tmp";
const LOCK_NAME: &str = "quirks.lock";
const FORMAT_VERSION: u32 = 1;
/// Read cap; 64 maximal items stay far below it.
const MAX_FILE_BYTES: u64 = 256 * 1024;
/// Length of `Q-` plus 8 hex digits.
const MAX_ID_BYTES: usize = 10;
/// Longest stored `addedAt` text accepted.
const MAX_ADDED_AT_BYTES: usize = 32;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuirksFile {
    version: u32,
    items: Vec<QuirkItem>,
}

/// Loads the stored quirks, oldest first. A missing file is an empty list. Any other unsafe,
/// unreadable or malformed file is an error, so a write never replaces what it cannot read.
pub fn load_quirks(data_dir: &Path) -> Result<Vec<QuirkItem>, DomainError> {
    let path = data_dir.join(FILE_NAME);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(io_error("failed to inspect machine quirks file")),
        Ok(_) => verify_private_path(&path, false)?,
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| io_error("failed to read machine quirks file"))?;
    parse_quirks(&bytes).ok_or_else(|| {
        DomainError::new(
            ErrorCode::Corrupt,
            "machine-quirks.json in the data directory is corrupt or unsupported",
        )
    })
}

fn parse_quirks(bytes: &[u8]) -> Option<Vec<QuirkItem>> {
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return None;
    }
    let file: QuirksFile = serde_json::from_slice(bytes).ok()?;
    let supported = file.version == FORMAT_VERSION
        && file.items.len() <= MAX_QUIRKS
        && file.items.iter().all(is_bounded);
    supported.then_some(file.items)
}

/// Re-applies the size and control-character bounds, so a hand edit cannot push oversize or
/// terminal-control text into later output. Stored rows are not re-screened for secrets.
fn is_bounded(item: &QuirkItem) -> bool {
    let within = |value: &str, max| validate_text(value, "quirk", max, false, false).is_ok();
    within(&item.id, MAX_ID_BYTES)
        && within(&item.added_at, MAX_ADDED_AT_BYTES)
        && within(&item.text, MAX_QUIRK_TEXT)
        && item.tags.len() <= MAX_QUIRK_TAGS
        && item.tags.iter().all(|tag| within(tag, MAX_QUIRK_TAG_LEN))
}

/// Runs one read-modify-write under the quirks lock. An error from `mutate`, or an unchanged
/// list, leaves the file untouched.
pub fn update_quirks<T>(
    data_dir: &Path,
    mutate: impl FnOnce(&mut Vec<QuirkItem>) -> Result<T, DomainError>,
) -> Result<T, DomainError> {
    ensure_private_dir(data_dir)?;
    let lock_file = open_lock_file(&data_dir.join(LOCK_NAME), false)?;
    lock_file
        .lock()
        .map_err(|_| DomainError::new(ErrorCode::Busy, "failed acquiring machine quirks lock"))?;
    let mut items = load_quirks(data_dir)?;
    let before = items.clone();
    let out = mutate(&mut items)?;
    if items != before {
        save_quirks(data_dir, items)?;
    }
    Ok(out)
}

/// Temp file, fsync, rename over the target, directory fsync. Call only while holding the lock.
fn save_quirks(data_dir: &Path, items: Vec<QuirkItem>) -> Result<(), DomainError> {
    let tmp = data_dir.join(TEMP_NAME);
    if let Err(e) = fs::remove_file(&tmp)
        && e.kind() != ErrorKind::NotFound
    {
        return Err(io_error("failed to clear stale machine quirks temp file"));
    }
    let file = QuirksFile {
        version: FORMAT_VERSION,
        items,
    };
    let bytes = serde_json::to_vec_pretty(&file)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "quirks serialization failed"))?;
    let mut staged = open_private_file_create(&tmp, true)?;
    staged
        .write_all(&bytes)
        .and_then(|()| staged.sync_all())
        .and_then(|()| fs::rename(&tmp, data_dir.join(FILE_NAME)))
        .map_err(|_| {
            let _ = fs::remove_file(&tmp);
            io_error("failed to replace machine quirks file")
        })?;
    sync_dir(data_dir)
}

/// Appends a quirk, or returns the stored one when the same text and tags already exist.
pub fn insert_quirk(
    items: &mut Vec<QuirkItem>,
    text: &str,
    tags: &[String],
    added_at: String,
) -> Result<QuirkItem, DomainError> {
    let mut values = std::iter::once(text).chain(tags.iter().map(String::as_str));
    if values.any(|value| detect_secret(value).is_some()) {
        return Err(DomainError::new(
            ErrorCode::SecretBlocked,
            "quirk text or tag looks like a credential",
        ));
    }
    let id = quirk_id(text);
    if let Some(found) = items.iter().find(|item| item.id == id) {
        if found.text == text && found.tags == tags {
            return Ok(found.clone());
        }
        return Err(DomainError::new(
            ErrorCode::Conflict,
            format!("quirk {id} already exists with different text or tags; remove it first"),
        ));
    }
    if items.len() >= MAX_QUIRKS {
        return Err(DomainError::new(
            ErrorCode::CapacityLimit,
            format!("machine quirks are limited to {MAX_QUIRKS}; remove one first"),
        ));
    }
    let item = QuirkItem {
        id,
        text: text.to_owned(),
        tags: tags.to_vec(),
        added_at,
    };
    items.push(item.clone());
    Ok(item)
}

/// Removes the quirk with `id` and returns it, so the caller can show what was deleted.
pub fn delete_quirk(items: &mut Vec<QuirkItem>, id: &str) -> Result<QuirkItem, DomainError> {
    let at = items
        .iter()
        .position(|item| item.id == id)
        .ok_or_else(|| DomainError::new(ErrorCode::NotFound, format!("no machine quirk {id}")))?;
    Ok(items.remove(at))
}

/// `Q-` plus the first 8 hex digits of SHA-256 over the exact text bytes.
fn quirk_id(text: &str) -> String {
    format!("Q-{}", hex::encode(&Sha256::digest(text.as_bytes())[..4]))
}

fn io_error(message: &'static str) -> DomainError {
    DomainError::new(ErrorCode::IoError, message)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test helpers may panic on failure"
    )]

    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;

    const AT: &str = "2026-11-26T13:33:20Z";

    fn data_dir() -> (TempDir, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let data = tmp.path().join("data");
        ensure_private_dir(&data).unwrap();
        (tmp, data)
    }

    fn add(data: &Path, text: &str) -> Result<QuirkItem, DomainError> {
        update_quirks(data, |items| insert_quirk(items, text, &[], AT.to_owned()))
    }

    fn texts(data: &Path) -> Vec<String> {
        load_quirks(data)
            .unwrap()
            .into_iter()
            .map(|item| item.text)
            .collect()
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        let _ = fs::remove_file(path);
        open_private_file_create(path, true)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    fn stored(version: u32, texts: &[String]) -> Vec<u8> {
        let items: Vec<_> = texts
            .iter()
            .map(|t| serde_json::json!({ "id": quirk_id(t), "text": t, "addedAt": AT }))
            .collect();
        serde_json::to_vec(&serde_json::json!({ "version": version, "items": items })).unwrap()
    }

    #[test]
    fn stale_temp_from_a_crash_is_ignored_then_replaced() {
        let (_tmp, data) = data_dir();
        add(&data, "first").unwrap();
        write_private(&data.join(TEMP_NAME), b"{\"version\":1,\"it");
        assert_eq!(texts(&data), ["first"]);
        add(&data, "second").unwrap();
        assert_eq!(texts(&data), ["first", "second"]);
        assert!(!data.join(TEMP_NAME).exists());
    }

    #[test]
    fn a_failed_stage_or_mutation_keeps_the_stored_bytes() {
        let (_tmp, data) = data_dir();
        add(&data, "kept").unwrap();
        let before = fs::read(data.join(FILE_NAME)).unwrap();

        // The mutation changed the list, then failed (for example an over-budget receipt).
        let refused: Result<(), _> = update_quirks(&data, |items| {
            items.clear();
            Err(io_error("refused"))
        });
        assert!(refused.is_err());
        assert_eq!(fs::read(data.join(FILE_NAME)).unwrap(), before);

        // The temp path cannot be cleared or created.
        fs::create_dir(data.join(TEMP_NAME)).unwrap();
        assert_eq!(add(&data, "lost").unwrap_err().code, ErrorCode::IoError);
        assert_eq!(fs::read(data.join(FILE_NAME)).unwrap(), before);
    }

    #[test]
    fn a_failed_rename_leaves_no_temp_file() {
        let (_tmp, data) = data_dir();
        let target = data.join(FILE_NAME);
        // The target turns into a directory between the read and the replace.
        let result = update_quirks(&data, |items| {
            fs::create_dir(&target).unwrap();
            insert_quirk(items, "never lands", &[], AT.to_owned())
        });
        assert_eq!(result.unwrap_err().code, ErrorCode::IoError);
        assert!(!data.join(TEMP_NAME).exists());
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_targets_are_refused_and_links_are_never_written_through() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let (tmp, data) = data_dir();
        let target = data.join(FILE_NAME);
        let outside = tmp.path().join("outside.json");
        write_private(&outside, &stored(1, &["elsewhere".to_owned()]));
        let outside_bytes = fs::read(&outside).unwrap();

        symlink(&outside, &target).unwrap();
        assert_eq!(
            load_quirks(&data).unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            add(&data, "x").unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        assert!(fs::symlink_metadata(&target).unwrap().is_symlink());
        fs::remove_file(&target).unwrap();

        // Swapped to a link after the read: the rename replaces the link, not its destination.
        update_quirks(&data, |items| {
            symlink(&outside, &target).unwrap();
            insert_quirk(items, "mine", &[], AT.to_owned())
        })
        .unwrap();
        assert!(fs::symlink_metadata(&target).unwrap().is_file());
        assert_eq!(texts(&data), ["mine"]);

        // A planted temp link is removed, not followed.
        symlink(&outside, data.join(TEMP_NAME)).unwrap();
        add(&data, "second").unwrap();
        assert_eq!(fs::read(&outside).unwrap(), outside_bytes);

        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            load_quirks(&data).unwrap_err().code,
            ErrorCode::PermissionDenied
        );

        let linked_dir = tmp.path().join("linked");
        symlink(&data, &linked_dir).unwrap();
        assert_eq!(
            add(&linked_dir, "x").unwrap_err().code,
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn stored_rows_are_held_to_the_wire_bounds() {
        let (_tmp, data) = data_dir();
        let target = data.join(FILE_NAME);
        let numbered = |n: usize| (0..n).map(|i| format!("quirk {i}")).collect::<Vec<_>>();

        for ok in [
            stored(1, &numbered(MAX_QUIRKS - 1)),
            stored(1, &numbered(MAX_QUIRKS)),
            stored(1, &["a".repeat(MAX_QUIRK_TEXT)]),
        ] {
            write_private(&target, &ok);
            load_quirks(&data).unwrap();
        }
        let mut oversize = stored(1, &[]);
        oversize.resize(usize::try_from(MAX_FILE_BYTES).unwrap() + 1, b' ');
        for bad in [
            stored(1, &numbered(MAX_QUIRKS + 1)),
            stored(1, &["a".repeat(MAX_QUIRK_TEXT + 1)]),
            stored(1, &["escape \u{1b}[2J".to_owned()]),
            stored(2, &[]),
            br#"{"version":1,"items":[],"later":true}"#.to_vec(),
            oversize,
        ] {
            write_private(&target, &bad);
            assert_eq!(load_quirks(&data).unwrap_err().code, ErrorCode::Corrupt);
            assert_eq!(add(&data, "x").unwrap_err().code, ErrorCode::Corrupt);
            assert_eq!(fs::read(&target).unwrap(), bad);
        }
    }

    #[test]
    fn an_id_collision_is_a_conflict_not_an_overwrite() {
        let other = QuirkItem {
            id: quirk_id("new text"),
            text: "different text".to_owned(),
            tags: vec![],
            added_at: AT.to_owned(),
        };
        let mut items = vec![other.clone()];
        let err = insert_quirk(&mut items, "new text", &[], AT.to_owned()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Conflict);
        assert_eq!(items, [other]);
    }

    fn add_eight(data: &Path, writer: usize) {
        for n in 0..8 {
            add(data, &format!("writer {writer} item {n}")).unwrap();
        }
    }

    #[test]
    fn concurrent_writers_lose_no_item() {
        let (_tmp, data) = data_dir();
        std::thread::scope(|scope| {
            for writer in 0..8 {
                let data = &data;
                scope.spawn(move || add_eight(data, writer));
            }
        });
        assert_eq!(load_quirks(&data).unwrap().len(), MAX_QUIRKS);
    }
}
