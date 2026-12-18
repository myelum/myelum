//! Optional checkpointing for clients that cannot keep their own snapshot.
//! Locks and delivery state live outside the authoritative database and backups.
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use super::cli_ops::{emit_domain_error, new_uuid_v4, write_stdout};
use crate::app::{AppDispatcher, SystemClock};
use crate::contract::{
    DomainError, ErrorCode, OperationV1, RequestBudget, RequestV1, SyncArgs, WIRE_VERSION,
    validate_request,
};
use crate::store::{
    ensure_private_dir, open_lock_file, open_private_file_create, resolve_data_dir,
    resolve_registered_root, sync_dir, verify_private_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    since: String,
    cursor: Option<String>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FileStamp {
    ino: u64,
    len: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    ctime_secs: i64,
    ctime_nanos: u32,
    head_sig: Vec<u8>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FastStatCache {
    checkpoint_name: String,
    since: String,
    ledger: FileStamp,
    wal: Option<FileStamp>,
}

#[derive(Deserialize)]
struct Packet {
    data: Position,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Position {
    snapshot: String,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct FullPacket {
    data: FullPosition,
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FullPosition {
    snapshot: String,
    next_cursor: Option<String>,
    #[serde(default)]
    items: Vec<serde_json::Value>,
}

/// Uncommitted in-process sync result; call `commit()` ONLY after emitting to stdout.
pub struct SyncPollPending {
    pub items: Vec<serde_json::Value>,
    pub truncated: bool,
    dir: PathBuf,
    path: PathBuf,
    fast_path: PathBuf,
    name: String,
    ledger_db: PathBuf,
    next: Checkpoint,
    changed: bool,
    _lock: File,
}

impl SyncPollPending {
    /// Atomically advance the session sync checkpoint and update the fast-stat cache.
    pub fn commit(self) -> Result<(), DomainError> {
        if self.changed {
            publish(&self.dir, &self.path, &self.next)?;
        }
        if self.next.cursor.is_none() {
            write_fast_stat(
                &self.dir,
                &self.fast_path,
                &self.name,
                &self.next.since,
                &self.ledger_db,
            );
        }
        Ok(())
    }
}

fn invalid() -> DomainError {
    DomainError::new(
        ErrorCode::StaleCursor,
        "invalid sync checkpoint; start a new session",
    )
}
fn io_error() -> DomainError {
    DomainError::new(ErrorCode::IoError, "sync checkpoint I/O failed")
}

fn read(path: &Path) -> Result<Option<Checkpoint>, DomainError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(io_error()),
        Ok(_) => verify_private_path(path, false)?,
    }
    let file = File::open(path).map_err(|_| io_error())?;
    if file.metadata().map_err(|_| io_error())?.len() > 1024 {
        return Err(invalid());
    }
    serde_json::from_reader(file.take(1025))
        .map(Some)
        .map_err(|_| invalid())
}

fn publish(dir: &Path, path: &Path, checkpoint: &Checkpoint) -> Result<(), DomainError> {
    let temp = dir.join(format!("{}.tmp", new_uuid_v4()));
    let mut f = open_private_file_create(&temp, true)?;
    let result = (|| {
        let bytes = serde_json::to_vec(checkpoint).map_err(|_| io_error())?;
        f.write_all(&bytes)
            .and_then(|()| f.sync_all())
            .map_err(|_| io_error())?;
        drop(f);
        let _write_guard = myelum_core::state_prune::lock_dir_writer(dir);
        fs::rename(&temp, path).map_err(|_| io_error())?;
        drop(_write_guard);
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn wal_path_for(db: &Path) -> PathBuf {
    let mut os = db.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

fn stamp_file(path: &Path, sig_offset: u64, sig_len: usize) -> Option<FileStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut head_sig = Vec::new();
    if meta.len() >= sig_offset.saturating_add(sig_len as u64)
        && f.seek(SeekFrom::Start(sig_offset)).is_ok()
    {
        let mut buf = vec![0u8; sig_len];
        if f.read_exact(&mut buf).is_ok() {
            head_sig = buf;
        }
    }
    #[cfg(unix)]
    let (ino, mtime_secs, mtime_nanos, ctime_secs, ctime_nanos) = {
        use std::os::unix::fs::MetadataExt;
        (
            meta.ino(),
            meta.mtime(),
            u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            meta.ctime(),
            u32::try_from(meta.ctime_nsec()).unwrap_or(0),
        )
    };
    #[cfg(not(unix))]
    let (ino, mtime_secs, mtime_nanos, ctime_secs, ctime_nanos) = {
        let dur = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        (
            0,
            i64::try_from(dur.as_secs()).unwrap_or(0),
            dur.subsec_nanos(),
            0,
            0,
        )
    };
    Some(FileStamp {
        ino,
        len: meta.len(),
        mtime_secs,
        mtime_nanos,
        ctime_secs,
        ctime_nanos,
        head_sig,
    })
}

fn current_db_stamps(ledger_db: &Path) -> Option<(FileStamp, Option<FileStamp>)> {
    let ledger = stamp_file(ledger_db, 24, 4)?;
    let wal_p = wal_path_for(ledger_db);
    let wal = match fs::symlink_metadata(&wal_p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
        Ok(_) => Some(stamp_file(&wal_p, 0, 32)?),
    };
    Some((ledger, wal))
}

fn read_fast_stat(path: &Path) -> Option<FastStatCache> {
    verify_private_path(path, false).ok()?;
    let file = File::open(path).ok()?;
    if file.metadata().ok()?.len() > 2048 {
        return None;
    }
    serde_json::from_reader(file.take(2049)).ok()
}

fn write_fast_stat(dir: &Path, path: &Path, name: &str, since: &str, ledger_db: &Path) {
    let Some((ledger, wal)) = current_db_stamps(ledger_db) else {
        return;
    };
    let cache = FastStatCache {
        checkpoint_name: name.to_owned(),
        since: since.to_owned(),
        ledger,
        wal,
    };
    let Ok(bytes) = serde_json::to_vec(&cache) else {
        return;
    };
    let temp = dir.join(format!("fast-{}.tmp", new_uuid_v4()));
    if let Ok(mut f) = open_private_file_create(&temp, true) {
        if f.write_all(&bytes).is_ok() {
            drop(f);
            let _write_guard = myelum_core::state_prune::lock_dir_writer(dir);
            if fs::rename(&temp, path).is_err() {
                let _ = fs::remove_file(&temp);
            }
        } else {
            let _ = fs::remove_file(&temp);
        }
    }
}

/// Fast-path in-process sync poll for hooks.
/// Returns `Ok(None)` in `< 0.3 ms` (zero SQLite opens) when ledger & WAL stamps match the last
/// settled checkpoint, or when the ledger has no new unseen items.
/// Returns `Ok(Some(pending))` when new items must be emitted; call `pending.commit()` ONLY after
/// stdout flush succeeds.
pub fn poll_in_process_fast(
    root: &Path,
    session: &str,
    limit: usize,
    budget_bytes: usize,
) -> Result<Option<SyncPollPending>, DomainError> {
    let data_dir = resolve_data_dir()?;
    let paths = resolve_registered_root(&data_dir, root)?;
    let dir = data_dir.join("sync-v1");
    let fast_key = hex::encode(Sha256::digest(format!("{}\0{session}", paths.project_key)));
    let fast_path = dir.join(format!("fast-{fast_key}.stat"));

    // Fast path: unchanged ledger + WAL stamps and settled checkpoint -> skip SQLite open.
    if let Some(cached) = read_fast_stat(&fast_path)
        && let Some((ledger_now, wal_now)) = current_db_stamps(&paths.ledger_db)
        && cached.ledger == ledger_now
        && cached.wal == wal_now
    {
        let ckpt_path = dir.join(format!("{}.json", cached.checkpoint_name));
        if let Ok(Some(old)) = read(&ckpt_path)
            && old.cursor.is_none()
            && old.since == cached.since
        {
            return Ok(None);
        }
    }

    ensure_private_dir(&dir)?;
    let _ = myelum_core::state_prune::prune_opportunistic(&dir);
    let ledger_db = paths.ledger_db.clone();
    let mut dispatcher = AppDispatcher::open_strict_read_only_gated(paths, Arc::new(SystemClock))?;
    let project = dispatcher.ledger()?.project_id();
    let name = hex::encode(Sha256::digest(format!("{project}\0{session}")));
    let lock = open_lock_file(&dir.join(format!("{name}.lock")), false)?;
    lock.try_lock()
        .map_err(|_| DomainError::new(ErrorCode::Busy, "session sync already in progress"))?;
    let path = dir.join(format!("{name}.json"));
    let old = read(&path)?;
    let req = RequestV1 {
        v: WIRE_VERSION,
        op: OperationV1::Sync(SyncArgs {
            since: old.as_ref().map(|s| s.since.clone()),
            cursor: old.as_ref().and_then(|s| s.cursor.clone()),
            limit: Some(limit),
            exclude_session: Some(session.to_owned()),
        }),
        budget: RequestBudget {
            tokens: None,
            bytes: Some(budget_bytes),
        },
    };
    let result = dispatcher.dispatch(validate_request(req)?);
    if !result.ok {
        return Err(DomainError::new(ErrorCode::IoError, "sync dispatch failed"));
    }
    let packet: FullPacket = serde_json::from_str(&result.json_with_lf).map_err(|_| invalid())?;
    let next = Checkpoint {
        since: if packet.data.next_cursor.is_some() {
            old.as_ref().ok_or_else(invalid)?.since.clone()
        } else {
            packet.data.snapshot
        },
        cursor: packet.data.next_cursor,
    };
    let changed = old.as_ref() != Some(&next);
    if packet.data.items.is_empty() {
        if changed {
            publish(&dir, &path, &next)?;
        }
        if next.cursor.is_none() {
            write_fast_stat(&dir, &fast_path, &name, &next.since, &ledger_db);
        }
        return Ok(None);
    }
    Ok(Some(SyncPollPending {
        items: packet.data.items,
        truncated: packet.truncated,
        dir,
        path,
        fast_path,
        name,
        ledger_db,
        next,
        changed,
        _lock: lock,
    }))
}

pub(super) fn poll(
    dispatcher: &mut AppDispatcher,
    req: RequestV1,
    data_dir: &Path,
    wait_for_ack: bool,
) -> ExitCode {
    match run(dispatcher, req, data_dir, wait_for_ack) {
        Ok(code) => code,
        Err(error) => emit_domain_error(&error),
    }
}

fn run(
    dispatcher: &mut AppDispatcher,
    mut req: RequestV1,
    data_dir: &Path,
    wait_for_ack: bool,
) -> Result<ExitCode, DomainError> {
    let OperationV1::Sync(args) = &mut req.op else {
        return Err(invalid());
    };
    let session = args.exclude_session.as_deref().ok_or_else(invalid)?;
    let project = dispatcher.ledger()?.project_id();
    let name = hex::encode(Sha256::digest(format!("{project}\0{session}")));
    let dir = data_dir.join("sync-v1");
    ensure_private_dir(&dir)?;
    let _ = myelum_core::state_prune::prune_opportunistic(&dir);
    let lock = open_lock_file(&dir.join(format!("{name}.lock")), false)?;
    lock.try_lock()
        .map_err(|_| DomainError::new(ErrorCode::Busy, "session sync already in progress"))?;
    let path: PathBuf = dir.join(format!("{name}.json"));
    let old = read(&path)?;
    if let Some(state) = &old {
        args.since = Some(state.since.clone());
        args.cursor = state.cursor.clone();
    }
    let result = dispatcher.dispatch(validate_request(req)?);
    if !result.ok {
        write_stdout(&result.json_with_lf).map_err(|_| io_error())?;
        return Ok(ExitCode::from(result.exit_code));
    }
    let packet: Packet = serde_json::from_str(&result.json_with_lf).map_err(|_| invalid())?;
    let next = Checkpoint {
        since: if packet.data.next_cursor.is_some() {
            old.as_ref().ok_or_else(invalid)?.since.clone()
        } else {
            packet.data.snapshot
        },
        cursor: packet.data.next_cursor,
    };
    // Broken stdout must leave the previous checkpoint intact. A crash between
    // flush and rename may repeat a packet, but cannot silently skip it.
    write_stdout(&result.json_with_lf).map_err(|_| io_error())?;
    if wait_for_ack {
        // A dropped adapter closes the pipe. Do not consume unacknowledged items.
        let mut ack = [0u8; 4];
        if std::io::stdin().read_exact(&mut ack).is_err() || &ack != b"ack\n" {
            return Ok(ExitCode::from(ErrorCode::IoError.exit_code()));
        }
    }
    if old.as_ref() != Some(&next) && publish(&dir, &path, &next).is_err() {
        // The success envelope is already on stdout. Never append a second frame.
        return Ok(ExitCode::from(ErrorCode::IoError.exit_code()));
    }
    Ok(ExitCode::SUCCESS)
}
