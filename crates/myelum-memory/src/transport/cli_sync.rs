//! Optional checkpointing for clients that cannot keep their own snapshot.
//! Locks and delivery state live outside the authoritative database and backups.
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::cli_ops::{emit_domain_error, new_uuid_v4, write_stdout};
use crate::app::AppDispatcher;
use crate::contract::{DomainError, ErrorCode, OperationV1, RequestV1, validate_request};
use crate::store::{
    ensure_private_dir, open_lock_file, open_private_file_create, sync_dir, verify_private_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    since: String,
    cursor: Option<String>,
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
        fs::rename(&temp, path).map_err(|_| io_error())?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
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
