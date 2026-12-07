//! Private adapter-state persistence, file locking, and key derivation for `myelum hook`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use engram::store::{
    ensure_private_dir, resolve_data_dir, sha256_length_prefixed_hex, verify_private_path,
};
use serde::{Deserialize, Serialize};

const LOCK_POLL: Duration = Duration::from_millis(15);
pub(super) const MAX_LEASE_SESSION_BYTES: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LeaseState {
    pub run: String,
    #[serde(rename = "session_id", alias = "session")]
    pub session_id: String,
    #[serde(rename = "story_id", alias = "story")]
    pub story_id: String,
    pub root: String,
    pub model: String,
    #[serde(default)]
    pub claim_id: String,
    #[serde(default)]
    pub claim_attempt: u64,
    #[serde(default)]
    pub beat_seq: u64,
    #[serde(default)]
    pub last_beat_at: i64,
    #[serde(default)]
    pub pending_beat_seq: u64,
    #[serde(default)]
    pub pending_beat_model: String,
}

pub(super) fn is_valid_lease_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LEASE_SESSION_BYTES
        && !s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

pub(super) fn lease_state_key(
    harness: &str,
    canonical_root: &str,
    session_id: &str,
    story_id: &str,
) -> String {
    let hex = sha256_length_prefixed_hex(&[
        b"myelum.hook.lease.v2",
        harness.as_bytes(),
        canonical_root.as_bytes(),
        session_id.as_bytes(),
        story_id.as_bytes(),
    ]);
    hex[..32.min(hex.len())].to_owned()
}

pub(super) fn open_state_root() -> Option<PathBuf> {
    let base = resolve_data_dir().ok()?;
    let dir = base.join("adapter-state");
    ensure_private_dir(&dir).ok()?;
    verify_private_path(&dir, true).ok()?;
    Some(dir)
}

pub(super) fn load_matching_state(
    path: &Path,
    expected_root: &str,
    expected_session: &str,
    expected_story: &str,
) -> Option<LeaseState> {
    if verify_private_path(path, false).is_err() {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let state: LeaseState = serde_json::from_slice(&bytes).ok()?;
    (state.root == expected_root
        && state.session_id == expected_session
        && state.story_id == expected_story)
        .then_some(state)
}

pub(super) fn save_state(path: &Path, state: &LeaseState) -> Option<()> {
    let bytes = serde_json::to_vec(state).ok()?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let mut file = create_private_file(&tmp)?;
    file.write_all(&bytes).ok()?;
    file.write_all(b"\n").ok()?;
    file.flush().ok()?;
    drop(file);
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return None;
    }
    Some(())
}

pub(super) fn create_private_file(path: &Path) -> Option<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).ok()
}

pub(super) fn acquire_file_lock(lock_path: &Path, timeout: Duration) -> Option<File> {
    if lock_path.exists() && verify_private_path(lock_path, false).is_err() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path).ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        if file.try_lock().is_ok() {
            return Some(file);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(LOCK_POLL);
    }
}

pub(super) fn deterministic_uuid_fields(fields: &[&[u8]]) -> String {
    let hex = sha256_length_prefixed_hex(fields);
    format!(
        "{}-{}-4{}-8{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

pub(super) fn env_non_empty(key: &str) -> Option<String> {
    let val = std::env::var(key).ok()?;
    (!val.is_empty()).then_some(val)
}
