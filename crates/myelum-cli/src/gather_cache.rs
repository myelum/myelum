//! Best effort private read ledger. No source, plaintext paths or session ids.
use engram::store::{ensure_private_dir, open_private_file_create, verify_private_path};
use myelum_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const TTL: u64 = 1800;
const LIMIT: usize = 128;

#[derive(Serialize, Deserialize)]
struct Seen {
    path: String,
    from: usize,
    to: usize,
    digest: String,
    at: u64,
}

#[derive(Default)]
pub(super) struct Ledger {
    path: Option<PathBuf>,
    seen: Vec<Seen>,
    now: u64,
}

// Explicit scopes are opaque. The two prompt adapters expose only a short
// digest of the harness id, so implicit shell reads must use the same key.
pub(super) fn environment_scope() -> Option<String> {
    let value = |key| std::env::var(key).ok().filter(|v| !v.is_empty());
    value("MYELUM_READ_SESSION").or_else(|| {
        [
            "CODEX_THREAD_ID",
            "AGY_CONVERSATION_ID",
            "ANTIGRAVITY_CONVERSATION_ID",
        ]
        .into_iter()
        .find_map(value)
        .map(|id| sha256_hex(id.as_bytes())[..16].to_owned())
    })
}

fn path_for(session: &str) -> Option<PathBuf> {
    let dir = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?
        .join("myelum/reads-v1");
    if !dir.is_absolute() || session.is_empty() || session.len() > 256 {
        return None;
    }
    ensure_private_dir(&dir).ok()?;
    let cwd = std::env::current_dir().ok()?;
    let scope = format!("{}\0{}", cwd.to_str()?, session);
    Some(dir.join(sha256_hex(scope.as_bytes())))
}

fn restore(path: &Path) -> Option<Vec<Seen>> {
    verify_private_path(path, false).ok()?;
    let mut data = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(65537)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() > 65536 {
        return None;
    }
    let entries: Vec<Seen> = serde_json::from_slice(&data).ok()?;
    (entries.len() <= LIMIT).then_some(entries)
}

impl Ledger {
    pub(super) fn open(session: Option<&str>) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let path = session.and_then(path_for);
        let mut seen = path.as_deref().and_then(restore).unwrap_or_default();
        seen.retain(|e| e.at <= now && now - e.at < TTL);
        Self { path, seen, now }
    }

    pub(super) fn enabled(&self) -> bool {
        self.path.is_some()
    }

    // Half-open line intervals. The source must still contain every byte of a
    // previously returned range at the same position, including whitespace.
    pub(super) fn known(&mut self, file: &str, lines: &[&str]) -> Vec<(usize, usize)> {
        let id = sha256_hex(file.as_bytes());
        let mut valid = Vec::new();
        self.seen.retain(|e| {
            if e.path != id {
                return true;
            }
            if e.from >= e.to || e.to > lines.len() {
                return false;
            }
            if sha256_hex(lines[e.from..e.to].join("\n").as_bytes()) != e.digest {
                return false;
            }
            valid.push((e.from, e.to));
            true
        });
        valid.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in valid {
            if let Some(last) = merged.last_mut().filter(|e| e.1 >= start) {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        merged
    }

    pub(super) fn remember(&mut self, file: &str, lines: &[&str], from: usize, to: usize) {
        if self.path.is_none() {
            return;
        }
        let path = sha256_hex(file.as_bytes());
        self.seen
            .retain(|e| e.path != path || from > e.from || to < e.to);
        // Keep a small edit from invalidating the entire read. Cap a single
        // window at 16 receipts so large files cannot evict the whole session.
        let stride = (to - from).div_ceil(16).max(8);
        for start in (from..to).step_by(stride) {
            let end = (start + stride).min(to);
            self.seen.push(Seen {
                path: path.clone(),
                from: start,
                to: end,
                digest: sha256_hex(lines[start..end].join("\n").as_bytes()),
                at: self.now,
            });
        }
        let excess = self.seen.len().saturating_sub(LIMIT);
        self.seen.drain(..excess);
    }

    // Commit only after the actual response was written. Concurrent writers can
    // at worst forget receipts, which yields an extra read on the next request.
    pub(super) fn save(&self) -> Option<()> {
        let path = self.path.as_ref()?;
        let temp = path.with_extension(format!("{}.tmp", std::process::id()));
        let mut file = open_private_file_create(&temp, true).ok()?;
        let result = (|| {
            let bytes = serde_json::to_vec(&self.seen).ok()?;
            file.write_all(&bytes).ok()?;
            file.flush().ok()?;
            drop(file);
            std::fs::rename(&temp, path).ok()
        })();
        if result.is_none() {
            let _ = std::fs::remove_file(temp);
        }
        result
    }
}
