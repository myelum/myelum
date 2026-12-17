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
    #[serde(default)]
    bytes: Option<usize>,
    at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Verified {
    pub start: usize,
    pub end: usize,
    pub original: usize,
}

impl Seen {
    fn matches(&self, lines: &[&str]) -> bool {
        sha256_hex(lines.join("\n").as_bytes()) == self.digest
    }

    // Length only filters candidates. Verify every byte of a unique whole
    // block before acknowledging any part of it at different line numbers.
    fn relocated(&self, lines: &[&str], budget: &mut usize) -> Option<usize> {
        let bytes = self.bytes?;
        let width = self.to.checked_sub(self.from)?;
        if width < 4 || bytes < 32 || *budget < bytes {
            return None;
        }
        let first = self.from.saturating_sub(64);
        let last = self
            .from
            .saturating_add(64)
            .min(lines.len().checked_sub(width)?);
        if first > last {
            return None;
        }
        let mut size = lines[first..first + width]
            .iter()
            .map(|s| s.len())
            .sum::<usize>()
            + width
            - 1;
        let mut found = None;
        for start in first..=last {
            if start != first {
                size = size - lines[start - 1].len() + lines[start + width - 1].len();
            }
            if size != bytes || start == self.from {
                continue;
            }
            *budget = budget.checked_sub(bytes)?;
            if self.matches(&lines[start..start + width]) && found.replace(start).is_some() {
                return None;
            }
        }
        found
    }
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

    // A previous delivery can justify checking a helper again. This is
    // never a freshness proof. Only verified() can suppress a read.
    pub(super) fn touched(&self, file: &str, start: usize, end: usize) -> bool {
        let id = sha256_hex(file.as_bytes());
        self.seen
            .iter()
            .any(|e| e.path == id && e.from < end && e.to > start)
    }

    // Auto brief has no position markers, so it only reuses exact positions.
    pub(super) fn known(&mut self, file: &str, lines: &[&str]) -> Vec<(usize, usize)> {
        self.verified(file, lines, &[])
            .into_iter()
            .map(|r| (r.start, r.end))
            .collect()
    }

    pub(super) fn verified(
        &mut self,
        file: &str,
        lines: &[&str],
        requested: &[(usize, usize)],
    ) -> Vec<Verified> {
        let id = sha256_hex(file.as_bytes());
        let mut valid = Vec::new();
        let mut budget = 1024 * 1024;
        self.seen.retain(|e| {
            if e.path != id {
                return true;
            }
            if e.from >= e.to {
                return false;
            }
            let start = if e.to <= lines.len() && e.matches(&lines[e.from..e.to]) {
                e.from
            } else if !requested.is_empty()
                && let Some(start) = e.relocated(lines, &mut budget)
            {
                start
            } else {
                return false;
            };
            valid.push(Verified {
                start,
                end: start + (e.to - e.from),
                original: e.from,
            });
            // Keep the old proof for later requests outside this selection.
            // Only delivery of the whole block replaces it at the new offset.
            start == e.from
                || !requested
                    .iter()
                    .any(|&(a, b)| a <= start && b >= start + (e.to - e.from))
        });
        valid.sort_unstable_by_key(|r| (r.start, r.start != r.original, r.end));
        let mut merged: Vec<Verified> = Vec::new();
        for r in valid {
            if let Some(last) = merged.last_mut()
                && last.end >= r.start
                && last.original + (r.start - last.start) == r.original
            {
                last.end = last.end.max(r.end);
            } else {
                merged.push(r);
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
            let block = lines[start..end].join("\n");
            self.seen.push(Seen {
                path: path.clone(),
                from: start,
                to: end,
                digest: sha256_hex(block.as_bytes()),
                bytes: Some(block.len()),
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
