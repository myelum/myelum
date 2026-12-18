//! Best effort private read ledger. No source, plaintext paths or session ids.
use engram::store::{ensure_private_dir, open_private_file_create, verify_private_path};
use myelum_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SOURCE_TTL: u64 = 1800;
const METADATA_TTL: u64 = 14_400;
const LIMIT: usize = 256;

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Seen {
    path: String,
    from: usize,
    to: usize,
    digest: String,
    #[serde(default)]
    bytes: Option<usize>,
    at: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    meta: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Verified {
    pub start: usize,
    pub end: usize,
    pub original: usize,
}

fn hash_lines_sha256(lines: &[&str]) -> String {
    let mut hasher = myelum_core::Sha256::new();
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            hasher.update_u8(b'\n');
        }
        hasher.update(line.as_bytes());
    }
    hasher.finish_hex()
}

impl Seen {
    fn ttl(&self) -> u64 {
        if self.meta { METADATA_TTL } else { SOURCE_TTL }
    }

    fn matches(&self, lines: &[&str]) -> bool {
        hash_lines_sha256(lines) == self.digest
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

#[derive(Clone, Default)]
enum Backing {
    #[default]
    Disabled,
    File(PathBuf),
    Memory,
}

#[derive(Clone, Default)]
pub(super) struct Ledger {
    backing: Backing,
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
    let cwd = crate::brief::active_cwd().ok()?;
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

fn encode_bounded(seen: &[Seen]) -> Option<Vec<u8>> {
    let mut start = 0usize;
    loop {
        let candidate = serde_json::to_vec(&seen[start..]).ok()?;
        if candidate.len() <= 65536 || start >= seen.len() {
            return Some(candidate);
        }
        start += 1;
    }
}

impl Ledger {
    pub(super) fn open(session: Option<&str>) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let path = session.and_then(path_for);
        let mut seen = path.as_deref().and_then(restore).unwrap_or_default();
        seen.retain(|e| e.at <= now && now - e.at < e.ttl());
        let backing = path.map_or(Backing::Disabled, Backing::File);
        Self { backing, seen, now }
    }

    pub(super) fn open_memory(mut seen: Vec<Seen>) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        seen.retain(|e| e.at <= now && now - e.at < e.ttl());
        Self {
            backing: Backing::Memory,
            seen,
            now,
        }
    }

    pub(super) fn into_seen(self) -> Vec<Seen> {
        self.seen
    }

    #[cfg(test)]
    pub(super) fn new_in_memory(now: u64) -> Self {
        Self {
            backing: Backing::Memory,
            seen: Vec::new(),
            now,
        }
    }

    pub(super) fn enabled(&self) -> bool {
        !matches!(self.backing, Backing::Disabled)
    }

    pub(super) fn has_metadata_key(&self, key: &str) -> bool {
        let id = sha256_hex(key.as_bytes());
        self.seen.iter().any(|e| e.path == id)
    }

    pub(super) fn matches_metadata(&self, key: &str, value: &str) -> bool {
        let id = sha256_hex(key.as_bytes());
        let digest = sha256_hex(value.as_bytes());
        self.seen
            .iter()
            .any(|e| e.path == id && e.from == 0 && e.to == 1 && e.digest == digest)
    }

    pub(super) fn roster_tags(&self, key: &str) -> Option<Vec<String>> {
        let id = sha256_hex(key.as_bytes());
        self.seen
            .iter()
            .rev()
            .find(|e| e.path == id)
            .map(|e| e.tags.clone())
    }

    pub(super) fn remember_metadata(&mut self, key: &str, value: &str) {
        if !self.enabled() {
            return;
        }
        let id = sha256_hex(key.as_bytes());
        self.seen.retain(|e| e.path != id);
        self.seen.push(Seen {
            path: id,
            from: 0,
            to: 1,
            digest: sha256_hex(value.as_bytes()),
            bytes: Some(value.len()),
            at: self.now,
            meta: true,
            tags: Vec::new(),
        });
        let excess = self.seen.len().saturating_sub(LIMIT);
        self.seen.drain(..excess);
    }

    pub(super) fn forget_metadata_ids(&mut self, ids: &[String]) {
        if !self.enabled() || ids.is_empty() {
            return;
        }
        self.seen.retain(|e| !ids.iter().any(|id| id == &e.path));
    }

    pub(super) fn remember_roster(&mut self, key: &str, tags: Vec<String>) {
        if !self.enabled() {
            return;
        }
        let id = sha256_hex(key.as_bytes());
        self.seen.retain(|e| e.path != id);
        if tags.is_empty() {
            return;
        }
        let joined = tags.join(",");
        self.seen.push(Seen {
            path: id,
            from: 0,
            to: 1,
            digest: sha256_hex(joined.as_bytes()),
            bytes: Some(joined.len()),
            at: self.now,
            meta: true,
            tags,
        });
        let excess = self.seen.len().saturating_sub(LIMIT);
        self.seen.drain(..excess);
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
        if !self.enabled() {
            return;
        }
        let path = sha256_hex(file.as_bytes());
        self.seen
            .retain(|e| e.path != path || from > e.from || to < e.to);
        // Keep a small edit from invalidating the entire read. Cap a single
        // window at 16 receipts so large files cannot evict the whole session.
        let meta = file.starts_with('\0');
        let stride = (to - from).div_ceil(16).max(8);
        for start in (from..to).step_by(stride) {
            let end = (start + stride).min(to);
            let slice = &lines[start..end];
            let bytes =
                slice.iter().map(|s| s.len()).sum::<usize>() + slice.len().saturating_sub(1);
            self.seen.push(Seen {
                path: path.clone(),
                from: start,
                to: end,
                digest: hash_lines_sha256(slice),
                bytes: Some(bytes),
                at: self.now,
                meta,
                tags: Vec::new(),
            });
        }
        let excess = self.seen.len().saturating_sub(LIMIT);
        self.seen.drain(..excess);
    }

    // Commit only after the actual response was written. Concurrent writers can
    // at worst forget receipts, which yields an extra read on the next request.
    pub(super) fn save(&self) -> Option<()> {
        let Backing::File(path) = &self.backing else {
            return None;
        };
        let dir = path.parent();
        let temp = path.with_extension(format!("{}.tmp", std::process::id()));
        let mut file = open_private_file_create(&temp, true).ok()?;
        let result = (|| {
            let bytes = encode_bounded(&self.seen)?;
            file.write_all(&bytes).ok()?;
            file.flush().ok()?;
            drop(file);
            let _write_guard = dir.and_then(myelum_core::state_prune::lock_dir_writer);
            std::fs::rename(&temp, path).ok()
        })();
        if result.is_none() {
            let _ = std::fs::remove_file(temp);
        } else if let Some(dir) = dir {
            let _ = myelum_core::state_prune::prune_opportunistic(dir);
        }
        result
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn metadata_ttl_is_four_hours_while_source_ttl_stays_thirty_minutes() {
        let mut ledger = Ledger::new_in_memory(10_000);
        ledger.remember("src/lib.rs", &["fn a() {}"], 0, 1);
        ledger.remember_metadata("\0engine/checks", "ok");
        assert_eq!(ledger.seen.len(), 2);

        // At +3600s (1 hour): source receipt expired (>1800s), metadata receipt still valid (<14400s).
        let at_1h = 13_600u64;
        ledger
            .seen
            .retain(|e| e.at <= at_1h && at_1h - e.at < e.ttl());
        assert_eq!(ledger.seen.len(), 1);
        assert!(ledger.matches_metadata("\0engine/checks", "ok"));

        // At +14400s (4 hours): metadata receipt expires too.
        let at_4h = 24_400u64;
        ledger
            .seen
            .retain(|e| e.at <= at_4h && at_4h - e.at < e.ttl());
        assert!(ledger.seen.is_empty());
    }
}
