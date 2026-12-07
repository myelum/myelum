//! RT3a: confined file and symbol facts for predicates.

use std::time::Instant;

use crate::contract::SkippedCounts;
use crate::core::predicate::PredicateFacts;
use crate::source::git::hash_working_blob;
use crate::source::paths::{
    FileSkipReason, VerifiedFileRead, language_for_path, read_confined_file,
    stat_confined_regular_file,
};
use crate::source::{L2_SERVICE_DEADLINE, SourceEngine};

/// Live predicate facts bound to one verified `SourceEngine`: root-confined reads and
/// verified cache outlines only, no process spawn, no shell, no cache writes.
pub struct SourceFacts<'a> {
    engine: &'a SourceEngine,
    deadline: Option<Instant>,
}

impl<'a> SourceFacts<'a> {
    /// Binds predicate fact gathering to a verified source engine.
    #[must_use]
    pub const fn new(engine: &'a SourceEngine) -> Self {
        Self {
            engine,
            deadline: None,
        }
    }

    /// Binds predicate fact gathering to a verified source engine sharing one caller deadline.
    #[must_use]
    pub const fn with_deadline(engine: &'a SourceEngine, deadline: Instant) -> Self {
        Self {
            engine,
            deadline: Some(deadline),
        }
    }

    fn effective_deadline(&self) -> Instant {
        self.deadline
            .unwrap_or_else(|| Instant::now() + L2_SERVICE_DEADLINE)
    }

    fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// Confined UTF-8 read as a tri-state: `Ok(Some)` live bytes, `Ok(None)` the file is
    /// missing (a firm absence fact), `Err(())` the read could not be verified.
    fn read_live(&self, path: &str) -> Result<Option<VerifiedFileRead>, ()> {
        let policy = Some(self.engine.git.common_dir.as_deref());
        match read_confined_file(&self.engine.root, path, true, policy) {
            Ok(read) => Ok(Some(read)),
            Err(FileSkipReason::Missing) => Ok(None),
            Err(_) => Err(()),
        }
    }
}

impl PredicateFacts for SourceFacts<'_> {
    fn path_exists(&self, path: &str) -> Option<bool> {
        if self.expired() {
            return None;
        }
        match stat_confined_regular_file(&self.engine.root, path) {
            Ok(_) => Some(true),
            Err(FileSkipReason::Missing) => Some(false),
            Err(_) => None,
        }
    }

    fn symbol_exists(&self, path: &str, symbol: &str) -> Option<bool> {
        let deadline = self.effective_deadline();
        if Instant::now() >= deadline {
            return None;
        }
        let lang = language_for_path(path)?;
        let Some(read) = self.read_live(path).ok()? else {
            return Some(false);
        };
        let blob = hash_working_blob(self.engine.git.blob_alg, &read.bytes);
        let mut skipped = SkippedCounts::default();
        let rows = self
            .engine
            .resolve_verified_file_symbols(
                &read,
                &blob,
                lang,
                false,
                false,
                None,
                0,
                Some(deadline),
                &mut skipped,
            )
            .ok()?;
        if skipped.any() {
            return None;
        }
        Some(rows.iter().any(|row| row.name == symbol))
    }

    fn literal_present(&self, path: &str, literal: &str) -> Option<bool> {
        if self.expired() {
            return None;
        }
        let Some(read) = self.read_live(path).ok()? else {
            return Some(false);
        };
        Some(contains_subslice(&read.bytes, literal.as_bytes()))
    }
}

/// Exact byte-substring scan; inputs are already bounded by the 1 MiB confined-read cap.
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
