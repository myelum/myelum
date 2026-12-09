//! RT4a: match candidate selection from the ledger.

use std::collections::BTreeSet;

use rusqlite::TransactionBehavior;

use crate::contract::{
    DomainError, ErrorCode, EvidenceFreshness, EvidenceProbe, EvidenceRef, MatchItem, MatchReason,
    MemoryKind,
};
use crate::core::heat::compute_heat_with_outcomes;
use crate::core::matching::{MatchCandidate, scope_matches_story_paths};
use crate::store::ledger::{LedgerStore, load_head_snapshot_tx};
use crate::store::ledger_boot::{LiveMemory, load_live_memories};
use crate::store::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_map};

impl LedgerStore {
    /// Every memory of the head snapshot that speaks about `path`. As in boot, drafts, rows expired
    /// at `as_of_secs` and superseded rows are out. The read transaction ends before any file is
    /// probed.
    pub fn match_candidates<F>(
        &mut self,
        path: &str,
        as_of_secs: i64,
        mut evidence_fn: F,
    ) -> Result<Vec<MatchCandidate>, DomainError>
    where
        F: FnMut(&EvidenceRef) -> EvidenceProbe,
    {
        let mut candidates = Vec::new();
        for LiveMemory { memory, .. } in self.head_live_memories(as_of_secs)? {
            if let Some(reason) = match_reason(&memory, path, &mut evidence_fn) {
                candidates.push(candidate(memory, reason, as_of_secs));
            }
        }
        Ok(candidates)
    }

    pub(crate) fn head_live_memories(
        &mut self,
        as_of_secs: i64,
    ) -> Result<Vec<LiveMemory>, DomainError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting match read tx"))?;
        let head = load_head_snapshot_tx(&tx)?;
        let (active_map, _) =
            load_id_set_map(&tx, IdSetKind::ActiveMemory, &head.active_memory_set)?;
        load_live_memories(&tx, &active_map, as_of_secs)
    }
}

/// Why a memory speaks about `path`. `None` when it does not, or when it is a dead end whose code
/// no longer stands.
pub(crate) fn match_reason<F>(
    m: &StoredMemoryRev,
    path: &str,
    evidence_fn: &mut F,
) -> Option<MatchReason>
where
    F: FnMut(&EvidenceRef) -> EvidenceProbe,
{
    let anchored = m
        .evidence
        .iter()
        .chain(&m.extra_evidence)
        .any(|ev| ev.path == path);
    if anchored && m.kind == MemoryKind::DeadEnd {
        // A dead end warns about the code it was learnt on. Only the primary evidence says whether
        // that code still stands; an unverifiable or absent one drops the row.
        let freshness = m.evidence.as_ref().map(|ev| evidence_fn(ev).freshness);
        let stands = matches!(
            freshness,
            Some(EvidenceFreshness::Matching | EvidenceFreshness::Relocated)
        );
        return stands.then_some(MatchReason::DeadEnd);
    }
    if anchored {
        return Some(MatchReason::Anchor);
    }
    // An unscoped memory applies everywhere, so it says nothing about this one file.
    let scoped = !m.scope_paths.is_empty()
        && scope_matches_story_paths(&m.scope_paths, &BTreeSet::from([path.to_owned()]));
    scoped.then_some(MatchReason::Scope)
}

pub(crate) fn candidate(
    m: StoredMemoryRev,
    reason: MatchReason,
    as_of_secs: i64,
) -> MatchCandidate {
    let heat = compute_heat_with_outcomes(m.kind, m.pinned, m.last_touch, as_of_secs, m.outcomes);
    MatchCandidate {
        item: MatchItem {
            id: m.id,
            rev: hex::encode(m.rev),
            kind: m.kind,
            title: m.title,
            text: m.text,
            reason,
        },
        heat,
    }
}
