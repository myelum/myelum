//! Memory item hydration for ledger `inspect`.

use rusqlite::Connection;

use crate::contract::{
    DomainError, ErrorCode, EvidenceFreshness, EvidenceProbe, EvidenceRef, InspectEvidenceItem,
    InspectMemoryItem, format_utc_timestamp,
};
use crate::store::ledger::SnapshotHeader;
use crate::store::ledger_sets::{IdSetKind, load_id_set_map, load_memory_rev};

/// Loads and formats a single memory revision for `inspect`, optionally verifying evidence.
pub(crate) fn inspect_memory_item<F>(
    conn: &Connection,
    snap: &SnapshotHeader,
    id: &str,
    verify_evidence: bool,
    evidence_fn: &mut F,
) -> Result<InspectMemoryItem, DomainError>
where
    F: FnMut(&EvidenceRef) -> EvidenceProbe,
{
    let (active_map, _) = load_id_set_map(conn, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
    let (archived_map, _) =
        load_id_set_map(conn, IdSetKind::ArchivedMemory, &snap.archived_memory_set)?;
    let rev = active_map
        .get(id)
        .or_else(|| archived_map.get(id))
        .copied()
        .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "memory not found in snapshot"))?;
    let m = load_memory_rev(conn, &rev)?;
    let probe = if verify_evidence {
        m.evidence.as_ref().map(&mut *evidence_fn)
    } else {
        None
    };
    let extra_evidence = probe_extra_evidence(&m.extra_evidence, verify_evidence, evidence_fn);
    Ok(InspectMemoryItem {
        id: m.id,
        rev: hex::encode(m.rev),
        kind: m.kind,
        text: m.text,
        pinned: m.pinned,
        archived: m.archived,
        last_touch: format_utc_timestamp(m.last_touch),
        origin: m.origin,
        verification_status: m.verification_status,
        story: m.story,
        evidence: m.evidence,
        evidence_status: probe.map(|p| p.freshness),
        supersedes: m.supersedes,
        contradicts: m.contradicts,
        title: m.title,
        extra_evidence,
        relocated_to: probe.and_then(|p| p.relocated_to),
    })
}

/// Formats stored extra evidence pointers, probing each live only under `verifyEvidence`.
fn probe_extra_evidence<F>(
    extra: &[EvidenceRef],
    verify_evidence: bool,
    evidence_fn: &mut F,
) -> Vec<InspectEvidenceItem>
where
    F: FnMut(&EvidenceRef) -> EvidenceProbe,
{
    extra
        .iter()
        .map(|ev| {
            let status = if verify_evidence {
                evidence_fn(ev).freshness
            } else {
                EvidenceFreshness::Unknown
            };
            InspectEvidenceItem {
                path: ev.path.clone(),
                symbol: ev.symbol.clone(),
                blob: ev.blob.clone(),
                first_line: ev.first_line,
                last_line: ev.last_line,
                status,
            }
        })
        .collect()
}
