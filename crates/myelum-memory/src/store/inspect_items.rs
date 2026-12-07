//! Memory and ticket item hydration for ledger `inspect`, including aggregated story views.

use std::collections::BTreeMap;

use rusqlite::Connection;

use crate::contract::{
    ClaimListItem, DomainError, ErrorCode, EvidenceFreshness, EvidenceProbe, EvidenceRef,
    InspectEvidenceItem, InspectMemoryItem, InspectTicketItem, InspectView, InspectedItem,
    Predicate, PredicateStatus, StoryLiveClaim, TicketKind, TicketNeighbor, format_utc_timestamp,
};
use crate::core::activity::compute_claim_state;
use crate::store::activity_store::load_claim_head_tx;
use crate::store::ledger::{SnapshotHeader, load_current_epoch_tx};
use crate::store::ledger_read::load_blocked_stories;
use crate::store::ledger_sets::{
    IdSetKind, load_edge_set, load_id_set_map, load_memory_rev, load_ticket_rev,
};

/// Loads and formats a single memory revision for `inspect`, optionally verifying evidence.
pub(crate) fn inspect_memory_item<F, P>(
    conn: &Connection,
    snap: &SnapshotHeader,
    id: &str,
    verify_evidence: bool,
    evidence_fn: &mut F,
    predicate_fn: &mut P,
) -> Result<InspectedItem, DomainError>
where
    F: FnMut(&EvidenceRef) -> EvidenceProbe,
    P: FnMut(&Predicate) -> PredicateStatus,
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
    let predicate_status = if verify_evidence {
        m.predicate.as_ref().map(predicate_fn)
    } else {
        None
    };
    Ok(InspectedItem::Memory(InspectMemoryItem {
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
        predicate_status,
    }))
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

/// Loads and formats a ticket revision for `inspect`, expanding aggregated `view:"story"` extras.
pub(crate) fn inspect_ticket_item(
    conn: &Connection,
    snap: &SnapshotHeader,
    id: &str,
    view: InspectView,
    is_head: bool,
    now_secs: i64,
) -> Result<(InspectedItem, bool), DomainError> {
    let (ticket_map, _) = load_id_set_map(conn, IdSetKind::Ticket, &snap.ticket_set)?;
    let rev = ticket_map
        .get(id)
        .copied()
        .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "ticket not found in snapshot"))?;
    let stored = load_ticket_rev(conn, &rev)?;
    let t = stored.record;

    if view == InspectView::Story && t.kind != TicketKind::Story {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "inspect view:'story' requires the target ticket to be a story",
        ));
    }

    if view != InspectView::Story {
        return Ok((
            InspectedItem::Ticket(InspectTicketItem {
                id: t.id,
                rev: hex::encode(stored.rev),
                kind: t.kind,
                title: t.title,
                epic: t.epic,
                status: t.status,
                priority: t.priority,
                owner: t.owner,
                acceptance: t.acceptance,
                blocked: None,
                requires: None,
                dependents: None,
                linked_memories: None,
                live_claim: None,
            }),
            false,
        ));
    }

    let (blocked, reqs, deps, linked, live, truncated) =
        load_story_view_extras(conn, snap, &ticket_map, id, is_head, now_secs)?;
    Ok((
        InspectedItem::Ticket(InspectTicketItem {
            id: t.id,
            rev: hex::encode(stored.rev),
            kind: t.kind,
            title: t.title,
            epic: t.epic,
            status: t.status,
            priority: t.priority,
            owner: t.owner,
            acceptance: t.acceptance,
            blocked: Some(blocked),
            requires: Some(reqs),
            dependents: Some(deps),
            linked_memories: Some(linked),
            live_claim: live,
        }),
        truncated,
    ))
}

type StoryExtras = (
    bool,
    Vec<TicketNeighbor>,
    Vec<TicketNeighbor>,
    Vec<String>,
    Option<StoryLiveClaim>,
    bool,
);

fn load_story_view_extras(
    conn: &Connection,
    snap: &SnapshotHeader,
    ticket_map: &BTreeMap<String, [u8; 32]>,
    id: &str,
    is_head: bool,
    now_secs: i64,
) -> Result<StoryExtras, DomainError> {
    let blocked_set = load_blocked_stories(conn, &snap.ticket_set, &snap.edge_set)?;
    let (edges, _) = load_edge_set(conn, &snap.edge_set)?;
    let mut all_tickets = BTreeMap::new();
    for (tid, trev) in ticket_map {
        all_tickets.insert(tid.clone(), load_ticket_rev(conn, trev)?.record);
    }
    let all_reqs: Vec<TicketNeighbor> = edges
        .iter()
        .filter(|(s, _)| s == id)
        .filter_map(|(_, r)| all_tickets.get(r))
        .filter_map(|tr| {
            Some(TicketNeighbor {
                id: tr.id.clone(),
                status: tr.status?,
                title: tr.title.clone(),
            })
        })
        .collect();
    let all_deps: Vec<TicketNeighbor> = edges
        .iter()
        .filter(|(_, r)| r == id)
        .filter_map(|(s, _)| all_tickets.get(s))
        .filter_map(|tr| {
            Some(TicketNeighbor {
                id: tr.id.clone(),
                status: tr.status?,
                title: tr.title.clone(),
            })
        })
        .collect();
    let (active_map, _) = load_id_set_map(conn, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
    let mut linked = Vec::new();
    for mrev in active_map.values() {
        let m = load_memory_rev(conn, mrev)?;
        if m.story.as_deref() == Some(id) {
            linked.push(m.id);
        }
    }
    linked.sort();
    let truncated = all_reqs.len() > 16 || all_deps.len() > 16 || linked.len() > 32;
    let reqs = all_reqs.into_iter().take(16).collect();
    let deps = all_deps.into_iter().take(16).collect();
    linked.truncate(32);

    let live = if is_head {
        let epoch = load_current_epoch_tx(conn)?;
        let row = load_claim_head_tx(conn, epoch, id)?;
        Some(StoryLiveClaim {
            observed_at: format_utc_timestamp(now_secs),
            claim: row.map(|c| ClaimListItem {
                story: c.story,
                claim_id: c.claim_id.to_string(),
                session: c.session,
                harness: c.harness,
                model: c.model,
                worktree: c.worktree,
                state: compute_claim_state(c.expires_at, now_secs),
                expires_at: format_utc_timestamp(c.expires_at),
            }),
        })
    } else {
        None
    };
    Ok((
        blocked_set.contains(id),
        reqs,
        deps,
        linked,
        live,
        truncated,
    ))
}
