//! Atomic commit change application, lazy archive bucket access, workflow transition checks,
//! write-time pin admission, and post-commit claim revocation.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Transaction, params};

use crate::contract::{
    ChangeOp, CommitAppliedSummary, DomainError, ErrorCode, StoryStatus, TicketAppliedSummary,
};
use crate::core::ledger::{MAX_ACTIVE_MEMORIES, MAX_EDGES, MAX_TICKETS, bucket_index};
use crate::core::tickets::{TicketRecord, validate_ticket_archive, validate_ticket_graph};
pub use crate::store::commit_memory::preimage_from_stored;
use crate::store::commit_memory::{
    apply_memory_lifecycle, apply_memory_outcome, apply_memory_pin, apply_memory_promote,
    apply_memory_put, validate_pins_on_commit,
};
use crate::store::commit_v16::{AdmittedChanges, CommitPolicy, admit_changes};
use crate::store::ledger::SnapshotHeader;
use crate::store::ledger_sets::{
    BucketHashes, IdSetKind, load_edge_set, load_id_set_buckets, load_id_set_map,
    load_single_id_bucket, load_ticket_rev, lookup_id_in_set_bucket, persist_edge_set_updates,
    persist_id_set_updates,
};
use crate::store::ticket_commit::{TicketMutView, apply_ticket_patch, apply_ticket_put};

/// Result of validating and persisting CoW bucket updates for one commit.
pub struct AppliedCommit {
    pub active_root: [u8; 32],
    pub archived_root: [u8; 32],
    pub ticket_root: [u8; 32],
    pub edge_root: [u8; 32],
    pub tickets: BTreeMap<String, TicketRecord>,
    pub blocked_stories: BTreeSet<String>,
    pub applied: CommitAppliedSummary,
}

/// Lazily loads only archive buckets touched by `memory.archive` / `memory.restore` so ordinary
/// commits and touches never walk the archive (`ARCHITECTURE.md:103`).
pub(crate) struct LazyArchiveBuckets {
    buckets: BucketHashes,
    loaded: BTreeMap<u8, BTreeMap<String, [u8; 32]>>,
}

impl LazyArchiveBuckets {
    fn new(buckets: BucketHashes) -> Self {
        Self {
            buckets,
            loaded: BTreeMap::new(),
        }
    }

    pub(crate) fn contains(&self, tx: &Transaction<'_>, id: &str) -> Result<bool, DomainError> {
        let bidx = bucket_index(id);
        if let Some(bucket_map) = self.loaded.get(&bidx) {
            return Ok(bucket_map.contains_key(id));
        }
        Ok(lookup_id_in_set_bucket(tx, IdSetKind::ArchivedMemory, &self.buckets, id)?.is_some())
    }

    pub(crate) fn ensure_bucket_mut(
        &mut self,
        tx: &Transaction<'_>,
        bidx: u8,
    ) -> Result<&mut BTreeMap<String, [u8; 32]>, DomainError> {
        if !self.loaded.contains_key(&bidx) {
            let bhash = &self.buckets[usize::from(bidx)];
            let rows = load_single_id_bucket(tx, IdSetKind::ArchivedMemory, bhash)?;
            self.loaded.insert(bidx, rows);
        }
        self.loaded
            .get_mut(&bidx)
            .ok_or_else(|| DomainError::new(ErrorCode::InternalError, "archive bucket missing"))
    }

    fn flattened_touched(&self, touched: &BTreeSet<u8>) -> BTreeMap<String, [u8; 32]> {
        let mut flat = BTreeMap::new();
        for bidx in touched {
            let Some(rows) = self.loaded.get(bidx) else {
                continue;
            };
            flat.extend(rows.iter().map(|(id, rev)| (id.clone(), *rev)));
        }
        flat
    }
}

/// Applies ordered `changes[]` onto `head`, validates caps/pins/DAG, and persists only touched buckets.
pub fn apply_commit_changes(
    tx: &Transaction<'_>,
    head: &SnapshotHeader,
    changes: &[ChangeOp],
    now_secs: i64,
    policy: CommitPolicy,
) -> Result<AppliedCommit, DomainError> {
    let AdmittedChanges { changes, applied } = admit_changes(tx, changes, policy, now_secs)?;
    let (mut active_map, active_buckets) =
        load_id_set_map(tx, IdSetKind::ActiveMemory, &head.active_memory_set)?;
    let archived_buckets =
        load_id_set_buckets(tx, IdSetKind::ArchivedMemory, &head.archived_memory_set)?;
    let mut archived = LazyArchiveBuckets::new(archived_buckets);
    let (mut ticket_rev_map, ticket_buckets) =
        load_id_set_map(tx, IdSetKind::Ticket, &head.ticket_set)?;
    let (mut edges, edge_buckets) = load_edge_set(tx, &head.edge_set)?;

    let mut tickets: BTreeMap<String, TicketRecord> = BTreeMap::new();
    let mut initial_statuses: BTreeMap<String, Option<StoryStatus>> = BTreeMap::new();
    for (id, rev) in &ticket_rev_map {
        let rec = load_ticket_rev(tx, rev)?.record;
        initial_statuses.insert(id.clone(), rec.status);
        tickets.insert(id.clone(), rec);
    }

    let mut st = CommitMutState {
        active_map: &mut active_map,
        archived: &mut archived,
        ticket_rev_map: &mut ticket_rev_map,
        tickets: &mut tickets,
        edges: &mut edges,
        touched_active: BTreeSet::new(),
        touched_archived: BTreeSet::new(),
        touched_tickets: BTreeSet::new(),
        touched_edges: BTreeSet::new(),
        archived_this_commit: Vec::new(),
        applied,
    };
    for op in changes.iter() {
        apply_single_change(tx, op, now_secs, &mut st)?;
    }
    let CommitMutState {
        touched_active,
        touched_archived,
        touched_tickets,
        touched_edges,
        archived_this_commit,
        applied: summary,
        ..
    } = st;

    enforce_state_caps(active_map.len(), tickets.len(), edges.len())?;
    validate_pins_on_commit(tx, &active_map)?;
    for archived_id in &archived_this_commit {
        validate_ticket_archive(archived_id, &tickets, &edges)?;
    }
    let transitioned = compute_final_transitioned(&initial_statuses, &tickets);
    let validated = validate_ticket_graph(&tickets, &edges, &transitioned)?;

    let (active_root, archived_root, ticket_root, edge_root) = persist_commit_sets(
        tx,
        head,
        (&active_buckets, &active_map, &touched_active),
        (&archived_buckets, &archived, &touched_archived),
        (&ticket_buckets, &ticket_rev_map, &touched_tickets),
        (&edge_buckets, &edges, &touched_edges),
    )?;

    for blocked in &validated.blocked_stories {
        tx.execute(
            "INSERT OR IGNORE INTO blocked_stories (ticket_set, edge_set, story) VALUES (?1, ?2, ?3)",
            params![ticket_root.as_slice(), edge_root.as_slice(), blocked],
        )
        .map_err(|_| DomainError::new(ErrorCode::IoError, "failed materializing blocked story"))?;
    }

    Ok(AppliedCommit {
        active_root,
        archived_root,
        ticket_root,
        edge_root,
        tickets,
        blocked_stories: validated.blocked_stories,
        applied: summary,
    })
}

type IdSetUpdate<'a> = (
    &'a BucketHashes,
    &'a BTreeMap<String, [u8; 32]>,
    &'a BTreeSet<u8>,
);
type ArchiveUpdate<'a> = (&'a BucketHashes, &'a LazyArchiveBuckets, &'a BTreeSet<u8>);
type EdgeSetUpdate<'a> = (
    &'a BucketHashes,
    &'a BTreeSet<(String, String)>,
    &'a BTreeSet<u8>,
);

type CommitSetRoots = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);

fn persist_commit_sets(
    tx: &Transaction<'_>,
    head: &SnapshotHeader,
    active: IdSetUpdate<'_>,
    archived: ArchiveUpdate<'_>,
    ticket: IdSetUpdate<'_>,
    edge: EdgeSetUpdate<'_>,
) -> Result<CommitSetRoots, DomainError> {
    let active_root = if active.2.is_empty() {
        head.active_memory_set
    } else {
        persist_id_set_updates(tx, IdSetKind::ActiveMemory, active.0, active.1, active.2)?
    };
    let archived_root = if archived.2.is_empty() {
        head.archived_memory_set
    } else {
        let flat = archived.1.flattened_touched(archived.2);
        persist_id_set_updates(tx, IdSetKind::ArchivedMemory, archived.0, &flat, archived.2)?
    };
    let ticket_root = if ticket.2.is_empty() {
        head.ticket_set
    } else {
        persist_id_set_updates(tx, IdSetKind::Ticket, ticket.0, ticket.1, ticket.2)?
    };
    let edge_root = if edge.2.is_empty() {
        head.edge_set
    } else {
        persist_edge_set_updates(tx, edge.0, edge.1, edge.2)?
    };
    Ok((active_root, archived_root, ticket_root, edge_root))
}

fn compute_final_transitioned(
    initial: &BTreeMap<String, Option<StoryStatus>>,
    final_tickets: &BTreeMap<String, TicketRecord>,
) -> BTreeSet<String> {
    let mut transitioned = BTreeSet::new();
    for (id, rec) in final_tickets {
        if matches!(rec.status, Some(StoryStatus::Doing | StoryStatus::Done))
            && initial.get(id).copied().flatten() != rec.status
        {
            transitioned.insert(id.clone());
        }
    }
    transitioned
}

fn enforce_state_caps(
    active_len: usize,
    ticket_len: usize,
    edge_len: usize,
) -> Result<(), DomainError> {
    if active_len > MAX_ACTIVE_MEMORIES {
        return Err(DomainError::new(
            ErrorCode::CapacityLimit,
            "active memory count exceeds 4096 limit",
        ));
    }
    if ticket_len > MAX_TICKETS {
        return Err(DomainError::new(
            ErrorCode::CapacityLimit,
            "active ticket count exceeds 2048 limit",
        ));
    }
    if edge_len > MAX_EDGES {
        return Err(DomainError::new(
            ErrorCode::CapacityLimit,
            "edge count exceeds 8192 limit",
        ));
    }
    Ok(())
}

pub(crate) struct CommitMutState<'a> {
    pub(crate) active_map: &'a mut BTreeMap<String, [u8; 32]>,
    pub(crate) archived: &'a mut LazyArchiveBuckets,
    pub(crate) ticket_rev_map: &'a mut BTreeMap<String, [u8; 32]>,
    pub(crate) tickets: &'a mut BTreeMap<String, TicketRecord>,
    pub(crate) edges: &'a mut BTreeSet<(String, String)>,
    pub(crate) touched_active: BTreeSet<u8>,
    pub(crate) touched_archived: BTreeSet<u8>,
    pub(crate) touched_tickets: BTreeSet<u8>,
    pub(crate) touched_edges: BTreeSet<u8>,
    pub(crate) archived_this_commit: Vec<String>,
    pub(crate) applied: CommitAppliedSummary,
}

fn apply_single_change(
    tx: &Transaction<'_>,
    op: &ChangeOp,
    now_secs: i64,
    st: &mut CommitMutState<'_>,
) -> Result<(), DomainError> {
    match op {
        ChangeOp::MemoryPut { .. } => apply_memory_put(tx, op, now_secs, st),
        ChangeOp::MemoryTouch { .. }
        | ChangeOp::MemoryArchive { .. }
        | ChangeOp::MemoryRestore { .. } => apply_memory_lifecycle(tx, op, now_secs, st),
        ChangeOp::MemoryPin { .. } => apply_memory_pin(tx, op, now_secs, st),
        ChangeOp::MemoryOutcomeOp { .. } => apply_memory_outcome(tx, op, st),
        ChangeOp::MemoryPromote { .. } => apply_memory_promote(tx, op, st),
        ChangeOp::TicketPut { .. } => {
            let mut view = TicketMutView {
                ticket_rev_map: st.ticket_rev_map,
                tickets: st.tickets,
                touched_tickets: &mut st.touched_tickets,
                applied: &mut st.applied,
            };
            apply_ticket_put(tx, op, &mut view)
        }
        ChangeOp::TicketPatch { .. } => {
            let mut view = TicketMutView {
                ticket_rev_map: st.ticket_rev_map,
                tickets: st.tickets,
                touched_tickets: &mut st.touched_tickets,
                applied: &mut st.applied,
            };
            apply_ticket_patch(tx, op, &mut view)
        }
        ChangeOp::TicketArchive { id } => {
            if st.tickets.remove(id).is_none() {
                return Err(DomainError::new(ErrorCode::NotFound, "ticket not found"));
            }
            st.ticket_rev_map.remove(id);
            st.touched_tickets.insert(bucket_index(id));
            st.archived_this_commit.push(id.clone());
            st.applied.tickets.push(TicketAppliedSummary {
                id: id.clone(),
                action: "archive".to_owned(),
                status: None,
            });
            tx.execute(
                "INSERT OR IGNORE INTO archived_ticket_ids (logical_id, first_archived_at) VALUES (?1, ?2)",
                params![id, now_secs],
            )
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed recording archived ticket"))?;
            Ok(())
        }
        ChangeOp::EdgeAdd { story, requires } => {
            if !st.edges.insert((story.clone(), requires.clone())) {
                return Err(DomainError::new(ErrorCode::Conflict, "edge already exists"));
            }
            st.touched_edges.insert(bucket_index(story));
            st.applied.edges_added = st.applied.edges_added.saturating_add(1);
            Ok(())
        }
        ChangeOp::EdgeRemove { story, requires } => {
            if !st.edges.remove(&(story.clone(), requires.clone())) {
                return Err(DomainError::new(ErrorCode::NotFound, "edge not found"));
            }
            st.touched_edges.insert(bucket_index(story));
            st.applied.edges_removed = st.applied.edges_removed.saturating_add(1);
            Ok(())
        }
    }
}
