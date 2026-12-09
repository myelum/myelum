//! Snapshot-pure `boot` packet assembly and `ready` story queue reads.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, TransactionBehavior, params};

use crate::contract::{
    BootArgs, BootFocus, BootReadyItem, CursorPayload, DomainError, EffectiveBudget, ErrorCode,
    ReadyArgs, ReadyData, ReadyItem, TicketKind, parse_utc_timestamp, validate_limit,
};
use crate::core::heat::{
    BOOT_MAX_READY_STORIES, BootCandidate, BootPackInput, BootScope, floor_to_minute_secs,
    pack_boot_envelope,
};
use crate::core::tickets::{
    MAX_EXPLANATION_NODES_PER_PAGE, TicketRecord, expand_neighbors_bfs, select_ready_stories,
};
use crate::store::handoff_store::load_latest_open_handoff_candidate_tx;
use crate::store::ledger::{LedgerStore, decode_hex_hash, load_current_epoch_tx};
use crate::store::ledger_read::{
    digest_filter, pack_paged_list, resolve_snapshot_tx, validate_cursor_if_present,
};
use crate::store::ledger_sets::{
    IdSetKind, StoredMemoryRev, load_edge_set, load_id_set_map, load_memory_revs_by_hash,
    load_ticket_revs,
};
use crate::store::link_graph::strong_components;
use crate::store::settings_store::load_settings_tx;

/// Most contradicting memory ids one boot row names.
const MAX_CONTRADICTED_BY: usize = 3;

impl LedgerStore {
    /// Deterministic snapshot-pure `boot` read in one deferred transaction (`ARCHITECTURE.md:144-146`).
    pub fn boot(
        &mut self,
        args: &BootArgs,
        now_secs: i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting boot read tx"))?;
        let snap = resolve_snapshot_tx(&tx, args.snapshot.as_deref())?;
        let as_of_secs = match &args.as_of {
            Some(s) => parse_utc_timestamp(s, "asOf")?,
            None => floor_to_minute_secs(now_secs),
        };
        let (active_map, _) =
            load_id_set_map(&tx, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
        let (ticket_map, _) = load_id_set_map(&tx, IdSetKind::Ticket, &snap.ticket_set)?;
        let blocked = load_blocked_stories(&tx, &snap.ticket_set, &snap.edge_set)?;

        let tickets = load_ticket_revs(&tx, &ticket_map)?;

        let (scope, focus, ready_epic_filter) = resolve_boot_scope(args, &tickets)?;
        let ready_stories: Vec<BootReadyItem> = match &scope {
            BootScope::Story { story_id } => tickets
                .get(story_id)
                .filter(|t| {
                    t.kind == TicketKind::Story
                        && t.status == Some(crate::contract::StoryStatus::Todo)
                        && !blocked.contains(&t.id)
                })
                .and_then(|t| {
                    Some(BootReadyItem {
                        id: t.id.clone(),
                        title: t.title.clone(),
                        epic: t.epic.clone()?,
                        priority: t.priority.unwrap_or(0),
                    })
                })
                .into_iter()
                .collect(),
            BootScope::Epic { .. } | BootScope::Global => {
                select_ready_stories(&tickets, &blocked, ready_epic_filter.as_deref())
                    .into_iter()
                    .take(BOOT_MAX_READY_STORIES)
                    .filter_map(|t| {
                        Some(BootReadyItem {
                            id: t.id.clone(),
                            title: t.title.clone(),
                            epic: t.epic.clone()?,
                            priority: t.priority.unwrap_or(0),
                        })
                    })
                    .collect()
            }
        };

        let active_memories = load_live_memories(&tx, &active_map, as_of_secs)?
            .into_iter()
            .map(boot_candidate)
            .collect();

        let latest_handoff = if args.snapshot.is_none() {
            let epoch = load_current_epoch_tx(&tx)?;
            load_latest_open_handoff_candidate_tx(&tx, epoch, &scope)?
        } else {
            None
        };
        // Live policy is not part of a snapshot: a replay skips the cap, like `latestHandoff`.
        let agent_row_cap = if args.snapshot.is_none() {
            load_settings_tx(&tx)?.boot_agent_rows
        } else {
            0
        };

        pack_boot_envelope(BootPackInput {
            snapshot: hex::encode(snap.hash),
            as_of_secs,
            scope,
            focus,
            latest_handoff,
            ready_stories,
            active_memories,
            agent_row_cap,
            budget,
        })
    }

    /// Snapshot-pure `ready` queue with optional BFS dependency explanation (`depth` 0..=2,
    /// capped at 64 expanded nodes per page, `ARCHITECTURE.md:41, 105`).
    pub fn ready(
        &mut self,
        args: &ReadyArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let limit = validate_limit(args.limit)?;
        let depth = args.depth.unwrap_or(0);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting ready read tx"))?;
        let snap = resolve_snapshot_tx(&tx, args.snapshot.as_deref())?;
        let snap_hex = hex::encode(snap.hash);
        let depth_s = depth.to_string();
        let filter_hash = digest_filter(&[args.epic.as_deref().unwrap_or(""), &depth_s]);
        let after_key = validate_cursor_if_present(
            args.cursor.as_deref(),
            "ready",
            &filter_hash,
            Some(&snap_hex),
            None,
        )?;

        let (ticket_map, _) = load_id_set_map(&tx, IdSetKind::Ticket, &snap.ticket_set)?;
        let (edges, _) = load_edge_set(&tx, &snap.edge_set)?;
        let blocked = load_blocked_stories(&tx, &snap.ticket_set, &snap.edge_set)?;
        let tickets = load_ticket_revs(&tx, &ticket_map)?;

        let ordered = select_ready_stories(&tickets, &blocked, args.epic.as_deref());
        let mut node_budget = MAX_EXPLANATION_NODES_PER_PAGE;
        let mut pairs = Vec::new();
        for t in ordered {
            let prio = t.priority.unwrap_or(0);
            let sort_key = format!("{}:{}", 3u8.saturating_sub(prio), t.id);
            if after_key
                .as_deref()
                .is_some_and(|ak| sort_key.as_str() <= ak)
            {
                continue;
            }
            let neighbors = expand_neighbors_bfs(&t.id, depth, &tickets, &edges, &mut node_budget);
            pairs.push((
                sort_key,
                ReadyItem {
                    id: t.id.clone(),
                    epic: t.epic.clone().unwrap_or_default(),
                    title: t.title.clone(),
                    priority: prio,
                    owner: t.owner.clone(),
                    neighbors,
                },
            ));
        }

        pack_paged_list(
            pairs,
            limit,
            budget,
            |key| CursorPayload {
                v: 1,
                op: "ready".to_owned(),
                filter_hash: filter_hash.clone(),
                snapshot: Some(snap_hex.clone()),
                as_of: None,
                incarnation: None,
                generation: None,
                epoch: None,
                key: key.to_owned(),
            },
            |items, next_cursor| ReadyData {
                snapshot: snap_hex.clone(),
                items,
                next_cursor,
            },
        )
    }
}

/// An active memory a reader may offer, with the live memories that contradict it.
pub(crate) struct LiveMemory {
    pub(crate) memory: StoredMemoryRev,
    pub(crate) contradicted_by: Vec<String>,
}

/// Loads the active memories `boot` and `match` may offer, in id order: never drafts, never rows
/// expired at `asOf`, never one that another of these memories supersedes.
pub(crate) fn load_live_memories(
    conn: &Connection,
    active_map: &BTreeMap<String, [u8; 32]>,
    as_of_secs: i64,
) -> Result<Vec<LiveMemory>, DomainError> {
    let unique_revs: BTreeSet<[u8; 32]> = active_map.values().copied().collect();
    let mut loaded = load_memory_revs_by_hash(conn, &unique_revs)?;
    let mut live = Vec::with_capacity(active_map.len());
    for rev in active_map.values() {
        let Some(m) = loaded.get(rev) else {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "missing memory_rev row",
            ));
        };
        // Expiry is judged at `asOf`, not the clock, so a historic boot reproduces.
        if m.draft || m.expires_at.is_some_and(|exp| exp <= as_of_secs) {
            continue;
        }
        live.push(m.clone());
    }
    let mut missing_links = BTreeSet::new();
    for m in &live {
        for rev in m.supersedes.iter().chain(m.contradicts.iter()) {
            let hash = decode_hex_hash(rev)?;
            if !loaded.contains_key(&hash) {
                missing_links.insert(hash);
            }
        }
    }
    if !missing_links.is_empty() {
        loaded.extend(load_memory_revs_by_hash(conn, &missing_links)?);
    }
    apply_revision_links(&loaded, live)
}

/// What a link speaks about: a memory id with one text and title. Touch, pin and outcome revisions
/// keep it, so the link stays in force; a put with a new title or text lifts it.
type Wording = (String, [u8; 32], Option<String>);

fn wording(m: &StoredMemoryRev) -> Wording {
    (m.id.clone(), m.text_hash, m.title.clone())
}

/// Resolves linked revision hashes to wordings. A link to the source's own id asserts nothing.
fn linked_wordings(
    loaded: &BTreeMap<[u8; 32], StoredMemoryRev>,
    source_id: &str,
    revs: &[String],
) -> Result<Vec<Wording>, DomainError> {
    let mut out = Vec::with_capacity(revs.len());
    for rev in revs {
        let hash = decode_hex_hash(rev)?;
        let Some(target) = loaded.get(&hash) else {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "missing memory_rev row",
            ));
        };
        if target.id != source_id {
            out.push(wording(target));
        }
    }
    Ok(out)
}

/// Honours the links among eligible memories, given in id order: a superseded memory is dropped
/// (a pinned one only by a pinned superseder, none by a member of its own supersede cycle) and a
/// contradicted one names its first contradictors.
/// Drafts and expired memories are already gone, so a row never shown cannot remove another.
fn apply_revision_links(
    loaded: &BTreeMap<[u8; 32], StoredMemoryRev>,
    live: Vec<StoredMemoryRev>,
) -> Result<Vec<LiveMemory>, DomainError> {
    let position: BTreeMap<Wording, usize> = live.iter().map(wording).zip(0..).collect();
    // Per live memory, the positions of the live memories it supersedes (raw graph so AW5b
    // supersede cycles cancel regardless of pin status; pin authority is enforced below).
    let mut supersedes: Vec<Vec<usize>> = Vec::with_capacity(live.len());
    for m in &live {
        let targets = linked_wordings(loaded, &m.id, &m.supersedes)?;
        supersedes.push(
            targets
                .iter()
                .filter_map(|t| position.get(t).copied())
                .collect(),
        );
    }
    let component = strong_components(&supersedes);
    let mut hidden = vec![false; live.len()];
    for (source, targets) in supersedes.iter().enumerate() {
        for &target in targets {
            if component[source] != component[target] {
                hidden[target] |= live[source].pinned || !live[target].pinned;
            }
        }
    }
    let mut contradictors: BTreeMap<Wording, Vec<String>> = BTreeMap::new();
    for (idx, m) in live.iter().enumerate() {
        let targets = linked_wordings(loaded, &m.id, &m.contradicts)?;
        if hidden[idx] {
            continue;
        }
        for target in targets {
            let ids = contradictors.entry(target).or_default();
            // A repeated link from one memory arrives back to back, so `last` catches it.
            if ids.len() < MAX_CONTRADICTED_BY && ids.last() != Some(&m.id) {
                ids.push(m.id.clone());
            }
        }
    }
    Ok(live
        .into_iter()
        .zip(hidden)
        .filter(|(_, hidden)| !hidden)
        .map(|(memory, _)| {
            let contradicted_by = contradictors.remove(&wording(&memory)).unwrap_or_default();
            LiveMemory {
                memory,
                contradicted_by,
            }
        })
        .collect())
}

/// Projects one live memory into the pure boot candidate shape.
fn boot_candidate(live: LiveMemory) -> BootCandidate {
    let LiveMemory {
        memory: m,
        contradicted_by,
    } = live;
    BootCandidate {
        id: m.id,
        kind: m.kind,
        text: m.text,
        pinned: m.pinned,
        last_touch: m.last_touch,
        story: m.story,
        evidence_path: m.evidence.map(|e| e.path),
        title: m.title,
        origin: m.origin,
        verification: m.verification_status,
        scoped: !m.scope_paths.is_empty(),
        draft: m.draft,
        expires_at: m.expires_at,
        outcomes: m.outcomes,
        contradicted_by,
    }
}

fn resolve_boot_scope(
    args: &BootArgs,
    tickets: &BTreeMap<String, TicketRecord>,
) -> Result<(BootScope, Option<BootFocus>, Option<String>), DomainError> {
    if let Some(story_id) = &args.story {
        let t = tickets
            .get(story_id)
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "story not found in snapshot"))?;
        if t.kind != TicketKind::Story {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "boot story filter named an epic, not a story",
            ));
        }
        return Ok((
            BootScope::Story {
                story_id: story_id.clone(),
            },
            Some(BootFocus {
                kind: TicketKind::Story,
                id: t.id.clone(),
                title: t.title.clone(),
            }),
            t.epic.clone(),
        ));
    }
    if let Some(epic_id) = &args.epic {
        let t = tickets
            .get(epic_id)
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "epic not found in snapshot"))?;
        if t.kind != TicketKind::Epic {
            return Err(DomainError::new(
                ErrorCode::InvalidInput,
                "boot epic filter named a story, not an epic",
            ));
        }
        let story_ids: BTreeSet<String> = tickets
            .values()
            .filter(|s| s.epic.as_deref() == Some(epic_id.as_str()))
            .map(|s| s.id.clone())
            .collect();
        return Ok((
            BootScope::Epic {
                epic_id: epic_id.clone(),
                story_ids,
            },
            Some(BootFocus {
                kind: TicketKind::Epic,
                id: t.id.clone(),
                title: t.title.clone(),
            }),
            Some(epic_id.clone()),
        ));
    }
    Ok((BootScope::Global, None, None))
}

/// Loads the materialized blocked story IDs for `(ticket_set, edge_set)`.
pub fn load_blocked_stories(
    conn: &Connection,
    ticket_set: &[u8; 32],
    edge_set: &[u8; 32],
) -> Result<BTreeSet<String>, DomainError> {
    let mut stmt = conn
        .prepare("SELECT story FROM blocked_stories WHERE ticket_set = ?1 AND edge_set = ?2")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed preparing blocked query"))?;
    let rows = stmt
        .query_map(params![ticket_set.as_slice(), edge_set.as_slice()], |r| {
            r.get(0)
        })
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed reading blocked_stories"))?;
    let mut out = BTreeSet::new();
    for row in rows {
        out.insert(
            row.map_err(|_| DomainError::new(ErrorCode::Corrupt, "blocked story decode failed"))?,
        );
    }
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit regression tests for INV-MEM-6 supersession SCC and contradiction filtering"
)]
mod tests {
    use super::*;
    use crate::contract::{MemoryKind, OutcomeCounts, VerificationStatus};

    fn make_rev(
        id: &str,
        tag: u8,
        pinned: bool,
        supersedes: Vec<[u8; 32]>,
        contradicts: Vec<[u8; 32]>,
    ) -> StoredMemoryRev {
        StoredMemoryRev {
            rev: [tag; 32],
            id: id.to_owned(),
            kind: MemoryKind::Decision,
            text_id: i64::from(tag),
            text_hash: [tag.wrapping_add(100); 32],
            text: format!("body for {id}"),
            story: None,
            archived: false,
            pinned,
            last_touch: 1_795_700_000,
            origin: "admin".to_owned(),
            verification_status: VerificationStatus::Unverified,
            evidence: None,
            supersedes: supersedes.into_iter().map(hex::encode).collect(),
            contradicts: contradicts.into_iter().map(hex::encode).collect(),
            scope_paths: Vec::new(),
            title: None,
            extra_evidence: Vec::new(),
            draft: false,
            expires_at: None,
            session: None,
            outcomes: OutcomeCounts::default(),
            predicate: None,
        }
    }

    #[test]
    fn inv_mem_6_supersede_cycle_cancels_even_with_pinned_member() {
        let rev_a = make_rev("A", 1, true, vec![[2u8; 32]], vec![]);
        let rev_b = make_rev("B", 2, false, vec![[1u8; 32]], vec![]);
        let loaded = BTreeMap::from([(rev_a.rev, rev_a.clone()), (rev_b.rev, rev_b.clone())]);
        let survivors = apply_revision_links(&loaded, vec![rev_a, rev_b]).unwrap();
        let ids: Vec<&str> = survivors.iter().map(|m| m.memory.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["A", "B"],
            "AW5b supersede cycle must cancel regardless of pin status"
        );
    }

    #[test]
    fn inv_mem_6_superseded_memory_never_populates_contradicted_by() {
        let rev_a = make_rev("A", 1, false, vec![[2u8; 32]], vec![]);
        let rev_b = make_rev("B", 2, false, vec![], vec![[3u8; 32]]);
        let rev_c = make_rev("C", 3, false, vec![], vec![]);
        let loaded = BTreeMap::from([
            (rev_a.rev, rev_a.clone()),
            (rev_b.rev, rev_b.clone()),
            (rev_c.rev, rev_c.clone()),
        ]);
        let survivors = apply_revision_links(&loaded, vec![rev_a, rev_b, rev_c]).unwrap();
        let c = survivors
            .iter()
            .find(|m| m.memory.id == "C")
            .expect("C must survive");
        assert!(
            c.contradicted_by.is_empty(),
            "superseded memory B must not occupy C.contradicted_by: {:?}",
            c.contradicted_by
        );
    }
}
