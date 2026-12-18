//! Snapshot-pure `memory_search` and `decay` reads and snapshot lookup.

use std::collections::BTreeSet;

use rusqlite::{Connection, TransactionBehavior};

use crate::contract::{
    CursorPayload, DecayArgs, DecayData, DecayItem, DomainError, EffectiveBudget, ErrorCode,
    MemoryKind, MemorySearchArgs, MemorySearchData, MemorySearchItem, MemorySetStatus,
    format_utc_timestamp, parse_utc_timestamp, validate_limit,
};
use crate::core::heat::{compute_heat_with_outcomes, floor_to_minute_secs};
use crate::core::matching::scope_matches_story_paths;
use crate::store::ledger::{
    LedgerStore, SnapshotHeader, decode_hex_hash, load_head_snapshot_tx, load_snapshot_by_hash_tx,
};
use crate::store::ledger_boot::load_live_memories;
use crate::store::ledger_fts::{
    bm25_sort_key, build_hybrid_query_terms, query_memory_fts_hybrid_ids,
    query_memory_fts_phrase_ids, snapshot_bm25_scores,
};
pub(crate) use crate::store::ledger_fts::{query_memory_fts_relaxed_ids, unicode61_tokens};
pub use crate::store::ledger_page::{
    digest_filter, pack_paged_list, pack_paged_list_with_tail, validate_cursor_if_present,
    validate_cursor_pinning_as_of,
};
use crate::store::ledger_sets::{
    IdSetKind, StoredMemoryRev, load_id_set_map, load_memory_revs_by_hash,
};

impl LedgerStore {
    /// Snapshot-pure FTS5 `memory_search` (`ARCHITECTURE.md:88`).
    pub fn memory_search(
        &mut self,
        args: &MemorySearchArgs,
        now_secs: i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let limit = validate_limit(args.limit)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting search tx"))?;
        let snap = resolve_snapshot_tx(&tx, args.snapshot.as_deref())?;
        let snap_hex = hex::encode(snap.hash);
        let filter_hash = digest_filter(&[
            &args.query,
            args.kind.map_or("", MemoryKind::as_str),
            args.story.as_deref().unwrap_or(""),
            args.path.as_deref().unwrap_or(""),
            args.status.as_str(),
        ]);

        let cursor_info = validate_cursor_pinning_as_of(
            args.cursor.as_deref(),
            "memory_search",
            &filter_hash,
            Some(&snap_hex),
        )?;
        let after_key = cursor_info.as_ref().map(|(k, _)| k.as_str());
        let eval_now = cursor_info
            .as_ref()
            .and_then(|(_, ts)| *ts)
            .unwrap_or(now_secs);

        let mut pairs = rank_memory_search_matches(&tx, &snap, args, eval_now, after_key, None)?;
        // FR2b: one labeled relaxed retry when the literal first page has zero hits and no
        // cursor; `relaxed_terms` is None when the retry would add nothing over the literal.
        let mut relaxed_query = None;
        if pairs.is_empty()
            && args.cursor.is_none()
            && let Some(terms) = crate::core::query::relaxed_terms(&args.query)
        {
            pairs = rank_memory_search_matches(&tx, &snap, args, eval_now, None, Some(&terms))?;
            relaxed_query = Some(terms.join(" "));
        }
        let relaxed = relaxed_query.is_some();
        pack_paged_list(
            pairs,
            limit,
            budget,
            |key| CursorPayload {
                v: 1,
                op: "memory_search".to_owned(),
                filter_hash: filter_hash.clone(),
                snapshot: Some(snap_hex.clone()),
                as_of: Some(eval_now),
                incarnation: None,
                generation: None,
                epoch: None,
                key: key.to_owned(),
            },
            |items, next_cursor| MemorySearchData {
                snapshot: snap_hex.clone(),
                items,
                // Relaxed pages are single-shot: discard the packer's cursor, but `truncated`
                // still reports undelivered matches (FR2a precedent).
                next_cursor: if relaxed { None } else { next_cursor },
                relaxed,
                relaxed_query: relaxed_query.clone(),
            },
        )
    }

    /// Snapshot-pure `decay` ranking explanation (`ARCHITECTURE.md:40`).
    pub fn decay(
        &mut self,
        args: &DecayArgs,
        now_secs: i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let limit = validate_limit(args.limit)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting decay read tx"))?;
        let snap = resolve_snapshot_tx(&tx, args.snapshot.as_deref())?;
        let snap_hex = hex::encode(snap.hash);
        let as_of_secs = match &args.as_of {
            Some(s) => parse_utc_timestamp(s, "asOf")?,
            None => floor_to_minute_secs(now_secs),
        };
        let filter_hash = digest_filter(&[args.kind.map_or("", MemoryKind::as_str)]);
        let after_key = validate_cursor_if_present(
            args.cursor.as_deref(),
            "decay",
            &filter_hash,
            Some(&snap_hex),
            Some(as_of_secs),
        )?;

        let pairs = rank_decay_rows(&tx, &snap, args.kind, as_of_secs, after_key.as_deref())?;
        let as_of_str = format_utc_timestamp(as_of_secs);
        pack_paged_list(
            pairs,
            limit,
            budget,
            |key| CursorPayload {
                v: 1,
                op: "decay".to_owned(),
                filter_hash: filter_hash.clone(),
                snapshot: Some(snap_hex.clone()),
                as_of: Some(as_of_secs),
                incarnation: None,
                generation: None,
                epoch: None,
                key: key.to_owned(),
            },
            |items, next_cursor| DecayData {
                snapshot: snap_hex.clone(),
                as_of: as_of_str.clone(),
                items,
                next_cursor,
            },
        )
    }
}

/// Ranks snapshot memories matching the literal query terms (AND), or `relaxed_terms` ORed for
/// the single FR2b retry; ranks by phrase match, snapshot-pure BM25 relevance, lastTouch recency, and id.
fn rank_memory_search_matches(
    conn: &Connection,
    snap: &SnapshotHeader,
    args: &MemorySearchArgs,
    now_secs: i64,
    after_key: Option<&str>,
    relaxed_terms: Option<&[String]>,
) -> Result<Vec<(String, MemorySearchItem)>, DomainError> {
    let hybrid = build_hybrid_query_terms(&args.query);
    let matching_ids = match relaxed_terms {
        Some(terms) => query_memory_fts_relaxed_ids(conn, terms)?,
        None => query_memory_fts_hybrid_ids(
            conn,
            &hybrid.literal_tokens,
            &hybrid.raw_lower_tokens,
            &hybrid.groups,
        )?,
    };
    if matching_ids.is_empty() {
        return Ok(Vec::new());
    }
    let phrase_ids =
        query_memory_fts_phrase_ids(conn, &hybrid.literal_tokens, &hybrid.raw_lower_tokens)?;
    let candidates = load_search_candidates(conn, snap, args.status, now_secs)?;
    let bm25_keys = snapshot_bm25_scores(
        &candidates,
        relaxed_terms.unwrap_or(&hybrid.literal_tokens),
        &hybrid.subwords,
        &hybrid.raw_terms,
    );
    let zero_key = bm25_sort_key(0.0);

    let mut ranked: Vec<(u8, u64, i64, String, MemorySearchItem)> = Vec::new();
    for m in candidates {
        if !matching_ids.contains(&m.text_id) {
            continue;
        }
        if !memory_matches_filters(&m, args) {
            continue;
        }
        let phrase_flag = u8::from(phrase_ids.contains(&m.text_id));
        let bm25_key = bm25_keys.get(&m.rev).copied().unwrap_or(zero_key);
        let sort_key = format!(
            "{}:{:020}:{:020}:{}",
            1 - phrase_flag,
            bm25_key,
            desc_i64_sort_key(m.last_touch),
            m.id
        );
        if after_key.is_some_and(|ak| sort_key.as_str() <= ak) {
            continue;
        }
        ranked.push((
            phrase_flag,
            bm25_key,
            m.last_touch,
            sort_key,
            MemorySearchItem {
                id: m.id,
                rev: hex::encode(m.rev),
                kind: m.kind,
                text: m.text,
                story: m.story,
                verification_status: m.verification_status,
                title: m.title,
                draft: m.draft,
                expired: m.expires_at.is_some_and(|exp| now_secs >= exp),
            },
        ));
    }
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.4.id.as_bytes().cmp(b.4.id.as_bytes()))
    });
    Ok(ranked
        .into_iter()
        .map(|(_, _, _, key, item)| (key, item))
        .collect())
}

fn load_search_candidates(
    conn: &Connection,
    snap: &SnapshotHeader,
    status: MemorySetStatus,
    now_secs: i64,
) -> Result<Vec<StoredMemoryRev>, DomainError> {
    if status == MemorySetStatus::Active {
        let (active_map, _) =
            load_id_set_map(conn, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
        return Ok(load_live_memories(conn, &active_map, now_secs)?
            .into_iter()
            .map(|live| live.memory)
            .collect());
    }
    let mem_map = match status {
        MemorySetStatus::All => {
            let (mut archived_map, _) =
                load_id_set_map(conn, IdSetKind::ArchivedMemory, &snap.archived_memory_set)?;
            let (active_map, _) =
                load_id_set_map(conn, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
            // Deterministic union rule: prefer active revision if a logical ID exists in both sets.
            archived_map.extend(active_map);
            archived_map
        }
        MemorySetStatus::Archived => {
            load_id_set_map(conn, IdSetKind::ArchivedMemory, &snap.archived_memory_set)?.0
        }
        MemorySetStatus::Active => unreachable!(),
    };
    let unique_revs: BTreeSet<[u8; 32]> = mem_map.values().copied().collect();
    let loaded = load_memory_revs_by_hash(conn, &unique_revs)?;
    let mut out = Vec::with_capacity(mem_map.len());
    for rev in mem_map.values() {
        let Some(m) = loaded.get(rev) else {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "missing memory_rev row",
            ));
        };
        out.push(m.clone());
    }
    Ok(out)
}

fn desc_i64_sort_key(ts: i64) -> u64 {
    u64::MAX - (ts.cast_unsigned() ^ (1u64 << 63))
}

fn rank_decay_rows(
    conn: &Connection,
    snap: &SnapshotHeader,
    kind_filter: Option<MemoryKind>,
    as_of_secs: i64,
    after_key: Option<&str>,
) -> Result<Vec<(String, DecayItem)>, DomainError> {
    let (active_map, _) = load_id_set_map(conn, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
    let unique_revs: BTreeSet<[u8; 32]> = active_map.values().copied().collect();
    let loaded = load_memory_revs_by_hash(conn, &unique_revs)?;
    let mut rows: Vec<(bool, u16, i64, String, DecayItem)> = Vec::new();
    for rev in active_map.values() {
        let Some(m) = loaded.get(rev) else {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "missing memory_rev row",
            ));
        };
        if kind_filter.is_some_and(|k| m.kind != k) {
            continue;
        }
        let heat =
            compute_heat_with_outcomes(m.kind, m.pinned, m.last_touch, as_of_secs, m.outcomes);
        let sort_key = format!(
            "{}:{:04}:{:020}:{}",
            u8::from(!m.pinned),
            1000u16.saturating_sub(heat),
            desc_i64_sort_key(m.last_touch),
            m.id
        );
        if after_key.is_some_and(|ak| sort_key.as_str() <= ak) {
            continue;
        }
        rows.push((
            m.pinned,
            heat,
            m.last_touch,
            sort_key,
            DecayItem {
                id: m.id.clone(),
                kind: m.kind,
                last_touch: format_utc_timestamp(m.last_touch),
                heat,
                pinned: m.pinned,
            },
        ));
    }
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.4.id.as_bytes().cmp(b.4.id.as_bytes()))
    });
    Ok(rows
        .into_iter()
        .map(|(_, _, _, k, item)| (k, item))
        .collect())
}

/// Resolves an optional hex snapshot reference (defaulting to HEAD).
pub fn resolve_snapshot_tx(
    conn: &Connection,
    snapshot_hex: Option<&str>,
) -> Result<SnapshotHeader, DomainError> {
    match snapshot_hex {
        None => load_head_snapshot_tx(conn),
        Some(hex_str) => {
            let hash = decode_hex_hash(hex_str)?;
            load_snapshot_by_hash_tx(conn, &hash)?
                .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "snapshot not found"))
        }
    }
}

fn memory_matches_filters(m: &StoredMemoryRev, args: &MemorySearchArgs) -> bool {
    if args.kind.is_some_and(|k| m.kind != k) {
        return false;
    }
    if args
        .story
        .as_deref()
        .is_some_and(|st| m.story.as_deref() != Some(st))
    {
        return false;
    }
    if let Some(p) = args.path.as_deref() {
        let ev_match = m.evidence.as_ref().map(|e| e.path.as_str()) == Some(p);
        let extra_match = m.extra_evidence.iter().any(|e| e.path == p);
        let scope_match = !m.scope_paths.is_empty()
            && scope_matches_story_paths(&m.scope_paths, &BTreeSet::from([p.to_owned()]));
        if !(ev_match || extra_match || scope_match) {
            return false;
        }
    }
    true
}
