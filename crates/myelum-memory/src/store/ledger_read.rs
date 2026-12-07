//! Snapshot-pure `memory_search` and `decay` reads and snapshot lookup.

use std::collections::BTreeSet;

use rusqlite::{Connection, TransactionBehavior, params};

use crate::contract::{
    CursorPayload, DecayArgs, DecayData, DecayItem, DomainError, EffectiveBudget, ErrorCode,
    MemoryKind, MemorySearchArgs, MemorySearchData, MemorySearchItem, MemorySetStatus,
    format_utc_timestamp, parse_utc_timestamp, validate_limit,
};
use crate::core::heat::{compute_heat_with_outcomes, floor_to_minute_secs};
use crate::store::ledger::{
    LedgerStore, SnapshotHeader, decode_hex_hash, load_head_snapshot_tx, load_snapshot_by_hash_tx,
};
pub use crate::store::ledger_boot::load_blocked_stories;
pub use crate::store::ledger_page::{
    digest_filter, pack_paged_list, pack_paged_list_with_tail, validate_cursor_if_present,
};
use crate::store::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_map, load_memory_rev};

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
            if args.status == MemorySetStatus::Active {
                "active"
            } else {
                "archived"
            },
        ]);

        let after_key = validate_cursor_if_present(
            args.cursor.as_deref(),
            "memory_search",
            &filter_hash,
            Some(&snap_hex),
            None,
        )?;

        let mut pairs =
            rank_memory_search_matches(&tx, &snap, args, now_secs, after_key.as_deref(), None)?;
        // FR2b: one labeled relaxed retry when the literal first page has zero hits and no
        // cursor; `relaxed_terms` is None when the retry would add nothing over the literal.
        let mut relaxed_query = None;
        if pairs.is_empty()
            && args.cursor.is_none()
            && let Some(terms) = crate::core::query::relaxed_terms(&args.query)
        {
            pairs = rank_memory_search_matches(&tx, &snap, args, now_secs, None, Some(&terms))?;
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
                as_of: None,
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
/// the single FR2b retry; phrase preference and lastTouch/id ordering are shared by both passes.
fn rank_memory_search_matches(
    conn: &Connection,
    snap: &SnapshotHeader,
    args: &MemorySearchArgs,
    now_secs: i64,
    after_key: Option<&str>,
    relaxed_terms: Option<&[String]>,
) -> Result<Vec<(String, MemorySearchItem)>, DomainError> {
    let (set_kind, set_root) = match args.status {
        MemorySetStatus::Active => (IdSetKind::ActiveMemory, &snap.active_memory_set),
        MemorySetStatus::Archived => (IdSetKind::ArchivedMemory, &snap.archived_memory_set),
    };
    let (mem_map, _) = load_id_set_map(conn, set_kind, set_root)?;
    let query_tokens = unicode61_tokens(&args.query);
    let matching_text_ids = match relaxed_terms {
        Some(terms) => query_memory_fts_relaxed_ids(conn, terms)?,
        None => query_memory_fts_text_ids(conn, &query_tokens)?,
    };
    let phrase_text_ids = query_memory_fts_phrase_ids(conn, &query_tokens)?;

    let mut ranked: Vec<(u8, i64, String, MemorySearchItem)> = Vec::new();
    for rev in mem_map.values() {
        let m = load_memory_rev(conn, rev)?;
        if !matching_text_ids.contains(&m.text_id) || !memory_matches_filters(&m, args) {
            continue;
        }
        let phrase_flag = u8::from(phrase_text_ids.contains(&m.text_id));
        let sort_key = format!(
            "{}:{:020}:{}",
            1 - phrase_flag,
            desc_i64_sort_key(m.last_touch),
            m.id
        );
        if after_key.is_some_and(|ak| sort_key.as_str() <= ak) {
            continue;
        }
        ranked.push((
            phrase_flag,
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
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.3.id.as_bytes().cmp(b.3.id.as_bytes()))
    });
    Ok(ranked
        .into_iter()
        .map(|(_, _, key, item)| (key, item))
        .collect())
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
    let mut rows: Vec<(bool, u16, i64, String, DecayItem)> = Vec::new();
    for rev in active_map.values() {
        let m = load_memory_rev(conn, rev)?;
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
                id: m.id,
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
    if args
        .path
        .as_deref()
        .is_some_and(|p| m.evidence.as_ref().map(|e| e.path.as_str()) != Some(p))
    {
        return false;
    }
    true
}

fn unicode61_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn query_memory_fts_phrase_ids(
    conn: &Connection,
    tokens: &[String],
) -> Result<BTreeSet<i64>, DomainError> {
    if tokens.is_empty() {
        return Ok(BTreeSet::new());
    }
    let phrase_expr = format!("\"{}\"", tokens.join(" ").replace('"', "\"\""));
    memory_fts_ids(conn, &phrase_expr)
}

pub(crate) fn query_memory_fts_text_ids(
    conn: &Connection,
    tokens: &[String],
) -> Result<BTreeSet<i64>, DomainError> {
    if tokens.is_empty() {
        return Ok(BTreeSet::new());
    }
    let fts_expr: String = tokens
        .iter()
        .map(|t| fts_quote(t))
        .collect::<Vec<_>>()
        .join(" ");
    memory_fts_ids(conn, &fts_expr)
}

/// ORs quoted relaxed terms into one `memory_fts` match (FR2b retry). Terms arrive non-empty,
/// lower-cased and deduped from `relaxed_terms`.
fn query_memory_fts_relaxed_ids(
    conn: &Connection,
    terms: &[String],
) -> Result<BTreeSet<i64>, DomainError> {
    let fts_expr: String = terms
        .iter()
        .map(|t| fts_quote(t))
        .collect::<Vec<_>>()
        .join(" OR ");
    memory_fts_ids(conn, &fts_expr)
}

/// Quotes one term as an FTS5 string literal, doubling embedded quotes.
fn fts_quote(term: &str) -> String {
    format!("\"{}\"", term.replace('"', "\"\""))
}

/// Runs one FTS5 MATCH expression over `memory_fts` and collects matching text rowids.
fn memory_fts_ids(conn: &Connection, fts_expr: &str) -> Result<BTreeSet<i64>, DomainError> {
    let mut stmt = conn
        .prepare("SELECT rowid FROM memory_fts WHERE memory_fts MATCH ?1")
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "memory_fts prepare failed"))?;
    let rows = stmt
        .query_map(params![fts_expr], |r| r.get::<_, i64>(0))
        .map_err(|e| crate::store::map_sqlite_read_err(&e, "memory_fts query failed"))?;
    let mut ids = BTreeSet::new();
    for row in rows {
        ids.insert(row.map_err(|e| crate::store::map_sqlite_read_err(&e, "fts rowid decode"))?);
    }
    Ok(ids)
}
