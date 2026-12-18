//! `status` inputs: draft/dispute counts, pin-budget token count, health hints, and L2 cache
//! readiness.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};

use crate::contract::{
    BootHotItem, DEFAULT_BOOT_TOKENS, DomainError, ErrorCode, MemoryKind, PIN_ADMISSION_MAX_TOKENS,
    StatusData, StatusHealth, VerificationStatus, check_pin_admission,
};
use crate::core::boot::BootCandidate;
use crate::core::boot_rank::hot_row;
use crate::core::heat::PIN_HEAT;
use crate::store::cache::WorktreeCache;
use crate::store::handoff_store::{count_open_handoffs_tx, latest_handoff_at_tx};
use crate::store::ledger::{LedgerStore, load_current_epoch_tx, load_head_snapshot_tx};
use crate::store::ledger_init::sidecar_path;
use crate::store::ledger_sets::{IdSetKind, load_id_set_map, load_memory_revs_by_hash};
use crate::store::{ProjectPaths, file_size_or_zero, map_sqlite_read_err};

/// Pin-budget warning threshold (`1228` tokens = 80% of `PIN_ADMISSION_MAX_TOKENS` = `1536`).
pub(crate) const PIN_WARNING_THRESHOLD_TOKENS: u64 = ((PIN_ADMISSION_MAX_TOKENS * 4) / 5) as u64;

/// Draft and dispute counts over HEAD's active memories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ReviewQueueCounts {
    /// All active drafts, expired ones included.
    pub(crate) drafts: u64,
    /// Drafts already expired at the status time.
    pub(crate) expired_drafts: u64,
    pub(crate) disputed_memories: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatusHealthInput {
    active_memories: u64,
    pinned_memories: u64,
    pinned_tokens: u64,
    open_handoffs: u64,
    latest_handoff_at: Option<i64>,
    queue: ReviewQueueCounts,
}

fn compute_status_health(input: StatusHealthInput) -> StatusHealth {
    let mut hints = Vec::new();
    if input.active_memories < 5 {
        hints.push(
            "Low memory capture (<5 active memories): use 'engram remember' to persist findings and decisions."
                .to_owned(),
        );
    }
    if input.open_handoffs == 0 {
        hints.push(
            "No open handoff checkpoint: run 'engram handoff-save --notes ...' before session resets."
                .to_owned(),
        );
    }
    let boot_budget_tokens = DEFAULT_BOOT_TOKENS as u64;
    let pin_limit_tokens = PIN_ADMISSION_MAX_TOKENS as u64;
    if input.pinned_tokens > PIN_WARNING_THRESHOLD_TOKENS {
        hints.push(format!(
            "Pinned memories use {}/{pin_limit_tokens} reference tokens (>80% of pin admission limit; boot budget {boot_budget_tokens}): unpin stale findings/blockers with 'engram unpin --id <ID>'.",
            input.pinned_tokens
        ));
    }
    StatusHealth {
        active_memories: input.active_memories,
        pinned_memories: input.pinned_memories,
        pinned_count: input.pinned_memories,
        pinned_tokens: input.pinned_tokens,
        boot_budget_tokens,
        open_handoffs: input.open_handoffs,
        latest_handoff_at: input.latest_handoff_at,
        hints,
        drafts: input.queue.drafts,
        expired_drafts: input.queue.expired_drafts,
        disputed_memories: input.queue.disputed_memories,
    }
}

impl LedgerStore {
    /// Operator `status`: sizes, HEAD, memory counts, open handoffs, and registered roots.
    pub fn status(&self, now_secs: i64) -> Result<StatusData, DomainError> {
        self.status_with_baseline(now_secs, None)
    }

    /// Operator `status` enriched with optional live worktree baseline for L2 `cacheStale`.
    pub fn status_with_baseline(
        &self,
        now_secs: i64,
        live_baseline: Option<&str>,
    ) -> Result<StatusData, DomainError> {
        let head = load_head_snapshot_tx(&self.conn)?;
        let (active_map, _) =
            load_id_set_map(&self.conn, IdSetKind::ActiveMemory, &head.active_memory_set)?;
        let (archived_map, _) = load_id_set_map(
            &self.conn,
            IdSetKind::ArchivedMemory,
            &head.archived_memory_set,
        )?;

        let snapshots: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM snapshots", [], |r| r.get(0))
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed counting snapshots"))?;
        let epoch = load_current_epoch_tx(&self.conn)?;

        let open_handoffs = count_open_handoffs_tx(&self.conn, epoch)?;
        let active_memories = active_map.len() as u64;
        let (pinned_memories, pinned_tokens) = measure_pinned_budget_tx(&self.conn, &active_map)?;
        let latest_handoff_at = latest_handoff_at_tx(&self.conn)?;
        let queue = load_v16_status_tx(&self.conn, now_secs)?;
        let health = compute_status_health(StatusHealthInput {
            active_memories,
            pinned_memories,
            pinned_tokens,
            open_handoffs,
            latest_handoff_at,
            queue,
        });
        let (indexed_files, cache_stale) =
            probe_cache_readiness(&self.paths, &self.project_id, live_baseline);
        let roots = list_registered_roots(&self.conn)?;
        let ledger_wal = sidecar_path(&self.paths.ledger_db, "-wal");
        let cache_wal = sidecar_path(&self.paths.cache_db, "-wal");

        Ok(StatusData {
            project_id: self.project_id.clone(),
            root_id: self.paths.root_id.clone(),
            head: hex::encode(head.hash),
            head_seq: head.seq,
            snapshots: u64::try_from(snapshots).unwrap_or(0),
            active_memories,
            archived_memories: archived_map.len() as u64,
            open_handoffs,
            registered_roots: roots.len() as u64,
            ledger_bytes: file_size_or_zero(&self.paths.ledger_db),
            ledger_wal_bytes: file_size_or_zero(&ledger_wal),
            cache_bytes: file_size_or_zero(&self.paths.cache_db),
            cache_wal_bytes: file_size_or_zero(&cache_wal),
            indexed_files,
            cache_stale,
            roots,
            health,
        })
    }
}

fn list_registered_roots(conn: &Connection) -> Result<BTreeMap<String, String>, DomainError> {
    let mut roots = BTreeMap::new();
    let mut stmt = conn
        .prepare("SELECT root_id, root_path FROM roots ORDER BY root_id ASC")
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed listing roots"))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed querying roots"))?;
    for row in rows {
        let (id, path) =
            row.map_err(|_| DomainError::new(ErrorCode::Corrupt, "root decode failed"))?;
        roots.insert(id, path);
    }
    Ok(roots)
}

/// Counts HEAD's active drafts and disputed memories.
/// Expiry is judged at `as_of` with boot's rule (`expiresAt <= asOf`).
pub(crate) fn load_v16_status_tx(
    conn: &Connection,
    as_of: i64,
) -> Result<ReviewQueueCounts, DomainError> {
    let head = load_head_snapshot_tx(conn)?;
    let (active, _) = load_id_set_map(conn, IdSetKind::ActiveMemory, &head.active_memory_set)?;
    let mut stmt = conn
        .prepare_cached(
            "SELECT draft, expires_at, verification_status FROM memory_rev WHERE rev = ?1",
        )
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing status counter query"))?;
    let mut counts = ReviewQueueCounts::default();
    for rev in active.values() {
        let (draft, expires_at, verification) = stmt
            .query_row(params![rev.as_slice()], |r| {
                Ok((
                    r.get::<_, bool>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| map_sqlite_read_err(&e, "missing active memory_rev row"))?;
        let expired = expires_at.is_some_and(|exp| exp <= as_of);
        let disputed = verification == VerificationStatus::Disputed.as_str();
        counts.drafts += u64::from(draft);
        counts.expired_drafts += u64::from(draft && expired);
        counts.disputed_memories += u64::from(disputed);
    }
    Ok(counts)
}

/// Counts active global (unscoped) pinned memories at HEAD and measures their exact `bytes/4`
/// reference token footprint including boot envelope prefix/suffix overhead (matching
/// `check_pin_admission` / `load_global_pins` in v1.6 shape).
pub(crate) fn measure_pinned_budget_tx(
    conn: &Connection,
    active_map: &BTreeMap<String, [u8; 32]>,
) -> Result<(u64, u64), DomainError> {
    if active_map.is_empty() {
        return Ok((0, 0));
    }
    let unique_revs: BTreeSet<[u8; 32]> = active_map.values().copied().collect();
    let loaded = load_memory_revs_by_hash(conn, &unique_revs)?;
    let mut pins: Vec<BootHotItem> = Vec::new();
    for rev in active_map.values() {
        let Some(m) = loaded.get(rev) else {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "missing active memory_rev row",
            ));
        };
        if !m.pinned || !m.scope_paths.is_empty() {
            continue;
        }
        let path = (m.kind == MemoryKind::File)
            .then(|| m.evidence.as_ref().map(|e| e.path.clone()))
            .flatten();
        let cand = BootCandidate {
            id: m.id.clone(),
            kind: m.kind,
            text: m.text.clone(),
            pinned: true,
            last_touch: m.last_touch,
            evidence_path: path.clone(),
            title: m.title.clone(),
            origin: m.origin.clone(),
            verification: m.verification_status,
            scoped: false,
            draft: m.draft,
            expires_at: m.expires_at,
            outcomes: m.outcomes,
            contradicted_by: Vec::new(),
        };
        pins.push(hot_row(&cand, PIN_HEAT, path, true));
    }
    let count = pins.len() as u64;
    if pins.is_empty() {
        return Ok((0, 0));
    }
    pins.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    let meas = match check_pin_admission(&pins) {
        Ok(m) | Err(m) => m,
    };
    Ok((count, meas.tokens as u64))
}

/// Probes read-only L2 cache readiness (`indexedFiles`, `cacheStale`) for `engram status`.
#[must_use]
pub(crate) fn probe_cache_readiness(
    paths: &ProjectPaths,
    project_id: &str,
    live_baseline: Option<&str>,
) -> (u64, bool) {
    let Some(r) = WorktreeCache::read_status_readiness(&paths.cache_db, project_id, &paths.root_id)
    else {
        return (0, true);
    };
    let baseline_drifted =
        live_baseline.is_some_and(|lb| !r.baseline_id.is_empty() && r.baseline_id != lb);
    let stale = r.indexed_files == 0 || r.full_index_at.is_none() || baseline_drifted;
    (r.indexed_files, stale)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_health_emits_low_memory_handoff_draft_and_pin_budget_hints() {
        let empty = compute_status_health(StatusHealthInput {
            active_memories: 4,
            pinned_memories: 1,
            pinned_tokens: 40,
            open_handoffs: 0,
            latest_handoff_at: None,
            queue: ReviewQueueCounts::default(),
        });
        assert_eq!(empty.hints.len(), 2);

        let healthy = compute_status_health(StatusHealthInput {
            active_memories: 5,
            pinned_memories: 2,
            pinned_tokens: PIN_WARNING_THRESHOLD_TOKENS,
            open_handoffs: 1,
            latest_handoff_at: Some(1_795_800_000),
            queue: ReviewQueueCounts::default(),
        });
        assert_eq!(PIN_WARNING_THRESHOLD_TOKENS, 1228);
        assert!(healthy.hints.is_empty());

        let over_pin = compute_status_health(StatusHealthInput {
            active_memories: 5,
            pinned_memories: 2,
            pinned_tokens: PIN_WARNING_THRESHOLD_TOKENS + 1,
            open_handoffs: 1,
            latest_handoff_at: Some(1_795_800_000),
            queue: ReviewQueueCounts {
                drafts: 3,
                expired_drafts: 1,
                disputed_memories: 2,
            },
        });
        assert_eq!(over_pin.pinned_count, 2);
        assert_eq!(over_pin.pinned_tokens, 1229);
        assert_eq!(over_pin.boot_budget_tokens, 4096);
        assert_eq!(over_pin.drafts, 3);
        assert_eq!(over_pin.expired_drafts, 1);
        assert_eq!(over_pin.disputed_memories, 2);
        assert_eq!(over_pin.hints.len(), 1);
        assert!(over_pin.hints[0].contains("engram unpin --id <ID>"));
    }

    #[test]
    fn measure_pinned_budget_excludes_scoped_pins_and_uses_reference_envelope_overhead() {
        use crate::contract::OutcomeCounts;
        use crate::core::ledger::MemoryRevPreimage;
        use crate::store::ledger_sets::{insert_memory_rev, intern_memory_text};
        use crate::store::migrations::apply_pending_migrations;

        let mut conn = Connection::open_in_memory().expect("in-memory db");
        apply_pending_migrations(&mut conn, 1_795_800_000).expect("migrate");
        let tx = conn.transaction().expect("tx");
        let (t1, h1) = intern_memory_text(&tx, "Global pin body text").expect("t1");
        let (t2, h2) = intern_memory_text(&tx, "Scoped pin body text").expect("t2");
        let r1 = insert_memory_rev(
            &tx,
            &MemoryRevPreimage {
                id: "P-GLOB".to_owned(),
                kind: MemoryKind::Invariant,
                text_hash: h1,
                story: None,
                archived: false,
                pinned: true,
                last_touch: 1_795_800_000,
                origin: "operator".to_owned(),
                verification_status: VerificationStatus::Verified,
                evidence: None,
                supersedes: Vec::new(),
                contradicts: Vec::new(),
                scope_paths: Vec::new(),
                title: Some("Global title".to_owned()),
                extra_evidence: Vec::new(),
                draft: false,
                expires_at: None,
                session: None,
                outcomes: OutcomeCounts::default(),
                predicate: None,
            },
            t1,
        )
        .expect("r1");
        let r2 = insert_memory_rev(
            &tx,
            &MemoryRevPreimage {
                id: "P-SCOPED".to_owned(),
                kind: MemoryKind::Invariant,
                text_hash: h2,
                story: None,
                archived: false,
                pinned: true,
                last_touch: 1_795_800_000,
                origin: "operator".to_owned(),
                verification_status: VerificationStatus::Verified,
                evidence: None,
                supersedes: Vec::new(),
                contradicts: Vec::new(),
                scope_paths: vec!["src/".to_owned()],
                title: Some("Scoped title".to_owned()),
                extra_evidence: Vec::new(),
                draft: false,
                expires_at: None,
                session: None,
                outcomes: OutcomeCounts::default(),
                predicate: None,
            },
            t2,
        )
        .expect("r2");
        tx.commit().expect("commit");

        let active = BTreeMap::from([("P-GLOB".to_owned(), r1), ("P-SCOPED".to_owned(), r2)]);
        let (count_ref, toks_ref) = measure_pinned_budget_tx(&conn, &active).expect("ref");
        assert_eq!(count_ref, 1, "scoped pin must be excluded");
        // Must include boot envelope prefix/suffix overhead (> 40 reference tokens alone).
        assert!(toks_ref > 60, "expected envelope overhead, got {toks_ref}");

        let (count_bpe, toks_bpe) = myelum_core::tokens::Tokenizer::O200kBase
            .scope(|| measure_pinned_budget_tx(&conn, &active).expect("bpe"));
        assert_eq!((count_bpe, toks_bpe), (count_ref, toks_ref));
    }
}
