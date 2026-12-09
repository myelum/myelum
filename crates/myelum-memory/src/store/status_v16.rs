//! SF2 + v1.6.2 `status` inputs: draft/dispute counts, pin-budget token count, L2 cache
//! readiness, and effective project settings.

use std::collections::BTreeMap;

use rusqlite::{Connection, params};

use crate::contract::{
    BootHotItem, DomainError, ErrorCode, MemoryKind, Settings, StatusData, VerificationStatus,
    count_tokens,
};
use crate::core::activity::{ReviewQueueCounts, StatusHealthInput, compute_status_health};
use crate::core::boot::BootCandidate;
use crate::core::boot_rank::hot_row;
use crate::core::heat::PIN_HEAT;
use crate::store::activity_read::load_claim_activity_counts_tx;
use crate::store::cache::WorktreeCache;
use crate::store::handoff_store::{count_open_handoffs_tx, latest_handoff_at_tx};
use crate::store::ledger::{LedgerStore, load_current_epoch_tx, load_head_snapshot_tx};
use crate::store::ledger_init::sidecar_path;
use crate::store::ledger_sets::{IdSetKind, load_edge_set, load_id_set_map, load_memory_rev};
use crate::store::settings_store::load_settings_tx;
use crate::store::{ProjectPaths, file_size_or_zero, map_sqlite_read_err};

impl LedgerStore {
    /// Operator `status`: sizes, HEAD, entity counts, active claims, and registered roots.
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
        let (ticket_map, _) = load_id_set_map(&self.conn, IdSetKind::Ticket, &head.ticket_set)?;
        let (edges, _) = load_edge_set(&self.conn, &head.edge_set)?;

        let snapshots: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM snapshots", [], |r| r.get(0))
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed counting snapshots"))?;
        let epoch = load_current_epoch_tx(&self.conn)?;
        let active_claims: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM claim_heads WHERE epoch = ?1 AND expires_at > ?2",
                params![epoch, now_secs],
                |r| r.get(0),
            )
            .map_err(|_| DomainError::new(ErrorCode::Corrupt, "failed counting active claims"))?;

        let open_handoffs = count_open_handoffs_tx(&self.conn, epoch)?;
        let active_memories = active_map.len() as u64;
        let (pinned_memories, pinned_tokens) = measure_pinned_budget_tx(&self.conn, &active_map)?;
        let latest_handoff_at = latest_handoff_at_tx(&self.conn)?;
        let claim_counts = load_claim_activity_counts_tx(&self.conn)?;
        let (queue, settings) = load_v16_status_tx(&self.conn, now_secs)?;
        let health = compute_status_health(StatusHealthInput {
            active_memories,
            pinned_memories,
            pinned_tokens,
            open_handoffs,
            latest_handoff_at,
            claims: claim_counts,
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
            tickets: ticket_map.len() as u64,
            edges: edges.len() as u64,
            active_claims: u64::try_from(active_claims).unwrap_or(0),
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
            settings,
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

/// Counts HEAD's active drafts and disputed memories and loads the effective settings.
/// Expiry is judged at `as_of` with boot's rule (`expiresAt <= asOf`).
pub(crate) fn load_v16_status_tx(
    conn: &Connection,
    as_of: i64,
) -> Result<(ReviewQueueCounts, Settings), DomainError> {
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
    Ok((counts, load_settings_tx(conn)?))
}

/// Counts active pinned memories at HEAD and measures their exact `cl100k_base` reference tokens.
pub(crate) fn measure_pinned_budget_tx(
    conn: &Connection,
    active_map: &BTreeMap<String, [u8; 32]>,
) -> Result<(u64, u64), DomainError> {
    let mut pins: Vec<BootHotItem> = Vec::new();
    for rev in active_map.values() {
        let m = load_memory_rev(conn, rev)?;
        if !m.pinned {
            continue;
        }
        let path = (m.kind == MemoryKind::File)
            .then(|| m.evidence.as_ref().map(|e| e.path.clone()))
            .flatten();
        let cand = BootCandidate {
            id: m.id,
            kind: m.kind,
            text: m.text,
            pinned: true,
            last_touch: m.last_touch,
            story: m.story,
            evidence_path: path.clone(),
            title: m.title,
            origin: m.origin,
            verification: m.verification_status,
            scoped: !m.scope_paths.is_empty(),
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
    let json = serde_json::to_string(&pins).unwrap_or_else(|_| "[]".to_owned());
    Ok((count, count_tokens(&json) as u64))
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
