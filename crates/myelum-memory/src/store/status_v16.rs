//! SF2 + v1.6.2 `status` inputs: draft/dispute counts, pin-budget token count, L2 cache
//! readiness, and effective project settings.

use std::collections::BTreeMap;

use rusqlite::{Connection, params};

use crate::contract::{
    BootHotItem, DomainError, MemoryKind, Settings, VerificationStatus, count_tokens,
};
use crate::core::activity::ReviewQueueCounts;
use crate::core::boot::BootCandidate;
use crate::core::boot_rank::hot_row;
use crate::core::heat::PIN_HEAT;
use crate::store::ProjectPaths;
use crate::store::cache::WorktreeCache;
use crate::store::ledger::load_head_snapshot_tx;
use crate::store::ledger_sets::{IdSetKind, load_id_set_map, load_memory_rev};
use crate::store::map_sqlite_read_err;
use crate::store::settings_store::load_settings_tx;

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
