//! v1.6 commit rules: owner pin policy (W3), session write cap (W5), provisional drafts (W1),
//! promotion (W2), exact dedup (W4) and similar ids (B1). Only the operator channel passes the pin,
//! draft and promotion rules. All run in the write transaction: admission before any write, dedup
//! and similar ids as each put applies.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, ToSql, params};

use crate::contract::{
    AgentWritesPolicy, ChangeOp, CommitAppliedSummary, DeduplicatedPut, DomainError, ErrorCode,
    PinPolicy, Settings, SimilarPut, format_utc_timestamp, parse_utc_timestamp,
};
use crate::core::ledger::{MemoryRevPreimage, hash_memory_rev};
use crate::core::query::STOP_WORDS;
use crate::store::commit_memory::preimage_from_stored;
use crate::store::ledger::{SnapshotHeader, load_head_snapshot_tx};
use crate::store::ledger_read::query_memory_fts_text_ids;
use crate::store::ledger_sets::{
    IdSetKind, StoredMemoryRev, load_id_set_buckets, load_id_set_map, load_memory_rev,
    lookup_id_in_set_bucket,
};
use crate::store::map_sqlite_read_err;
use crate::store::settings_store::load_settings_tx;

const SECS_PER_DAY: i64 = 86_400;
/// Stored puts of one commit that get an `applied.similar` check, and the ids reported for each.
const SIMILAR_PUTS: u32 = 8;
const SIMILAR_IDS: usize = 3;

/// Launch-bound facts the commit rules need besides the stored settings.
#[derive(Debug, Clone, Copy, Default)]
pub struct CommitPolicy {
    /// True only on the operator channel (D4); never set from request data.
    pub operator: bool,
}

/// A commit's changes as they are applied, plus the receipt summary they start from.
pub struct AdmittedChanges<'a> {
    /// What to apply; request and snapshot digests keep covering the changes as sent.
    pub changes: Cow<'a, [ChangeOp]>,
    /// Summary pre-filled with the ids stored as drafts.
    pub applied: CommitAppliedSummary,
}

/// Runs the v1.6 commit rules: the promotion gate and pin policy on the changes as sent, then the
/// session write cap, then under `agentWrites=provisional` the confirmed-memory refusal and the
/// draft rewrite. Any error rejects the whole commit.
pub fn admit_changes<'a>(
    conn: &Connection,
    changes: &'a [ChangeOp],
    policy: CommitPolicy,
    now_secs: i64,
) -> Result<AdmittedChanges<'a>, DomainError> {
    let settings = load_settings_tx(conn)?;
    enforce_pin_policy(conn, &settings, changes, policy)?;
    enforce_session_write_cap(conn, settings.session_write_cap, changes)?;
    let mut admitted = AdmittedChanges {
        changes: Cow::Borrowed(changes),
        applied: CommitAppliedSummary::default(),
    };
    if restricts_writes(&settings, policy) {
        refuse_confirmed_changes(conn, changes)?;
        let latest = now_secs.saturating_add(i64::from(settings.draft_ttl_days) * SECS_PER_DAY);
        let drafted = &mut admitted.applied.drafted;
        for change in admitted.changes.to_mut() {
            if let Some(id) = draft_put(change, latest)?
                && !drafted.contains(&id)
            {
                drafted.push(id);
            }
        }
    }
    Ok(admitted)
}

/// The refusal for a non-operator change of a confirmed memory.
pub(crate) fn confirmed_refusal() -> DomainError {
    DomainError::new(
        ErrorCode::PermissionDenied,
        "confirmed memory; operator edits only",
    )
}

/// Rejects a `memory.put`, `memory.archive` or `memory.restore` of a confirmed (non-draft) memory.
/// Checking HEAD is enough: no change that passes can confirm a draft for a later one of the commit.
fn refuse_confirmed_changes(conn: &Connection, changes: &[ChangeOp]) -> Result<(), DomainError> {
    let head = load_head_snapshot_tx(conn)?;
    let active_kind = IdSetKind::ActiveMemory;
    let archived_kind = IdSetKind::ArchivedMemory;
    let active = load_id_set_buckets(conn, active_kind, &head.active_memory_set)?;
    let archived = load_id_set_buckets(conn, archived_kind, &head.archived_memory_set)?;
    for change in changes {
        // Exhaustive on purpose: a new change type must decide here whether it edits memories.
        let (id, kind, buckets) = match change {
            ChangeOp::MemoryPut { id, .. } | ChangeOp::MemoryArchive { id } => {
                (id, active_kind, &active)
            }
            ChangeOp::MemoryRestore { id } => (id, archived_kind, &archived),
            // Touch stays open, pin and outcome keep their own rules, promote has its own gate.
            ChangeOp::MemoryTouch { .. }
            | ChangeOp::MemoryPin { .. }
            | ChangeOp::MemoryOutcomeOp { .. }
            | ChangeOp::MemoryPromote { .. }
            | ChangeOp::TicketPut { .. }
            | ChangeOp::TicketPatch { .. }
            | ChangeOp::TicketArchive { .. }
            | ChangeOp::EdgeAdd { .. }
            | ChangeOp::EdgeRemove { .. } => continue,
        };
        if let Some(rev) = lookup_id_in_set_bucket(conn, kind, buckets, id)?
            && !load_memory_rev(conn, &rev)?.draft
        {
            return Err(confirmed_refusal());
        }
    }
    Ok(())
}

/// Turns a `memory.put` into a draft expiring at `latest` or at its own earlier `expiresAt`, and
/// returns its id. Other changes are left alone. The origin the agent claims does not matter.
fn draft_put(change: &mut ChangeOp, latest: i64) -> Result<Option<String>, DomainError> {
    let ChangeOp::MemoryPut {
        id,
        pinned,
        draft,
        expires_at,
        ..
    } = change
    else {
        return Ok(None);
    };
    if *pinned {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            format!(
                "agentWrites=provisional: {id} cannot be pinned; agent memories are stored as drafts"
            ),
        ));
    }
    let expiry = match expires_at {
        Some(given) => parse_utc_timestamp(given, "memory.expiresAt")?.min(latest),
        None => latest,
    };
    *draft = true;
    *expires_at = Some(format_utc_timestamp(expiry));
    Ok(Some(id.clone()))
}

/// With `cap > 0`, the distinct ids a session ever wrote plus those this commit puts under it may
/// not exceed `cap`. History counts, so archive and rollback give nothing back. Puts without a
/// session are not counted.
fn enforce_session_write_cap(
    conn: &Connection,
    cap: u16,
    changes: &[ChangeOp],
) -> Result<(), DomainError> {
    if cap == 0 {
        return Ok(());
    }
    let mut sessions: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for change in changes {
        if let ChangeOp::MemoryPut {
            id,
            session: Some(session),
            ..
        } = change
        {
            sessions.entry(session).or_default().insert(id.clone());
        }
    }
    let mut written = conn
        .prepare("SELECT DISTINCT logical_id FROM memory_rev WHERE session = ?1")
        .map_err(|e| map_sqlite_read_err(&e, "failed preparing session write count"))?;
    for (session, mut ids) in sessions {
        let rows = written
            .query_map(params![session], |r| r.get::<_, String>(0))
            .map_err(|e| map_sqlite_read_err(&e, "failed reading session writes"))?;
        for row in rows {
            ids.insert(row.map_err(|e| map_sqlite_read_err(&e, "failed reading session write"))?);
        }
        if ids.len() > usize::from(cap) {
            return Err(DomainError::new(
                ErrorCode::CapacityLimit,
                format!("session write cap {cap} reached"),
            ));
        }
    }
    Ok(())
}

fn restricts_pins(settings: &Settings, policy: CommitPolicy) -> bool {
    settings.pin_policy == PinPolicy::Owner && !policy.operator
}

/// True when `agentWrites=provisional` binds this caller.
fn restricts_writes(settings: &Settings, policy: CommitPolicy) -> bool {
    settings.agent_writes == AgentWritesPolicy::Provisional && !policy.operator
}

/// Rejects a non-operator `memory.promote` under `agentWrites=provisional`. It judges the change
/// type alone, so a draft made earlier in the same commit cannot slip past.
fn enforce_promote_policy(
    settings: &Settings,
    changes: &[ChangeOp],
    policy: CommitPolicy,
) -> Result<(), DomainError> {
    let promotes = changes
        .iter()
        .any(|change| matches!(change, ChangeOp::MemoryPromote { .. }));
    if promotes && restricts_writes(settings, policy) {
        return Err(DomainError::new(
            ErrorCode::PermissionDenied,
            "agentWrites=provisional: only the owner promotes drafts (engram admin promote)",
        ));
    }
    Ok(())
}

/// The commit's pre-write permission check: the provisional promotion gate, then the pin rules.
/// Pin rules reject a commit that would set a pin, or put, pin or archive a pinned memory, or
/// restore a pinned archived one. `memory.touch`, `memory.outcome` and `memory.promote` keep pins.
/// Checking HEAD is enough: no change that passes can create a pin for a later one of the commit.
fn enforce_pin_policy(
    conn: &Connection,
    settings: &Settings,
    changes: &[ChangeOp],
    policy: CommitPolicy,
) -> Result<(), DomainError> {
    enforce_promote_policy(settings, changes, policy)?;
    if !restricts_pins(settings, policy) {
        return Ok(());
    }
    let head = load_head_snapshot_tx(conn)?;
    let active_kind = IdSetKind::ActiveMemory;
    let archived_kind = IdSetKind::ArchivedMemory;
    let active = load_id_set_buckets(conn, active_kind, &head.active_memory_set)?;
    let archived = load_id_set_buckets(conn, archived_kind, &head.archived_memory_set)?;
    for change in changes {
        // Exhaustive on purpose: a new change type must decide here whether it moves pins.
        let (id, sets_pin, kind, buckets) = match change {
            ChangeOp::MemoryPut { id, pinned, .. } | ChangeOp::MemoryPin { id, pinned } => {
                (id, *pinned, active_kind, &active)
            }
            ChangeOp::MemoryArchive { id } => (id, false, active_kind, &active),
            ChangeOp::MemoryRestore { id } => (id, false, archived_kind, &archived),
            ChangeOp::MemoryTouch { .. }
            | ChangeOp::MemoryOutcomeOp { .. }
            | ChangeOp::MemoryPromote { .. }
            | ChangeOp::TicketPut { .. }
            | ChangeOp::TicketPatch { .. }
            | ChangeOp::TicketArchive { .. }
            | ChangeOp::EdgeAdd { .. }
            | ChangeOp::EdgeRemove { .. } => continue,
        };
        let targets_pin = match lookup_id_in_set_bucket(conn, kind, buckets, id)? {
            Some(rev) => load_memory_rev(conn, &rev)?.pinned,
            None => false,
        };
        if sets_pin || targets_pin {
            return Err(DomainError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "pinPolicy=owner: {id} is pinned or would become pinned; only the owner changes pins (engram admin pin)"
                ),
            ));
        }
    }
    Ok(())
}

/// Under `agentWrites=provisional`, rejects a non-operator rollback that would add, remove or
/// change a confirmed (non-draft) revision, active or archived. Whole revisions are compared, so
/// unlike the pin rule below a `lastTouch` difference counts.
pub fn enforce_rollback_confirmed_policy(
    conn: &Connection,
    head: &SnapshotHeader,
    target: &SnapshotHeader,
    policy: CommitPolicy,
) -> Result<(), DomainError> {
    if !restricts_writes(&load_settings_tx(conn)?, policy) {
        return Ok(());
    }
    let sets = [
        (
            IdSetKind::ActiveMemory,
            head.active_memory_set,
            target.active_memory_set,
        ),
        (
            IdSetKind::ArchivedMemory,
            head.archived_memory_set,
            target.archived_memory_set,
        ),
    ];
    for (kind, from, to) in sets {
        let current: BTreeSet<_> = load_id_set_map(conn, kind, &from)?.0.into_iter().collect();
        let restored: BTreeSet<_> = load_id_set_map(conn, kind, &to)?.0.into_iter().collect();
        for (_, rev) in current.symmetric_difference(&restored) {
            if !load_memory_rev(conn, rev)?.draft {
                return Err(confirmed_refusal());
            }
        }
    }
    Ok(())
}

/// Rejects a rollback whose target holds different pins than HEAD: another set of pinned ids, or
/// other content under one of them. A difference in `lastTouch` alone (a touch) is allowed.
pub fn enforce_rollback_pin_policy(
    conn: &Connection,
    head: &SnapshotHeader,
    target: &SnapshotHeader,
    policy: CommitPolicy,
) -> Result<(), DomainError> {
    if !restricts_pins(&load_settings_tx(conn)?, policy) {
        return Ok(());
    }
    let kind = IdSetKind::ActiveMemory;
    let (current, _) = load_id_set_map(conn, kind, &head.active_memory_set)?;
    let (restored, _) = load_id_set_map(conn, kind, &target.active_memory_set)?;
    let ids: BTreeSet<&String> = current.keys().chain(restored.keys()).collect();
    for id in ids {
        let (before, after) = (current.get(id), restored.get(id));
        if before != after && pinned_content(conn, before)? != pinned_content(conn, after)? {
            return Err(DomainError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "pinPolicy=owner: rollback would change pinned memory {id}; only the owner changes pins"
                ),
            ));
        }
    }
    Ok(())
}

/// Hash of a pinned revision with `lastTouch` zeroed; `None` when absent or unpinned.
fn pinned_content(
    conn: &Connection,
    rev: Option<&[u8; 32]>,
) -> Result<Option<[u8; 32]>, DomainError> {
    let Some(rev) = rev else {
        return Ok(None);
    };
    let memory = load_memory_rev(conn, rev)?;
    Ok(memory
        .pinned
        .then(|| hash_memory_rev(&preimage_from_stored(&memory, false, 0))))
}

/// True when the commit runs under the provisional rule, the only one that dedups (D6):
/// `admit_changes` lists every put it rewrote in `drafted`, and dedup moves ids to `deduplicated`.
pub fn dedups_puts(applied: &CommitAppliedSummary) -> bool {
    !applied.drafted.is_empty() || !applied.deduplicated.is_empty()
}

/// The active memory a put repeats (W4): equal kind, story, scopePaths, primary evidence path and
/// text. Expired memories are hidden, so they never absorb a put. A confirmed memory wins over a
/// draft, then the smallest id. A put with links is never one: a touch would drop them.
pub fn find_duplicate(
    conn: &Connection,
    active: &BTreeMap<String, [u8; 32]>,
    put: &MemoryRevPreimage,
    now_secs: i64,
) -> Result<Option<String>, DomainError> {
    if !put.supersedes.is_empty() || !put.contradicts.is_empty() {
        return Ok(None);
    }
    let sql = "SELECT r.logical_id, r.rev FROM memory_rev r
         JOIN memory_text t ON t.text_id = r.text_id WHERE t.text_hash = ?1";
    let mut matches = Vec::new();
    for (id, rev) in active_holders(conn, active, sql, put.text_hash.as_slice())? {
        let memory = load_memory_rev(conn, &rev)?;
        let expired = memory.expires_at.is_some_and(|at| now_secs >= at);
        if !expired && same_dedup_key(&memory, put) {
            matches.push((memory.draft, id));
        }
    }
    Ok(matches.into_iter().min().map(|(_, id)| id))
}

/// The dedup key besides the text.
fn same_dedup_key(memory: &StoredMemoryRev, put: &MemoryRevPreimage) -> bool {
    memory.kind == put.kind
        && memory.story == put.story
        && memory.scope_paths == put.scope_paths
        && memory.evidence.as_ref().map(|e| &e.path) == put.evidence.as_ref().map(|e| &e.path)
}

/// Moves `requested` from `drafted` to `deduplicated`: nothing was stored under it.
pub fn record_duplicate(applied: &mut CommitAppliedSummary, requested: &str, existing: String) {
    applied.drafted.retain(|id| id != requested);
    let row = DeduplicatedPut {
        requested: requested.to_owned(),
        existing,
    };
    applied.deduplicated.retain(|earlier| *earlier != row);
    applied.deduplicated.push(row);
}

/// The memory the latest deduplicated put of `requested` landed on earlier in this commit.
pub fn dedup_target<'a>(applied: &'a CommitAppliedSummary, requested: &str) -> Option<&'a str> {
    let mut rows = applied.deduplicated.iter().rev();
    let row = rows.find(|row| row.requested == requested)?;
    Some(&row.existing)
}

/// Records `applied.similar` for a just-stored put `(id, text)` (B1): up to three other active
/// memories whose text holds every word of `text` but FR2a stop words, in id order.
pub fn report_similar(
    conn: &Connection,
    active: &BTreeMap<String, [u8; 32]>,
    applied: &mut CommitAppliedSummary,
    (id, text): (&str, &str),
) -> Result<(), DomainError> {
    if applied.memories_put > SIMILAR_PUTS {
        return Ok(());
    }
    // Whole words only: the index holds `sha256` or `S42` as one token, so the split identifier
    // parts that recall's `relaxed_terms` adds would never match.
    let words = text.split_whitespace().map(str::to_lowercase);
    let terms: Vec<String> = words
        .filter(|w| !STOP_WORDS.contains(&w.as_str()))
        .collect();
    let sql = "SELECT logical_id, rev FROM memory_rev WHERE text_id = ?1";
    let mut ids = BTreeSet::new();
    for text_id in query_memory_fts_text_ids(conn, &terms)? {
        let holders = active_holders(conn, active, sql, text_id)?;
        ids.extend(holders.into_iter().map(|(other, _)| other));
    }
    ids.remove(id);
    // A second put of one id replaces its earlier row.
    applied.similar.retain(|row| row.id != id);
    if !ids.is_empty() {
        applied.similar.push(SimilarPut {
            id: id.to_owned(),
            similar_ids: ids.into_iter().take(SIMILAR_IDS).collect(),
        });
    }
    Ok(())
}

/// The `(logical_id, rev)` rows `sql` selects for `key` that `active` currently holds.
fn active_holders(
    conn: &Connection,
    active: &BTreeMap<String, [u8; 32]>,
    sql: &str,
    key: impl ToSql,
) -> Result<Vec<(String, [u8; 32])>, DomainError> {
    let read_err = |e| map_sqlite_read_err(&e, "failed reading memory text holders");
    let mut stmt = conn.prepare_cached(sql).map_err(read_err)?;
    let rows = stmt
        .query_map([key], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(read_err)?;
    let mut holders = Vec::new();
    for row in rows {
        let (id, rev) = row.map_err(read_err)?;
        if let Some(current) = active.get(&id)
            && current[..] == rev[..]
        {
            holders.push((id, *current));
        }
    }
    Ok(holders)
}
