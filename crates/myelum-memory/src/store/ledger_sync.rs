//! Decision changes between sealed active sets. Stateless reads, including over MCP.
//! A continuation pins the destination so concurrent commits cannot move page boundaries.
use rusqlite::{Connection, TransactionBehavior};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

use super::ledger::LedgerStore;
use super::ledger_page::{digest_filter, pack_paged_list};
use super::ledger_read::resolve_snapshot_tx;
use super::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_buckets, load_memory_rev};
use crate::contract::{
    CursorPayload, DomainError, EffectiveBudget, ErrorCode, MemoryKind, SyncArgs, decode_cursor,
    detect_secret, validate_limit_with_default, validate_sha256_hex,
};

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Change {
    id: String,
    change: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    omitted: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    snapshot: String,
    items: Vec<Change>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
}

// Evaluate expiry at one timestamp across a pinned batch. Timestamps on
// entries allow clients to discard obsolete updates before acting on them.
fn continuation(
    args: &SyncArgs,
    filter: &str,
    now: i64,
) -> Result<Option<CursorPayload>, DomainError> {
    let Some(token) = args.cursor.as_deref() else {
        return Ok(None);
    };
    let stale = || DomainError::new(ErrorCode::StaleCursor, "invalid sync continuation");
    let page = decode_cursor(token).map_err(|_| stale())?;
    if page.op != "sync"
        || page.filter_hash != filter
        || page.as_of.is_none_or(|t| t < 0 || t > now)
    {
        return Err(stale());
    }
    validate_sha256_hex(page.snapshot.as_deref().ok_or_else(stale)?, "snapshot")
        .map_err(|_| stale())?;
    Ok(Some(page))
}

impl LedgerStore {
    pub(crate) fn sync(
        &mut self,
        args: &SyncArgs,
        now: i64,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let limit = validate_limit_with_default(args.limit, 4)?;
        let filter = digest_filter(&[
            &self.project_id,
            args.since.as_deref().unwrap_or_default(),
            args.exclude_session.as_deref().unwrap_or_default(),
        ]);
        let page = continuation(args, &filter, now)?;
        let target = page.as_ref().and_then(|c| c.snapshot.as_deref());
        let as_of = page.as_ref().and_then(|c| c.as_of).unwrap_or(now);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting sync read"))?;
        let to = resolve_snapshot_tx(&tx, target)?;
        let snapshot = hex::encode(to.hash);
        let mut items = Vec::new();
        if let Some(since) = &args.since {
            let from = resolve_snapshot_tx(&tx, Some(since))?;
            if from.seq > to.seq {
                return Err(DomainError::new(
                    ErrorCode::StaleCursor,
                    "sync base is newer than target",
                ));
            }
            if from.active_memory_set != to.active_memory_set {
                items = Window {
                    db: &tx,
                    after: page.as_ref().map(|c| c.key.as_str()),
                    limit,
                    exclude: args.exclude_session.as_deref(),
                    now: as_of,
                }
                .changes(&from.active_memory_set, &to.active_memory_set)?;
            }
        }
        pack_paged_list(
            items,
            limit,
            budget,
            |key| CursorPayload {
                v: 1,
                op: "sync".into(),
                filter_hash: filter.clone(),
                snapshot: Some(snapshot.clone()),
                as_of: Some(as_of),
                incarnation: None,
                generation: None,
                epoch: None,
                key: key.into(),
            },
            |items, next_cursor| Page {
                snapshot: snapshot.clone(),
                items,
                next_cursor,
            },
        )
    }
}

struct Window<'a> {
    db: &'a Connection,
    after: Option<&'a str>,
    limit: usize,
    exclude: Option<&'a str>,
    now: i64,
}

impl Window<'_> {
    fn changes(
        &self,
        from: &[u8; 32],
        to: &[u8; 32],
    ) -> Result<Vec<(String, Change)>, DomainError> {
        let kind = IdSetKind::ActiveMemory;
        let old = load_id_set_buckets(self.db, kind, from)?;
        let new = load_id_set_buckets(self.db, kind, to)?;
        let mut page = Vec::new();
        for (index, (a, b)) in old.iter().zip(&new).enumerate() {
            if a == b {
                continue;
            }
            self.collect_bucket(index, a, b, &mut page)?;
            if page.len() > self.limit {
                break;
            }
        }
        Ok(page)
    }

    // Only read references in the changed partition. Never hydrate the bodies
    // of unrelated findings, files or drafts, even on a large initial diff.
    fn bucket(&self, hash: &[u8; 32]) -> Result<BTreeMap<String, [u8; 32]>, DomainError> {
        let map_err = |e| super::map_sqlite_read_err(&e, "cannot read decision partition");
        let mut stmt = self
            .db
            .prepare_cached(
                "SELECT a.logical_id, a.rev FROM active_memory_bucket_members a
             JOIN memory_rev m ON m.rev=a.rev
             WHERE a.bucket_hash=? AND m.kind='decision' AND m.draft=0",
            )
            .map_err(map_err)?;
        let rows = stmt
            .query_map([hash], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(map_err)?;
        rows.collect::<Result<_, _>>().map_err(map_err)
    }

    fn collect_bucket(
        &self,
        index: usize,
        a: &[u8; 32],
        b: &[u8; 32],
        page: &mut Vec<(String, Change)>,
    ) -> Result<(), DomainError> {
        let before = self.bucket(a)?;
        let after = self.bucket(b)?;
        for id in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            if before.get(id) == after.get(id) {
                continue;
            }
            // bucket_index is u8. Pad its entire range for lexical cursor order.
            let key = format!("{index:03}:{id}");
            if self.after.is_some_and(|last| last >= key.as_str()) {
                continue;
            }
            let prev = self.decision(&before, id)?;
            // An archived decision may have expired since the reader saw it.
            // Keep the historical side eligible for an explicit withdrawal.
            let next = self
                .decision(&after, id)?
                .filter(|m| m.expires_at.is_none_or(|t| t > self.now));
            let Some(update) = change(id, prev.as_ref(), next.as_ref(), self.exclude) else {
                continue;
            };
            page.push((key, update));
            // One lookahead lets the budget packer signal a real next page.
            if page.len() > self.limit {
                return Ok(());
            }
        }
        Ok(())
    }

    fn decision(
        &self,
        entries: &BTreeMap<String, [u8; 32]>,
        id: &str,
    ) -> Result<Option<StoredMemoryRev>, DomainError> {
        let Some(rev) = entries.get(id) else {
            return Ok(None);
        };
        let m = load_memory_rev(self.db, rev)?;
        if m.id != id || m.archived {
            return Err(DomainError::new(
                ErrorCode::Corrupt,
                "invalid active revision in sync",
            ));
        }
        Ok((m.kind == MemoryKind::Decision && !m.draft).then_some(m))
    }
}

// Touch, attribution and outcome counters alone must never re-inject a decision.
fn equivalent(a: &StoredMemoryRev, b: &StoredMemoryRev) -> bool {
    a.text_hash == b.text_hash
        && a.title == b.title
        && a.story == b.story
        && a.scope_paths == b.scope_paths
        && a.predicate == b.predicate
        && a.verification_status == b.verification_status
        && a.evidence == b.evidence
        && a.extra_evidence == b.extra_evidence
        && a.expires_at == b.expires_at
        && a.supersedes == b.supersedes
        && a.contradicts == b.contradicts
}

fn change(
    id: &str,
    before: Option<&StoredMemoryRev>,
    after: Option<&StoredMemoryRev>,
    exclude: Option<&str>,
) -> Option<Change> {
    let Some(m) = after else {
        return before.map(|_| Change {
            id: id.into(),
            change: "withdrawn",
            expires_at: None,
            verification: None,
            text: None,
            omitted: None,
        });
    };
    if before.is_some_and(|old| equivalent(old, m))
        || exclude.is_some_and(|s| m.session.as_deref() == Some(s))
    {
        return None;
    }
    let mut entry = Change {
        id: id.into(),
        change: if before.is_some() { "revised" } else { "added" },
        expires_at: m.expires_at.map(crate::contract::format_utc_timestamp),
        verification: Some(m.verification_status.as_str()),
        text: None,
        omitted: None,
    };
    if m.story.is_some() || !m.scope_paths.is_empty() || m.predicate.is_some() {
        entry.omitted = Some("scoped");
    } else if detect_secret(&m.text).is_some() {
        entry.omitted = Some("sensitive");
    } else {
        let end = m.text.floor_char_boundary(640);
        entry.text = Some(m.text[..end].to_owned());
        if end < m.text.len() {
            entry.omitted = Some("truncated")
        }
    }
    Some(entry)
}
