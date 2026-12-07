//! AW7: owner `review` triage queries over the live active memory set (v1.6 W2/W6).
//! Buckets drafts, promotion nominations, expiry, disputes and contradicted outcomes.

use rusqlite::TransactionBehavior;

use crate::contract::{
    DomainError, ErrorCode, EvidenceFreshness, EvidenceRef, ReviewData, ReviewItem,
    VerificationStatus, format_utc_timestamp,
};
use crate::core::boot::truncate_utf8_bytes;
use crate::store::ledger::{LedgerStore, load_head_snapshot_tx};
use crate::store::ledger_sets::{IdSetKind, StoredMemoryRev, load_id_set_map, load_memory_rev};

/// "Expiring soon" window: expiry within three days of `asOf` (and not yet expired).
const EXPIRING_WINDOW_SECS: i64 = 3 * 86_400;
/// Per-item preview byte cap.
const PREVIEW_MAX_BYTES: usize = 200;
/// Minimum `used` outcomes that nominate a draft without an evidence check.
const NOMINATE_USED: u32 = 2;

impl LedgerStore {
    /// Lists active memories into the six review sections, each capped at `limit` and ordered by
    /// id. `verify` probes live evidence freshness for nomination; the read is side-effect free.
    pub fn review(
        &mut self,
        now_secs: i64,
        limit: usize,
        verify: &mut impl FnMut(&EvidenceRef) -> EvidenceFreshness,
    ) -> Result<ReviewData, DomainError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting review read tx"))?;
        let snap = load_head_snapshot_tx(&tx)?;
        let (active_map, _) =
            load_id_set_map(&tx, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
        let mut buckets = ReviewBuckets::default();
        for rev in active_map.values() {
            let m = load_memory_rev(&tx, rev)?;
            buckets.add(&m, now_secs, limit, verify);
        }
        Ok(buckets.into_data(limit))
    }
}

/// Accumulator for the six review sections before per-section truncation.
#[derive(Default)]
struct ReviewBuckets {
    drafts: Vec<ReviewItem>,
    nominated: Vec<ReviewItem>,
    expiring: Vec<ReviewItem>,
    expired: Vec<ReviewItem>,
    disputed: Vec<ReviewItem>,
    contradicted: Vec<ReviewItem>,
}

impl ReviewBuckets {
    /// Files one active memory into every section it belongs to (sections may overlap).
    /// Evidence is probed for nomination only while `nominated` still has room under `limit`.
    fn add(
        &mut self,
        m: &StoredMemoryRev,
        now_secs: i64,
        limit: usize,
        verify: &mut impl FnMut(&EvidenceRef) -> EvidenceFreshness,
    ) {
        if m.draft {
            self.drafts.push(item(m, "draft"));
            if self.nominated.len() < limit
                && let Some(reason) = nomination_reason(m, verify)
            {
                self.nominated.push(item(m, &reason));
            }
        }
        if let Some(exp) = m.expires_at {
            if exp <= now_secs {
                self.expired.push(item(m, "expired"));
            } else if exp <= now_secs.saturating_add(EXPIRING_WINDOW_SECS) {
                self.expiring.push(item(m, "expiring"));
            }
        }
        if m.verification_status == VerificationStatus::Disputed {
            self.disputed.push(item(m, "disputed"));
        }
        if m.outcomes.contradicted > 0 {
            self.contradicted.push(item(m, "contradicted"));
        }
    }

    /// Caps every section at `limit` (id order is preserved) and builds the wire payload.
    fn into_data(mut self, limit: usize) -> ReviewData {
        self.drafts.truncate(limit);
        self.nominated.truncate(limit);
        self.expiring.truncate(limit);
        self.expired.truncate(limit);
        self.disputed.truncate(limit);
        self.contradicted.truncate(limit);
        ReviewData {
            drafts: self.drafts,
            nominated: self.nominated,
            expiring: self.expiring,
            expired: self.expired,
            disputed: self.disputed,
            contradicted: self.contradicted,
        }
    }
}

/// Why a draft is ready to promote: repeated use, or every evidence pointer still matching.
/// A draft with no evidence is not nominated by the evidence path (nothing verifies it).
fn nomination_reason(
    m: &StoredMemoryRev,
    verify: &mut impl FnMut(&EvidenceRef) -> EvidenceFreshness,
) -> Option<String> {
    if m.outcomes.used >= NOMINATE_USED {
        return Some(format!("used {} times", m.outcomes.used));
    }
    let mut pointers = m.evidence.iter().chain(m.extra_evidence.iter()).peekable();
    pointers.peek()?;
    for ev in pointers {
        if verify(ev) != EvidenceFreshness::Matching {
            return None;
        }
    }
    Some("evidence matching".to_owned())
}

/// Builds one review row with a title-stripped, byte-capped preview.
fn item(m: &StoredMemoryRev, reason: &str) -> ReviewItem {
    ReviewItem {
        id: m.id.clone(),
        kind: m.kind,
        title: m.title.clone(),
        preview: preview(m),
        reason: reason.to_owned(),
        expires_at: m.expires_at.map(format_utc_timestamp),
    }
}

/// Preview text: drop a leading `title + "\n"` (boot precedent), then cap at 200 UTF-8 bytes.
fn preview(m: &StoredMemoryRev) -> String {
    let body = m
        .title
        .as_ref()
        .and_then(|title| m.text.strip_prefix(&format!("{title}\n")))
        .unwrap_or(m.text.as_str());
    truncate_utf8_bytes(body, PREVIEW_MAX_BYTES)
}
