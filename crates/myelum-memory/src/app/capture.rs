//! `capture` (v1.6): turns recent commit facts and one test outcome into expiring draft findings,
//! written through one ledger commit. Source reads finish before the writer lock is taken.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{Connection, Transaction};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::app::AppDispatcher;
use crate::contract::{
    CanonicalValue, CaptureArgs, CaptureData, CaptureTestArgs, ChangeOp, CommitArgs,
    DeduplicatedPut, DomainError, EffectiveBudget, ErrorCode, EvidenceRef, MemoryKind, OperationV1,
    RequestBudget, RequestV1, VerificationStatus, WIRE_VERSION, canonical_obj, detect_secret,
    format_utc_timestamp, limits, validate_request,
};
use crate::core::ledger::{hash_commit_request, hash_domain};
use crate::source::SourceEngine;
use crate::source::commits::{CommitFact, WITHHELD};
use crate::store::ledger::{SnapshotHeader, decode_hex_hash, load_head_snapshot_tx};
use crate::store::ledger_sets::{IdSetKind, load_id_set_buckets, lookup_id_in_set_bucket};
use crate::store::ledger_tx::{
    CommitPolicy, enforce_storage_cap, execute_commit_tx, lookup_request_receipt,
    preflight_envelope, save_request_receipt, verify_receipt_fits,
};
use crate::store::settings_store::load_settings_tx;

const DAY_SECS: i64 = 86_400;
const CAPTURE_ORIGIN: &str = "capture";
const ACTOR: &str = "agent";

/// One draft that capture creates unless its id already exists.
struct Draft {
    id: String,
    text: String,
    /// An error matters only when the draft is new: it then fails the whole capture.
    evidence: Result<Option<EvidenceRef>, DomainError>,
}

/// Idempotency digest of a capture request: only the fields the caller gave.
pub(super) fn capture_request_digest(args: &CaptureArgs) -> [u8; 32] {
    let mut fields = BTreeMap::new();
    if let Some(n) = args.commits {
        let n = i64::try_from(n).unwrap_or(i64::MAX);
        fields.insert("commits".to_owned(), CanonicalValue::Int(n));
    }
    if let Some(test) = &args.test {
        let outcome = test.outcome.as_str().to_owned();
        let test = canonical_obj([
            ("name", CanonicalValue::String(test.name.clone())),
            ("outcome", CanonicalValue::String(outcome)),
            ("path", CanonicalValue::String(test.path.clone())),
        ]);
        fields.insert("test".to_owned(), test);
    }
    hash_domain("engram.v1.request.capture", &CanonicalValue::Object(fields))
}

impl AppDispatcher {
    /// Handles `capture`: records recent commits and a test outcome that are not yet recorded.
    pub(super) fn capture_op(
        &mut self,
        args: CaptureArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let digest = capture_request_digest(&args);
        // A replay answers from its receipt without reading Git or the worktree again.
        let ledger = self.ledger()?;
        if let Some(receipt) = ledger.probe_committed_receipt(&args.request_id, &digest, budget)? {
            return Ok(receipt);
        }
        let drafts = gather_drafts(&self.source, &args);
        let clock = self.clock.clone();
        let ledger = self.ledger_mut()?;
        let project_id = ledger.project_id().to_owned();
        let ledger_db = ledger.paths().ledger_db.clone();
        let write = CaptureWrite {
            request_id: &args.request_id,
            digest,
            drafts: &drafts,
            project_id: &project_id,
            ledger_db: &ledger_db,
            budget,
        };
        ledger.run_write_tx(|| clock.now_utc_secs(), |tx, now| write.apply(tx, now))
    }
}

/// Commit drafts newest first, then the test draft.
fn gather_drafts(source: &SourceEngine, args: &CaptureArgs) -> Vec<Draft> {
    let facts = args.commits.map(|n| source.recent_commit_facts(n));
    let mut drafts: Vec<Draft> = facts.iter().flatten().map(commit_draft).collect();
    drafts.extend(args.test.as_ref().map(|test| test_draft(source, test)));
    drafts
}

fn commit_draft(fact: &CommitFact) -> Draft {
    Draft {
        id: format!("CAP-{}", fact.item.id),
        text: commit_text(fact),
        evidence: Ok(None),
    }
}

/// `"<summary>\nfiles: a, b (+k more)"`, listing fewer paths until it fits one memory.
fn commit_text(fact: &CommitFact) -> String {
    let summary = &fact.item.summary;
    let paths = &fact.item.paths;
    let Some(omitted) = fact.omitted_paths else {
        return screened(format!("{summary}\nfiles: unknown"));
    };
    if paths.is_empty() && omitted == 0 {
        return screened(summary.clone());
    }
    let mut shown = paths.len();
    loop {
        let mut text = format!("{summary}\nfiles:");
        if shown > 0 {
            text = format!("{text} {}", paths[..shown].join(", "));
        }
        let more = omitted + paths.len() - shown;
        if more > 0 {
            text = format!("{text} (+{more} more)");
        }
        if text.len() <= limits::MEMORY_TEXT || shown == 0 {
            return screened(text);
        }
        shown -= 1;
    }
}

/// Parts that pass screening alone can fail it joined; store a placeholder then.
fn screened(text: String) -> String {
    if detect_secret(&text).is_some() {
        return WITHHELD.to_owned();
    }
    text
}

/// The test draft, with evidence for the file's current bytes under confinement and ignore rules.
fn test_draft(source: &SourceEngine, test: &CaptureTestArgs) -> Draft {
    let outcome = test.outcome.as_str();
    let evidence = source.hash_rel_file(&test.path).map(|file| EvidenceRef {
        path: file.path,
        symbol: None,
        blob: file.blob,
        first_line: None,
        last_line: None,
        span_hash: None,
    });
    let mut hasher = Sha256::new();
    hasher.update(test.name.as_bytes());
    hasher.update([0u8]);
    hasher.update(test.path.as_bytes());
    Draft {
        id: format!("CAPT-{}", hex::encode(&hasher.finalize()[..4])),
        text: format!("test {} {outcome} touching {}", test.name, test.path),
        evidence: evidence.map(Some).ok_or_else(|| {
            DomainError::new(
                ErrorCode::InvalidInput,
                "test.path must be a readable, non-ignored file inside the project root",
            )
        }),
    }
}

/// Inputs of the single capture write transaction, which is retried whole on a busy ledger.
struct CaptureWrite<'a> {
    request_id: &'a str,
    digest: [u8; 32],
    drafts: &'a [Draft],
    project_id: &'a str,
    ledger_db: &'a Path,
    budget: EffectiveBudget,
}

impl CaptureWrite<'_> {
    /// Commits the missing drafts and the capture receipt together, or neither.
    fn apply(&self, tx: &Transaction<'_>, now: i64) -> Result<String, DomainError> {
        // A concurrent writer may have finished the same request since the probe.
        if let Some(replayed) = lookup_request_receipt(tx, self.request_id, &self.digest)? {
            return verify_receipt_fits(&replayed, self.budget);
        }
        enforce_storage_cap(tx, self.ledger_db)?;
        let head = load_head_snapshot_tx(tx)?;
        let (missing, recorded) = split_existing(tx, &head, self.drafts)?;
        let mut head_hex = hex::encode(head.hash);
        let mut deduplicated = Vec::new();
        if !missing.is_empty() {
            (head_hex, deduplicated) = self.commit_drafts(tx, &head_hex, &missing, now)?;
        }
        let data = capture_data(head_hex, self.drafts, &recorded, &deduplicated);
        let receipt = preflight_envelope(&data, self.budget)?;
        save_request_receipt(
            tx,
            self.request_id,
            &self.digest,
            "capture",
            Some(&decode_hex_hash(&data.head)?),
            None,
            &receipt,
            now,
        )?;
        Ok(receipt)
    }

    /// Appends one snapshot for `drafts` through the ordinary commit path; returns it with the
    /// drafts that path deduplicated instead of storing.
    fn commit_drafts(
        &self,
        tx: &Transaction<'_>,
        head: &str,
        drafts: &[&Draft],
        now: i64,
    ) -> Result<(String, Vec<DeduplicatedPut>), DomainError> {
        let ttl_days = i64::from(load_settings_tx(tx)?.draft_ttl_days);
        let expires_at = format_utc_timestamp(now.saturating_add(ttl_days * DAY_SECS));
        let changes = drafts
            .iter()
            .map(|d| put_change(d, &expires_at))
            .collect::<Result<Vec<_>, _>>()?;
        // The commit keeps its own receipt under an id derived from the capture request.
        let derived = format!("engram.capture:{}", self.request_id);
        let request_id = Uuid::new_v5(&Uuid::NAMESPACE_OID, derived.as_bytes()).to_string();
        let args = validated_commit(request_id, head, changes)?;
        let unbounded = EffectiveBudget {
            tokens: usize::MAX,
            bytes: usize::MAX,
        };
        let receipt = execute_commit_tx(
            tx,
            &args,
            ACTOR,
            &hash_commit_request(&args, ACTOR),
            self.project_id,
            self.ledger_db,
            now,
            unbounded,
            CommitPolicy { operator: false },
        )?;
        let head = hex::encode(load_head_snapshot_tx(tx)?.hash);
        Ok((head, deduplicated_puts(&receipt)?))
    }
}

/// `data.applied.deduplicated` of a commit receipt, which omits the field when it is empty.
fn deduplicated_puts(receipt: &str) -> Result<Vec<DeduplicatedPut>, DomainError> {
    #[derive(Deserialize)]
    struct Envelope {
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        applied: Applied,
    }
    #[derive(Deserialize)]
    struct Applied {
        #[serde(default)]
        deduplicated: Vec<DeduplicatedPut>,
    }
    let envelope: Envelope = serde_json::from_str(receipt).map_err(|e| {
        DomainError::new(
            ErrorCode::InternalError,
            format!("capture cannot read its commit receipt: {e}"),
        )
    })?;
    Ok(envelope.data.applied.deduplicated)
}

/// The receipt, in draft order. A deduplicated draft was not stored, so it is never `created`; the
/// memory it landed on is `existing` unless this capture created it. No id is listed twice.
fn capture_data(
    head: String,
    drafts: &[Draft],
    recorded: &[String],
    deduplicated: &[DeduplicatedPut],
) -> CaptureData {
    let landed_on = |id: &String| {
        let row = deduplicated.iter().find(|row| row.requested == *id);
        row.map(|row| &row.existing)
    };
    let created: Vec<String> = drafts
        .iter()
        .map(|d| &d.id)
        .filter(|id| !recorded.contains(id) && landed_on(id).is_none())
        .cloned()
        .collect();
    let mut existing: Vec<String> = Vec::new();
    for Draft { id, .. } in drafts {
        let named = if recorded.contains(id) {
            Some(id)
        } else {
            landed_on(id)
        };
        if let Some(named) = named
            && !created.contains(named)
            && !existing.contains(named)
        {
            existing.push(named.clone());
        }
    }
    CaptureData {
        head,
        created,
        existing,
    }
}

/// Splits drafts into new ones and ids already present, active or archived.
fn split_existing<'a>(
    conn: &Connection,
    head: &SnapshotHeader,
    drafts: &'a [Draft],
) -> Result<(Vec<&'a Draft>, Vec<String>), DomainError> {
    let mut sets = Vec::with_capacity(2);
    for (kind, root) in [
        (IdSetKind::ActiveMemory, &head.active_memory_set),
        (IdSetKind::ArchivedMemory, &head.archived_memory_set),
    ] {
        sets.push((kind, load_id_set_buckets(conn, kind, root)?));
    }
    let mut missing = Vec::new();
    let mut existing = Vec::new();
    for draft in drafts {
        let mut found = false;
        for (kind, buckets) in &sets {
            found |= lookup_id_in_set_bucket(conn, *kind, buckets, &draft.id)?.is_some();
        }
        if found {
            existing.push(draft.id.clone());
        } else {
            missing.push(draft);
        }
    }
    Ok((missing, existing))
}

fn put_change(draft: &Draft, expires_at: &str) -> Result<ChangeOp, DomainError> {
    Ok(ChangeOp::MemoryPut {
        id: draft.id.clone(),
        kind: MemoryKind::Finding,
        text: draft.text.clone(),
        pinned: false,
        story: None,
        origin: CAPTURE_ORIGIN.to_owned(),
        verification_status: VerificationStatus::Unverified,
        evidence: draft.evidence.clone()?,
        supersedes: Vec::new(),
        contradicts: Vec::new(),
        scope_paths: Vec::new(),
        title: None,
        extra_evidence: Vec::new(),
        draft: true,
        expires_at: Some(expires_at.to_owned()),
        session: None,
        predicate: None,
    })
}

/// Runs the synthesized commit through the same wire rules as a caller's commit.
fn validated_commit(
    request_id: String,
    expect_head: &str,
    changes: Vec<ChangeOp>,
) -> Result<CommitArgs, DomainError> {
    let message = format!("capture: {} draft finding(s)", changes.len());
    let request = validate_request(RequestV1 {
        v: WIRE_VERSION,
        op: OperationV1::Commit(CommitArgs {
            expect_head: expect_head.to_owned(),
            request_id,
            message,
            actor: None,
            changes,
            release_claim: None,
            dry_run: false,
        }),
        budget: RequestBudget::default(),
    })?;
    match request.op {
        OperationV1::Commit(args) => Ok(args),
        _ => Err(DomainError::new(
            ErrorCode::InternalError,
            "capture commit lost its operation",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::CommitFactItem;

    fn fact(paths: &[String], omitted_paths: Option<usize>) -> CommitFact {
        CommitFact {
            item: CommitFactItem {
                id: "0123456789ab".to_owned(),
                summary: "s".to_owned(),
                time: "2026-11-30T12:00:00Z".to_owned(),
                paths: paths.to_vec(),
                truncated: omitted_paths != Some(0),
            },
            omitted_paths,
        }
    }

    #[test]
    fn commit_text_lists_known_paths_and_counts_the_rest() {
        let paths = ["a.rs".to_owned(), "b.rs".to_owned()];
        let cases = [
            (&paths[..], Some(0), "s\nfiles: a.rs, b.rs"),
            (&paths[..], Some(3), "s\nfiles: a.rs, b.rs (+3 more)"),
            (&[], Some(0), "s"),
            (&[], Some(2), "s\nfiles: (+2 more)"),
            (&[], None, "s\nfiles: unknown"),
        ];
        for (paths, omitted, text) in cases {
            assert_eq!(commit_text(&fact(paths, omitted)), text);
        }
    }

    #[test]
    fn commit_text_drops_paths_until_it_fits_one_memory() {
        let paths: Vec<String> = (0..32)
            .map(|n| format!("{n:02}/{}", "d".repeat(200)))
            .collect();
        let text = commit_text(&fact(&paths, Some(1)));
        assert!(text.len() <= limits::MEMORY_TEXT);
        assert!(text.contains(" 00/") && text.contains(", 18/"));
        assert!(!text.contains(", 19/"));
        assert!(text.ends_with(" (+14 more)"), "{text}");
    }

    #[test]
    fn commit_text_withholds_a_credential_in_the_joined_text() {
        let paths = [format!("ghp_{}", "0a".repeat(18))];
        assert_eq!(commit_text(&fact(&paths, Some(0))), WITHHELD);
    }
}
