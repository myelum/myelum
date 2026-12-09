//! Domain-tagged SHA-256 hashing over RFC 8785 canonical JSON and 32-bucket set partitioning.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::contract::{
    CanonicalValue, EvidenceRef, MemoryKind, OutcomeCounts, Predicate, StoryStatus, TicketKind,
    VerificationStatus, canonical_obj, to_canonical_json,
};
pub use crate::core::ledger_request::{
    hash_changes, hash_commit_request, hash_handoff_save_request, hash_rollback_request,
};

/// Number of radix buckets in every sealed set (`ARCHITECTURE.md:90`).
pub const NUM_BUCKETS: usize = 32;

/// Maximum active memories in a committed state (`ARCHITECTURE.md:103`).
pub const MAX_ACTIVE_MEMORIES: usize = 4_096;
/// Maximum unarchived tickets in a committed state.
pub const MAX_TICKETS: usize = 2_048;
/// Maximum dependency edges in a committed state.
pub const MAX_EDGES: usize = 8_192;

/// Snapshot hash format version tag.
pub const SNAPSHOT_FORMAT_TAG: &str = "engram.snapshot.v1";

/// Computes `SHA-256(domain_tag || 0x00 || canonical_json(val))`.
#[must_use]
pub fn hash_domain(domain_tag: &str, val: &CanonicalValue) -> [u8; 32] {
    let canonical = to_canonical_json(val);
    let mut hasher = Sha256::new();
    hasher.update(domain_tag.as_bytes());
    hasher.update([0u8]);
    hasher.update(canonical.as_bytes());
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Computes the 32-bucket index (`0..32`) from the first 5 bits of `SHA-256(logical_id)`.
#[must_use]
pub fn bucket_index(logical_id: &str) -> u8 {
    let digest = Sha256::digest(logical_id.as_bytes());
    digest[0] >> 3
}

/// Content hash for interned `memory_text` payload.
#[must_use]
pub fn hash_memory_text(text: &str) -> [u8; 32] {
    hash_domain(
        "engram.v1.memory_text",
        &CanonicalValue::String(text.to_owned()),
    )
}

/// Immutable memory revision inputs hashed into `memory_rev.rev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRevPreimage {
    pub id: String,
    pub kind: MemoryKind,
    pub text_hash: [u8; 32],
    pub story: Option<String>,
    pub archived: bool,
    pub pinned: bool,
    pub last_touch: i64,
    pub origin: String,
    pub verification_status: VerificationStatus,
    pub evidence: Option<EvidenceRef>,
    pub supersedes: Vec<String>,
    pub contradicts: Vec<String>,
    pub scope_paths: Vec<String>,
    pub title: Option<String>,
    pub extra_evidence: Vec<EvidenceRef>,
    pub draft: bool,
    pub expires_at: Option<i64>,
    pub session: Option<String>,
    pub outcomes: OutcomeCounts,
    pub predicate: Option<Predicate>,
}

/// Computes canonical SHA-256 revision digest for a `memory_rev` row (never uses local `textId`).
#[must_use]
pub fn hash_memory_rev(m: &MemoryRevPreimage) -> [u8; 32] {
    let ev = m
        .evidence
        .as_ref()
        .map_or(CanonicalValue::Null, evidence_canonical);
    let mut sup = m.supersedes.clone();
    sup.sort();
    let mut con = m.contradicts.clone();
    con.sort();
    let mut val = canonical_obj([
        ("archived", CanonicalValue::Bool(m.archived)),
        (
            "contradicts",
            CanonicalValue::Array(con.into_iter().map(CanonicalValue::String).collect()),
        ),
        ("evidence", ev),
        ("id", CanonicalValue::String(m.id.clone())),
        ("kind", CanonicalValue::String(m.kind.as_str().to_owned())),
        ("lastTouch", CanonicalValue::Int(m.last_touch)),
        ("origin", CanonicalValue::String(m.origin.clone())),
        ("pinned", CanonicalValue::Bool(m.pinned)),
        (
            "story",
            m.story
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        (
            "supersedes",
            CanonicalValue::Array(sup.into_iter().map(CanonicalValue::String).collect()),
        ),
        ("textHash", CanonicalValue::String(hex::encode(m.text_hash))),
        (
            "verificationStatus",
            CanonicalValue::String(m.verification_status.as_str().to_owned()),
        ),
    ]);
    if let CanonicalValue::Object(map) = &mut val {
        insert_optional_rev_fields(map, m);
    }
    hash_domain("engram.v1.memory_rev", &val)
}

/// Canonical evidence object shared by rev preimages and request digests.
pub(crate) fn evidence_canonical(e: &EvidenceRef) -> CanonicalValue {
    let mut obj = canonical_obj([
        ("blob", CanonicalValue::String(e.blob.clone())),
        ("path", CanonicalValue::String(e.path.clone())),
        (
            "symbol",
            e.symbol
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
    ]);
    if let CanonicalValue::Object(map) = &mut obj {
        if let Some(first_line) = e.first_line {
            map.insert(
                "firstLine".to_owned(),
                CanonicalValue::Int(i64::from(first_line)),
            );
        }
        if let Some(last_line) = e.last_line {
            map.insert(
                "lastLine".to_owned(),
                CanonicalValue::Int(i64::from(last_line)),
            );
        }
        if let Some(span_hash) = &e.span_hash {
            map.insert(
                "spanHash".to_owned(),
                CanonicalValue::String(span_hash.clone()),
            );
        }
    }
    obj
}

/// Canonical predicate object shared by rev preimages and request digests.
pub(crate) fn predicate_canonical(p: &Predicate) -> CanonicalValue {
    let mut obj = canonical_obj([
        ("path", CanonicalValue::String(p.path.clone())),
        ("type", CanonicalValue::String(p.kind.as_str().to_owned())),
    ]);
    if let CanonicalValue::Object(map) = &mut obj {
        if let Some(symbol) = &p.symbol {
            map.insert("symbol".to_owned(), CanonicalValue::String(symbol.clone()));
        }
        if let Some(literal) = &p.literal {
            map.insert(
                "literal".to_owned(),
                CanonicalValue::String(literal.clone()),
            );
        }
    }
    obj
}

fn insert_optional_rev_fields(map: &mut BTreeMap<String, CanonicalValue>, m: &MemoryRevPreimage) {
    let scopes = normalize_scope_paths(&m.scope_paths);
    if !scopes.is_empty() {
        map.insert(
            "scopePaths".to_owned(),
            CanonicalValue::Array(scopes.into_iter().map(CanonicalValue::String).collect()),
        );
    }
    if let Some(title) = &m.title {
        map.insert("title".to_owned(), CanonicalValue::String(title.clone()));
    }
    if !m.extra_evidence.is_empty() {
        let extra = m.extra_evidence.iter().map(evidence_canonical).collect();
        map.insert("extraEvidence".to_owned(), CanonicalValue::Array(extra));
    }
    if m.draft {
        map.insert("draft".to_owned(), CanonicalValue::Bool(true));
    }
    if let Some(expires_at) = m.expires_at {
        map.insert("expiresAt".to_owned(), CanonicalValue::Int(expires_at));
    }
    if let Some(session) = &m.session {
        map.insert(
            "session".to_owned(),
            CanonicalValue::String(session.clone()),
        );
    }
    if !m.outcomes.is_zero() {
        map.insert(
            "outcomes".to_owned(),
            canonical_obj([
                (
                    "contradicted",
                    CanonicalValue::Int(i64::from(m.outcomes.contradicted)),
                ),
                (
                    "ignored",
                    CanonicalValue::Int(i64::from(m.outcomes.ignored)),
                ),
                ("used", CanonicalValue::Int(i64::from(m.outcomes.used))),
            ]),
        );
    }
    if let Some(predicate) = &m.predicate {
        map.insert("predicate".to_owned(), predicate_canonical(predicate));
    }
}

/// Normalizes repo-relative scope prefixes (strips trailing `/`, sorts, deduplicates).
#[must_use]
pub fn normalize_scope_paths(paths: &[String]) -> Vec<String> {
    let mut out: Vec<String> = paths
        .iter()
        .map(|p| p.trim_end_matches('/').to_owned())
        .filter(|p| !p.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Immutable ticket revision inputs hashed into `ticket_rev.rev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketRevPreimage {
    pub id: String,
    pub kind: TicketKind,
    pub epic: Option<String>,
    pub title: String,
    pub priority: Option<u8>,
    pub owner: Option<String>,
    pub acceptance: Option<String>,
    pub status: Option<StoryStatus>,
}

/// Computes canonical SHA-256 revision digest for a `ticket_rev` row.
#[must_use]
pub fn hash_ticket_rev(t: &TicketRevPreimage) -> [u8; 32] {
    let val = canonical_obj([
        (
            "acceptance",
            t.acceptance
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        (
            "epic",
            t.epic
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        ("id", CanonicalValue::String(t.id.clone())),
        ("kind", CanonicalValue::String(t.kind.as_str().to_owned())),
        (
            "owner",
            t.owner
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        (
            "priority",
            t.priority
                .map_or(CanonicalValue::Null, |p| CanonicalValue::Int(i64::from(p))),
        ),
        (
            "status",
            t.status.map_or(CanonicalValue::Null, |s| {
                CanonicalValue::String(s.as_str().to_owned())
            }),
        ),
        ("title", CanonicalValue::String(t.title.clone())),
    ]);
    hash_domain("engram.v1.ticket_rev", &val)
}

/// Computes the deterministic bucket digest for `(id -> rev)` membership rows,
/// sorting members by binary UTF-8 logical ID.
#[must_use]
pub fn hash_id_rev_bucket(domain_tag: &str, members: &[(String, [u8; 32])]) -> [u8; 32] {
    let mut sorted: Vec<(&str, &[u8; 32])> =
        members.iter().map(|(id, rev)| (id.as_str(), rev)).collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let arr = sorted
        .into_iter()
        .map(|(id, rev)| {
            CanonicalValue::Array(vec![
                CanonicalValue::String(id.to_owned()),
                CanonicalValue::String(hex::encode(rev)),
            ])
        })
        .collect();
    hash_domain(domain_tag, &CanonicalValue::Array(arr))
}

/// Computes the deterministic bucket digest for edge rows `(story, requires)`,
/// sorting by binary `(story, requires)`.
#[must_use]
pub fn hash_edge_bucket(edges: &[(String, String)]) -> [u8; 32] {
    let mut sorted: Vec<(&str, &str)> = edges
        .iter()
        .map(|(s, r)| (s.as_str(), r.as_str()))
        .collect();
    sorted.sort_by(|a, b| {
        a.0.as_bytes()
            .cmp(b.0.as_bytes())
            .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
    });
    let arr = sorted
        .into_iter()
        .map(|(s, r)| {
            CanonicalValue::Array(vec![
                CanonicalValue::String(s.to_owned()),
                CanonicalValue::String(r.to_owned()),
            ])
        })
        .collect();
    hash_domain("engram.v1.bucket.edge", &CanonicalValue::Array(arr))
}

/// Computes the set root digest over its ordered 32-element bucket hash vector.
#[must_use]
pub fn hash_set_root(set_kind_tag: &str, buckets: &[[u8; 32]; NUM_BUCKETS]) -> [u8; 32] {
    let arr = buckets
        .iter()
        .map(|b| CanonicalValue::String(hex::encode(b)))
        .collect();
    hash_domain(set_kind_tag, &CanonicalValue::Array(arr))
}

/// Snapshot preimage fields (`ARCHITECTURE.md:101`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPreimage {
    pub project_id: String,
    pub seq: i64,
    pub parent: Option<[u8; 32]>,
    pub restored_from: Option<[u8; 32]>,
    pub active_memory_set: [u8; 32],
    pub archived_memory_set: [u8; 32],
    pub ticket_set: [u8; 32],
    pub edge_set: [u8; 32],
    pub changes_digest: [u8; 32],
    pub message: String,
    pub actor: String,
    pub at: i64,
}

/// Computes the deterministic SHA-256 snapshot hash.
#[must_use]
pub fn hash_snapshot(s: &SnapshotPreimage) -> [u8; 32] {
    let val = canonical_obj([
        (
            "activeMemorySet",
            CanonicalValue::String(hex::encode(s.active_memory_set)),
        ),
        ("actor", CanonicalValue::String(s.actor.clone())),
        (
            "archivedMemorySet",
            CanonicalValue::String(hex::encode(s.archived_memory_set)),
        ),
        ("at", CanonicalValue::Int(s.at)),
        (
            "changesDigest",
            CanonicalValue::String(hex::encode(s.changes_digest)),
        ),
        ("edgeSet", CanonicalValue::String(hex::encode(s.edge_set))),
        (
            "format",
            CanonicalValue::String(SNAPSHOT_FORMAT_TAG.to_owned()),
        ),
        ("message", CanonicalValue::String(s.message.clone())),
        (
            "parent",
            s.parent.map_or(CanonicalValue::Null, |h| {
                CanonicalValue::String(hex::encode(h))
            }),
        ),
        ("projectId", CanonicalValue::String(s.project_id.clone())),
        (
            "restoredFrom",
            s.restored_from.map_or(CanonicalValue::Null, |h| {
                CanonicalValue::String(hex::encode(h))
            }),
        ),
        ("seq", CanonicalValue::Int(s.seq)),
        (
            "ticketSet",
            CanonicalValue::String(hex::encode(s.ticket_set)),
        ),
    ]);
    hash_domain("engram.v1.snapshot", &val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::HandoffSaveArgs;

    #[test]
    fn bucket_index_stays_in_0_to_31_and_hashes_are_golden_deterministic() {
        for i in 0..200 {
            let idx = bucket_index(&format!("D{i}"));
            assert!(idx < 32);
        }
        let h1 = hash_memory_text("Return spans, not files");
        let mut independent = Sha256::new();
        independent.update(b"engram.v1.memory_text\0\"Return spans, not files\"");
        let expected: [u8; 32] = independent.finalize().into();
        assert_eq!(
            h1, expected,
            "memory_text digest must match independent SHA-256 preimage"
        );
        assert_eq!(hex::encode(h1).len(), 64);

        let rev = hash_memory_rev(&MemoryRevPreimage {
            id: "D17".to_owned(),
            kind: MemoryKind::Decision,
            text_hash: h1,
            story: Some("S42".to_owned()),
            archived: false,
            pinned: false,
            last_touch: 1_795_700_000,
            origin: "agent".to_owned(),
            verification_status: VerificationStatus::Unverified,
            evidence: None,
            supersedes: vec![],
            contradicts: vec![],
            scope_paths: vec![],
            title: None,
            extra_evidence: vec![],
            draft: false,
            expires_at: None,
            session: None,
            outcomes: OutcomeCounts::default(),
            predicate: None,
        });
        let expected_rev_preimage = format!(
            "engram.v1.memory_rev\0{{\"archived\":false,\"contradicts\":[],\"evidence\":null,\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{}\",\"verificationStatus\":\"unverified\"}}",
            hex::encode(h1)
        );
        let expected_rev: [u8; 32] = Sha256::digest(expected_rev_preimage.as_bytes()).into();
        assert_eq!(rev, expected_rev, "memory_rev golden preimage mismatch");

        let bucket = hash_id_rev_bucket("engram.v1.bucket.active_mem", &[("D17".to_owned(), rev)]);
        let expected_bucket_preimage = format!(
            "engram.v1.bucket.active_mem\0[[\"D17\",\"{}\"]]",
            hex::encode(rev)
        );
        let expected_bucket: [u8; 32] = Sha256::digest(expected_bucket_preimage.as_bytes()).into();
        assert_eq!(bucket, expected_bucket, "bucket golden preimage mismatch");

        let buckets = [bucket; NUM_BUCKETS];
        let set_root = hash_set_root("engram.v1.set.active_mem", &buckets);
        let bucket_hex = hex::encode(bucket);
        let items: Vec<String> = (0..NUM_BUCKETS)
            .map(|_| format!("\"{bucket_hex}\""))
            .collect();
        let expected_set_preimage = format!("engram.v1.set.active_mem\0[{}]", items.join(","));
        let expected_set: [u8; 32] = Sha256::digest(expected_set_preimage.as_bytes()).into();
        assert_eq!(set_root, expected_set, "set_root golden preimage mismatch");

        let snap = hash_snapshot(&SnapshotPreimage {
            project_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            seq: 1,
            parent: None,
            restored_from: None,
            at: 1_795_700_000,
            actor: "admin".to_owned(),
            message: "genesis".to_owned(),
            active_memory_set: set_root,
            archived_memory_set: set_root,
            ticket_set: set_root,
            edge_set: set_root,
            changes_digest: expected_bucket,
        });
        let s_hex = hex::encode(set_root);
        let c_hex = hex::encode(expected_bucket);
        let expected_snap_preimage = format!(
            "engram.v1.snapshot\0{{\"activeMemorySet\":\"{s_hex}\",\"actor\":\"admin\",\"archivedMemorySet\":\"{s_hex}\",\"at\":1795700000,\"changesDigest\":\"{c_hex}\",\"edgeSet\":\"{s_hex}\",\"format\":\"engram.snapshot.v1\",\"message\":\"genesis\",\"parent\":null,\"projectId\":\"00000000-0000-4000-8000-000000000001\",\"restoredFrom\":null,\"seq\":1,\"ticketSet\":\"{s_hex}\"}}"
        );
        let expected_snap: [u8; 32] = Sha256::digest(expected_snap_preimage.as_bytes()).into();
        assert_eq!(snap, expected_snap, "snapshot golden preimage mismatch");
    }

    #[test]
    fn handoff_save_request_digest_preserves_v11_preimage_when_notes_absent_and_changes_when_present()
     {
        let base = HandoffSaveArgs {
            request_id: "55550000-0000-4000-8000-000000000002".to_owned(),
            story: Some("S1".to_owned()),
            branch: Some("main".to_owned()),
            session: None,
            harness: None,
            model: None,
            token_count: Some(250_000),
            summary: "checkpoint".to_owned(),
            completed: vec!["a".to_owned()],
            next_steps: vec!["b".to_owned()],
            touched_files: vec!["src/lib.rs".to_owned()],
            open_questions: vec![],
            verification: Some("ok".to_owned()),
            notes: None,
            git_head: None,
            tracked_files: vec![],
            checks: vec![],
            supersedes_id: None,
            supersede_latest: false,
            continues_session: None,
            tier: None,
        };
        let d_none = hash_handoff_save_request(&base);
        let expected_v11_preimage = "engram.v1.request.handoff_save\0{\"branch\":\"main\",\"completed\":[\"a\"],\"harness\":null,\"model\":null,\"nextSteps\":[\"b\"],\"op\":\"handoff_save\",\"openQuestions\":[],\"session\":null,\"story\":\"S1\",\"summary\":\"checkpoint\",\"supersedesId\":null,\"tokenCount\":250000,\"touchedFiles\":[\"src/lib.rs\"],\"verification\":\"ok\"}";
        let expected_v11: [u8; 32] = Sha256::digest(expected_v11_preimage.as_bytes()).into();
        assert_eq!(
            d_none, expected_v11,
            "absent notes must preserve exact v1.1 digest preimage"
        );

        let mut with_notes = base;
        with_notes.notes = Some("debug log".to_owned());
        let d_some = hash_handoff_save_request(&with_notes);
        assert_ne!(
            d_some, d_none,
            "present notes must change handoff_save idempotency digest"
        );
    }

    fn sample_v15_preimage(text_hash: [u8; 32]) -> MemoryRevPreimage {
        MemoryRevPreimage {
            id: "D17".to_owned(),
            kind: MemoryKind::Decision,
            text_hash,
            story: Some("S42".to_owned()),
            archived: false,
            pinned: false,
            last_touch: 1_795_700_000,
            origin: "agent".to_owned(),
            verification_status: VerificationStatus::Unverified,
            evidence: None,
            supersedes: vec![],
            contradicts: vec![],
            scope_paths: vec![],
            title: None,
            extra_evidence: vec![],
            draft: false,
            expires_at: None,
            session: None,
            outcomes: OutcomeCounts::default(),
            predicate: None,
        }
    }

    fn expected_rev_digest(canonical_json: &str) -> [u8; 32] {
        Sha256::digest(format!("engram.v1.memory_rev\0{canonical_json}").as_bytes()).into()
    }

    #[test]
    fn v16_memory_rev_preimage_preserves_v15_goldens_and_hashes_evidence_spans() {
        let text_hash = hash_memory_text("Return spans, not files");
        let th = hex::encode(text_hash);
        let blob = "sha1:0123456789abcdef0123456789abcdef01234567";
        let span = "b".repeat(64);
        let base = sample_v15_preimage(text_hash);

        let v15_no_ev = expected_rev_digest(&format!(
            "{{\"archived\":false,\"contradicts\":[],\"evidence\":null,\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
        ));
        assert_eq!(hash_memory_rev(&base), v15_no_ev);

        let mut with_v15_ev = base.clone();
        with_v15_ev.evidence = Some(EvidenceRef {
            path: "src/lib.rs".to_owned(),
            symbol: None,
            blob: blob.to_owned(),
            first_line: None,
            last_line: None,
            span_hash: None,
        });
        let v15_ev = expected_rev_digest(&format!(
            "{{\"archived\":false,\"contradicts\":[],\"evidence\":{{\"blob\":\"{blob}\",\"path\":\"src/lib.rs\",\"symbol\":null}},\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
        ));
        assert_eq!(hash_memory_rev(&with_v15_ev), v15_ev);

        let mut with_span = base.clone();
        with_span.evidence = Some(EvidenceRef {
            path: "src/lib.rs".to_owned(),
            symbol: None,
            blob: blob.to_owned(),
            first_line: Some(10),
            last_line: Some(25),
            span_hash: Some(span.clone()),
        });
        let expected_span = expected_rev_digest(&format!(
            "{{\"archived\":false,\"contradicts\":[],\"evidence\":{{\"blob\":\"{blob}\",\"firstLine\":10,\"lastLine\":25,\"path\":\"src/lib.rs\",\"spanHash\":\"{span}\",\"symbol\":null}},\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
        ));
        assert_eq!(hash_memory_rev(&with_span), expected_span);
        assert_ne!(hash_memory_rev(&with_span), v15_ev);

        let mut with_extra = base;
        with_extra.extra_evidence = vec![
            EvidenceRef {
                path: "src/a.rs".to_owned(),
                symbol: Some("alpha".to_owned()),
                blob: blob.to_owned(),
                first_line: None,
                last_line: None,
                span_hash: None,
            },
            EvidenceRef {
                path: "src/b.rs".to_owned(),
                symbol: None,
                blob: blob.to_owned(),
                first_line: Some(3),
                last_line: Some(8),
                span_hash: None,
            },
        ];
        let expected_extra = expected_rev_digest(&format!(
            "{{\"archived\":false,\"contradicts\":[],\"evidence\":null,\"extraEvidence\":[{{\"blob\":\"{blob}\",\"path\":\"src/a.rs\",\"symbol\":\"alpha\"}},{{\"blob\":\"{blob}\",\"firstLine\":3,\"lastLine\":8,\"path\":\"src/b.rs\",\"symbol\":null}}],\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
        ));
        assert_eq!(hash_memory_rev(&with_extra), expected_extra);
    }

    #[test]
    fn v16_memory_rev_preimage_hashes_optional_metadata_only_when_non_default() {
        let text_hash = hash_memory_text("Return spans, not files");
        let th = hex::encode(text_hash);
        let base = sample_v15_preimage(text_hash);

        let mut with_title = base.clone();
        with_title.title = Some("Short decision".to_owned());
        assert_eq!(
            hash_memory_rev(&with_title),
            expected_rev_digest(&format!(
                "{{\"archived\":false,\"contradicts\":[],\"evidence\":null,\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"title\":\"Short decision\",\"verificationStatus\":\"unverified\"}}"
            ))
        );

        let mut with_draft = base.clone();
        with_draft.draft = true;
        assert_eq!(
            hash_memory_rev(&with_draft),
            expected_rev_digest(&format!(
                "{{\"archived\":false,\"contradicts\":[],\"draft\":true,\"evidence\":null,\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
            ))
        );

        let mut with_expires = base.clone();
        with_expires.expires_at = Some(1_796_000_000);
        assert_eq!(
            hash_memory_rev(&with_expires),
            expected_rev_digest(&format!(
                "{{\"archived\":false,\"contradicts\":[],\"evidence\":null,\"expiresAt\":1796000000,\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
            ))
        );

        let mut with_session = base.clone();
        with_session.session = Some("sess-42".to_owned());
        assert_eq!(
            hash_memory_rev(&with_session),
            expected_rev_digest(&format!(
                "{{\"archived\":false,\"contradicts\":[],\"evidence\":null,\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"session\":\"sess-42\",\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
            ))
        );

        let mut with_outcomes = base;
        with_outcomes.outcomes = OutcomeCounts {
            used: 3,
            ignored: 1,
            contradicted: 2,
        };
        assert_eq!(
            hash_memory_rev(&with_outcomes),
            expected_rev_digest(&format!(
                "{{\"archived\":false,\"contradicts\":[],\"evidence\":null,\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"outcomes\":{{\"contradicted\":2,\"ignored\":1,\"used\":3}},\"pinned\":false,\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
            ))
        );
    }

    #[test]
    fn v16_memory_rev_preimage_hashes_predicate_variants() {
        use crate::contract::PredicateKind;

        let text_hash = hash_memory_text("Return spans, not files");
        let th = hex::encode(text_hash);
        let base = sample_v15_preimage(text_hash);

        for (pred, expected_pred_json) in [
            (
                Predicate {
                    kind: PredicateKind::PathExists,
                    path: "src/lib.rs".to_owned(),
                    symbol: None,
                    literal: None,
                },
                r#"{"path":"src/lib.rs","type":"path_exists"}"#,
            ),
            (
                Predicate {
                    kind: PredicateKind::SymbolExists,
                    path: "src/lib.rs".to_owned(),
                    symbol: Some("run".to_owned()),
                    literal: None,
                },
                r#"{"path":"src/lib.rs","symbol":"run","type":"symbol_exists"}"#,
            ),
            (
                Predicate {
                    kind: PredicateKind::LiteralAbsent,
                    path: "src/lib.rs".to_owned(),
                    symbol: None,
                    literal: Some("todo!()".to_owned()),
                },
                r#"{"literal":"todo!()","path":"src/lib.rs","type":"literal_absent"}"#,
            ),
        ] {
            let mut with_pred = base.clone();
            with_pred.predicate = Some(pred);
            assert_eq!(
                hash_memory_rev(&with_pred),
                expected_rev_digest(&format!(
                    "{{\"archived\":false,\"contradicts\":[],\"evidence\":null,\"id\":\"D17\",\"kind\":\"decision\",\"lastTouch\":1795700000,\"origin\":\"agent\",\"pinned\":false,\"predicate\":{expected_pred_json},\"story\":\"S42\",\"supersedes\":[],\"textHash\":\"{th}\",\"verificationStatus\":\"unverified\"}}"
                ))
            );
        }
    }

    #[test]
    fn inv_mem_5_hash_memory_rev_is_idempotent_under_scope_path_normalization() {
        let text_hash = hash_memory_text("scope normalization");
        let mut raw = sample_v15_preimage(text_hash);
        raw.scope_paths = vec!["/".to_owned(), "///".to_owned()];
        let mut normalized = raw.clone();
        normalized.scope_paths = normalize_scope_paths(&raw.scope_paths);
        assert!(normalized.scope_paths.is_empty());
        assert_eq!(hash_memory_rev(&raw), hash_memory_rev(&normalized));
    }
}
