//! Domain-tagged request digests and canonical JSON encodings for ledger write operations.

use std::collections::BTreeMap;

use crate::contract::{
    CanonicalValue, ChangeOp, CommitArgs, HandoffSaveArgs, HandoffTier, ReleaseClaimSpec,
    RollbackArgs, canonical_obj,
};
use crate::core::ledger::{
    evidence_canonical, hash_domain, normalize_scope_paths, predicate_canonical,
};

/// Computes canonical ordered changes digest for `commit.changes[]`.
#[must_use]
pub fn hash_changes(changes: &[ChangeOp]) -> [u8; 32] {
    let arr = changes.iter().map(change_to_canonical).collect();
    hash_domain("engram.v1.changes", &CanonicalValue::Array(arr))
}

/// Computes canonical semantic request digest for `commit` (includes `releaseClaim`, excludes budget/transport).
#[must_use]
pub fn hash_commit_request(args: &CommitArgs, actor: &str) -> [u8; 32] {
    let rc = args
        .release_claim
        .as_ref()
        .map_or(CanonicalValue::Null, release_claim_canonical);
    let val = canonical_obj([
        ("actor", CanonicalValue::String(actor.to_owned())),
        (
            "changes",
            CanonicalValue::Array(args.changes.iter().map(change_to_canonical).collect()),
        ),
        (
            "expectHead",
            CanonicalValue::String(args.expect_head.clone()),
        ),
        ("message", CanonicalValue::String(args.message.clone())),
        ("op", CanonicalValue::String("commit".to_owned())),
        ("releaseClaim", rc),
    ]);
    hash_domain("engram.v1.request", &val)
}

/// Computes canonical semantic request digest for `rollback`.
#[must_use]
pub fn hash_rollback_request(args: &RollbackArgs, actor: &str) -> [u8; 32] {
    let val = canonical_obj([
        ("actor", CanonicalValue::String(actor.to_owned())),
        (
            "expectHead",
            CanonicalValue::String(args.expect_head.clone()),
        ),
        ("op", CanonicalValue::String("rollback".to_owned())),
        ("target", CanonicalValue::String(args.target.clone())),
    ]);
    hash_domain("engram.v1.request", &val)
}

/// Computes canonical semantic request digest for `handoff_save`.
///
/// Preserves the exact v1.1 preimage when `args.notes` is `None` (so pre-migration receipts replay
/// identically after v2 -> v3 migration), and includes `"notes"` when `Some` so notes affect idempotency.
/// v1.6 keys join only when non-default: `supersedeLatest` when true, `continuesSession` when set,
/// `tier` only when `auto`.
#[must_use]
pub fn hash_handoff_save_request(args: &HandoffSaveArgs) -> [u8; 32] {
    let opt_s = |v: &Option<String>| {
        v.as_ref()
            .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone()))
    };
    let arr = |xs: &[String]| {
        CanonicalValue::Array(
            xs.iter()
                .map(|s| CanonicalValue::String(s.clone()))
                .collect(),
        )
    };
    let mut val = canonical_obj([
        ("branch", opt_s(&args.branch)),
        ("completed", arr(&args.completed)),
        ("harness", opt_s(&args.harness)),
        ("model", opt_s(&args.model)),
        ("nextSteps", arr(&args.next_steps)),
        ("op", CanonicalValue::String("handoff_save".to_owned())),
        ("openQuestions", arr(&args.open_questions)),
        ("session", opt_s(&args.session)),
        ("story", opt_s(&args.story)),
        ("summary", CanonicalValue::String(args.summary.clone())),
        ("supersedesId", opt_s(&args.supersedes_id)),
        (
            "tokenCount",
            args.token_count.map_or(CanonicalValue::Null, |n| {
                CanonicalValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
            }),
        ),
        ("touchedFiles", arr(&args.touched_files)),
        ("verification", opt_s(&args.verification)),
    ]);
    if let CanonicalValue::Object(map) = &mut val {
        if let Some(notes) = &args.notes {
            map.insert("notes".to_owned(), CanonicalValue::String(notes.clone()));
        }
        if let Some(git_head) = &args.git_head {
            map.insert(
                "gitHead".to_owned(),
                CanonicalValue::String(git_head.clone()),
            );
        }
        if !args.tracked_files.is_empty() {
            let tf = args
                .tracked_files
                .iter()
                .map(|f| {
                    canonical_obj([
                        ("blob", CanonicalValue::String(f.blob.clone())),
                        ("path", CanonicalValue::String(f.path.clone())),
                    ])
                })
                .collect();
            map.insert("trackedFiles".to_owned(), CanonicalValue::Array(tf));
        }
        if !args.checks.is_empty() {
            let checks = args.checks.iter().map(handoff_check_canonical).collect();
            map.insert("checks".to_owned(), CanonicalValue::Array(checks));
        }
        if args.supersede_latest {
            map.insert("supersedeLatest".to_owned(), CanonicalValue::Bool(true));
        }
        if let Some(cont) = &args.continues_session {
            map.insert(
                "continuesSession".to_owned(),
                CanonicalValue::String(cont.clone()),
            );
        }
        if args.tier == Some(HandoffTier::Auto) {
            map.insert(
                "tier".to_owned(),
                CanonicalValue::String(HandoffTier::Auto.as_str().to_owned()),
            );
        }
    }
    hash_domain("engram.v1.request.handoff_save", &val)
}

fn handoff_check_canonical(check: &crate::contract::HandoffCheck) -> CanonicalValue {
    let opt_s = |v: &Option<String>| {
        v.as_ref()
            .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone()))
    };
    let outcome = match check.outcome {
        crate::contract::CheckOutcome::Pass => "pass",
        crate::contract::CheckOutcome::Fail => "fail",
        crate::contract::CheckOutcome::Untested => "untested",
    };
    canonical_obj([
        ("command", opt_s(&check.command)),
        ("coverage", opt_s(&check.coverage)),
        (
            "files",
            CanonicalValue::Array(
                check
                    .files
                    .iter()
                    .map(|p| CanonicalValue::String(p.clone()))
                    .collect(),
            ),
        ),
        ("name", CanonicalValue::String(check.name.clone())),
        ("outcome", CanonicalValue::String(outcome.to_owned())),
        ("platform", opt_s(&check.platform)),
        ("reportedBy", opt_s(&check.reported_by)),
    ])
}

fn release_claim_canonical(rc: &ReleaseClaimSpec) -> CanonicalValue {
    canonical_obj([
        ("claimId", CanonicalValue::String(rc.claim_id.clone())),
        ("run", CanonicalValue::String(rc.run.clone())),
        ("story", CanonicalValue::String(rc.story.clone())),
    ])
}

fn change_to_canonical(c: &ChangeOp) -> CanonicalValue {
    match c {
        ChangeOp::MemoryPut { .. } => memory_put_canonical(c),
        ChangeOp::MemoryTouch { id } => canonical_obj([
            ("id", CanonicalValue::String(id.clone())),
            ("type", CanonicalValue::String("memory.touch".to_owned())),
        ]),
        ChangeOp::MemoryArchive { id } => canonical_obj([
            ("id", CanonicalValue::String(id.clone())),
            ("type", CanonicalValue::String("memory.archive".to_owned())),
        ]),
        ChangeOp::MemoryRestore { id } => canonical_obj([
            ("id", CanonicalValue::String(id.clone())),
            ("type", CanonicalValue::String("memory.restore".to_owned())),
        ]),
        ChangeOp::MemoryPin { id, pinned } => canonical_obj([
            ("id", CanonicalValue::String(id.clone())),
            ("pinned", CanonicalValue::Bool(*pinned)),
            ("type", CanonicalValue::String("memory.pin".to_owned())),
        ]),
        ChangeOp::MemoryOutcomeOp { id, outcome } => canonical_obj([
            ("id", CanonicalValue::String(id.clone())),
            (
                "outcome",
                CanonicalValue::String(outcome.as_str().to_owned()),
            ),
            ("type", CanonicalValue::String("memory.outcome".to_owned())),
        ]),
        ChangeOp::MemoryPromote { id } => canonical_obj([
            ("id", CanonicalValue::String(id.clone())),
            ("type", CanonicalValue::String("memory.promote".to_owned())),
        ]),
        ChangeOp::TicketPut { .. } => ticket_put_canonical(c),
        ChangeOp::TicketPatch { .. } => ticket_patch_canonical(c),
        ChangeOp::TicketArchive { id } => canonical_obj([
            ("id", CanonicalValue::String(id.clone())),
            ("type", CanonicalValue::String("ticket.archive".to_owned())),
        ]),
        ChangeOp::EdgeAdd { story, requires } => canonical_obj([
            ("requires", CanonicalValue::String(requires.clone())),
            ("story", CanonicalValue::String(story.clone())),
            ("type", CanonicalValue::String("edge.add".to_owned())),
        ]),
        ChangeOp::EdgeRemove { story, requires } => canonical_obj([
            ("requires", CanonicalValue::String(requires.clone())),
            ("story", CanonicalValue::String(story.clone())),
            ("type", CanonicalValue::String("edge.remove".to_owned())),
        ]),
    }
}

fn memory_put_canonical(c: &ChangeOp) -> CanonicalValue {
    let ChangeOp::MemoryPut {
        id,
        kind,
        text,
        pinned,
        story,
        origin,
        verification_status,
        evidence,
        supersedes,
        contradicts,
        scope_paths,
        ..
    } = c
    else {
        return CanonicalValue::Null;
    };
    // Same shape as the rev preimage: span keys appear only when set, so 1.5 digests hold.
    let ev = evidence
        .as_ref()
        .map_or(CanonicalValue::Null, evidence_canonical);
    let mut obj = canonical_obj([
        (
            "contradicts",
            CanonicalValue::Array(
                contradicts
                    .iter()
                    .map(|s| CanonicalValue::String(s.clone()))
                    .collect(),
            ),
        ),
        ("evidence", ev),
        ("id", CanonicalValue::String(id.clone())),
        ("kind", CanonicalValue::String(kind.as_str().to_owned())),
        ("origin", CanonicalValue::String(origin.clone())),
        ("pinned", CanonicalValue::Bool(*pinned)),
        (
            "story",
            story
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        (
            "supersedes",
            CanonicalValue::Array(
                supersedes
                    .iter()
                    .map(|s| CanonicalValue::String(s.clone()))
                    .collect(),
            ),
        ),
        ("text", CanonicalValue::String(text.clone())),
        ("type", CanonicalValue::String("memory.put".to_owned())),
        (
            "verificationStatus",
            CanonicalValue::String(verification_status.as_str().to_owned()),
        ),
    ]);
    if !scope_paths.is_empty()
        && let CanonicalValue::Object(map) = &mut obj
    {
        let scopes = normalize_scope_paths(scope_paths);
        map.insert(
            "scopePaths".to_owned(),
            CanonicalValue::Array(scopes.into_iter().map(CanonicalValue::String).collect()),
        );
    }
    if let CanonicalValue::Object(map) = &mut obj {
        insert_put_v16_keys(map, c);
    }
    obj
}

/// Inserts the v1.6 put keys only when non-default, so 1.5 digests stay byte-identical (D2).
fn insert_put_v16_keys(map: &mut BTreeMap<String, CanonicalValue>, c: &ChangeOp) {
    let ChangeOp::MemoryPut {
        title,
        extra_evidence,
        draft,
        expires_at,
        session,
        predicate,
        ..
    } = c
    else {
        return;
    };
    if let Some(title) = title {
        map.insert("title".to_owned(), CanonicalValue::String(title.clone()));
    }
    if !extra_evidence.is_empty() {
        let extra = extra_evidence.iter().map(evidence_canonical).collect();
        map.insert("extraEvidence".to_owned(), CanonicalValue::Array(extra));
    }
    if *draft {
        map.insert("draft".to_owned(), CanonicalValue::Bool(true));
    }
    if let Some(exp) = expires_at {
        map.insert("expiresAt".to_owned(), CanonicalValue::String(exp.clone()));
    }
    if let Some(sess) = session {
        map.insert("session".to_owned(), CanonicalValue::String(sess.clone()));
    }
    if let Some(pred) = predicate {
        map.insert("predicate".to_owned(), predicate_canonical(pred));
    }
}

fn ticket_put_canonical(c: &ChangeOp) -> CanonicalValue {
    let ChangeOp::TicketPut {
        id,
        kind,
        title,
        epic,
        status,
        priority,
        owner,
        acceptance,
    } = c
    else {
        return CanonicalValue::Null;
    };
    canonical_obj([
        (
            "acceptance",
            acceptance
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        (
            "epic",
            epic.as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        ("id", CanonicalValue::String(id.clone())),
        ("kind", CanonicalValue::String(kind.as_str().to_owned())),
        (
            "owner",
            owner
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        (
            "priority",
            priority.map_or(CanonicalValue::Null, |p| CanonicalValue::Int(i64::from(p))),
        ),
        (
            "status",
            status.map_or(CanonicalValue::Null, |s| {
                CanonicalValue::String(s.as_str().to_owned())
            }),
        ),
        ("title", CanonicalValue::String(title.clone())),
        ("type", CanonicalValue::String("ticket.put".to_owned())),
    ])
}

fn ticket_patch_canonical(c: &ChangeOp) -> CanonicalValue {
    let ChangeOp::TicketPatch {
        id,
        title,
        status,
        priority,
        owner,
        acceptance,
    } = c
    else {
        return CanonicalValue::Null;
    };
    canonical_obj([
        (
            "acceptance",
            acceptance
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        ("id", CanonicalValue::String(id.clone())),
        (
            "owner",
            owner
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        (
            "priority",
            priority.map_or(CanonicalValue::Null, |p| CanonicalValue::Int(i64::from(p))),
        ),
        (
            "status",
            status.map_or(CanonicalValue::Null, |s| {
                CanonicalValue::String(s.as_str().to_owned())
            }),
        ),
        (
            "title",
            title
                .as_ref()
                .map_or(CanonicalValue::Null, |s| CanonicalValue::String(s.clone())),
        ),
        ("type", CanonicalValue::String("ticket.patch".to_owned())),
    ])
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    /// Same base payload as the v1.1 golden in `core::ledger`, with v1.6 fields at defaults.
    fn base_args() -> HandoffSaveArgs {
        HandoffSaveArgs {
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
        }
    }

    #[test]
    fn handoff_save_v16_keys_join_digest_only_when_non_default() {
        let base = base_args();
        let d0 = hash_handoff_save_request(&base);
        let mut rich = base.clone();
        rich.tier = Some(HandoffTier::Rich);
        assert_eq!(
            hash_handoff_save_request(&rich),
            d0,
            "tier=rich is the default and must not join the digest"
        );
        let mut latest = base.clone();
        latest.supersede_latest = true;
        assert_ne!(hash_handoff_save_request(&latest), d0);
        let mut cont = base.clone();
        cont.continues_session = Some("sess-0".to_owned());
        assert_ne!(hash_handoff_save_request(&cont), d0);
        let mut auto = base;
        auto.tier = Some(HandoffTier::Auto);
        assert_ne!(hash_handoff_save_request(&auto), d0);
    }

    #[test]
    fn handoff_save_v16_keys_exact_preimage() {
        let mut a = base_args();
        a.supersede_latest = true;
        a.continues_session = Some("sess-0".to_owned());
        a.tier = Some(HandoffTier::Auto);
        let expected = "engram.v1.request.handoff_save\0{\"branch\":\"main\",\"completed\":[\"a\"],\"continuesSession\":\"sess-0\",\"harness\":null,\"model\":null,\"nextSteps\":[\"b\"],\"op\":\"handoff_save\",\"openQuestions\":[],\"session\":null,\"story\":\"S1\",\"summary\":\"checkpoint\",\"supersedeLatest\":true,\"supersedesId\":null,\"tier\":\"auto\",\"tokenCount\":250000,\"touchedFiles\":[\"src/lib.rs\"],\"verification\":\"ok\"}";
        let digest: [u8; 32] = Sha256::digest(expected.as_bytes()).into();
        assert_eq!(
            hash_handoff_save_request(&a),
            digest,
            "v1.6 key preimage mismatch"
        );
    }
}
