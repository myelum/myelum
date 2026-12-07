//! Pure drift evaluation and budget-packed assembly for `engram resume --story ID`.
//! Zero SQL, filesystem, harness names, or system clock access.

use std::collections::BTreeMap;

use crate::contract::{
    BootHotItem, DependencyChange, DomainError, DriftStatus, EffectiveBudget, EnvelopeOk,
    ErrorCode, ErrorDetails, EvidenceFreshness, HandoffCheck, ResumeBaseline, ResumeCheckStatus,
    ResumeData, ResumeFileStatus, ResumeMemoryItem, ResumeOmitted, ResumeStory, WIRE_VERSION,
    encode_envelope_with_lf, fits, retry_hint,
};

/// Truncation ceiling in UTF-8 bytes when full `baseline.notes` cannot fit in the resume packet.
const RESUME_NOTES_FALLBACK_BYTES: usize = 1_024;
/// Minimum short prefix of `baseline.notes` tried before omitting notes completely.
const RESUME_NOTES_MIN_BYTES: usize = 256;

/// Pure inputs required to assemble a bounded `resume` response.
#[derive(Debug, Clone)]
pub struct ResumePackInput {
    pub head: String,
    pub at: String,
    pub current_git_head: Option<String>,
    pub story: ResumeStory,
    pub baseline: Option<ResumeBaseline>,
    pub dependency_changes: Vec<DependencyChange>,
    pub tracked_files: Vec<ResumeFileStatus>,
    pub checks: Vec<ResumeCheckStatus>,
    pub constraints: Vec<BootHotItem>,
    pub memories: Vec<ResumeMemoryItem>,
}

/// Evaluates each recorded handoff verification check against live worktree file freshness,
/// Git HEAD movement, and story dependency changes.
#[must_use]
pub fn evaluate_resume_checks(
    baseline_git_head: Option<&str>,
    current_git_head: Option<&str>,
    tracked_files: &[ResumeFileStatus],
    checks: &[HandoffCheck],
    dependency_changes: &[DependencyChange],
) -> Vec<ResumeCheckStatus> {
    let freshness_by_path: BTreeMap<&str, EvidenceFreshness> = tracked_files
        .iter()
        .map(|f| (f.path.as_str(), f.freshness))
        .collect();
    checks
        .iter()
        .map(|check| {
            let (status, reasons) = evaluate_one_check(
                check,
                baseline_git_head,
                current_git_head,
                tracked_files,
                &freshness_by_path,
                dependency_changes,
            );
            ResumeCheckStatus {
                name: check.name.clone(),
                platform: check.platform.clone(),
                command: check.command.clone(),
                outcome: check.outcome,
                coverage: check.coverage.clone(),
                files: check.files.clone(),
                reported_by: check.reported_by.clone(),
                status,
                reasons,
            }
        })
        .collect()
}

fn evaluate_one_check(
    check: &HandoffCheck,
    baseline_git_head: Option<&str>,
    current_git_head: Option<&str>,
    tracked_files: &[ResumeFileStatus],
    freshness_by_path: &BTreeMap<&str, EvidenceFreshness>,
    dependency_changes: &[DependencyChange],
) -> (DriftStatus, Vec<String>) {
    if !check.files.is_empty() {
        return evaluate_scoped_files(&check.files, freshness_by_path);
    }
    let mut reasons = Vec::new();
    let mut needs_recheck = false;
    let mut has_unknown = false;

    for dep in dependency_changes {
        needs_recheck = true;
        reasons.push(format!("dependency changed: {}", dep.id));
    }
    if !tracked_files.is_empty() {
        for f in tracked_files {
            classify_file_freshness(
                &f.path,
                f.freshness,
                &mut needs_recheck,
                &mut has_unknown,
                &mut reasons,
            );
        }
    } else {
        match (baseline_git_head, current_git_head) {
            (Some(prev), Some(curr)) if prev != curr => {
                needs_recheck = true;
                reasons.push("git HEAD changed without tracked file hashes".to_owned());
            }
            (Some(_), Some(_)) => {
                has_unknown = true;
                reasons.push("no tracked file hashes to detect uncommitted edits".to_owned());
            }
            _ => {
                has_unknown = true;
                reasons.push("missing handoff baseline".to_owned());
            }
        }
    }

    if needs_recheck {
        (DriftStatus::NeedsRecheck, reasons)
    } else if has_unknown {
        (DriftStatus::Unknown, reasons)
    } else {
        (DriftStatus::Matching, reasons)
    }
}

fn evaluate_scoped_files(
    files: &[String],
    freshness_by_path: &BTreeMap<&str, EvidenceFreshness>,
) -> (DriftStatus, Vec<String>) {
    let mut reasons = Vec::new();
    let mut needs_recheck = false;
    let mut has_unknown = false;
    for path in files {
        match freshness_by_path.get(path.as_str()).copied() {
            Some(f) => {
                classify_file_freshness(path, f, &mut needs_recheck, &mut has_unknown, &mut reasons)
            }
            None => {
                has_unknown = true;
                reasons.push(format!("no baseline hash for file: {path}"));
            }
        }
    }
    if needs_recheck {
        (DriftStatus::NeedsRecheck, reasons)
    } else if has_unknown {
        (DriftStatus::Unknown, reasons)
    } else {
        (DriftStatus::Matching, reasons)
    }
}

fn classify_file_freshness(
    path: &str,
    freshness: EvidenceFreshness,
    needs_recheck: &mut bool,
    has_unknown: &mut bool,
    reasons: &mut Vec<String>,
) {
    match freshness {
        EvidenceFreshness::Matching | EvidenceFreshness::Relocated => {}
        EvidenceFreshness::Changed => {
            *needs_recheck = true;
            reasons.push(format!("file changed: {path}"));
        }
        EvidenceFreshness::Missing => {
            *needs_recheck = true;
            reasons.push(format!("file missing: {path}"));
        }
        EvidenceFreshness::Unknown => {
            *has_unknown = true;
            reasons.push(format!("file unreadable or unverified: {path}"));
        }
    }
}

/// Packs a `resume` envelope inside `budget` following task-first priority:
/// 1. story + drift/checks/files/dependency changes
/// 2. handoff baseline (degrading notes gracefully when tight)
/// 3. applicable constraints (pinned invariants)
/// 4. story-linked memories (recording omitted IDs explicitly)
pub fn pack_resume(input: ResumePackInput, budget: EffectiveBudget) -> Result<String, DomainError> {
    let constraint_ids: Vec<String> = input.constraints.iter().map(|c| c.id.clone()).collect();
    let memory_ids: Vec<String> = input.memories.iter().map(|m| m.id.clone()).collect();
    let notes_truncated = input.baseline.as_ref().is_some_and(|b| b.notes.is_some());
    let mut data = ResumeData {
        head: input.head,
        at: input.at,
        current_git_head: input.current_git_head,
        story: input.story,
        baseline: None,
        dependency_changes: input.dependency_changes,
        tracked_files: input.tracked_files,
        checks: input.checks,
        constraints: Vec::new(),
        memories: Vec::new(),
        omitted: ResumeOmitted::default(),
    };
    let mut truncated = false;

    // 1. Verify mandatory core (story + drift + checks) fits.
    if try_encode(&data, true, budget).is_err() {
        // A retry must also carry every ID the final packet would omit, not just the core.
        return match encode_omission_floor(
            &mut data,
            &constraint_ids,
            &memory_ids,
            notes_truncated,
            budget,
        ) {
            Ok(encoded) => Ok(encoded),
            Err(needed) => Err(budget_error(
                "resume budget too small for story and verification state",
                needed,
            )),
        };
    }

    // 2. Pack handoff baseline with graceful notes degradation.
    if let Some(base) = input.baseline {
        pack_baseline(&mut data, base, budget, &mut truncated)?;
    }

    // 3. Pack constraints (pinned invariants); record any that do not fit.
    for item in input.constraints {
        let id = item.id.clone();
        data.constraints.push(item);
        if try_encode(&data, true, budget).is_err() {
            data.constraints.pop();
            data.omitted.constraint_ids.push(id);
            truncated = true;
        }
    }

    // 4. Pack story-linked evidence memories in descending heat order.
    for mem in input.memories {
        let id = mem.id.clone();
        data.memories.push(mem);
        if try_encode(&data, true, budget).is_err() {
            data.memories.pop();
            data.omitted.memory_ids.push(id);
            truncated = true;
        }
    }

    if let Ok(encoded) = try_encode(&data, truncated, budget) {
        return Ok(encoded);
    }
    // Inventory recorded after the last optional item can itself push the packet over. Offer a
    // budget that admits the complete omission inventory, and return that reduced packet directly
    // when it already fits so the caller does not have to make a redundant retry.
    match encode_omission_floor(
        &mut data,
        &constraint_ids,
        &memory_ids,
        notes_truncated,
        budget,
    ) {
        Ok(encoded) => Ok(encoded),
        Err(needed) => Err(budget_error(
            "resume response exceeds requested budget",
            needed,
        )),
    }
}

fn pack_baseline(
    data: &mut ResumeData,
    base: ResumeBaseline,
    budget: EffectiveBudget,
    truncated: &mut bool,
) -> Result<(), DomainError> {
    data.baseline = Some(base.clone());
    if try_encode(data, true, budget).is_ok() {
        return Ok(());
    }
    if let Some(full_notes) = base.notes.as_deref() {
        for max_bytes in [RESUME_NOTES_FALLBACK_BYTES, RESUME_NOTES_MIN_BYTES] {
            let mut degraded = base.clone();
            degraded.notes = Some(truncate_utf8(full_notes, max_bytes));
            data.baseline = Some(degraded);
            data.omitted.notes_truncated = true;
            if try_encode(data, true, budget).is_ok() {
                *truncated = true;
                return Ok(());
            }
        }
    }
    let mut no_notes = base;
    let had_notes = no_notes.notes.take().is_some();
    data.baseline = Some(no_notes);
    data.omitted.notes_truncated = had_notes;
    if try_encode(data, true, budget).is_ok() {
        *truncated = true;
        return Ok(());
    }
    data.baseline = None;
    data.omitted.notes_truncated = had_notes;
    *truncated = true;
    Ok(())
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn try_encode(
    data: &ResumeData,
    truncated: bool,
    budget: EffectiveBudget,
) -> Result<String, crate::contract::EnvelopeMeasurement> {
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data,
        truncated,
    };
    let Ok((encoded, meas)) = encode_envelope_with_lf(&env) else {
        return Err(crate::contract::EnvelopeMeasurement {
            tokens: usize::MAX,
            bytes: usize::MAX,
        });
    };
    if fits(meas, budget) {
        Ok(encoded)
    } else {
        Err(meas)
    }
}

/// Measures and encodes the reduced packet every optional baseline, constraint and memory omitted.
/// Its measurement is the smallest budget that can report the complete omission inventory.
fn encode_omission_floor(
    data: &mut ResumeData,
    constraint_ids: &[String],
    memory_ids: &[String],
    notes_truncated: bool,
    budget: EffectiveBudget,
) -> Result<String, crate::contract::EnvelopeMeasurement> {
    data.baseline = None;
    data.constraints.clear();
    data.memories.clear();
    data.omitted = ResumeOmitted {
        memory_ids: memory_ids.to_vec(),
        constraint_ids: constraint_ids.to_vec(),
        notes_truncated,
    };
    try_encode(data, true, budget)
}

fn budget_error(message: &str, needed: crate::contract::EnvelopeMeasurement) -> DomainError {
    let needed = retry_hint(needed);
    DomainError::new(ErrorCode::BudgetTooSmall, message).with_details(ErrorDetails {
        needed_tokens: Some(needed.tokens),
        needed_bytes: Some(needed.bytes),
        ..ErrorDetails::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{CheckOutcome, MemoryKind, StoryStatus};

    fn story(title: String) -> ResumeStory {
        ResumeStory {
            id: "S1".to_owned(),
            epic: "E1".to_owned(),
            title,
            status: StoryStatus::Doing,
            priority: 2,
            owner: None,
            acceptance: None,
            blocked_by: Vec::new(),
            unblocks: Vec::new(),
        }
    }

    fn input(
        title: String,
        constraints: Vec<BootHotItem>,
        memories: Vec<ResumeMemoryItem>,
    ) -> ResumePackInput {
        ResumePackInput {
            head: "a".repeat(64),
            at: "2026-01-01T00:00:00Z".to_owned(),
            current_git_head: None,
            story: story(title),
            baseline: None,
            dependency_changes: Vec::new(),
            tracked_files: Vec::new(),
            checks: Vec::new(),
            constraints,
            memories,
        }
    }

    fn constraint(id: &str) -> BootHotItem {
        BootHotItem {
            id: id.to_owned(),
            kind: MemoryKind::Invariant,
            text: "z".repeat(4_000),
            heat: 1,
            path: None,
            title: None,
            pinned: true,
            origin: None,
            verification_status: None,
            contradicted_by: Vec::new(),
            legacy_text: None,
        }
    }

    fn memory(id: &str) -> ResumeMemoryItem {
        ResumeMemoryItem {
            id: id.to_owned(),
            kind: MemoryKind::Finding,
            text: "z".repeat(4_000),
            heat: 1,
            path: None,
            freshness: None,
        }
    }

    fn offered_budget(err: &DomainError) -> EffectiveBudget {
        assert_eq!(err.code, ErrorCode::BudgetTooSmall);
        let details = err
            .details
            .as_ref()
            .expect("budget error must carry a retry");
        EffectiveBudget {
            tokens: details.needed_tokens.expect("neededTokens"),
            bytes: details.needed_bytes.expect("neededBytes"),
        }
    }

    #[test]
    fn core_error_retry_includes_the_final_omission_inventory() {
        let input = input(
            "x".repeat(600),
            vec![constraint("RULE-1")],
            vec![memory("MEM-1")],
        );
        let err = pack_resume(
            input.clone(),
            EffectiveBudget {
                tokens: 128,
                bytes: 512,
            },
        )
        .expect_err("oversized resume must fail");
        let offered = offered_budget(&err);
        let encoded = pack_resume(input, offered)
            .unwrap_or_else(|retry| panic!("retry at {offered:?} failed: {retry:?}"));
        let page: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(page["truncated"], true, "{page}");
        assert_eq!(page["data"]["omitted"]["constraintIds"][0], "RULE-1");
        assert_eq!(page["data"]["omitted"]["memoryIds"][0], "MEM-1");
    }

    fn check(name: &str, outcome: CheckOutcome, files: &[&str]) -> HandoffCheck {
        HandoffCheck {
            name: name.to_owned(),
            platform: Some("windows-vm".to_owned()),
            command: Some("cargo test -p navo-fs".to_owned()),
            outcome,
            coverage: Some("replace routine only; F3 GUI untested".to_owned()),
            files: files.iter().map(|s| (*s).to_owned()).collect(),
            reported_by: Some("astra".to_owned()),
        }
    }

    #[test]
    fn unrelated_commit_keeps_tracked_file_check_matching() {
        let files = vec![ResumeFileStatus {
            path: "crates/navo-fs/src/durable_replace.rs".to_owned(),
            expected_blob: "sha1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            freshness: EvidenceFreshness::Matching,
        }];
        let checks = vec![check(
            "ntfs-ads-check",
            CheckOutcome::Pass,
            &["crates/navo-fs/src/durable_replace.rs"],
        )];
        let res = evaluate_resume_checks(
            Some("1111111111111111111111111111111111111111"),
            Some("2222222222222222222222222222222222222222"),
            &files,
            &checks,
            &[],
        );
        assert_eq!(res[0].status, DriftStatus::Matching);
        assert!(res[0].reasons.is_empty());
    }

    #[test]
    fn relocated_tracked_file_stays_matching() {
        let files = vec![ResumeFileStatus {
            path: "crates/navo-fs/src/durable_replace.rs".to_owned(),
            expected_blob: "sha1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            freshness: EvidenceFreshness::Relocated,
        }];
        let checks = vec![check(
            "ntfs-ads-check",
            CheckOutcome::Pass,
            &["crates/navo-fs/src/durable_replace.rs"],
        )];
        let res = evaluate_resume_checks(
            Some("1111111111111111111111111111111111111111"),
            Some("2222222222222222222222222222222222222222"),
            &files,
            &checks,
            &[],
        );
        assert_eq!(res[0].status, DriftStatus::Matching);
        assert!(res[0].reasons.is_empty());
    }

    #[test]
    fn local_uncommitted_edit_same_commit_marks_needs_recheck() {
        let files = vec![ResumeFileStatus {
            path: "crates/navo-fs/src/durable_replace.rs".to_owned(),
            expected_blob: "sha1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            freshness: EvidenceFreshness::Changed,
        }];
        let checks = vec![check(
            "ntfs-ads-check",
            CheckOutcome::Pass,
            &["crates/navo-fs/src/durable_replace.rs"],
        )];
        let same_head = Some("1111111111111111111111111111111111111111");
        let res = evaluate_resume_checks(same_head, same_head, &files, &checks, &[]);
        assert_eq!(res[0].status, DriftStatus::NeedsRecheck);
        assert!(res[0].reasons[0].contains("file changed"));
    }

    #[test]
    fn missing_tracked_file_marks_needs_recheck() {
        let files = vec![ResumeFileStatus {
            path: "crates/navo-fs/src/durable_replace.rs".to_owned(),
            expected_blob: "sha1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            freshness: EvidenceFreshness::Missing,
        }];
        let checks = vec![check(
            "ntfs-ads-check",
            CheckOutcome::Pass,
            &["crates/navo-fs/src/durable_replace.rs"],
        )];
        let res = evaluate_resume_checks(None, None, &files, &checks, &[]);
        assert_eq!(res[0].status, DriftStatus::NeedsRecheck);
        assert!(res[0].reasons[0].contains("file missing"));
    }

    #[test]
    fn legacy_handoff_without_baseline_marks_unknown_and_dep_change_marks_recheck() {
        let checks = vec![check("suite-check", CheckOutcome::Pass, &[])];
        let unknown = evaluate_resume_checks(None, None, &[], &checks, &[]);
        assert_eq!(unknown[0].status, DriftStatus::Unknown);

        let deps = vec![DependencyChange {
            id: "S1".to_owned(),
            title: "Upstream".to_owned(),
            before: Some(StoryStatus::Doing),
            after: Some(StoryStatus::Done),
        }];
        let drifted = evaluate_resume_checks(None, None, &[], &checks, &deps);
        assert_eq!(drifted[0].status, DriftStatus::NeedsRecheck);
        assert!(drifted[0].reasons[0].contains("dependency changed: S1"));
    }
}
