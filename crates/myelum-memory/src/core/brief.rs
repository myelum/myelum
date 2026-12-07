//! Pure scoped-invariant matching, expected-evidence derivation, Markdown rendering,
//! and bounded packet packing for `engram brief --story ID`.
//! Zero SQL, filesystem, harness names, or system clock access.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::contract::{
    BriefData, CheckOutcome, DependencyChange, DomainError, DriftStatus, EffectiveBudget,
    EnvelopeOk, ErrorCode, ErrorDetails, ExpectedEvidenceItem, ResumeCheckStatus, ResumeFileStatus,
    ResumeMemoryItem, ResumeOmitted, ResumeStory, ScopedRuleItem, WIRE_VERSION,
    encode_envelope_with_lf, fits, retry_hint,
};
use crate::core::markdown::neutralise_active_markdown;

/// Returns `true` when a memory's `scope_paths` apply to a story's touched/tracked paths.
/// Unscoped memories (`scope_paths.is_empty()`) are global and always match.
#[must_use]
pub fn scope_matches_story_paths(scope_paths: &[String], story_paths: &BTreeSet<String>) -> bool {
    if scope_paths.is_empty() {
        return true;
    }
    for scope in scope_paths {
        let prefix = scope.trim_end_matches('/');
        if prefix.is_empty() {
            return true;
        }
        for path in story_paths {
            if path == prefix
                || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
            {
                return true;
            }
        }
    }
    false
}

/// Derives concrete expected-evidence items a delegated worker should report back on completion.
#[must_use]
pub fn derive_expected_evidence(
    story: &ResumeStory,
    checks: &[ResumeCheckStatus],
) -> Vec<ExpectedEvidenceItem> {
    let mut items = Vec::new();
    for check in checks {
        if check.status == DriftStatus::NeedsRecheck {
            let reason = if check.reasons.is_empty() {
                "tracked inputs changed since handoff".to_owned()
            } else {
                check.reasons.join("; ")
            };
            items.push(ExpectedEvidenceItem {
                kind: "reverify".to_owned(),
                label: check.name.clone(),
                reason,
            });
        } else if check.outcome == CheckOutcome::Fail {
            items.push(ExpectedEvidenceItem {
                kind: "fix_and_pass".to_owned(),
                label: check.name.clone(),
                reason: check
                    .coverage
                    .clone()
                    .unwrap_or_else(|| "previously failed at handoff".to_owned()),
            });
        } else if check.outcome == CheckOutcome::Untested {
            items.push(ExpectedEvidenceItem {
                kind: "verify_untested".to_owned(),
                label: check.name.clone(),
                reason: check
                    .coverage
                    .clone()
                    .unwrap_or_else(|| "marked untested at handoff".to_owned()),
            });
        } else if check.status == DriftStatus::Unknown {
            items.push(ExpectedEvidenceItem {
                kind: "confirm_baseline".to_owned(),
                label: check.name.clone(),
                reason: check
                    .reasons
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "missing handoff baseline".to_owned()),
            });
        }
    }
    if let Some(acc) = &story.acceptance {
        items.push(ExpectedEvidenceItem {
            kind: "acceptance".to_owned(),
            label: story.id.clone(),
            reason: acc.clone(),
        });
    }
    items
}

/// Pure inputs required to pack a bounded `engram brief` response.
#[derive(Debug, Clone)]
pub struct BriefPackInput {
    pub head: String,
    pub at: String,
    pub current_git_head: Option<String>,
    pub story: ResumeStory,
    pub handoff_summary: Option<String>,
    pub applicable_rules: Vec<ScopedRuleItem>,
    pub excluded_scoped_rules: usize,
    pub input_files: Vec<ResumeFileStatus>,
    pub prior_checks: Vec<ResumeCheckStatus>,
    pub dependency_changes: Vec<DependencyChange>,
    pub next_steps: Vec<String>,
    pub open_questions: Vec<String>,
    pub memories: Vec<ResumeMemoryItem>,
    pub include_markdown: bool,
}

/// Packs a subagent `brief` envelope strictly inside `budget` with optional compact Markdown text.
pub fn pack_brief(input: BriefPackInput, budget: EffectiveBudget) -> Result<String, DomainError> {
    let rule_ids: Vec<String> = input
        .applicable_rules
        .iter()
        .map(|r| r.id.clone())
        .collect();
    let memory_ids: Vec<String> = input.memories.iter().map(|m| m.id.clone()).collect();
    let include_markdown = input.include_markdown;
    let objective = match &input.story.acceptance {
        Some(acc) => format!("{} — Acceptance: {acc}", input.story.title),
        None => input.story.title.clone(),
    };
    let expected_evidence = derive_expected_evidence(&input.story, &input.prior_checks);

    let mut data = BriefData {
        head: input.head,
        at: input.at,
        current_git_head: input.current_git_head,
        story: input.story,
        objective,
        handoff_summary: input.handoff_summary,
        applicable_rules: Vec::new(),
        excluded_scoped_rules: input.excluded_scoped_rules,
        input_files: input.input_files,
        prior_checks: input.prior_checks,
        dependency_changes: input.dependency_changes,
        next_steps: input.next_steps,
        open_questions: input.open_questions,
        expected_evidence,
        memories: Vec::new(),
        omitted: ResumeOmitted::default(),
        markdown: None,
    };
    let mut truncated = false;

    if try_encode(&data, true, budget).is_err() {
        // A retry must also carry every ID the final packet would omit, not just the core.
        return encode_omission_floor_or_error(
            &mut data,
            &rule_ids,
            &memory_ids,
            include_markdown,
            budget,
            "brief budget too small for story, drift state, and expected evidence",
        );
    }

    for rule in input.applicable_rules {
        let id = rule.id.clone();
        data.applicable_rules.push(rule);
        if try_encode(&data, true, budget).is_err() {
            data.applicable_rules.pop();
            data.omitted.constraint_ids.push(id);
            truncated = true;
        }
    }

    for mem in input.memories {
        let id = mem.id.clone();
        data.memories.push(mem);
        if try_encode(&data, true, budget).is_err() {
            data.memories.pop();
            data.omitted.memory_ids.push(id);
            truncated = true;
        }
    }

    if input.include_markdown {
        let md = render_brief_markdown(&data);
        data.markdown = Some(md);
        if try_encode(&data, truncated, budget).is_err() {
            data.markdown = None;
            data.omitted.notes_truncated = true;
            truncated = true;
        }
    }

    encode_final(
        &mut data,
        truncated,
        &rule_ids,
        &memory_ids,
        include_markdown,
        budget,
    )
}

/// Renders a compact, ready-to-dispatch Markdown subagent brief from `BriefData`.
#[must_use]
pub fn render_brief_markdown(d: &BriefData) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Brief: {} — {}", d.story.id, d.story.title);
    if let Some(acc) = &d.story.acceptance {
        let _ = writeln!(out, "Acceptance: {acc}");
    }
    if let Some(summary) = &d.handoff_summary {
        let _ = writeln!(out, "\n## Handoff\n{summary}");
    }
    if !d.applicable_rules.is_empty() {
        let _ = writeln!(out, "\n## Applicable Rules");
        for r in &d.applicable_rules {
            let scope = if r.scope_paths.is_empty() {
                "global".to_owned()
            } else {
                r.scope_paths.join(", ")
            };
            let _ = writeln!(out, "- [{} | {scope}] {}", r.id, r.text);
        }
    }
    if !d.input_files.is_empty() {
        let _ = writeln!(out, "\n## Input Files");
        for f in &d.input_files {
            let _ = writeln!(out, "- `{}` ({:?})", f.path, f.freshness);
        }
    }
    if !d.prior_checks.is_empty() {
        let _ = writeln!(out, "\n## Prior Checks & Drift");
        for c in &d.prior_checks {
            let _ = write!(out, "- `{}`: {:?} ({:?})", c.name, c.outcome, c.status);
            if let Some(cov) = &c.coverage {
                let _ = write!(out, " — {cov}");
            }
            if !c.reasons.is_empty() {
                let _ = write!(out, " [{}]", c.reasons.join("; "));
            }
            out.push('\n');
        }
    }
    if !d.expected_evidence.is_empty() {
        let _ = writeln!(out, "\n## Expected Evidence on Return");
        for e in &d.expected_evidence {
            let _ = writeln!(out, "- [{}] `{}`: {}", e.kind, e.label, e.reason);
        }
    }
    // Every line carries ticket, memory or handoff text; no source code is printed here.
    neutralise_active_markdown(&out)
}

/// Renders the dropped-items notice for a story brief rendered from an accepted page. It names only
/// inventories carried by that page: no source read, repack, raised budget, or second dispatch.
#[must_use]
pub fn render_brief_omitted_notice(data: &BriefData) -> String {
    let mut left = Vec::new();
    if !data.omitted.constraint_ids.is_empty() {
        left.push(format!(
            "constraints left out: {}",
            data.omitted.constraint_ids.join(", ")
        ));
    }
    if !data.omitted.memory_ids.is_empty() {
        left.push(format!(
            "memories left out: {}",
            data.omitted.memory_ids.join(", ")
        ));
    }
    if left.is_empty() {
        return String::new();
    }
    let mut out = String::from("\n## Omitted\n");
    for item in left {
        let _ = writeln!(out, "- {item}");
    }
    neutralise_active_markdown(&out)
}

fn try_encode(
    data: &BriefData,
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

/// Encodes the greedy packet, or the complete-inventory packet when the last omitted ID pushed the
/// greedy one over. Reporting the larger floor keeps an immediate retry from failing again.
fn encode_final(
    data: &mut BriefData,
    truncated: bool,
    rule_ids: &[String],
    memory_ids: &[String],
    include_markdown: bool,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    if let Ok(encoded) = try_encode(data, truncated, budget) {
        return Ok(encoded);
    }
    encode_omission_floor_or_error(
        data,
        rule_ids,
        memory_ids,
        include_markdown,
        budget,
        "brief response exceeds requested budget",
    )
}

fn encode_omission_floor_or_error(
    data: &mut BriefData,
    rule_ids: &[String],
    memory_ids: &[String],
    include_markdown: bool,
    budget: EffectiveBudget,
    message: &str,
) -> Result<String, DomainError> {
    match encode_omission_floor(data, rule_ids, memory_ids, include_markdown, budget) {
        Ok(encoded) => Ok(encoded),
        Err(needed) => Err(budget_error(message, needed)),
    }
}

/// Measures and encodes the reduced packet every optional rule, memory and Markdown body omitted.
/// Its measurement is the smallest budget that can report the complete omission inventory.
fn encode_omission_floor(
    data: &mut BriefData,
    rule_ids: &[String],
    memory_ids: &[String],
    notes_truncated: bool,
    budget: EffectiveBudget,
) -> Result<String, crate::contract::EnvelopeMeasurement> {
    data.applicable_rules.clear();
    data.memories.clear();
    data.markdown = None;
    data.omitted = ResumeOmitted {
        memory_ids: memory_ids.to_vec(),
        constraint_ids: rule_ids.to_vec(),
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
    use crate::contract::{
        CheckOutcome, DriftStatus, EvidenceFreshness, ExpectedEvidenceItem, MemoryKind,
        ResumeCheckStatus, ResumeFileStatus, ScopedRuleItem, StoryStatus,
    };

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
        rules: Vec<ScopedRuleItem>,
        memories: Vec<ResumeMemoryItem>,
        include_markdown: bool,
    ) -> BriefPackInput {
        BriefPackInput {
            head: "a".repeat(64),
            at: "2026-01-01T00:00:00Z".to_owned(),
            current_git_head: None,
            story: story(title),
            handoff_summary: None,
            applicable_rules: rules,
            excluded_scoped_rules: 0,
            input_files: Vec::new(),
            prior_checks: Vec::new(),
            dependency_changes: Vec::new(),
            next_steps: Vec::new(),
            open_questions: Vec::new(),
            memories,
            include_markdown,
        }
    }

    fn rule(id: &str) -> ScopedRuleItem {
        ScopedRuleItem {
            id: id.to_owned(),
            kind: MemoryKind::Invariant,
            scope_paths: Vec::new(),
            text: "z".repeat(4_000),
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
            vec![rule("RULE-1")],
            vec![memory("MEM-1")],
            false,
        );
        let err = pack_brief(
            input.clone(),
            EffectiveBudget {
                tokens: 128,
                bytes: 512,
            },
        )
        .expect_err("oversized brief must fail");
        let offered = offered_budget(&err);
        let encoded = pack_brief(input, offered)
            .unwrap_or_else(|retry| panic!("retry at {offered:?} failed: {retry:?}"));
        let page: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(page["truncated"], true, "{page}");
        assert_eq!(page["data"]["omitted"]["constraintIds"][0], "RULE-1");
        assert_eq!(page["data"]["omitted"]["memoryIds"][0], "MEM-1");
    }

    #[test]
    fn core_error_retry_includes_omitted_markdown_flag() {
        let input = input("x".repeat(600), vec![rule("RULE-1")], Vec::new(), true);
        let err = pack_brief(
            input.clone(),
            EffectiveBudget {
                tokens: 128,
                bytes: 512,
            },
        )
        .expect_err("oversized brief must fail");
        let offered = offered_budget(&err);
        let encoded = pack_brief(input, offered)
            .unwrap_or_else(|retry| panic!("retry at {offered:?} failed: {retry:?}"));
        let page: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(page["data"]["omitted"]["notesTruncated"], true, "{page}");
    }

    #[test]
    fn page_data_round_trip_uses_the_established_markdown_and_debug_names() {
        let data = BriefData {
            head: "a".repeat(64),
            at: "2026-01-01T00:00:00Z".to_owned(),
            current_git_head: None,
            story: story("Resize the widget".to_owned()),
            objective: "Resize the widget".to_owned(),
            handoff_summary: Some("carry on".to_owned()),
            applicable_rules: vec![ScopedRuleItem {
                id: "RULE-1".to_owned(),
                kind: MemoryKind::Invariant,
                scope_paths: Vec::new(),
                text: "keep sizes in whole units".to_owned(),
            }],
            excluded_scoped_rules: 0,
            input_files: vec![ResumeFileStatus {
                path: "src/lib.rs".to_owned(),
                expected_blob: "b".repeat(64),
                freshness: EvidenceFreshness::Changed,
            }],
            prior_checks: vec![ResumeCheckStatus {
                name: "cargo test".to_owned(),
                platform: None,
                command: None,
                outcome: CheckOutcome::Fail,
                coverage: Some("unit".to_owned()),
                files: Vec::new(),
                reported_by: None,
                status: DriftStatus::NeedsRecheck,
                reasons: vec!["src/lib.rs changed".to_owned()],
            }],
            dependency_changes: Vec::new(),
            next_steps: Vec::new(),
            open_questions: Vec::new(),
            expected_evidence: vec![ExpectedEvidenceItem {
                kind: "fix_and_pass".to_owned(),
                label: "cargo test".to_owned(),
                reason: "unit".to_owned(),
            }],
            memories: Vec::new(),
            omitted: ResumeOmitted::default(),
            markdown: None,
        };
        let expected = render_brief_markdown(&data);
        let page = serde_json::to_value(&data).unwrap();
        let decoded: BriefData = serde_json::from_value(page).unwrap();

        assert_eq!(render_brief_markdown(&decoded), expected);
        for heading in [
            "# Brief: S1 — Resize the widget",
            "## Handoff",
            "## Applicable Rules",
            "## Input Files",
            "## Prior Checks & Drift",
            "## Expected Evidence on Return",
        ] {
            assert!(expected.contains(heading), "{heading}: {expected}");
        }
        assert!(
            expected.contains(&format!("({:?})", EvidenceFreshness::Changed)),
            "{expected}"
        );
        assert!(
            expected.contains(&format!(
                "{:?} ({:?})",
                CheckOutcome::Fail,
                DriftStatus::NeedsRecheck
            )),
            "{expected}"
        );
    }

    #[test]
    fn scope_prefix_matching_is_segment_aware() {
        let story_paths: BTreeSet<String> = [
            "crates/navo-fs/src/durable_replace.rs".to_owned(),
            "crates/navo-fs-extra/lib.rs".to_owned(),
        ]
        .into_iter()
        .collect();

        assert!(scope_matches_story_paths(&[], &story_paths));
        assert!(scope_matches_story_paths(
            &["crates/navo-fs".to_owned()],
            &story_paths
        ));
        assert!(scope_matches_story_paths(
            &["crates/navo-fs/src/durable_replace.rs".to_owned()],
            &story_paths
        ));
        assert!(!scope_matches_story_paths(
            &["crates/navo-ui".to_owned()],
            &story_paths
        ));

        let only_extra: BTreeSet<String> = ["crates/navo-fs-extra/lib.rs".to_owned()]
            .into_iter()
            .collect();
        assert!(
            !scope_matches_story_paths(&["crates/navo-fs".to_owned()], &only_extra),
            "prefix crates/navo-fs must not match sibling directory crates/navo-fs-extra"
        );
    }
}
