//! Ledger `resume` and `brief` read operations: story-scoped handoff baseline, dependency diff,
//! segment-aware scoped invariant filtering, live worktree file/check drift verification, and
//! bounded packet packing.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Transaction, TransactionBehavior};

use crate::contract::{
    BootHotItem, BriefArgs, DependencyChange, DomainError, EffectiveBudget, ErrorCode,
    EvidenceFreshness, HandoffItem, MemoryKind, ResumeArgs, ResumeBaseline, ResumeCheckStatus,
    ResumeFileStatus, ResumeMemoryItem, ResumeStory, ScopedRuleItem, StoryStatus, TicketKind,
    TicketNeighbor, format_utc_timestamp, parse_utc_timestamp,
};
use crate::core::brief::{BriefPackInput, pack_brief, scope_matches_story_paths};
use crate::core::heat::{PIN_HEAT, compute_heat_with_outcomes, floor_to_minute_secs};
use crate::core::resume::{ResumePackInput, evaluate_resume_checks, pack_resume};
use crate::core::tickets::TicketRecord;
use crate::store::handoff_store::load_latest_story_handoff_tx;
use crate::store::ledger::{LedgerStore, load_current_epoch_tx};
use crate::store::ledger_boot::load_live_memories;
use crate::store::ledger_read::resolve_snapshot_tx;
use crate::store::ledger_sets::{
    IdSetKind, load_edge_set, load_id_set_map, load_ticket_rev, load_ticket_revs,
};

struct StoryReadQuery<'a> {
    story_id: &'a str,
    snapshot: Option<&'a str>,
    as_of: Option<&'a str>,
    now_secs: i64,
    current_git_head: Option<String>,
}

struct CollectedStoryState {
    head: String,
    at: String,
    current_git_head: Option<String>,
    story: ResumeStory,
    baseline: Option<ResumeBaseline>,
    dependency_changes: Vec<DependencyChange>,
    tracked_files: Vec<ResumeFileStatus>,
    checks: Vec<ResumeCheckStatus>,
    constraints: Vec<BootHotItem>,
    scoped_rules: Vec<ScopedRuleItem>,
    excluded_scoped_rules: usize,
    memories: Vec<ResumeMemoryItem>,
}

impl LedgerStore {
    /// Builds a story-scoped `resume` packet combining story objective, dependencies,
    /// latest handoff baseline, dependency changes since handoff, live worktree file/check
    /// freshness, and applicable (global + matching path-scoped) constraints/memories.
    pub fn resume<F>(
        &mut self,
        args: &ResumeArgs,
        now_secs: i64,
        current_git_head: Option<String>,
        budget: EffectiveBudget,
        verify_file_fn: F,
    ) -> Result<String, DomainError>
    where
        F: FnMut(&str, &str) -> EvidenceFreshness,
    {
        let st = self.collect_story_state(
            StoryReadQuery {
                story_id: &args.story,
                snapshot: args.snapshot.as_deref(),
                as_of: args.as_of.as_deref(),
                now_secs,
                current_git_head,
            },
            verify_file_fn,
        )?;
        pack_resume(
            ResumePackInput {
                head: st.head,
                at: st.at,
                current_git_head: st.current_git_head,
                story: st.story,
                baseline: st.baseline,
                dependency_changes: st.dependency_changes,
                tracked_files: st.tracked_files,
                checks: st.checks,
                constraints: st.constraints,
                memories: st.memories,
            },
            budget,
        )
    }

    /// Builds a delegated subagent `brief` packet derived from the exact same live story state
    /// as `resume`, filtering invariants by path scope and deriving expected return evidence.
    pub fn brief<F>(
        &mut self,
        args: &BriefArgs,
        now_secs: i64,
        current_git_head: Option<String>,
        budget: EffectiveBudget,
        verify_file_fn: F,
    ) -> Result<String, DomainError>
    where
        F: FnMut(&str, &str) -> EvidenceFreshness,
    {
        let st = self.collect_story_state(
            StoryReadQuery {
                // Validation gives a story brief its story; an empty id would match none.
                story_id: args.story.as_deref().unwrap_or_default(),
                snapshot: args.snapshot.as_deref(),
                as_of: args.as_of.as_deref(),
                now_secs,
                current_git_head,
            },
            verify_file_fn,
        )?;
        let (handoff_summary, next_steps, open_questions) = match st.baseline {
            Some(b) => (Some(b.summary), b.next_steps, b.open_questions),
            None => (None, Vec::new(), Vec::new()),
        };
        pack_brief(
            BriefPackInput {
                head: st.head,
                at: st.at,
                current_git_head: st.current_git_head,
                story: st.story,
                handoff_summary,
                applicable_rules: st.scoped_rules,
                excluded_scoped_rules: st.excluded_scoped_rules,
                input_files: st.tracked_files,
                prior_checks: st.checks,
                dependency_changes: st.dependency_changes,
                next_steps,
                open_questions,
                memories: st.memories,
                include_markdown: args.markdown,
            },
            budget,
        )
    }

    /// Root-relative file paths linked to `story_id` at HEAD: latest handoff files plus evidence
    /// paths of live story-linked memories. Returns `NotFound` when the story does not exist.
    pub fn story_files(
        &mut self,
        story_id: &str,
        now_secs: i64,
    ) -> Result<BTreeSet<String>, DomainError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| {
                DomainError::new(ErrorCode::IoError, "failed starting story files read tx")
            })?;
        let snap = resolve_snapshot_tx(&tx, None)?;
        let (ticket_map, _) = load_id_set_map(&tx, IdSetKind::Ticket, &snap.ticket_set)?;
        let Some(rev) = ticket_map.get(story_id) else {
            return Err(DomainError::new(ErrorCode::NotFound, "story not found"));
        };
        if load_ticket_rev(&tx, rev)?.record.kind != TicketKind::Story {
            return Err(DomainError::new(ErrorCode::NotFound, "story not found"));
        }
        let epoch = load_current_epoch_tx(&tx)?;
        let handoff = load_latest_story_handoff_tx(&tx, epoch, story_id, &snap.hash)?;
        let mut paths = collect_handoff_paths(handoff.as_ref());
        let (active_map, _) =
            load_id_set_map(&tx, IdSetKind::ActiveMemory, &snap.active_memory_set)?;
        let as_of_secs = floor_to_minute_secs(now_secs);
        for live in load_live_memories(&tx, &active_map, as_of_secs)? {
            let m = live.memory;
            if m.story.as_deref() != Some(story_id) {
                continue;
            }
            for ev in m.evidence.iter().chain(&m.extra_evidence) {
                paths.insert(ev.path.clone());
            }
        }
        Ok(paths)
    }

    fn collect_story_state<F>(
        &mut self,
        query: StoryReadQuery<'_>,
        mut verify_file_fn: F,
    ) -> Result<CollectedStoryState, DomainError>
    where
        F: FnMut(&str, &str) -> EvidenceFreshness,
    {
        let StoryReadQuery {
            story_id,
            snapshot,
            as_of,
            now_secs,
            current_git_head,
        } = query;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| DomainError::new(ErrorCode::IoError, "failed starting resume read tx"))?;
        let snap = resolve_snapshot_tx(&tx, snapshot)?;
        let as_of_secs = match as_of {
            Some(s) => parse_utc_timestamp(s, "asOf")?,
            None => floor_to_minute_secs(now_secs),
        };

        let (ticket_map, _) = load_id_set_map(&tx, IdSetKind::Ticket, &snap.ticket_set)?;
        let tickets = load_ticket_records(&tx, &ticket_map)?;
        let story_rec = tickets
            .get(story_id)
            .filter(|t| t.kind == TicketKind::Story)
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "story not found"))?;
        let (edges, _) = load_edge_set(&tx, &snap.edge_set)?;
        let story = build_resume_story(story_rec, &tickets, &edges);

        let epoch = load_current_epoch_tx(&tx)?;
        let handoff = load_latest_story_handoff_tx(&tx, epoch, story_id, &snap.hash)?;
        let dep_ids: BTreeSet<String> = story.blocked_by.iter().map(|n| n.id.clone()).collect();
        let dependency_changes = match handoff.as_ref() {
            Some(h) => compute_dependency_changes(&tx, &h.snapshot, &dep_ids, &tickets)?,
            None => Vec::new(),
        };

        let (baseline, tracked_files, checks) = evaluate_handoff_baseline(
            handoff.as_ref(),
            current_git_head.as_deref(),
            &dependency_changes,
            &mut verify_file_fn,
        );

        let mut story_paths = collect_handoff_paths(handoff.as_ref());
        let (constraints, scoped_rules, excluded_scoped_rules, memories) =
            load_story_constraints_and_memories(
                &tx,
                &snap.active_memory_set,
                story_id,
                as_of_secs,
                &mut story_paths,
                &mut verify_file_fn,
            )?;

        Ok(CollectedStoryState {
            head: hex::encode(snap.hash),
            at: format_utc_timestamp(as_of_secs),
            current_git_head,
            story,
            baseline,
            dependency_changes,
            tracked_files,
            checks,
            constraints,
            scoped_rules,
            excluded_scoped_rules,
            memories,
        })
    }
}

fn collect_handoff_paths(handoff: Option<&HandoffItem>) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    let Some(h) = handoff else {
        return paths;
    };
    for p in &h.touched_files {
        paths.insert(p.clone());
    }
    for tf in &h.tracked_files {
        paths.insert(tf.path.clone());
    }
    for ch in &h.checks {
        for p in &ch.files {
            paths.insert(p.clone());
        }
    }
    paths
}

fn load_ticket_records(
    tx: &Transaction<'_>,
    ticket_map: &BTreeMap<String, [u8; 32]>,
) -> Result<BTreeMap<String, TicketRecord>, DomainError> {
    load_ticket_revs(tx, ticket_map)
}

fn build_resume_story(
    rec: &TicketRecord,
    tickets: &BTreeMap<String, TicketRecord>,
    edges: &BTreeSet<(String, String)>,
) -> ResumeStory {
    let mut blocked_by = Vec::new();
    let mut unblocks = Vec::new();
    for (story_id, req_id) in edges {
        if story_id == &rec.id
            && let Some(req) = tickets.get(req_id)
        {
            blocked_by.push(TicketNeighbor {
                id: req.id.clone(),
                title: req.title.clone(),
                status: req.status.unwrap_or(StoryStatus::Todo),
            });
        }
        if req_id == &rec.id
            && let Some(dep) = tickets.get(story_id)
        {
            unblocks.push(TicketNeighbor {
                id: dep.id.clone(),
                title: dep.title.clone(),
                status: dep.status.unwrap_or(StoryStatus::Todo),
            });
        }
    }
    blocked_by.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    unblocks.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    ResumeStory {
        id: rec.id.clone(),
        epic: rec.epic.clone().unwrap_or_default(),
        title: rec.title.clone(),
        status: rec.status.unwrap_or(StoryStatus::Todo),
        priority: rec.priority.unwrap_or(0),
        owner: rec.owner.clone(),
        acceptance: rec.acceptance.clone(),
        blocked_by,
        unblocks,
    }
}

fn compute_dependency_changes(
    tx: &Transaction<'_>,
    handoff_snapshot_hex: &str,
    current_dep_ids: &BTreeSet<String>,
    current_tickets: &BTreeMap<String, TicketRecord>,
) -> Result<Vec<DependencyChange>, DomainError> {
    let Ok(prev_snap) = resolve_snapshot_tx(tx, Some(handoff_snapshot_hex)) else {
        return Ok(Vec::new());
    };
    let (prev_ticket_map, _) = load_id_set_map(tx, IdSetKind::Ticket, &prev_snap.ticket_set)?;
    let prev_dep_map: BTreeMap<String, [u8; 32]> = prev_ticket_map
        .iter()
        .filter(|(id, _)| current_dep_ids.contains(*id))
        .map(|(id, rev)| (id.clone(), *rev))
        .collect();
    let prev_dep_records = load_ticket_records(tx, &prev_dep_map)?;
    let mut changes = Vec::new();
    for dep_id in current_dep_ids {
        let after_rec = current_tickets.get(dep_id);
        let after_status = after_rec.and_then(|t| t.status);
        let before_status = prev_dep_records.get(dep_id).and_then(|t| t.status);
        if before_status != after_status {
            changes.push(DependencyChange {
                id: dep_id.clone(),
                title: after_rec.map(|t| t.title.clone()).unwrap_or_default(),
                before: before_status,
                after: after_status,
            });
        }
    }
    Ok(changes)
}

fn evaluate_handoff_baseline<F>(
    handoff: Option<&HandoffItem>,
    current_git_head: Option<&str>,
    dependency_changes: &[DependencyChange],
    verify_file_fn: &mut F,
) -> (
    Option<ResumeBaseline>,
    Vec<ResumeFileStatus>,
    Vec<ResumeCheckStatus>,
)
where
    F: FnMut(&str, &str) -> EvidenceFreshness,
{
    let Some(h) = handoff else {
        return (None, Vec::new(), Vec::new());
    };
    let git_head_changed = match (h.git_head.as_deref(), current_git_head) {
        (Some(prev), Some(curr)) => Some(prev != curr),
        _ => None,
    };
    let baseline = ResumeBaseline {
        handoff_id: h.handoff_id.clone(),
        created_at: h.created_at.clone(),
        snapshot: h.snapshot.clone(),
        snapshot_drifted: h.snapshot_drifted,
        git_head: h.git_head.clone(),
        git_head_changed,
        branch: h.branch.clone(),
        summary: h.summary.clone(),
        next_steps: h.next_steps.clone(),
        open_questions: h.open_questions.clone(),
        verification: h.verification.clone(),
        notes: h.notes.clone(),
    };
    let tracked_files: Vec<ResumeFileStatus> = h
        .tracked_files
        .iter()
        .map(|f| ResumeFileStatus {
            path: f.path.clone(),
            expected_blob: f.blob.clone(),
            freshness: verify_file_fn(&f.path, &f.blob),
        })
        .collect();
    let checks = evaluate_resume_checks(
        h.git_head.as_deref(),
        current_git_head,
        &tracked_files,
        &h.checks,
        dependency_changes,
    );
    (Some(baseline), tracked_files, checks)
}

#[expect(
    clippy::type_complexity,
    reason = "internal tuple returning constraints, scoped rules, excluded count, and story memories"
)]
fn load_story_constraints_and_memories<F>(
    tx: &Transaction<'_>,
    active_memory_set: &[u8; 32],
    story_id: &str,
    as_of_secs: i64,
    story_paths: &mut BTreeSet<String>,
    verify_file_fn: &mut F,
) -> Result<
    (
        Vec<BootHotItem>,
        Vec<ScopedRuleItem>,
        usize,
        Vec<ResumeMemoryItem>,
    ),
    DomainError,
>
where
    F: FnMut(&str, &str) -> EvidenceFreshness,
{
    let (active_map, _) = load_id_set_map(tx, IdSetKind::ActiveMemory, active_memory_set)?;
    // The `boot` and `match` eligibility rule, applied before any story path or packet row.
    let loaded: Vec<_> = load_live_memories(tx, &active_map, as_of_secs)?
        .into_iter()
        .map(|live| live.memory)
        .collect();
    for m in &loaded {
        if m.story.as_deref() == Some(story_id)
            && let Some(ev) = &m.evidence
        {
            story_paths.insert(ev.path.clone());
        }
    }

    let mut constraints = Vec::new();
    let mut scoped_rules = Vec::new();
    let mut excluded_scoped_rules = 0usize;
    let mut memories = Vec::new();

    for m in loaded {
        if m.pinned {
            if scope_matches_story_paths(&m.scope_paths, story_paths) {
                let path = (m.kind == MemoryKind::File)
                    .then(|| m.evidence.as_ref().map(|e| e.path.clone()))
                    .flatten();
                constraints.push(BootHotItem {
                    id: m.id.clone(),
                    kind: m.kind,
                    text: m.text.clone(),
                    heat: PIN_HEAT,
                    path,
                    title: None,
                    pinned: false,
                    origin: None,
                    verification_status: None,
                    contradicted_by: Vec::new(),
                    legacy_text: None,
                });
                scoped_rules.push(ScopedRuleItem {
                    id: m.id,
                    kind: m.kind,
                    scope_paths: m.scope_paths,
                    text: m.text,
                });
            } else {
                excluded_scoped_rules = excluded_scoped_rules.saturating_add(1);
            }
            continue;
        }
        if m.story.as_deref() == Some(story_id) {
            let heat =
                compute_heat_with_outcomes(m.kind, false, m.last_touch, as_of_secs, m.outcomes);
            let (path, freshness) = match &m.evidence {
                Some(ev) => (
                    Some(ev.path.clone()),
                    Some(verify_file_fn(&ev.path, &ev.blob)),
                ),
                None => (None, None),
            };
            memories.push(ResumeMemoryItem {
                id: m.id,
                kind: m.kind,
                text: m.text,
                heat,
                path,
                freshness,
            });
        }
    }
    constraints.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    scoped_rules.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    memories.sort_by(|a, b| {
        b.heat
            .cmp(&a.heat)
            .then_with(|| a.id.as_bytes().cmp(b.id.as_bytes()))
    });
    Ok((constraints, scoped_rules, excluded_scoped_rules, memories))
}
