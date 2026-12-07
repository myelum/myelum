//! Pure ticket DAG validation, cycle detection, topological satisfaction, and ready selection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::contract::{DomainError, ErrorCode, StoryStatus, TicketKind, TicketNeighbor};

/// Maximum total neighbor nodes expanded on one `ready` page (`ARCHITECTURE.md:105`).
pub const MAX_EXPLANATION_NODES_PER_PAGE: usize = 64;

/// Maximum blocking prerequisite ids named in one transition error (v1.6).
const MAX_BLOCKER_IDS: usize = 5;

/// Ticket state used by pure graph validation and ready queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketRecord {
    pub id: String,
    pub kind: TicketKind,
    pub epic: Option<String>,
    pub title: String,
    pub priority: Option<u8>,
    pub owner: Option<String>,
    pub acceptance: Option<String>,
    pub status: Option<StoryStatus>,
}

/// Output of validating a prospective ticket + edge graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedGraph {
    /// Stories whose prerequisites are NOT all transitively satisfied.
    pub blocked_stories: BTreeSet<String>,
    /// Stories that are `done` AND have all prerequisites transitively satisfied.
    pub satisfied_stories: BTreeSet<String>,
}

/// Validates a complete prospective ticket + edge state (`ARCHITECTURE.md:105`):
/// - Stories reference an existing unarchived `Epic`.
/// - Edges reference existing unarchived `Story` endpoints; no self-edges or cycles.
/// - Computes topological `satisfied(S) = done(S) AND all(satisfied(P))` and `blocked(S)`.
/// - Any story in `transitioned_to_active_or_done` must have all prerequisites satisfied.
pub fn validate_ticket_graph(
    tickets: &BTreeMap<String, TicketRecord>,
    edges: &BTreeSet<(String, String)>,
    transitioned_to_active_or_done: &BTreeSet<String>,
) -> Result<ValidatedGraph, DomainError> {
    validate_ticket_records(tickets)?;
    let (requires_map, dependents_map, in_degree) = build_graph_adjacency(tickets, edges)?;
    let topo_order = topo_sort_stories(&dependents_map, in_degree)?;

    let mut satisfied_stories = BTreeSet::new();
    let mut blocked_stories = BTreeSet::new();

    for story_id in topo_order {
        let prereqs_satisfied = requires_map
            .get(story_id)
            .is_none_or(|reqs| reqs.iter().all(|r| satisfied_stories.contains(*r)));

        if !prereqs_satisfied {
            blocked_stories.insert(story_id.to_owned());
        }
        let is_done = tickets
            .get(story_id)
            .is_some_and(|t| t.status == Some(StoryStatus::Done));
        if is_done && prereqs_satisfied {
            satisfied_stories.insert(story_id.to_owned());
        }
    }

    for story_id in transitioned_to_active_or_done {
        if blocked_stories.contains(story_id) {
            let blockers: Vec<String> = requires_map
                .get(story_id.as_str())
                .map(|reqs| {
                    reqs.iter()
                        .filter(|r| !satisfied_stories.contains(**r))
                        .take(MAX_BLOCKER_IDS)
                        .map(|r| (*r).to_owned())
                        .collect()
                })
                .unwrap_or_default();
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                "story has unsatisfied prerequisites",
            )
            .with_transition(
                format!("blocked by {}", blockers.join(",")),
                vec!["todo".to_owned()],
                Some("finish the prerequisites first"),
            ));
        }
    }

    Ok(ValidatedGraph {
        blocked_stories,
        satisfied_stories,
    })
}

fn validate_ticket_records(tickets: &BTreeMap<String, TicketRecord>) -> Result<(), DomainError> {
    for ticket in tickets.values() {
        match ticket.kind {
            TicketKind::Epic => {
                if ticket.epic.is_some()
                    || ticket.status.is_some()
                    || ticket.priority.is_some()
                    || ticket.owner.is_some()
                    || ticket.acceptance.is_some()
                {
                    return Err(DomainError::new(
                        ErrorCode::InvalidInput,
                        "epic cannot carry story fields",
                    ));
                }
            }
            TicketKind::Story => validate_story_record(ticket, tickets)?,
        }
    }
    Ok(())
}

fn validate_story_record(
    ticket: &TicketRecord,
    tickets: &BTreeMap<String, TicketRecord>,
) -> Result<(), DomainError> {
    let Some(epic_id) = &ticket.epic else {
        return Err(DomainError::new(
            ErrorCode::InvalidInput,
            "story missing required epic",
        ));
    };
    if !tickets
        .get(epic_id)
        .is_some_and(|e| e.kind == TicketKind::Epic)
    {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "story references missing or archived epic",
        )
        .with_transition(
            format!("epic {epic_id} missing or archived"),
            Vec::new(),
            None,
        ));
    }
    match ticket.status {
        Some(StoryStatus::Doing) if ticket.owner.is_none() => Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "doing story requires owner",
        )
        .with_transition(
            "status=doing, owner=none",
            vec!["todo".to_owned(), "doing with owner".to_owned()],
            Some("add --owner <name>"),
        )),
        Some(StoryStatus::Done) if ticket.acceptance.is_none() => Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "done story requires acceptance notes",
        )
        .with_transition(
            "status=done, acceptance=none",
            vec!["doing".to_owned(), "done with acceptance".to_owned()],
            Some("add --acceptance <text>"),
        )),
        Some(_) => Ok(()),
        None => Err(DomainError::new(
            ErrorCode::InvalidInput,
            "story missing required status",
        )),
    }
}

type AdjacencyMaps<'a> = (
    BTreeMap<&'a str, Vec<&'a str>>,
    BTreeMap<&'a str, Vec<&'a str>>,
    BTreeMap<&'a str, usize>,
);

fn build_graph_adjacency<'a>(
    tickets: &'a BTreeMap<String, TicketRecord>,
    edges: &'a BTreeSet<(String, String)>,
) -> Result<AdjacencyMaps<'a>, DomainError> {
    let mut requires_map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut dependents_map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();

    for (id, t) in tickets {
        if t.kind == TicketKind::Story {
            requires_map.insert(id.as_str(), Vec::new());
            dependents_map.insert(id.as_str(), Vec::new());
            in_degree.insert(id.as_str(), 0);
        }
    }

    for (story, req) in edges {
        if story == req {
            return Err(DomainError::new(
                ErrorCode::CycleDetected,
                "self-dependency edge is not permitted",
            ));
        }
        let story_ok = tickets
            .get(story)
            .is_some_and(|t| t.kind == TicketKind::Story);
        let req_ok = tickets
            .get(req)
            .is_some_and(|t| t.kind == TicketKind::Story);
        if !story_ok || !req_ok {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                "dependency edge references missing or non-story ticket",
            )
            .with_transition(
                format!("edge {story} -> {req} missing or non-story"),
                Vec::new(),
                None,
            ));
        }
        if let Some(v) = requires_map.get_mut(story.as_str()) {
            v.push(req.as_str());
        }
        if let Some(v) = dependents_map.get_mut(req.as_str()) {
            v.push(story.as_str());
        }
        if let Some(deg) = in_degree.get_mut(story.as_str()) {
            *deg += 1;
        }
    }

    Ok((requires_map, dependents_map, in_degree))
}

fn topo_sort_stories<'a>(
    dependents_map: &BTreeMap<&'a str, Vec<&'a str>>,
    mut in_degree: BTreeMap<&'a str, usize>,
) -> Result<Vec<&'a str>, DomainError> {
    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(&id, _)| id)
        .collect();
    let mut topo_order: Vec<&str> = Vec::with_capacity(in_degree.len());

    while let Some(node) = queue.pop_front() {
        topo_order.push(node);
        let Some(deps) = dependents_map.get(node) else {
            continue;
        };
        for &dep in deps {
            let Some(deg) = in_degree.get_mut(dep) else {
                continue;
            };
            *deg -= 1;
            if *deg == 0 {
                queue.push_back(dep);
            }
        }
    }

    if topo_order.len() != in_degree.len() {
        return Err(DomainError::new(
            ErrorCode::CycleDetected,
            "dependency graph contains a cycle",
        ));
    }
    Ok(topo_order)
}

/// Validates archiving a ticket: no incident edges remain, and if epic, no active child stories remain.
pub fn validate_ticket_archive(
    archived_id: &str,
    prospective_tickets: &BTreeMap<String, TicketRecord>,
    prospective_edges: &BTreeSet<(String, String)>,
) -> Result<(), DomainError> {
    let remaining_edges = prospective_edges
        .iter()
        .filter(|(s, r)| s == archived_id || r == archived_id)
        .count();
    if remaining_edges > 0 {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "cannot archive ticket while incident edges remain",
        )
        .with_transition(format!("{remaining_edges} edges remain"), Vec::new(), None));
    }
    let active_stories = prospective_tickets
        .values()
        .filter(|t| t.epic.as_deref() == Some(archived_id))
        .count();
    if active_stories > 0 {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "cannot archive epic while active stories belong to it",
        )
        .with_transition(
            format!("{active_stories} active stories remain"),
            Vec::new(),
            None,
        ));
    }
    Ok(())
}

/// Returns actionable `todo` stories sorted by `priority DESC, binary id ASC`.
#[must_use]
pub fn select_ready_stories<'a>(
    tickets: &'a BTreeMap<String, TicketRecord>,
    blocked_stories: &BTreeSet<String>,
    epic_filter: Option<&str>,
) -> Vec<&'a TicketRecord> {
    let mut ready: Vec<&TicketRecord> = tickets
        .values()
        .filter(|t| {
            t.kind == TicketKind::Story
                && t.status == Some(StoryStatus::Todo)
                && !blocked_stories.contains(&t.id)
                && epic_filter.is_none_or(|e| t.epic.as_deref() == Some(e))
        })
        .collect();
    ready.sort_by(|a, b| {
        b.priority
            .unwrap_or(0)
            .cmp(&a.priority.unwrap_or(0))
            .then_with(|| a.id.as_bytes().cmp(b.id.as_bytes()))
    });
    ready
}

/// Expands outgoing `requires` edges breadth-first up to `max_depth` (`0..=2`), respecting a
/// shared per-page node budget (`remaining_budget`, initially 64).
pub fn expand_neighbors_bfs(
    start_story: &str,
    max_depth: u8,
    tickets: &BTreeMap<String, TicketRecord>,
    edges: &BTreeSet<(String, String)>,
    remaining_budget: &mut usize,
) -> Vec<TicketNeighbor> {
    if max_depth == 0 || *remaining_budget == 0 {
        return Vec::new();
    }
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    visited.insert(start_story);
    let mut queue: VecDeque<(&str, u8)> = VecDeque::new();
    queue.push_back((start_story, 0));
    let mut out = Vec::new();

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= max_depth || *remaining_budget == 0 {
            continue;
        }
        let mut next_nodes: Vec<&str> = edges
            .iter()
            .filter(|(s, _)| s == cur)
            .map(|(_, r)| r.as_str())
            .collect();
        next_nodes.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

        for req in next_nodes {
            if *remaining_budget == 0 {
                break;
            }
            if !visited.insert(req) {
                continue;
            }
            if let Some(t) = tickets.get(req)
                && let Some(status) = t.status
            {
                out.push(TicketNeighbor {
                    id: t.id.clone(),
                    status,
                    title: t.title.clone(),
                });
                *remaining_budget -= 1;
                queue.push_back((req, depth + 1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epic(id: &str) -> TicketRecord {
        TicketRecord {
            id: id.to_owned(),
            kind: TicketKind::Epic,
            epic: None,
            title: format!("Epic {id}"),
            priority: None,
            owner: None,
            acceptance: None,
            status: None,
        }
    }

    fn story(id: &str, ep: &str, st: StoryStatus, prio: u8) -> TicketRecord {
        TicketRecord {
            id: id.to_owned(),
            kind: TicketKind::Story,
            epic: Some(ep.to_owned()),
            title: format!("Story {id}"),
            priority: Some(prio),
            owner: (st != StoryStatus::Todo).then(|| "agent".to_owned()),
            acceptance: (st == StoryStatus::Done).then(|| "tests green".to_owned()),
            status: Some(st),
        }
    }

    #[test]
    fn reopening_a_in_c_requires_b_requires_a_blocks_c_without_reopening_b() {
        let mut tickets = BTreeMap::new();
        tickets.insert("E1".to_owned(), epic("E1"));
        tickets.insert("A".to_owned(), story("A", "E1", StoryStatus::Todo, 2));
        tickets.insert("B".to_owned(), story("B", "E1", StoryStatus::Done, 2));
        tickets.insert("C".to_owned(), story("C", "E1", StoryStatus::Todo, 3));

        let mut edges = BTreeSet::new();
        edges.insert(("C".to_owned(), "B".to_owned()));
        edges.insert(("B".to_owned(), "A".to_owned()));

        let validated = validate_ticket_graph(&tickets, &edges, &BTreeSet::new()).unwrap();
        assert!(validated.blocked_stories.contains("B"));
        assert!(validated.blocked_stories.contains("C"));
        assert!(!validated.blocked_stories.contains("A"));

        let ready = select_ready_stories(&tickets, &validated.blocked_stories, None);
        let ready_ids: Vec<&str> = ready.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ready_ids, vec!["A"]);
    }

    #[test]
    fn rejects_cycles_and_unsatisfied_doing_transition() {
        let mut tickets = BTreeMap::new();
        tickets.insert("E1".to_owned(), epic("E1"));
        tickets.insert("A".to_owned(), story("A", "E1", StoryStatus::Todo, 1));
        tickets.insert("B".to_owned(), story("B", "E1", StoryStatus::Todo, 1));
        let mut edges = BTreeSet::new();
        edges.insert(("A".to_owned(), "B".to_owned()));
        edges.insert(("B".to_owned(), "A".to_owned()));

        assert_eq!(
            validate_ticket_graph(&tickets, &edges, &BTreeSet::new())
                .unwrap_err()
                .code,
            ErrorCode::CycleDetected
        );

        edges.remove(&("B".to_owned(), "A".to_owned()));
        tickets.insert("A".to_owned(), story("A", "E1", StoryStatus::Doing, 1));
        let transitioned = BTreeSet::from(["A".to_owned()]);
        assert_eq!(
            validate_ticket_graph(&tickets, &edges, &transitioned)
                .unwrap_err()
                .code,
            ErrorCode::InvalidTransition
        );
    }

    #[test]
    fn transition_details_cap_blockers_at_five_and_name_the_state() {
        let mut tickets = BTreeMap::new();
        tickets.insert("E1".to_owned(), epic("E1"));
        tickets.insert("S".to_owned(), story("S", "E1", StoryStatus::Doing, 1));
        let mut edges = BTreeSet::new();
        for i in 0..7 {
            let id = format!("P{i}");
            tickets.insert(id.clone(), story(&id, "E1", StoryStatus::Todo, 1));
            edges.insert(("S".to_owned(), id));
        }
        let err =
            validate_ticket_graph(&tickets, &edges, &BTreeSet::from(["S".to_owned()])).unwrap_err();
        let details = err.details.expect("transition details");
        assert_eq!(
            details.current_state.as_deref(),
            Some("blocked by P0,P1,P2,P3,P4")
        );
        assert_eq!(details.allowed, Some(vec!["todo".to_owned()]));
        assert_eq!(
            details.hint.as_deref(),
            Some("finish the prerequisites first")
        );
    }

    #[test]
    fn record_and_edge_errors_name_the_blocking_fact() {
        let mut tickets = BTreeMap::new();
        tickets.insert("E1".to_owned(), epic("E1"));
        let mut ownerless = story("S", "E1", StoryStatus::Doing, 1);
        ownerless.owner = None;
        tickets.insert("S".to_owned(), ownerless);
        let err = validate_ticket_graph(&tickets, &BTreeSet::new(), &BTreeSet::new()).unwrap_err();
        let details = err.details.expect("transition details");
        assert_eq!(
            details.current_state.as_deref(),
            Some("status=doing, owner=none")
        );

        let mut tickets = BTreeMap::new();
        tickets.insert("E1".to_owned(), epic("E1"));
        tickets.insert("S".to_owned(), story("S", "E1", StoryStatus::Todo, 1));
        let edges = BTreeSet::from([("S".to_owned(), "GHOST".to_owned())]);
        let err = validate_ticket_graph(&tickets, &edges, &BTreeSet::new()).unwrap_err();
        let details = err.details.expect("transition details");
        assert_eq!(
            details.current_state.as_deref(),
            Some("edge S -> GHOST missing or non-story")
        );
        assert_eq!(details.allowed, Some(Vec::new()));
    }
}
