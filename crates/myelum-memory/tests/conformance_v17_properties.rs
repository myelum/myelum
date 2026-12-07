//! V17 pure heat and ticket-DAG property checks.
//!
//! Domains are explicit and finite: every heat-table bin, DAGs with edges from lower to higher labels
//! on 1–4 nodes across every Todo/Done assignment, sampled DAGs on 5–6 nodes, and every loop-free graph
//! on three nodes including cycles and bidirectional edges. Lease/SQLite replay
//! lives in `conformance_v17_lease_model.rs` and `conformance_v17_lease_sqlite.rs`.
//! These tests exercise only pure functions and never reimplement product SQL.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::excessive_nesting,
    clippy::manual_is_multiple_of,
    clippy::too_many_lines,
    reason = "finite model tables and assertion blocks stay linear rather than abstracted"
)]

use std::collections::{BTreeMap, BTreeSet};

use engram::contract::{
    EffectiveBudget, ErrorCode, MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, MIN_BUDGET_BYTES,
    MIN_BUDGET_TOKENS, MemoryKind, OutcomeCounts, StoryStatus, TicketKind, count_tokens,
    encode_envelope_if_fits, encode_envelope_with_lf,
};
use engram::core::heat::{compute_heat, compute_heat_with_outcomes, kind_decay_params};
use engram::core::tickets::{TicketRecord, validate_ticket_graph};
use serde_json::json;

const KINDS: [MemoryKind; 6] = [
    MemoryKind::Invariant,
    MemoryKind::Decision,
    MemoryKind::Blocker,
    MemoryKind::Finding,
    MemoryKind::File,
    MemoryKind::DeadEnd,
];

#[test]
fn v17_heat_bounds_and_monotonicity_cover_every_table_bin() {
    let t0 = 1_795_700_000_i64;
    for kind in KINDS {
        let (half_life_minutes, weight) = kind_decay_params(kind);
        let mut previous = u16::MAX;
        // Every table bin r is reached with age=ceil(r*h/256); h>256 makes k exact.
        for r in 0_u128..256 {
            let age_minutes = (r * u128::from(half_life_minutes)).div_ceil(256);
            let age_secs = i64::try_from(age_minutes * 60).unwrap();
            let heat = compute_heat(kind, false, t0, t0 + age_secs);
            assert!(heat <= weight, "{kind:?} bin {r}: {heat} > {weight}");
            assert!(heat <= previous, "{kind:?} bin {r}: {heat} > {previous}");
            previous = heat;
        }
        // Exhaustive minute walk to and beyond the 16-half-life zero cutoff.
        let mut last = u16::MAX;
        let limit = half_life_minutes.saturating_mul(16) + 1_000;
        for age_minutes in 0..=limit {
            let age_secs = i64::try_from(age_minutes.saturating_mul(60)).unwrap();
            let heat = compute_heat(kind, false, t0, t0 + age_secs);
            assert!(heat <= last, "{kind:?} age {age_minutes}: {heat} > {last}");
            assert!(
                heat <= weight,
                "{kind:?} age {age_minutes}: {heat} > {weight}"
            );
            last = heat;
        }
        assert_eq!(last, 0, "{kind:?} must reach zero before 16 half-lives");
        assert_eq!(
            compute_heat(kind, true, t0, t0 + i64::try_from(limit * 60).unwrap()),
            engram::core::heat::PIN_HEAT
        );
        // A backwards clock clamps to the fresh value rather than underflowing.
        assert_eq!(
            compute_heat(kind, false, t0 + 60, t0),
            compute_heat(kind, false, t0, t0)
        );
    }
}

#[test]
fn v17_outcome_scaling_is_bounded_and_monotone() {
    let t0 = 1_795_700_000_i64;
    let ages = [0_i64, 60, 3_600, 86_400, 7 * 86_400, 30 * 86_400];
    for kind in KINDS {
        for age in ages {
            let base = compute_heat(kind, false, t0, t0 + age);
            for ignored in 0..8_u32 {
                let zero = OutcomeCounts {
                    used: 0,
                    ignored,
                    contradicted: 0,
                };
                let scaled = compute_heat_with_outcomes(kind, false, t0, t0 + age, zero);
                assert!(scaled <= base, "{kind:?} age {age} ignored {ignored}");
                if kind == MemoryKind::Invariant {
                    assert_eq!(scaled, base);
                }
                let mut last = scaled;
                for used in 0..8_u32 {
                    let counts = OutcomeCounts {
                        used,
                        ignored,
                        contradicted: 3,
                    };
                    let with_used = compute_heat_with_outcomes(kind, false, t0, t0 + age, counts);
                    assert!(with_used <= base);
                    if kind != MemoryKind::Invariant {
                        assert!(with_used >= last, "used must not lower heat");
                        last = with_used;
                    }
                }
            }
            assert_eq!(
                compute_heat_with_outcomes(
                    kind,
                    true,
                    t0,
                    t0 + age,
                    OutcomeCounts {
                        used: 0,
                        ignored: 99,
                        contradicted: 0
                    }
                ),
                engram::core::heat::PIN_HEAT
            );
        }
    }
}

fn record(id: &str, status: StoryStatus) -> TicketRecord {
    TicketRecord {
        id: id.to_owned(),
        kind: TicketKind::Story,
        epic: Some("E".to_owned()),
        title: id.to_owned(),
        priority: Some(1),
        owner: (status != StoryStatus::Todo).then(|| "owner".to_owned()),
        acceptance: (status == StoryStatus::Done).then(|| "accepted".to_owned()),
        status: Some(status),
    }
}

fn epic() -> TicketRecord {
    TicketRecord {
        id: "E".to_owned(),
        kind: TicketKind::Epic,
        epic: None,
        title: "E".to_owned(),
        priority: None,
        owner: None,
        acceptance: None,
        status: None,
    }
}

/// Independent least-fixpoint oracle: satisfied = done AND every prerequisite satisfied.
fn oracle(
    tickets: &BTreeMap<String, TicketRecord>,
    edges: &BTreeSet<(String, String)>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut satisfied = BTreeSet::new();
    loop {
        let mut changed = false;
        for (id, ticket) in tickets {
            if ticket.kind != TicketKind::Story
                || ticket.status != Some(StoryStatus::Done)
                || satisfied.contains(id)
            {
                continue;
            }
            let prereqs_ok = edges
                .iter()
                .filter(|(story, _)| story == id)
                .all(|(_, prereq)| satisfied.contains(prereq));
            if prereqs_ok {
                satisfied.insert(id.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut blocked = BTreeSet::new();
    for (id, ticket) in tickets {
        if ticket.kind != TicketKind::Story {
            continue;
        }
        let prereqs_ok = edges
            .iter()
            .filter(|(story, _)| story == id)
            .all(|(_, prereq)| satisfied.contains(prereq));
        if !prereqs_ok {
            blocked.insert(id.clone());
        }
    }
    (satisfied, blocked)
}

fn oracle_has_cycle(nodes: usize, edges: &BTreeSet<(String, String)>) -> bool {
    let ids: Vec<String> = (0..nodes).map(|i| format!("N{i}")).collect();
    let mut indegree: BTreeMap<&str, usize> = ids.iter().map(|id| (id.as_str(), 0)).collect();
    for (story, _) in edges {
        *indegree.get_mut(story.as_str()).unwrap() += 1;
    }
    let mut queue: Vec<&str> = indegree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut seen = 0;
    while let Some(node) = queue.pop() {
        seen += 1;
        for (story, _) in edges.iter().filter(|(_, req)| req == node) {
            let degree = indegree.get_mut(story.as_str()).unwrap();
            *degree -= 1;
            if *degree == 0 {
                queue.push(story.as_str());
            }
        }
    }
    seen != nodes
}

fn check_graph(
    tickets: &BTreeMap<String, TicketRecord>,
    edges: &BTreeSet<(String, String)>,
    transitioned: &BTreeSet<String>,
    context: &str,
) {
    let (expected_satisfied, expected_blocked) = oracle(tickets, edges);
    match validate_ticket_graph(tickets, edges, transitioned) {
        Ok(got) => {
            assert_eq!(got.satisfied_stories, expected_satisfied, "{context}");
            assert_eq!(got.blocked_stories, expected_blocked, "{context}");
            assert!(
                !transitioned.iter().any(|id| expected_blocked.contains(id)),
                "{context}: transitioned into a blocked story"
            );
        }
        Err(err) => {
            assert_eq!(err.code, ErrorCode::InvalidTransition, "{context}");
            assert!(
                transitioned.iter().any(|id| expected_blocked.contains(id)),
                "{context}: rejected a satisfiable transition"
            );
        }
    }
}

fn all_dags(n: usize) -> Vec<BTreeSet<(String, String)>> {
    let pairs: Vec<(usize, usize)> = (0..n)
        .flat_map(|i| ((i + 1)..n).map(move |j| (i, j)))
        .collect();
    let mut out = Vec::new();
    for mask in 0_u64..(1_u64 << pairs.len()) {
        let mut edges = BTreeSet::new();
        for (bit, (story, prereq)) in pairs.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                edges.insert((format!("N{story}"), format!("N{prereq}")));
            }
        }
        out.push(edges);
    }
    out
}

#[test]
fn v17_dag_oracle_matches_ordered_graphs_through_four_nodes() {
    for n in 1..=4 {
        for edges in all_dags(n) {
            for status_mask in 0_u64..(1_u64 << n) {
                let mut tickets = BTreeMap::new();
                tickets.insert("E".to_owned(), epic());
                for i in 0..n {
                    let status = if status_mask & (1 << i) != 0 {
                        StoryStatus::Done
                    } else {
                        StoryStatus::Todo
                    };
                    tickets.insert(format!("N{i}"), record(&format!("N{i}"), status));
                }
                let done: BTreeSet<String> = tickets
                    .values()
                    .filter(|t| t.status == Some(StoryStatus::Done))
                    .map(|t| t.id.clone())
                    .collect();
                let (satisfied, _) = oracle(&tickets, &edges);
                // Exercise every transition set for n<=3; sample the even sets for n=4.
                if n <= 3 {
                    for tmask in 0_u64..(1_u64 << n) {
                        let transitioned: BTreeSet<String> = (0..n)
                            .filter(|i| tmask & (1 << i) != 0)
                            .map(|i| format!("N{i}"))
                            .collect();
                        check_graph(
                            &tickets,
                            &edges,
                            &transitioned,
                            &format!("n={n} edges={edges:?} status={status_mask} trans={tmask}"),
                        );
                    }
                } else {
                    check_graph(
                        &tickets,
                        &edges,
                        &done.intersection(&satisfied).cloned().collect(),
                        &format!("n={n} edges={edges:?} status={status_mask}"),
                    );
                }
            }
        }
    }
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn v17_dag_oracle_matches_generated_graphs_up_to_six_nodes() {
    let mut rng = 0x5eed_c0de_f00d_1234_u64;
    for n in 5..=6 {
        for case in 0..600 {
            let mut tickets = BTreeMap::new();
            tickets.insert("E".to_owned(), epic());
            let mut edges = BTreeSet::new();
            for i in 0..n {
                let status = match xorshift(&mut rng) % 3 {
                    0 => StoryStatus::Todo,
                    1 => StoryStatus::Doing,
                    _ => StoryStatus::Done,
                };
                tickets.insert(format!("N{i}"), record(&format!("N{i}"), status));
            }
            for i in 0..n {
                for j in (i + 1)..n {
                    if xorshift(&mut rng) % 3 == 0 {
                        edges.insert((format!("N{i}"), format!("N{j}")));
                    }
                }
            }
            let transitioned: BTreeSet<String> = tickets
                .values()
                .filter(|_t| xorshift(&mut rng) % 2 == 0)
                .map(|t| t.id.clone())
                .collect();
            check_graph(
                &tickets,
                &edges,
                &transitioned,
                &format!("generated n={n} case={case}"),
            );
        }
    }
}

#[test]
fn v17_dag_oracle_rejects_every_cycle_through_three_nodes() {
    let n = 3;
    let pairs = [(0, 1), (0, 2), (1, 2)];
    for choices in 0_u64..(1_u64 << (pairs.len() * 2)) {
        let mut edges: BTreeSet<(String, String)> = BTreeSet::new();
        for (bit, (a, b)) in pairs.iter().enumerate() {
            match (choices >> (bit * 2)) & 3 {
                1 => {
                    edges.insert((format!("N{a}"), format!("N{b}")));
                }
                2 => {
                    edges.insert((format!("N{b}"), format!("N{a}")));
                }
                3 => {
                    edges.insert((format!("N{a}"), format!("N{b}")));
                    edges.insert((format!("N{b}"), format!("N{a}")));
                }
                _ => {}
            }
        }
        let mut tickets = BTreeMap::new();
        tickets.insert("E".to_owned(), epic());
        for i in 0..n {
            tickets.insert(format!("N{i}"), record(&format!("N{i}"), StoryStatus::Todo));
        }
        if oracle_has_cycle(n, &edges) {
            let err = validate_ticket_graph(&tickets, &edges, &BTreeSet::new()).unwrap_err();
            assert_eq!(err.code, ErrorCode::CycleDetected, "edges={edges:?}");
        } else {
            check_graph(&tickets, &edges, &BTreeSet::new(), "acyclic");
        }
    }
    let mut tickets = BTreeMap::new();
    tickets.insert("E".to_owned(), epic());
    tickets.insert("N0".to_owned(), record("N0", StoryStatus::Todo));
    let self_edge = BTreeSet::from([("N0".to_owned(), "N0".to_owned())]);
    assert_eq!(
        validate_ticket_graph(&tickets, &self_edge, &BTreeSet::new())
            .unwrap_err()
            .code,
        ErrorCode::CycleDetected
    );
}

#[test]
fn v17_if_fits_matches_exact_lf_measurement_for_generated_text_boundaries() {
    const FRAGMENTS: [&str; 18] = [
        "a", "Z", "0", " ", "\"", "\\", "\n", "\t", "\r", "\u{0000}", "\u{001f}", "é", "漢字",
        "🙂", "e\u{301}", "\u{2028}", "{}[]:,", "cl100k",
    ];

    let mut cases = vec![
        String::new(),
        "plain ASCII".to_owned(),
        "\"quotes\" and \\slashes\\".to_owned(),
        "line\nbreak\ttab\r\u{0000}\u{001f}".to_owned(),
        "café naïve e\u{301} 漢字 🙂 \u{2028}".to_owned(),
    ];
    for (seed, repetitions) in [
        ("a", 128_usize),
        ("é", 128),
        ("🙂", 64),
        ("漢字", 64),
        ("\\\"\n", 32),
        ("cl100k ", 64),
    ] {
        cases.push(seed.repeat(repetitions));
    }
    let mut rng = 0x1f17_b0d6_7e57_c0de_u64;
    for _ in 0..96 {
        let fragments = usize::try_from(xorshift(&mut rng) % 96).unwrap();
        let mut text = String::new();
        for _ in 0..fragments {
            let index = usize::try_from(xorshift(&mut rng)).unwrap() % FRAGMENTS.len();
            text.push_str(FRAGMENTS[index]);
        }
        cases.push(text);
    }

    for (case, text) in cases.into_iter().enumerate() {
        let value = json!({"v": 1, "ok": true, "data": {"text": text}});
        let (exact, measured) = encode_envelope_with_lf(&value).unwrap();
        assert!(exact.ends_with('\n'), "case={case}: missing trailing LF");
        assert_eq!(measured.bytes, exact.len(), "case={case}");
        assert_eq!(measured.tokens, count_tokens(&exact), "case={case}");

        let mut budgets = vec![
            EffectiveBudget {
                tokens: MIN_BUDGET_TOKENS,
                bytes: MIN_BUDGET_BYTES,
            },
            EffectiveBudget {
                tokens: MIN_BUDGET_TOKENS - 1,
                bytes: MIN_BUDGET_BYTES - 1,
            },
            EffectiveBudget {
                tokens: MIN_BUDGET_TOKENS + 37,
                bytes: MIN_BUDGET_BYTES + 113,
            },
            EffectiveBudget {
                tokens: MAX_BUDGET_TOKENS,
                bytes: MAX_BUDGET_BYTES,
            },
            EffectiveBudget {
                tokens: MAX_BUDGET_TOKENS - 1,
                bytes: MAX_BUDGET_BYTES - 1,
            },
            EffectiveBudget {
                tokens: 1,
                bytes: 1,
            },
            EffectiveBudget {
                tokens: measured.bytes,
                bytes: measured.tokens,
            },
        ];
        for tokens in [
            measured.tokens.saturating_sub(1),
            measured.tokens,
            measured.tokens.saturating_add(1),
        ] {
            for bytes in [
                measured.bytes.saturating_sub(1),
                measured.bytes,
                measured.bytes.saturating_add(1),
            ] {
                budgets.push(EffectiveBudget { tokens, bytes });
            }
        }

        for budget in budgets {
            // Independent oracle: compare the budget directly with the exact measured LF bytes.
            let oracle_fits = measured.tokens <= budget.tokens && measured.bytes <= budget.bytes;
            let context = format!("case={case} budget={budget:?} measured={measured:?}");
            match encode_envelope_if_fits(&value, budget).unwrap() {
                Some(encoded) => {
                    assert!(oracle_fits, "{context}: admitted bytes that do not fit");
                    assert_eq!(encoded, exact, "{context}: admitted bytes changed");
                }
                None => assert!(!oracle_fits, "{context}: rejected bytes that do fit"),
            }
        }
    }
}
