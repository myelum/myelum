//! Property-based invariant suite for `myelum-memory` (`engram`).
//!
//! Covers live-audit counterexamples and historical regression families:
//! - INV-MEM-4: `parse_strict_json` arbitrary duplicate keys (never sentinel-hijacked or truncated)
//! - INV-MEM-5: `hash_memory_rev` scope path normalization idempotence and permutation invariance
//! - INV-MEM-10: `cmp_walk_path` strict total order and isomorphism with `WalkBuilder` DFS pre-order
//! - INV-MEM-12: `is_excluded_relative_path` case-insensitive excluded directory enforcement
//! - INV-MEM-13 & INV-MEM-14: `floor_to_minute_secs` / `compute_heat` / `compute_heat_with_outcomes`
//!   overflow-free bounds and monotonicity over `i64::MIN..=i64::MAX`
//! - INV-MEM-7: `count_tokens(s) <= s.len()` for arbitrary UTF-8
//! - INV-XCRATE-1: `pack_boot_envelope` budget soundness and `pinned: true` preservation

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "property tests fail via assertions and unwrap fixture setup"
)]

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;

use engram::contract::{
    EffectiveBudget, MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS,
    MemoryKind, OutcomeCounts, StrictJsonError, VerificationStatus, count_tokens,
    parse_strict_json,
};
use engram::core::boot::{BootCandidate, BootPackInput, BootScope, pack_boot_envelope};
use engram::core::heat::{compute_heat, compute_heat_with_outcomes, floor_to_minute_secs};
use engram::core::ledger::{MemoryRevPreimage, hash_memory_rev, normalize_scope_paths};
use engram::source::discovery::cmp_walk_path;
use engram::source::policy::is_excluded_relative_path;
use proptest::prelude::*;
use tempfile::TempDir;

fn arb_memory_kind() -> impl Strategy<Value = MemoryKind> {
    prop_oneof![
        Just(MemoryKind::Invariant),
        Just(MemoryKind::Decision),
        Just(MemoryKind::Blocker),
        Just(MemoryKind::Finding),
        Just(MemoryKind::File),
        Just(MemoryKind::DeadEnd),
    ]
}

fn arb_tricky_key() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("__ENGRAM_DEPTH__".to_owned()),
        Just("a__ENGRAM_DEPTH__".to_owned()),
        Just("foo at line 1 column 2".to_owned()),
        Just("duplicate key: \"x\" at line 99".to_owned()),
        "[a-zA-Z0-9_ .:/-]{1,40}",
    ]
}

fn arb_scope_path() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("/".to_owned()),
        Just("///".to_owned()),
        Just(String::new()),
        Just("src/".to_owned()),
        Just("/src/lib.rs/".to_owned()),
        "[a-zA-Z0-9._/-]{0,24}",
    ]
}

fn make_rev(scope_paths: Vec<String>) -> MemoryRevPreimage {
    MemoryRevPreimage {
        id: "DEC-00000001".to_owned(),
        kind: MemoryKind::Decision,
        text_hash: [0xAB; 32],
        story: None,
        archived: false,
        pinned: false,
        last_touch: 1_800_000_000,
        origin: "agent".to_owned(),
        verification_status: VerificationStatus::Unverified,
        evidence: None,
        supersedes: Vec::new(),
        contradicts: Vec::new(),
        scope_paths,
        title: None,
        extra_evidence: Vec::new(),
        draft: false,
        expires_at: None,
        session: None,
        outcomes: OutcomeCounts::default(),
        predicate: None,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn strict_json_duplicate_key_never_hijacks_sentinel_or_truncates(key in arb_tricky_key()) {
        let escaped = serde_json::to_string(&key).unwrap();
        let raw = format!("{{{escaped}:1,{escaped}:2}}");
        match parse_strict_json(raw.as_bytes()) {
            Err(StrictJsonError::DuplicateKey(found)) => prop_assert_eq!(found, key),
            other => prop_assert!(false, "expected DuplicateKey({:?}), got {:?}", key, other),
        }
    }

    #[test]
    fn hash_memory_rev_scope_paths_is_idempotent_and_order_independent(
        scopes in prop::collection::vec(arb_scope_path(), 0..8)
    ) {
        let h_raw = hash_memory_rev(&make_rev(scopes.clone()));
        let normalized = normalize_scope_paths(&scopes);
        let h_norm = hash_memory_rev(&make_rev(normalized.clone()));
        prop_assert_eq!(h_raw, h_norm);

        let mut reversed = scopes;
        reversed.reverse();
        let h_rev = hash_memory_rev(&make_rev(reversed));
        prop_assert_eq!(h_raw, h_rev);

        let doubled: Vec<String> = normalized.iter().chain(normalized.iter()).cloned().collect();
        prop_assert_eq!(h_raw, hash_memory_rev(&make_rev(doubled)));
    }

    #[test]
    fn heat_and_floor_never_overflow_and_stay_bounded(
        kind in arb_memory_kind(),
        pinned in any::<bool>(),
        last_touch in any::<i64>(),
        as_of in any::<i64>(),
        later_delta in 0i64..=10_000_000i64,
        used in any::<u32>(),
        ignored in any::<u32>(),
    ) {
        let floored = floor_to_minute_secs(last_touch);
        prop_assert!(floored <= last_touch || last_touch < i64::MIN + 60);

        let h1 = compute_heat(kind, pinned, last_touch, as_of);
        prop_assert!(h1 <= 1_000);
        if pinned {
            prop_assert_eq!(h1, 1_000);
        }

        let as_of_later = as_of.saturating_add(later_delta);
        let h2 = compute_heat(kind, pinned, last_touch, as_of_later);
        prop_assert!(h2 <= h1, "heat must be monotonically non-increasing in age");

        let outcomes = OutcomeCounts {
            used,
            ignored,
            contradicted: 0,
        };
        let ho = compute_heat_with_outcomes(kind, pinned, last_touch, as_of, outcomes);
        prop_assert!(ho <= h1);
        if pinned || kind == MemoryKind::Invariant {
            prop_assert_eq!(ho, h1);
        }
    }

    #[test]
    fn cl100k_token_count_never_exceeds_byte_len(s in ".{0,512}") {
        prop_assert!(count_tokens(&s) <= s.len());
    }

    #[test]
    fn cmp_walk_path_is_strict_total_order(
        a in "[a-z0-9._-]{1,6}(/[a-z0-9._-]{1,6}){0,3}",
        b in "[a-z0-9._-]{1,6}(/[a-z0-9._-]{1,6}){0,3}",
        c in "[a-z0-9._-]{1,6}(/[a-z0-9._-]{1,6}){0,3}",
    ) {
        prop_assert_eq!(cmp_walk_path(&a, &a), Ordering::Equal);
        prop_assert_eq!(cmp_walk_path(&a, &b), cmp_walk_path(&b, &a).reverse());
        if cmp_walk_path(&a, &b) != Ordering::Greater && cmp_walk_path(&b, &c) != Ordering::Greater {
            prop_assert_ne!(cmp_walk_path(&a, &c), Ordering::Greater);
        }
    }

    #[test]
    fn excluded_dir_case_variants_always_excluded(
        upper_mask in 0u16..1024u16,
        leaf in "[a-z]{1,8}\\.rs",
    ) {
        let base = "node_modules";
        let variant: String = base
            .chars()
            .enumerate()
            .map(|(i, ch)| {
                if (upper_mask >> (i % 10)) & 1 == 1 {
                    ch.to_ascii_uppercase()
                } else {
                    ch
                }
            })
            .collect();
        let p1 = format!("{variant}/{leaf}");
        let p2 = format!("src/{variant}/{leaf}");
        prop_assert!(is_excluded_relative_path(&p1));
        prop_assert!(is_excluded_relative_path(&p2));
    }

    #[test]
    fn boot_pack_respects_budget_and_never_drops_pin_flag(
        n_pinned in 1usize..=3,
        n_ordinary in 0usize..=12,
        token_budget in MIN_BUDGET_TOKENS..=2048usize,
    ) {
        let mut candidates = Vec::new();
        for i in 0..n_pinned {
            candidates.push(BootCandidate {
                id: format!("INV-{i:08}"),
                kind: MemoryKind::Invariant,
                text: format!("Pinned invariant {i} with body text."),
                pinned: true,
                last_touch: 1_800_000_000,
                story: None,
                evidence_path: None,
                title: Some(format!("Pin title {i}")),
                origin: "agent".to_owned(),
                verification: VerificationStatus::Verified,
                scoped: false,
                draft: false,
                expires_at: None,
                outcomes: OutcomeCounts::default(),
                contradicted_by: Vec::new(),
            });
        }
        for i in 0..n_ordinary {
            candidates.push(BootCandidate {
                id: format!("DEC-{i:08}"),
                kind: MemoryKind::Decision,
                text: format!("Ordinary decision {i} describing architecture constraints."),
                pinned: false,
                last_touch: 1_800_000_000 - (i as i64) * 600,
                story: None,
                evidence_path: None,
                title: Some(format!("Decision {i}")),
                origin: "agent".to_owned(),
                verification: VerificationStatus::Unverified,
                scoped: false,
                draft: false,
                expires_at: None,
                outcomes: OutcomeCounts::default(),
                contradicted_by: Vec::new(),
            });
        }

        let budget = EffectiveBudget {
            tokens: token_budget.min(MAX_BUDGET_TOKENS),
            bytes: (token_budget * 8).clamp(MIN_BUDGET_BYTES, MAX_BUDGET_BYTES),
        };
        let input = BootPackInput {
            snapshot: "0".repeat(64),
            as_of_secs: 1_800_000_060,
            scope: BootScope::Global,
            focus: None,
            latest_handoff: None,
            ready_stories: Vec::new(),
            active_memories: candidates,
            agent_row_cap: 0,
            budget,
        };
        if let Ok(encoded) = pack_boot_envelope(input) {
            prop_assert!(encoded.len() <= budget.bytes);
            prop_assert!(count_tokens(&encoded) <= budget.tokens);
            let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            // Above the extreme legacy-v1.5-only floor (~150 tokens for 3 short pins),
            // `to_compact_keeping_pin` must fit and preserve `pinned: true` (INV-XCRATE-1).
            if budget.tokens >= 200
                && let Some(hot) = parsed["data"]["hot"].as_array()
            {
                for item in hot {
                    if item["id"].as_str().is_some_and(|id| id.starts_with("INV-")) {
                        prop_assert_eq!(
                            item["pinned"].as_bool(),
                            Some(true),
                            "INV-XCRATE-1: emitted pinned item must keep pinned: true"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn cmp_walk_path_matches_ignore_walkbuilder_order_on_tricky_tree() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let files = [
        "a/b.rs",
        "a-1/z.rs",
        "a.b/c.rs",
        "a.rs",
        "foo/bar/baz.rs",
        "foo/bar.rs",
        "foo-x/y.rs",
        "foo.rs",
        "foo_z.rs",
    ];
    for rel in files {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "pub fn f() {}\n").unwrap();
    }

    let mut walker = ignore::WalkBuilder::new(root);
    walker
        .hidden(false)
        .follow_links(false)
        .parents(false)
        .require_git(false)
        .sort_by_file_name(|a, b| a.as_encoded_bytes().cmp(b.as_encoded_bytes()));

    let mut emitted = Vec::new();
    for entry in walker.build().flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            let rel = entry
                .path()
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            emitted.push(rel);
        }
    }
    assert_eq!(emitted.len(), files.len());
    let seen: BTreeSet<_> = emitted.iter().cloned().collect();
    assert_eq!(seen.len(), files.len());
    for pair in emitted.windows(2) {
        assert_eq!(
            cmp_walk_path(&pair[0], &pair[1]),
            Ordering::Less,
            "WalkBuilder emitted {} before {} which must be Less under cmp_walk_path",
            pair[0],
            pair[1]
        );
    }
}
