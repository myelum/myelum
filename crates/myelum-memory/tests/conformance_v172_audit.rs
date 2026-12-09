//! End-to-end v1.7.2 audit regression witnesses through `AppDispatcher` and SQLite:
//! 1. Pin admission vs global boot `scopedOmitted` (3-global-pin + 1-scoped-pin witness).
//! 2. Exhaustive Unicode pagination oracle for `pack_paged_list`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration witnesses panic loudly on invariant violations"
)]

mod support;

use std::fs;
use std::sync::Arc;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{
    CursorPayload, EffectiveBudget, EnvelopeOk, ErrorCode, PIN_ADMISSION_MAX_BYTES,
    PIN_ADMISSION_MAX_TOKENS, WIRE_VERSION, count_tokens, encode_cursor, encode_envelope_with_lf,
    fits,
};
use engram::store::ledger::LedgerStore;
use engram::store::ledger_read::pack_paged_list;
use engram::store::{build_project_paths, compute_project_key, compute_root_id};
use proptest::prelude::*;
use serde::Serialize;
use serde_json::{Value, json};
use support::run_json;
use tempfile::TempDir;

const NOW: i64 = 1_795_700_000;

struct FixedClock(i64);
impl Clock for FixedClock {
    fn now_utc_secs(&self) -> i64 {
        self.0
    }
}

fn open_app() -> (TempDir, AppDispatcher, String) {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let canonical = fs::canonicalize(&repo).unwrap();
    let paths = build_project_paths(
        tmp.path().join("data"),
        compute_project_key(None, &canonical),
        compute_root_id(&canonical),
        canonical,
    );
    let (_, genesis, _) = LedgerStore::init_or_register_root(&paths, NOW).unwrap();
    let app = AppDispatcher::open(paths, Capabilities::full(), Arc::new(FixedClock(NOW))).unwrap();
    (tmp, app, genesis)
}

fn pad_pin(len: usize) -> String {
    let mut s = String::with_capacity(len);
    s.push('a');
    s.extend(std::iter::repeat_n(' ', len - 1));
    s
}

fn commit_three_global_plus_scoped(
    app: &mut AppDispatcher,
    genesis: &str,
    request_id: &str,
    p3_len: usize,
) -> (Value, u8) {
    run_json(
        app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": request_id,
                "message": "seed 3 global pins plus 1 scoped pin",
                "changes": [
                    {"type": "memory.put", "id": "P1", "kind": "invariant", "text": pad_pin(4096), "pinned": true},
                    {"type": "memory.put", "id": "P2", "kind": "invariant", "text": pad_pin(4096), "pinned": true},
                    {"type": "memory.put", "id": "P3", "kind": "invariant", "text": pad_pin(p3_len), "pinned": true},
                    {"type": "memory.put", "id": "PS1", "kind": "invariant", "text": "scoped pin",
                     "pinned": true, "scopePaths": ["src/"]}
                ]
            }
        }),
    )
}

#[test]
fn v172_admitted_global_pins_plus_scoped_pin_boot_cleanly_at_12288_bytes() {
    let (_tmp, mut app, genesis) = open_app();

    // 1. Pre-v1.7.2 tight 12,288B witness without counter headroom is now rejected at commit time.
    let (rejected, rc) = commit_three_global_plus_scoped(
        &mut app,
        &genesis,
        "17200000-0000-4000-8000-000000000003",
        3765,
    );
    assert_eq!(rc, 2, "admission must reserve counter headroom: {rejected}");
    assert_eq!(rejected["error"]["code"], "pin_limit");

    // 2. Headroom-fitting set (3708B third pin) is admitted and preserves `scopedOmitted: 1`.
    let (committed, rc) = commit_three_global_plus_scoped(
        &mut app,
        &genesis,
        "17200000-0000-4000-8000-000000000004",
        3708,
    );
    assert_eq!(rc, 0, "{committed}");

    let (boot_ok, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "boot",
            "budget": { "tokens": PIN_ADMISSION_MAX_TOKENS, "bytes": PIN_ADMISSION_MAX_BYTES },
            "args": {}
        }),
    );
    assert_eq!(rc, 0, "{boot_ok}");
    let encoded_ok = format!("{}\n", serde_json::to_string(&boot_ok).unwrap());
    assert!(encoded_ok.len() <= PIN_ADMISSION_MAX_BYTES);
    assert!(count_tokens(&encoded_ok) <= PIN_ADMISSION_MAX_TOKENS);
    assert_eq!(boot_ok["truncated"], false, "{boot_ok}");
    assert_eq!(boot_ok["data"]["hot"].as_array().unwrap().len(), 3);
    assert_eq!(boot_ok["data"]["scopedOmitted"], 1, "{boot_ok}");

    let (boot_err, rc): (Value, u8) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "boot",
            "budget": { "tokens": PIN_ADMISSION_MAX_TOKENS, "bytes": 12_000 },
            "args": {}
        }),
    );
    assert_eq!(rc, 2, "{boot_err}");
    assert_eq!(boot_err["error"]["code"], "pins_over_budget");
    let needed_bytes = boot_err["error"]["details"]["neededBytes"]
        .as_u64()
        .unwrap();
    let needed_tokens = boot_err["error"]["details"]["neededTokens"]
        .as_u64()
        .unwrap();
    let (retried, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "boot",
            "budget": { "tokens": needed_tokens, "bytes": needed_bytes },
            "args": {}
        }),
    );
    assert_eq!(
        rc, 0,
        "retry at pins_over_budget hint must succeed: {retried}"
    );
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TestPageItem {
    id: String,
    title: String,
    priority: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TestPageData {
    snapshot: String,
    items: Vec<TestPageItem>,
    next_cursor: Option<String>,
}

fn oracle_largest_page(
    pairs: &[(String, TestPageItem)],
    limit: usize,
    budget: EffectiveBudget,
    snap: &str,
    filter: &str,
) -> Option<String> {
    let more_beyond = pairs.len() > limit;
    let capped = &pairs[..pairs.len().min(limit)];
    for take in (1..=capped.len()).rev() {
        let has_more = more_beyond || take < capped.len();
        let next_cursor = has_more.then(|| {
            encode_cursor(&CursorPayload {
                v: 1,
                op: "memory_search".to_owned(),
                filter_hash: filter.to_owned(),
                snapshot: Some(snap.to_owned()),
                as_of: None,
                incarnation: None,
                generation: None,
                epoch: None,
                key: capped[take - 1].0.clone(),
            })
            .unwrap()
        });
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: TestPageData {
                snapshot: snap.to_owned(),
                items: capped[..take].iter().map(|(_, v)| v.clone()).collect(),
                next_cursor,
            },
            truncated: has_more,
        };
        let (enc, meas) = encode_envelope_with_lf(&env).unwrap();
        if fits(meas, budget) {
            return Some(enc);
        }
    }
    None
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn v172_pagination_up_to_100_unicode_items_matches_exhaustive_oracle(
        specs in prop::collection::vec((0usize..4, 1usize..=24), 1..=100),
        limit in 1usize..=100,
        budget_bytes in 512usize..=6000,
        budget_tokens in 128usize..=2500,
    ) {
        const GLYPHS: [&str; 4] = ["a", "é", "漢", "🚀"];
        let snap = "b".repeat(64);
        let filter = "0123456789abcdef";
        let pairs: Vec<(String, TestPageItem)> = specs
            .into_iter()
            .enumerate()
            .map(|(i, (glyph_idx, reps))| {
                (
                    format!("{i:03}:{}", GLYPHS[glyph_idx].repeat(reps)),
                    TestPageItem {
                        id: format!("M{i}"),
                        title: "t".to_owned(),
                        priority: 1,
                    },
                )
            })
            .collect();
        let budget = EffectiveBudget {
            tokens: budget_tokens,
            bytes: budget_bytes,
        };
        let oracle = oracle_largest_page(&pairs, limit, budget, &snap, filter);
        let got = pack_paged_list(
            pairs,
            limit,
            budget,
            |key| CursorPayload {
                v: 1,
                op: "memory_search".to_owned(),
                filter_hash: filter.to_owned(),
                snapshot: Some(snap.clone()),
                as_of: None,
                incarnation: None,
                generation: None,
                epoch: None,
                key: key.to_owned(),
            },
            |items, next_cursor| TestPageData {
                snapshot: snap.clone(),
                items,
                next_cursor,
            },
        );
        match (oracle, got) {
            (Some(exp), Ok(act)) => prop_assert_eq!(act, exp),
            (None, Err(err)) => prop_assert_eq!(err.code, ErrorCode::BudgetTooSmall),
            (exp, act) => prop_assert!(false, "oracle={exp:?} got={act:?}"),
        }
    }
}
