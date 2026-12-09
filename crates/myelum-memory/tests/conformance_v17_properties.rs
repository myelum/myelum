//! V17 pure heat and envelope-measurement property checks.
//!
//! Domains are explicit and finite: every heat-table bin, outcome scaling, and LF envelope
//! measurement boundaries. These tests exercise only pure functions and never reimplement SQL.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::excessive_nesting,
    clippy::manual_is_multiple_of,
    clippy::too_many_lines,
    reason = "finite model tables and assertion blocks stay linear rather than abstracted"
)]

use engram::contract::{
    EffectiveBudget, MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS,
    MemoryKind, OutcomeCounts, count_tokens, encode_envelope_if_fits, encode_envelope_with_lf,
};
use engram::core::heat::{compute_heat, compute_heat_with_outcomes, kind_decay_params};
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

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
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
