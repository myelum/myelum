//! Bundled `cl100k_base` reference tokenizer, exact budget packing, and pin admission checks.

use std::sync::LazyLock;

use serde::Serialize;
use tiktoken_rs::CoreBPE;

use crate::contract::responses::BootHotItem;

/// Default token budget for `boot` and `decay`.
pub const DEFAULT_BOOT_TOKENS: usize = 4_096;
/// Default byte budget for `boot` and `decay`.
pub const DEFAULT_BOOT_BYTES: usize = 32_768;

/// Default token budget for `outline` (fits large modules untruncated in one call).
pub const DEFAULT_OUTLINE_TOKENS: usize = 8_192;
/// Default byte budget for `outline`.
pub const DEFAULT_OUTLINE_BYTES: usize = 65_536;

/// Default token budget for non-boot operations (including `handoff` reads).
pub const DEFAULT_OP_TOKENS: usize = 4_096;
/// Default byte budget for non-boot operations (including `handoff` reads).
pub const DEFAULT_OP_BYTES: usize = 32_768;

/// Default budget profile selected by operation class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetProfile {
    BootOrDecay,
    Outline,
    Standard,
}

/// Maximum negotiable token budget across all operations.
pub const MAX_BUDGET_TOKENS: usize = 32_768;
/// Maximum negotiable byte budget across all operations.
pub const MAX_BUDGET_BYTES: usize = 262_144;

/// Minimum negotiable token budget.
pub const MIN_BUDGET_TOKENS: usize = 128;
/// Minimum negotiable byte budget.
pub const MIN_BUDGET_BYTES: usize = 512;

/// Maximum reference tokens permitted for all active pins at commit time.
pub const PIN_ADMISSION_MAX_TOKENS: usize = 1_536;
/// Maximum UTF-8 bytes permitted for all active pins at commit time.
pub const PIN_ADMISSION_MAX_BYTES: usize = 12_288;

/// Exact byte length of the boot prefix up to and including the `t` in `"hot"`:
/// `{"v":1,"ok":true,"data":{"snapshot":"` (37) + 64 hex + `","asOf":"` (10) + 20 UTC + `","hot` (6) = 137.
pub const BOOT_PREFIX_MAX_BYTES: usize = 37 + 64 + 10 + 20 + 6;

static CL100K: LazyLock<Option<CoreBPE>> = LazyLock::new(|| tiktoken_rs::cl100k_base().ok());

/// Effective token and byte ceilings for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveBudget {
    pub tokens: usize,
    pub bytes: usize,
}

/// Result of measuring an encoded compact JSON envelope plus trailing LF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeMeasurement {
    pub tokens: usize,
    pub bytes: usize,
}

/// Counts ordinary `cl100k_base` reference tokens (never interpreting special tokens).
/// If the bundled vocabulary ever fails to initialize, falls back conservatively to the UTF-8
/// byte length, a proven upper bound on cl100k_base ordinary token counts (no panics).
#[must_use]
pub fn count_tokens(text: &str) -> usize {
    match CL100K.as_ref() {
        Some(bpe) => bpe.encode_ordinary(text).len(),
        None => text.len(),
    }
}

/// Resolves optional caller budget fields against operation defaults and server bounds.
/// Returns `Err` when caller supplies values below the minimum negotiable floor (`128` / `512`).
pub fn resolve_budget(
    requested_tokens: Option<usize>,
    requested_bytes: Option<usize>,
    profile: BudgetProfile,
) -> Result<EffectiveBudget, &'static str> {
    let (def_tok, def_bytes) = match profile {
        BudgetProfile::BootOrDecay => (DEFAULT_BOOT_TOKENS, DEFAULT_BOOT_BYTES),
        BudgetProfile::Outline => (DEFAULT_OUTLINE_TOKENS, DEFAULT_OUTLINE_BYTES),
        BudgetProfile::Standard => (DEFAULT_OP_TOKENS, DEFAULT_OP_BYTES),
    };
    let tokens = requested_tokens.unwrap_or(def_tok);
    let bytes = requested_bytes.unwrap_or(def_bytes);
    if tokens < MIN_BUDGET_TOKENS || bytes < MIN_BUDGET_BYTES {
        return Err("requested budget is below the server minimum (128 tokens, 512 bytes)");
    }
    Ok(EffectiveBudget {
        tokens: tokens.min(MAX_BUDGET_TOKENS),
        bytes: bytes.min(MAX_BUDGET_BYTES),
    })
}

/// Serializes any value as compact JSON with trailing LF and returns the exact measurement.
pub fn encode_envelope_with_lf<T: Serialize>(
    value: &T,
) -> Result<(String, EnvelopeMeasurement), serde_json::Error> {
    let mut json = serde_json::to_string(value)?;
    json.push('\n');
    let bytes = json.len();
    let tokens = count_tokens(&json);
    Ok((json, EnvelopeMeasurement { tokens, bytes }))
}

/// Serializes like [`encode_envelope_with_lf`] but returns the encoded bytes only when they fit.
///
/// Ordinary `cl100k_base` tokens never outnumber UTF-8 bytes, so a packet whose JSON plus LF is
/// no longer than both ceilings is admitted without running BPE. The byte cap is rejected first;
/// otherwise the exact tokenizer decides and keeps this path equivalent to [`fits`].
pub fn encode_envelope_if_fits<T: Serialize>(
    value: &T,
    budget: EffectiveBudget,
) -> Result<Option<String>, serde_json::Error> {
    let mut json = serde_json::to_string(value)?;
    json.push('\n');
    let bytes = json.len();
    if bytes > budget.bytes {
        return Ok(None);
    }
    if bytes <= budget.tokens {
        return Ok(Some(json));
    }
    let meas = EnvelopeMeasurement {
        tokens: count_tokens(&json),
        bytes,
    };
    Ok(fits(meas, budget).then_some(json))
}

/// Checks whether a measurement fits within an effective budget.
#[must_use]
pub fn fits(measurement: EnvelopeMeasurement, budget: EffectiveBudget) -> bool {
    measurement.tokens <= budget.tokens && measurement.bytes <= budget.bytes
}

/// Lower-clamps a measured envelope to the wire floors for an actionable retry hint.
///
/// Larger true needs are preserved, so a request beyond the server maxima still reports its
/// actual limitation instead of promising an impossible retry.
#[must_use]
pub fn retry_hint(measurement: EnvelopeMeasurement) -> EnvelopeMeasurement {
    EnvelopeMeasurement {
        tokens: measurement.tokens.max(MIN_BUDGET_TOKENS),
        bytes: measurement.bytes.max(MIN_BUDGET_BYTES),
    }
}

/// Exact write-time pin admission test (`ARCHITECTURE.md:144`).
///
/// Splits the canonical boot envelope immediately after `t` in `"hot"`:
/// - Charges `BOOT_PREFIX_MAX_BYTES` (137) as a token upper bound covering ANY legal 64-hex hash
///   and 20-byte UTC timestamp.
/// - Counts exact `cl100k_base` tokens on the fixed suffix across both `truncated:false|true` and
///   worst-case v1.6 omission counters (`scopedOmitted` / `agentRowsOmitted` at `u32::MAX`) so
///   newly admitted pin sets never collide with boot omission metadata at `1,536 / 12,288`.
/// - Independently checks byte length against `PIN_ADMISSION_MAX_BYTES` (12,288).
pub fn check_pin_admission(
    sorted_pins: &[BootHotItem],
) -> Result<EnvelopeMeasurement, EnvelopeMeasurement> {
    let pins_json = serde_json::to_string(sorted_pins).unwrap_or_else(|_| "[]".to_owned());
    let suffixes = [
        format!("\":{pins_json},\"ready\":[]}},\"truncated\":false}}\n"),
        format!("\":{pins_json},\"ready\":[]}},\"truncated\":true}}\n"),
        format!(
            "\":{pins_json},\"ready\":[],\"scopedOmitted\":{},\"agentRowsOmitted\":{}}},\"truncated\":false}}\n",
            u32::MAX,
            u32::MAX
        ),
        format!(
            "\":{pins_json},\"ready\":[],\"scopedOmitted\":{},\"agentRowsOmitted\":{}}},\"truncated\":true}}\n",
            u32::MAX,
            u32::MAX
        ),
    ];

    let max_suffix_tokens = suffixes.iter().map(|s| count_tokens(s)).max().unwrap_or(0);
    let max_suffix_bytes = suffixes.iter().map(String::len).max().unwrap_or(0);

    let worst = EnvelopeMeasurement {
        tokens: BOOT_PREFIX_MAX_BYTES + max_suffix_tokens,
        bytes: BOOT_PREFIX_MAX_BYTES + max_suffix_bytes,
    };

    if worst.tokens <= PIN_ADMISSION_MAX_TOKENS && worst.bytes <= PIN_ADMISSION_MAX_BYTES {
        Ok(worst)
    } else {
        Err(worst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::responses::BootData;
    use crate::contract::types::{EnvelopeOk, MemoryKind};
    use proptest::prelude::*;

    #[test]
    fn count_tokens_is_upper_bounded_by_utf8_bytes() {
        // The non-panicking tokenizer fallback charges text.len() bytes; that is only sound
        // because cl100k_base never emits more ordinary tokens than UTF-8 bytes.
        for s in [
            "",
            "a",
            "hello world",
            "🚀日本語 émoji",
            "x!y@",
            "aaaaaaaaaaaaaaaa",
            "\u{0}\u{1}\u{7f}",
        ] {
            assert!(
                count_tokens(s) <= s.len(),
                "token count exceeded bytes for {s:?}"
            );
        }
        let dense = "x!y@".repeat(256);
        assert!(count_tokens(&dense) <= dense.len());
    }

    #[test]
    fn budget_clamping_and_floor() {
        assert!(resolve_budget(Some(127), None, BudgetProfile::BootOrDecay).is_err());
        assert!(resolve_budget(None, Some(511), BudgetProfile::BootOrDecay).is_err());
        assert_eq!(
            resolve_budget(None, None, BudgetProfile::BootOrDecay).unwrap(),
            EffectiveBudget {
                tokens: 4_096,
                bytes: 32_768
            }
        );
        assert_eq!(
            resolve_budget(None, None, BudgetProfile::Standard).unwrap(),
            EffectiveBudget {
                tokens: 4_096,
                bytes: 32_768
            }
        );
        assert_eq!(
            resolve_budget(None, None, BudgetProfile::Outline).unwrap(),
            EffectiveBudget {
                tokens: 8_192,
                bytes: 65_536
            }
        );
        assert_eq!(
            resolve_budget(Some(50_000), None, BudgetProfile::BootOrDecay).unwrap(),
            EffectiveBudget {
                tokens: 32_768,
                bytes: 32_768
            }
        );
        assert_eq!(
            resolve_budget(Some(50_000), Some(999_999), BudgetProfile::Standard).unwrap(),
            EffectiveBudget {
                tokens: 32_768,
                bytes: 262_144
            }
        );
    }

    #[test]
    fn pin_admission_upper_bound_holds_for_adversarial_unicode_and_hashes() {
        let pins = vec![
            BootHotItem {
                id: "INV-1".to_owned(),
                kind: MemoryKind::Invariant,
                text: "Quote \"\\\" and emoji 🚀 and 日本語 and newline\ntab\t".to_owned(),
                heat: 1000,
                path: None,
                title: None,
                pinned: false,
                origin: None,
                verification_status: None,
                contradicted_by: Vec::new(),
                legacy_text: None,
            },
            BootHotItem {
                id: "INV-2".to_owned(),
                kind: MemoryKind::Invariant,
                text: "Never drop user data; fsync file + parent dir.".to_owned(),
                heat: 1000,
                path: None,
                title: None,
                pinned: false,
                origin: None,
                verification_status: None,
                contradicted_by: Vec::new(),
                legacy_text: None,
            },
        ];
        let bound = check_pin_admission(&pins).expect("two pins must fit 1,536 tokens");
        for hash in [
            "0".repeat(64),
            "f".repeat(64),
            "7d1424093163d5ac5fe49ee4e6e6fea22e35db28f769a42a6db542a36d49be81".to_owned(),
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_owned(),
        ] {
            for truncated in [false, true] {
                let env = EnvelopeOk {
                    v: 1,
                    ok: true,
                    data: BootData {
                        snapshot: hash.clone(),
                        as_of: "2026-11-27T23:59:59Z".to_owned(),
                        hot: pins.clone(),
                        ready: Vec::new(),
                        focus: None,
                        latest_handoff: None,
                        scoped_omitted: 0,
                        agent_rows_omitted: 0,
                    },
                    truncated,
                };
                let (encoded, actual) = encode_envelope_with_lf(&env).unwrap();
                assert!(
                    encoded.starts_with("{\"v\":1,\"ok\":true,\"data\":{\"snapshot\":\""),
                    "field order must match prefix split: {encoded}"
                );
                assert!(
                    actual.tokens <= bound.tokens,
                    "actual tokens {} exceeded bound {} for {encoded}",
                    actual.tokens,
                    bound.tokens
                );
                assert!(
                    actual.bytes <= bound.bytes,
                    "actual bytes {} exceeded bound {}",
                    actual.bytes,
                    bound.bytes
                );
            }
        }
    }

    #[test]
    fn fits_only_serializer_matches_exact_measurement_at_the_boundary() {
        let value = serde_json::json!({"v": 1, "ok": true, "data": {"text": "x".repeat(100)}});
        let exact = encode_envelope_with_lf(&value).unwrap();
        let bytes = exact.1.bytes;
        let tokens = exact.1.tokens;
        for budget in [
            EffectiveBudget {
                tokens: 1,
                bytes: 1,
            },
            EffectiveBudget {
                tokens,
                bytes: bytes - 1,
            },
            EffectiveBudget {
                tokens: tokens - 1,
                bytes,
            },
            EffectiveBudget { tokens, bytes },
            EffectiveBudget {
                tokens: bytes,
                bytes,
            },
            EffectiveBudget {
                tokens: bytes + 1,
                bytes: bytes + 1,
            },
        ] {
            let got = encode_envelope_if_fits(&value, budget).unwrap();
            assert_eq!(got.is_some(), fits(exact.1, budget), "{budget:?}");
            if let Some(json) = got {
                assert_eq!(json, exact.0, "{budget:?}");
            }
        }
    }

    #[test]
    fn retry_hint_clamps_floors_but_keeps_true_larger_needs() {
        assert_eq!(
            retry_hint(EnvelopeMeasurement {
                tokens: 79,
                bytes: 525
            }),
            EnvelopeMeasurement {
                tokens: MIN_BUDGET_TOKENS,
                bytes: 525
            }
        );
        assert_eq!(
            retry_hint(EnvelopeMeasurement {
                tokens: 300,
                bytes: 100
            }),
            EnvelopeMeasurement {
                tokens: 300,
                bytes: MIN_BUDGET_BYTES
            }
        );
        let over = EnvelopeMeasurement {
            tokens: MAX_BUDGET_TOKENS + 1,
            bytes: MAX_BUDGET_BYTES + 1,
        };
        assert_eq!(retry_hint(over), over);
    }

    proptest! {
        #[test]
        fn proptest_pin_admission_soundness(
            hash_bytes in prop::array::uniform32(any::<u8>()),
            text in "[a-zA-Z0-9 \"\\\\\\n\\t🚀é日本語]{1,64}",
            truncated in any::<bool>(),
            scoped_omitted in prop_oneof![Just(0u32), 1u32..=100, Just(u32::MAX)],
            agent_rows_omitted in prop_oneof![Just(0u32), 1u32..=100, Just(u32::MAX)],
        ) {
            let pins = vec![BootHotItem {
                id: "P1".to_owned(),
                kind: MemoryKind::Invariant,
                text,
                heat: 1000,
                path: None,
                title: None,
                pinned: false,
                origin: None,
                verification_status: None,
                contradicted_by: Vec::new(),
                legacy_text: None,
            }];
            if let Ok(bound) = check_pin_admission(&pins) {
                let env = EnvelopeOk {
                    v: 1,
                    ok: true,
                    data: BootData {
                        snapshot: hex::encode(hash_bytes),
                        as_of: "2026-11-27T12:34:56Z".to_owned(),
                        hot: pins,
                        ready: Vec::new(),
                        focus: None,
                        latest_handoff: None,
                        scoped_omitted,
                        agent_rows_omitted,
                    },
                    truncated,
                };
                let (_, actual) = encode_envelope_with_lf(&env).unwrap();
                prop_assert!(actual.tokens <= bound.tokens);
                prop_assert!(actual.bytes <= bound.bytes);
                prop_assert!(actual.tokens <= PIN_ADMISSION_MAX_TOKENS);
                prop_assert!(actual.bytes <= PIN_ADMISSION_MAX_BYTES);
            }
        }
    }
}
