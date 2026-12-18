//! Fast exact-budget `boot.data.hot` packer for BPE tokenizers (`o200k_base`, `cl100k_base`,
//! `gemma4`) where tokens can merge across JSON item boundaries.
//!
//! Avoids `O(N)` full-envelope serialization and re-tokenization on rejected tail candidates by:
//! 1. Caching individual `(byte_len, token_count)` per candidate across Pass 1 and Pass 2.
//! 2. Packing the contiguous fitting prefix in one batch, then verifying the exact complete
//!    envelope once (shrinking if a boundary split ever pushes over budget).
//! 3. Skipping rejected tail candidates via cached per-item token deltas (`+ BOUNDARY_MERGE_SLACK`)
//!    and stopping immediately once remaining token budget cannot fit any serialized `BootHotItem`.

use crate::contract::{
    BootData, BootHotItem, DomainError, EnvelopeMeasurement, EnvelopeOk, ErrorCode, WIRE_VERSION,
    count_tokens, encode_envelope_with_lf, fits,
};
use crate::core::boot::PackState;
use crate::core::boot_pack::{
    MIN_HOT_ITEM_BYTES, PreparedHotCache, effective_byte_cap, try_fit_boot,
};

/// Maximum tokens that BPE boundary merging around `,` + `{...}` can shave off a single item's
/// isolated token count (at most `},{` on the left and `}]` on the right => <= 3 tokens; 4 gives
/// safe headroom while still rejecting clearly oversized candidates without full-envelope encodes).
const BOUNDARY_MERGE_SLACK: usize = 4;

/// Shortest legal serialized `BootHotItem` payload used to compute a sound per-tokenizer floor.
const MIN_EMPTY_HOT_ITEM_JSON: &str = "{\"id\":\"\",\"kind\":\"file\",\"text\":\"\",\"heat\":0}";

fn measure_envelope(
    data: &BootData,
    truncated: bool,
) -> Result<(String, EnvelopeMeasurement), DomainError> {
    encode_envelope_with_lf(&EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data,
        truncated,
    })
    .map_err(|_| DomainError::new(ErrorCode::InternalError, "boot serialization failed"))
}

fn measure_item_cached(
    cache: &mut PreparedHotCache,
    idx: usize,
    item: &BootHotItem,
) -> Result<(usize, usize), DomainError> {
    if let Some(pair) = cache.metrics_at(idx) {
        return Ok(pair);
    }
    let json = serde_json::to_string(item)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "boot item encode failed"))?;
    let bytes = json.len();
    let tokens = count_tokens(&json);
    cache.store_metrics(idx, bytes, tokens);
    Ok((bytes, tokens))
}

/// Packs ranked `ordinary` hot items under a BPE tokenizer with 100% exact complete-envelope
/// budget verification and strict greedy priority order.
pub(crate) fn pack_ordinary_bpe(
    st: &mut PackState,
    ordinary: &[BootHotItem],
    cache: &mut PreparedHotCache,
    early_exit_on_truncate: bool,
) -> Result<(), DomainError> {
    if ordinary.is_empty() {
        return Ok(());
    }
    let (base_bytes, base_tokens) = if !st.best_encoded.is_empty() {
        (st.best_encoded.len(), count_tokens(&st.best_encoded))
    } else {
        let (enc, meas) = measure_envelope(&st.data, st.truncated)?;
        if !fits(meas, st.budget) {
            return Ok(());
        }
        st.best_encoded = enc;
        (meas.bytes, meas.tokens)
    };

    if early_exit_on_truncate {
        return pass1_try_all_bpe(st, ordinary, cache, base_bytes, base_tokens);
    }
    pass2_greedy_bpe(st, ordinary, cache, base_bytes, base_tokens)
}

fn pass1_try_all_bpe(
    st: &mut PackState,
    ordinary: &[BootHotItem],
    cache: &mut PreparedHotCache,
    base_bytes: usize,
    base_tokens: usize,
) -> Result<(), DomainError> {
    let base_hot_len = st.data.hot.len();
    let mut est_bytes = base_bytes;
    let mut est_tokens = base_tokens;

    for (idx, item) in ordinary.iter().enumerate() {
        let sep = usize::from(base_hot_len + idx > 0);
        let min_add = MIN_HOT_ITEM_BYTES
            .saturating_add(item.id.len())
            .saturating_add(item.text.len())
            .saturating_add(sep);
        if est_bytes.saturating_add(min_add) > st.budget.bytes {
            st.truncated = true;
            return Ok(());
        }
        let (item_bytes, item_tokens) = measure_item_cached(cache, idx, item)?;
        est_bytes = est_bytes.saturating_add(item_bytes.saturating_add(sep));
        est_tokens = est_tokens.saturating_add(item_tokens);
        let max_merge_savings = (idx + 1).saturating_mul(BOUNDARY_MERGE_SLACK);
        if est_bytes > st.budget.bytes
            || est_tokens > st.budget.tokens.saturating_add(max_merge_savings)
        {
            st.truncated = true;
            return Ok(());
        }
    }

    st.data.hot.extend_from_slice(ordinary);
    let (enc, meas) = measure_envelope(&st.data, st.truncated)?;
    if fits(meas, st.budget) {
        st.best_encoded = enc;
    } else {
        st.data.hot.truncate(base_hot_len);
        st.truncated = true;
    }
    Ok(())
}

fn estimate_bpe_prefix(
    st: &PackState,
    ordinary: &[BootHotItem],
    cache: &mut PreparedHotCache,
    base_bytes: usize,
    base_tokens: usize,
) -> Result<usize, DomainError> {
    let base_hot_len = st.data.hot.len();
    let mut est_bytes = base_bytes;
    let mut est_tokens = base_tokens;
    let mut prefix_end = 0usize;

    for (idx, item) in ordinary.iter().enumerate() {
        let sep = usize::from(base_hot_len + idx > 0);
        let min_add = MIN_HOT_ITEM_BYTES
            .saturating_add(item.id.len())
            .saturating_add(item.text.len())
            .saturating_add(sep);
        if est_bytes.saturating_add(min_add) > st.budget.bytes {
            break;
        }
        let (item_bytes, item_tokens) = measure_item_cached(cache, idx, item)?;
        let next_bytes = est_bytes.saturating_add(item_bytes.saturating_add(sep));
        let next_tokens = est_tokens.saturating_add(item_tokens);
        if next_bytes > st.budget.bytes || next_tokens > st.budget.tokens {
            break;
        }
        est_bytes = next_bytes;
        est_tokens = next_tokens;
        prefix_end = idx + 1;
    }
    Ok(prefix_end)
}

fn pass2_greedy_bpe(
    st: &mut PackState,
    ordinary: &[BootHotItem],
    cache: &mut PreparedHotCache,
    base_bytes: usize,
    base_tokens: usize,
) -> Result<(), DomainError> {
    let mut prefix_end = estimate_bpe_prefix(st, ordinary, cache, base_bytes, base_tokens)?;
    let mut actual_bytes = base_bytes;
    let mut actual_tokens = base_tokens;
    if prefix_end > 0 {
        st.data.hot.extend_from_slice(&ordinary[..prefix_end]);
        loop {
            let (enc, meas) = measure_envelope(&st.data, st.truncated)?;
            if fits(meas, st.budget) {
                st.best_encoded = enc;
                actual_bytes = meas.bytes;
                actual_tokens = meas.tokens;
                break;
            }
            st.data.hot.pop();
            prefix_end -= 1;
            st.truncated = true;
            if prefix_end == 0 {
                break;
            }
        }
    }
    if prefix_end >= ordinary.len() {
        return Ok(());
    }
    scan_bpe_tail(
        st,
        ordinary,
        cache,
        prefix_end,
        (actual_bytes, actual_tokens),
    )
}

fn scan_bpe_tail(
    st: &mut PackState,
    ordinary: &[BootHotItem],
    cache: &mut PreparedHotCache,
    prefix_end: usize,
    (mut actual_bytes, mut actual_tokens): (usize, usize),
) -> Result<(), DomainError> {
    let min_item_tokens = count_tokens(MIN_EMPTY_HOT_ITEM_JSON)
        .saturating_sub(BOUNDARY_MERGE_SLACK)
        .max(1);
    for (offset, item) in ordinary[prefix_end..].iter().enumerate() {
        let idx = prefix_end + offset;
        let sep = usize::from(!st.data.hot.is_empty());
        let rem_bytes = st.budget.bytes.saturating_sub(actual_bytes);
        let rem_tokens = st.budget.tokens.saturating_sub(actual_tokens);
        if rem_bytes < MIN_HOT_ITEM_BYTES + sep || rem_tokens < min_item_tokens {
            st.truncated = true;
            break;
        }
        let min_add = MIN_HOT_ITEM_BYTES
            .saturating_add(item.id.len())
            .saturating_add(item.text.len())
            .saturating_add(sep);
        if min_add > rem_bytes {
            st.truncated = true;
            continue;
        }
        let (item_bytes, item_tokens) = measure_item_cached(cache, idx, item)?;
        if item_bytes.saturating_add(sep) > rem_bytes
            || item_tokens > rem_tokens.saturating_add(BOUNDARY_MERGE_SLACK)
        {
            st.truncated = true;
            continue;
        }
        st.data.hot.push(item.clone());
        let (enc, meas) = measure_envelope(&st.data, st.truncated)?;
        if fits(meas, st.budget) {
            st.best_encoded = enc;
            actual_bytes = meas.bytes;
            actual_tokens = meas.tokens;
        } else {
            st.data.hot.pop();
            st.truncated = true;
        }
    }
    Ok(())
}

/// `O(log N)` binary-search prefix fallback used if Reference envelope layout ever deviates from
/// `HOT_EMPTY_MARKER`, preserving exact greedy parity without `O(N^2)` re-encoding.
pub(crate) fn pack_ordinary_fallback(
    st: &mut PackState,
    ordinary: &[BootHotItem],
    early_exit_on_truncate: bool,
) -> Result<(), DomainError> {
    let base_hot_len = st.data.hot.len();
    let n = ordinary.len();
    st.data.hot.extend_from_slice(ordinary);
    if let Some(enc) = try_fit_boot(&st.data, st.truncated, st.budget)? {
        st.best_encoded = enc;
        return Ok(());
    }
    st.data.hot.truncate(base_hot_len);
    st.truncated = true;
    if early_exit_on_truncate {
        return Ok(());
    }

    let (mut lo, mut hi) = (0usize, n.saturating_sub(1));
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        st.data.hot.truncate(base_hot_len);
        st.data.hot.extend_from_slice(&ordinary[..mid]);
        if let Some(enc) = try_fit_boot(&st.data, st.truncated, st.budget)? {
            lo = mid;
            st.best_encoded = enc;
        } else {
            hi = mid - 1;
        }
    }
    st.data.hot.truncate(base_hot_len);
    st.data.hot.extend_from_slice(&ordinary[..lo]);

    let cap = effective_byte_cap(st.budget);
    for item in ordinary.iter().skip(lo + 1) {
        if !st.best_encoded.is_empty() {
            let sep = usize::from(!st.data.hot.is_empty());
            let min_add = MIN_HOT_ITEM_BYTES
                .saturating_add(item.id.len())
                .saturating_add(item.text.len())
                .saturating_add(sep);
            if st.best_encoded.len().saturating_add(min_add) > cap {
                continue;
            }
        }
        st.data.hot.push(item.clone());
        if let Some(enc) = try_fit_boot(&st.data, st.truncated, st.budget)? {
            st.best_encoded = enc;
        } else {
            st.data.hot.pop();
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "unit tests verifying exact BPE budget compliance and greedy parity"
)]
mod tests {
    use myelum_core::tokens::Tokenizer;

    use super::*;
    use crate::contract::{EffectiveBudget, MemoryKind};
    use crate::core::boot_pack::{pack_ordinary_hot, try_fit_boot};

    fn make_item(id: &str, text: String) -> BootHotItem {
        BootHotItem {
            id: id.to_owned(),
            kind: MemoryKind::Decision,
            text,
            heat: 500,
            path: None,
            title: None,
            pinned: false,
            origin: None,
            verification_status: None,
            contradicted_by: Vec::new(),
            legacy_text: None,
        }
    }

    fn bpe_oracle(
        base_data: &BootData,
        ordinary: &[BootHotItem],
        budget: EffectiveBudget,
    ) -> String {
        let mut oracle = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(base_data, true, budget)
                .expect("fit")
                .expect("enc"),
            truncated: true,
            budget,
        };
        for item in ordinary {
            oracle.data.hot.push(item.clone());
            if let Some(enc) = try_fit_boot(&oracle.data, true, budget).expect("fit") {
                oracle.best_encoded = enc;
            } else {
                oracle.data.hot.pop();
            }
        }
        oracle.best_encoded
    }

    fn assert_bpe_budget_parity(
        codec: Tokenizer,
        base_data: &BootData,
        ordinary: &[BootHotItem],
        budget: EffectiveBudget,
    ) {
        let oracle = bpe_oracle(base_data, ordinary, budget);
        let mut cache = PreparedHotCache::new(ordinary.len());
        let mut pass1 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(base_data, false, budget)
                .expect("fit")
                .expect("enc"),
            truncated: false,
            budget,
        };
        pack_ordinary_hot(&mut pass1, ordinary, &mut cache, true).expect("pass1");
        assert!(pass1.truncated, "codec={codec:?} budget={budget:?}");

        let mut pass2 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(base_data, true, budget)
                .expect("fit")
                .expect("enc"),
            truncated: true,
            budget,
        };
        pack_ordinary_hot(&mut pass2, ordinary, &mut cache, false).expect("pass2");

        assert!(
            count_tokens(&pass2.best_encoded) <= budget.tokens,
            "exceeded token budget under {codec:?}"
        );
        assert!(
            pass2.best_encoded.len() <= budget.bytes,
            "exceeded byte budget under {codec:?}"
        );
        assert_eq!(
            pass2.best_encoded, oracle,
            "BPE packer diverged from greedy oracle under {codec:?} {budget:?}"
        );
    }

    #[test]
    fn bpe_packer_matches_greedy_oracle_and_never_exceeds_budget() {
        let mut ordinary = Vec::new();
        for i in 0..60 {
            let text = if i % 9 == 0 {
                format!(
                    "Large architecture decision #{i}: {}",
                    "token budget check ".repeat(35)
                )
            } else if i % 7 == 0 {
                format!("tiny-{i}")
            } else {
                format!("Medium finding #{i} covering parser edge cases and cache invalidation.")
            };
            ordinary.push(make_item(&format!("BPE-{i:03}"), text));
        }
        let base_data = BootData {
            snapshot: "d".repeat(64),
            as_of: "2026-12-18T12:00:00Z".to_owned(),
            hot: Vec::new(),
            ready: Vec::new(),
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        };

        let mut codecs = vec![Tokenizer::O200kBase, Tokenizer::Cl100kBase];
        if Tokenizer::Gemma4.ensure_available().is_ok() {
            codecs.push(Tokenizer::Gemma4);
        }

        let budgets = [
            EffectiveBudget {
                tokens: 300,
                bytes: 32_768,
            },
            EffectiveBudget {
                tokens: 512,
                bytes: 32_768,
            },
            EffectiveBudget {
                tokens: 1_024,
                bytes: 32_768,
            },
        ];
        for codec in codecs {
            for budget in budgets {
                codec.scope(|| assert_bpe_budget_parity(codec, &base_data, &ordinary, budget));
            }
        }
    }
}
