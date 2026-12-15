//! `O(log N)` binary-search prefix `boot.data.hot` packer with exact `bytes/4` accounting.
//!
//! Each ordinary candidate is serialized at most once and accepted in strict greedy priority order
//! whenever the resulting byte length satisfies `cur_bytes <= budget.bytes` and
//! `cur_bytes.div_ceil(4) <= budget.tokens` (equivalently `cur_bytes <= min(bytes, tokens * 4)`).
//! Pass 2 resolves the maximal contiguous cached prefix via `O(log N)` binary search before
//! lower-bound skip-scanning remaining items, and the shell-fallback path binary-searches
//! `try_fit_boot` in `O(log N)` instead of `O(N^2)`.

use crate::contract::{
    BootData, BootHotItem, DomainError, EffectiveBudget, EnvelopeMeasurement, EnvelopeOk,
    ErrorCode, WIRE_VERSION, count_tokens, encode_envelope_if_fits, encode_envelope_with_lf,
};
use crate::core::boot::PackState;

const HOT_EMPTY_MARKER: &str = ",\"hot\":[],\"ready\":[";
const HOT_OPEN_PREFIX: &str = ",\"hot\":[";
/// Shortest possible serialized `BootHotItem`: `{"id":"","kind":"file","text":"","heat":0}` (42 B).
const MIN_HOT_ITEM_BYTES: usize = 42;

/// Exact effective byte ceiling enforcing both `bytes <= budget.bytes` and
/// `bytes.div_ceil(4) <= budget.tokens` simultaneously.
#[inline]
fn effective_byte_cap(budget: EffectiveBudget) -> usize {
    if myelum_core::tokens::Tokenizer::current() != myelum_core::tokens::Tokenizer::Reference {
        return budget.bytes;
    }
    let tok_bytes = budget.tokens.saturating_mul(4);
    if budget.bytes < tok_bytes {
        budget.bytes
    } else {
        tok_bytes
    }
}

/// Per-request cache of serialized `ordinary` hot items and cumulative contiguous prefix byte
/// deltas reused across Pass 1 (`truncated: false`) and Pass 2 (`truncated: true`).
pub(crate) struct PreparedHotCache {
    entries: Vec<Option<String>>,
    prefix_added: Vec<usize>,
    prefix_has_pins: Option<bool>,
}

impl PreparedHotCache {
    pub(crate) fn new(len: usize) -> Self {
        let mut entries = Vec::with_capacity(len);
        entries.resize_with(len, || None);
        Self {
            entries,
            prefix_added: Vec::new(),
            prefix_has_pins: None,
        }
    }

    fn store_entry(&mut self, idx: usize, json: String) {
        if let Some(slot) = self.entries.get_mut(idx) {
            *slot = Some(json);
        }
    }

    fn drop_entry(&mut self, idx: usize) {
        if let Some(slot) = self.entries.get_mut(idx) {
            *slot = None;
        }
    }

    fn json_at(&self, idx: usize) -> Option<&str> {
        self.entries.get(idx)?.as_deref()
    }

    fn record_prefix_step(&mut self, idx: usize, added_bytes: usize, has_pins: bool) {
        if self.prefix_has_pins != Some(has_pins) {
            self.prefix_added.clear();
            self.prefix_has_pins = Some(has_pins);
        }
        if idx == self.prefix_added.len() {
            let prev = self.prefix_added.last().copied().unwrap_or(0);
            self.prefix_added.push(prev.saturating_add(added_bytes));
        }
    }

    /// `O(log N)` binary search for the longest contiguous cached prefix fitting `cap`.
    fn binary_search_prefix(&self, base_bytes: usize, has_pins: bool, cap: usize) -> usize {
        if self.prefix_has_pins != Some(has_pins) || self.prefix_added.is_empty() {
            return 0;
        }
        self.prefix_added
            .partition_point(|&cum| base_bytes.saturating_add(cum) <= cap)
    }

    #[cfg(test)]
    fn retained_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    #[cfg(test)]
    fn retained_bytes(&self) -> usize {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref().map(String::len))
            .sum()
    }
}

struct ShellSplit {
    shell: String,
    hot_open_end: usize,
}

fn prepare_shell(data: &mut BootData, truncated: bool) -> Result<Option<ShellSplit>, DomainError> {
    let saved_hot = std::mem::take(&mut data.hot);
    let encoded = serde_json::to_string(&EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data: &*data,
        truncated,
    });
    data.hot = saved_hot;
    let mut shell =
        encoded.map_err(|_| DomainError::new(ErrorCode::InternalError, "boot encode failed"))?;
    shell.push('\n');

    let Some(marker_pos) = shell.find(HOT_EMPTY_MARKER) else {
        return Ok(None);
    };
    let hot_open_end = marker_pos + HOT_OPEN_PREFIX.len();
    Ok(Some(ShellSplit {
        shell,
        hot_open_end,
    }))
}

struct IncrementalHot {
    cur_bytes: usize,
    hot_count: usize,
    pin_jsons: Vec<String>,
}

impl IncrementalHot {
    fn from_shell_and_pins(shell: &ShellSplit, pins: &[BootHotItem]) -> Result<Self, DomainError> {
        let mut st = Self {
            cur_bytes: shell.shell.len(),
            hot_count: 0,
            pin_jsons: Vec::with_capacity(pins.len()),
        };
        for pin in pins {
            let json = serde_json::to_string(pin).map_err(|_| {
                DomainError::new(ErrorCode::InternalError, "boot pin encode failed")
            })?;
            st.cur_bytes += json.len() + usize::from(st.hot_count > 0);
            st.hot_count += 1;
            st.pin_jsons.push(json);
        }
        Ok(st)
    }

    #[inline]
    fn cannot_fit_any_more(&self, cap: usize) -> bool {
        let sep_byte = usize::from(self.hot_count > 0);
        self.cur_bytes.saturating_add(MIN_HOT_ITEM_BYTES + sep_byte) > cap
    }

    #[inline]
    fn try_accept(&mut self, json_len: usize, cap: usize) -> Option<usize> {
        let added = json_len + usize::from(self.hot_count > 0);
        let cand_bytes = self.cur_bytes.saturating_add(added);
        if cand_bytes > cap {
            return None;
        }
        self.cur_bytes = cand_bytes;
        self.hot_count += 1;
        Some(added)
    }

    fn assemble_encoded(
        &self,
        shell: &ShellSplit,
        accepted: &[usize],
        cache: &PreparedHotCache,
    ) -> Option<String> {
        let mut out = String::with_capacity(self.cur_bytes);
        out.push_str(shell.shell.get(..shell.hot_open_end)?);
        let mut first = true;
        for json in &self.pin_jsons {
            if !first {
                out.push(',');
            }
            out.push_str(json);
            first = false;
        }
        for &idx in accepted {
            if !first {
                out.push(',');
            }
            out.push_str(cache.json_at(idx)?);
            first = false;
        }
        out.push_str(shell.shell.get(shell.hot_open_end..)?);
        debug_assert_eq!(out.len(), self.cur_bytes);
        debug_assert_eq!(count_tokens(&out), self.cur_bytes.div_ceil(4));
        Some(out)
    }
}

/// Packs ranked `ordinary` hot items in strict greedy priority order using `O(log N)` cached
/// prefix binary search and exact `bytes/4` accounting. Returns early when `early_exit_on_truncate`
/// is set and any candidate fails to fit.
pub(crate) fn pack_ordinary_hot(
    st: &mut PackState,
    ordinary: &[BootHotItem],
    cache: &mut PreparedHotCache,
    early_exit_on_truncate: bool,
) -> Result<(), DomainError> {
    if ordinary.is_empty() {
        return Ok(());
    }
    // A BPE token can cross a JSON item boundary. Measure complete envelopes.
    if myelum_core::tokens::Tokenizer::current() != myelum_core::tokens::Tokenizer::Reference {
        return pack_ordinary_fallback(st, ordinary, early_exit_on_truncate);
    }
    let Some(shell) = prepare_shell(&mut st.data, st.truncated)? else {
        return pack_ordinary_fallback(st, ordinary, early_exit_on_truncate);
    };
    let mut inc = IncrementalHot::from_shell_and_pins(&shell, &st.data.hot)?;
    let cap = effective_byte_cap(st.budget);
    let has_pins = inc.hot_count > 0;
    let base_bytes = inc.cur_bytes;

    let prefix_fit = cache.binary_search_prefix(base_bytes, has_pins, cap);
    let mut accepted: Vec<usize> = (0..prefix_fit).collect();
    if prefix_fit > 0 {
        inc.cur_bytes = base_bytes.saturating_add(cache.prefix_added[prefix_fit - 1]);
        inc.hot_count += prefix_fit;
    }
    let mut contiguous = prefix_fit;

    for (offset, item) in ordinary[prefix_fit..].iter().enumerate() {
        let idx = prefix_fit + offset;
        if inc.cannot_fit_any_more(cap) {
            st.truncated = true;
            if early_exit_on_truncate {
                return Ok(());
            }
            drop_remaining_cache_entries(cache, idx, ordinary.len());
            break;
        }
        let fit = try_pack_candidate(
            &mut inc,
            cache,
            idx,
            item,
            cap,
            has_pins,
            &mut contiguous,
            early_exit_on_truncate,
        )?;
        if fit {
            accepted.push(idx);
        } else {
            st.truncated = true;
            if early_exit_on_truncate {
                return Ok(());
            }
        }
    }
    apply_accepted(st, &shell, &inc, &accepted, ordinary, cache)
}

#[expect(
    clippy::too_many_arguments,
    reason = "single-candidate greedy step threads incremental counters, cache, and prefix cursor"
)]
fn try_pack_candidate(
    inc: &mut IncrementalHot,
    cache: &mut PreparedHotCache,
    idx: usize,
    item: &BootHotItem,
    cap: usize,
    has_pins: bool,
    contiguous: &mut usize,
    early_exit_on_truncate: bool,
) -> Result<bool, DomainError> {
    if let Some(existing_len) = cache.json_at(idx).map(str::len) {
        let Some(added) = inc.try_accept(existing_len, cap) else {
            if !early_exit_on_truncate {
                cache.drop_entry(idx);
            }
            return Ok(false);
        };
        if *contiguous == idx {
            cache.record_prefix_step(idx, added, has_pins);
            *contiguous += 1;
        }
        return Ok(true);
    }
    let sep_byte = usize::from(inc.hot_count > 0);
    let min_item_bytes = MIN_HOT_ITEM_BYTES
        .saturating_add(item.id.len())
        .saturating_add(item.text.len())
        .saturating_add(sep_byte);
    if inc.cur_bytes.saturating_add(min_item_bytes) > cap {
        return Ok(false);
    }
    let json = serde_json::to_string(item)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "boot item encode failed"))?;
    let Some(added) = inc.try_accept(json.len(), cap) else {
        if early_exit_on_truncate {
            cache.store_entry(idx, json);
        }
        return Ok(false);
    };
    cache.store_entry(idx, json);
    if *contiguous == idx {
        cache.record_prefix_step(idx, added, has_pins);
        *contiguous += 1;
    }
    Ok(true)
}

fn drop_remaining_cache_entries(cache: &mut PreparedHotCache, start: usize, end: usize) {
    let limit = cache.prefix_added.len().saturating_add(1).min(end);
    for idx in start..limit {
        cache.drop_entry(idx);
    }
}

fn apply_accepted(
    st: &mut PackState,
    shell: &ShellSplit,
    inc: &IncrementalHot,
    accepted: &[usize],
    ordinary: &[BootHotItem],
    cache: &PreparedHotCache,
) -> Result<(), DomainError> {
    if accepted.is_empty() {
        return Ok(());
    }
    for &idx in accepted {
        if let Some(item) = ordinary.get(idx) {
            st.data.hot.push(item.clone());
        }
    }
    if let Some(encoded) = inc.assemble_encoded(shell, accepted, cache) {
        st.best_encoded = encoded;
        return Ok(());
    }
    Err(DomainError::new(
        ErrorCode::InternalError,
        "boot envelope assembly failed",
    ))
}

pub(crate) fn measure_boot(
    data: &BootData,
    truncated: bool,
) -> Result<EnvelopeMeasurement, DomainError> {
    let (_, meas) = encode_envelope_with_lf(&EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data,
        truncated,
    })
    .map_err(|_| DomainError::new(ErrorCode::InternalError, "boot serialization failed"))?;
    Ok(meas)
}

pub(crate) fn try_fit_boot(
    data: &BootData,
    truncated: bool,
    budget: EffectiveBudget,
) -> Result<Option<String>, DomainError> {
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data,
        truncated,
    };
    encode_envelope_if_fits(&env, budget)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "boot serialization failed"))
}

/// `O(log N)` binary-search prefix fallback used if envelope layout ever deviates from
/// `HOT_EMPTY_MARKER`, preserving exact greedy parity without `O(N^2)` re-encoding.
fn pack_ordinary_fallback(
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
    reason = "unit test verifying boot_pack O(log N) prefix parity and cache memory bounds"
)]
mod tests {
    use super::*;
    use crate::contract::MemoryKind;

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

    #[test]
    fn final_pass_releases_oversized_rejected_candidates_and_keeps_small_later_item() {
        let budget = EffectiveBudget {
            tokens: 512,
            bytes: 4_096,
        };
        let mut ordinary = Vec::with_capacity(514);
        ordinary.push(make_item("FIT-FIRST", "small first entry".to_owned()));
        for i in 0..512 {
            ordinary.push(make_item(
                &format!("BIG-{i:04}"),
                format!("payload-{i:04}-") + &"x".repeat(4_000),
            ));
        }
        ordinary.push(make_item("FIT-LAST", "tiny trailing entry".to_owned()));

        let base_data = BootData {
            snapshot: "a".repeat(64),
            as_of: "2026-12-07T12:00:00Z".to_owned(),
            hot: Vec::new(),
            ready: Vec::new(),
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        };
        let mut cache = PreparedHotCache::new(ordinary.len());

        let mut st1 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(&base_data, false, budget)
                .expect("fit")
                .expect("enc"),
            truncated: false,
            budget,
        };
        pack_ordinary_hot(&mut st1, &ordinary, &mut cache, true).expect("pass 1");
        assert!(st1.truncated);
        assert!(cache.retained_count() <= 2);

        let mut st2 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(&base_data, true, budget)
                .expect("fit")
                .expect("enc"),
            truncated: true,
            budget,
        };
        pack_ordinary_hot(&mut st2, &ordinary, &mut cache, false).expect("pass 2");

        let kept_ids: Vec<&str> = st2.data.hot.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(kept_ids, vec!["FIT-FIRST", "FIT-LAST"]);
        assert_eq!(cache.retained_count(), 2);
        assert!(
            cache.retained_bytes() <= budget.bytes,
            "retained bytes {} exceeded budget {}",
            cache.retained_bytes(),
            budget.bytes
        );
    }

    #[test]
    fn final_pass_releases_token_rejected_candidates_and_keeps_small_later_item() {
        let budget = EffectiveBudget {
            tokens: 256,
            bytes: 16_384,
        };
        let mut ordinary = Vec::with_capacity(66);
        ordinary.push(make_item("FIT-FIRST", "small first entry".to_owned()));
        for i in 0..64 {
            ordinary.push(make_item(&format!("TOK-{i:03}"), "a!b@c#d$".repeat(160)));
        }
        ordinary.push(make_item("FIT-LAST", "ok".to_owned()));

        let base_data = BootData {
            snapshot: "b".repeat(64),
            as_of: "2026-12-07T12:00:00Z".to_owned(),
            hot: Vec::new(),
            ready: Vec::new(),
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        };
        let mut cache = PreparedHotCache::new(ordinary.len());

        let mut st1 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(&base_data, false, budget)
                .expect("fit")
                .expect("enc"),
            truncated: false,
            budget,
        };
        pack_ordinary_hot(&mut st1, &ordinary, &mut cache, true).expect("pass 1");
        assert!(st1.truncated);

        let mut st2 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(&base_data, true, budget)
                .expect("fit")
                .expect("enc"),
            truncated: true,
            budget,
        };
        pack_ordinary_hot(&mut st2, &ordinary, &mut cache, false).expect("pass 2");

        let kept_ids: Vec<&str> = st2.data.hot.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(kept_ids, vec!["FIT-FIRST", "FIT-LAST"]);
        assert_eq!(cache.retained_count(), 2);
        assert!(
            cache.retained_bytes() < 512,
            "token-rejected candidates leaked into cache ({} bytes)",
            cache.retained_bytes()
        );
    }

    fn sequential_oracle_pack(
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

    #[test]
    fn binary_search_fast_path_and_fallback_match_sequential_greedy_bit_for_bit() {
        let mut ordinary = Vec::new();
        for i in 0..80 {
            let len = if i % 7 == 0 {
                240
            } else if i % 5 == 0 {
                15
            } else {
                55
            };
            ordinary.push(make_item(&format!("M-{i:03}"), "v".repeat(len)));
        }
        let base_data = BootData {
            snapshot: "c".repeat(64),
            as_of: "2026-12-07T12:00:00Z".to_owned(),
            hot: Vec::new(),
            ready: Vec::new(),
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        };
        for budget in [
            EffectiveBudget {
                tokens: 512,
                bytes: 2_048,
            },
            EffectiveBudget {
                tokens: 400,
                bytes: 4_096,
            },
            EffectiveBudget {
                tokens: 1_024,
                bytes: 3_500,
            },
        ] {
            let oracle = sequential_oracle_pack(&base_data, &ordinary, budget);

            let mut cache = PreparedHotCache::new(ordinary.len());
            let mut pass1 = PackState {
                data: base_data.clone(),
                best_encoded: try_fit_boot(&base_data, false, budget)
                    .expect("fit")
                    .expect("enc"),
                truncated: false,
                budget,
            };
            pack_ordinary_hot(&mut pass1, &ordinary, &mut cache, true).expect("pass 1");
            let mut fast = PackState {
                data: base_data.clone(),
                best_encoded: try_fit_boot(&base_data, true, budget)
                    .expect("fit")
                    .expect("enc"),
                truncated: true,
                budget,
            };
            pack_ordinary_hot(&mut fast, &ordinary, &mut cache, false).expect("pass 2");
            assert_eq!(fast.best_encoded, oracle);

            let mut fb = PackState {
                data: base_data.clone(),
                best_encoded: try_fit_boot(&base_data, true, budget)
                    .expect("fit")
                    .expect("enc"),
                truncated: true,
                budget,
            };
            pack_ordinary_fallback(&mut fb, &ordinary, false).expect("fallback");
            assert_eq!(fb.best_encoded, oracle);
        }
    }

    #[test]
    fn min_hot_item_floor_constants_are_sound_lower_bounds() {
        for kind in [
            MemoryKind::Invariant,
            MemoryKind::Decision,
            MemoryKind::Blocker,
            MemoryKind::Finding,
            MemoryKind::File,
            MemoryKind::DeadEnd,
        ] {
            let item = BootHotItem {
                id: String::new(),
                kind,
                text: String::new(),
                heat: 0,
                path: None,
                title: None,
                pinned: false,
                origin: None,
                verification_status: None,
                contradicted_by: Vec::new(),
                legacy_text: None,
            };
            let json = serde_json::to_string(&item).expect("serialize");
            assert!(
                json.len() >= MIN_HOT_ITEM_BYTES,
                "kind {kind:?} serialized to {} bytes < floor {}",
                json.len(),
                MIN_HOT_ITEM_BYTES
            );
        }
    }
}
