//! Incremental O(N) `boot.data.hot` packer with exact `cl100k_base` chunk-boundary accounting.
//!
//! Each compact serialized `BootHotItem` starts with `{"id":"` (whose first pre-tokenizer chunk
//! is `{"`, bytes `0..2`) and ends with a punctuation chunk ending in `}`. Every chunk strictly
//! between `{"` and that trailing punctuation chunk is invariant when concatenated into
//! `,"hot":[...],"ready":[`, so each ordinary candidate is serialized and tokenized at most once.

use crate::contract::{
    BootData, BootHotItem, DomainError, EffectiveBudget, EnvelopeMeasurement, EnvelopeOk,
    ErrorCode, WIRE_VERSION, cl100k, count_tokens, encode_envelope_if_fits,
    encode_envelope_with_lf,
};
use crate::core::boot::PackState;

const HOT_EMPTY_MARKER: &str = ",\"hot\":[],\"ready\":[";
const HOT_OPEN_PREFIX: &str = ",\"hot\":[";
const PREFIX_TAIL: &str = "\":[";
const SUFFIX_HEAD: &str = "],\"";
/// Shortest possible serialized `BootHotItem`: `{"id":"","kind":"file","text":"","heat":0}` (42 B).
const MIN_HOT_ITEM_BYTES: usize = 42;
/// Provable cl100k lower bound for `bridge_tokens (>=1) + mid_tokens (>=11) + close_tokens (>=1)`
/// of any `BootHotItem` (6 disjoint alpha/num chunks + 5 punct runs + 2 boundary joins).
const MIN_HOT_ITEM_TOKEN_DELTA: usize = 13;

struct CachedHotItem {
    json: String,
    /// Cached `(mid_tokens, tail_start)` computed lazily once the item passes the byte pre-check.
    split: Option<Option<(usize, usize)>>,
}

/// Per-request cache of serialized `ordinary` hot items reused across Pass 1 (`truncated: false`)
/// and Pass 2 (`truncated: true`) so no candidate is serialized or tokenized twice.
pub(crate) struct PreparedHotCache {
    entries: Vec<Option<CachedHotItem>>,
}

impl PreparedHotCache {
    pub(crate) fn new(len: usize) -> Self {
        let mut entries = Vec::with_capacity(len);
        entries.resize_with(len, || None);
        Self { entries }
    }

    fn take_entry(&mut self, idx: usize) -> Option<CachedHotItem> {
        self.entries.get_mut(idx)?.take()
    }

    fn store_entry(&mut self, idx: usize, entry: CachedHotItem) {
        if let Some(slot) = self.entries.get_mut(idx) {
            *slot = Some(entry);
        }
    }

    fn json_at(&self, idx: usize) -> Option<&str> {
        self.entries.get(idx)?.as_ref().map(|e| e.json.as_str())
    }

    #[cfg(test)]
    fn retained_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    #[cfg(test)]
    fn retained_bytes(&self) -> usize {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref().map(|c| c.json.len()))
            .sum()
    }
}

struct ShellSplit {
    shell: String,
    hot_open_end: usize,
    prefix_tokens: usize,
    suffix_tokens: usize,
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
    let Some(prefix_body) = shell.get(..hot_open_end.saturating_sub(PREFIX_TAIL.len())) else {
        return Ok(None);
    };
    let Some(suffix_body) = shell.get(hot_open_end + SUFFIX_HEAD.len()..) else {
        return Ok(None);
    };
    if shell.get(hot_open_end - PREFIX_TAIL.len()..hot_open_end) != Some(PREFIX_TAIL)
        || shell.get(hot_open_end..hot_open_end + SUFFIX_HEAD.len()) != Some(SUFFIX_HEAD)
    {
        return Ok(None);
    }
    let prefix_tokens = count_tokens(prefix_body);
    let suffix_tokens = count_tokens(suffix_body);
    Ok(Some(ShellSplit {
        shell,
        hot_open_end,
        prefix_tokens,
        suffix_tokens,
    }))
}

struct IncrementalHot {
    cur_bytes: usize,
    cur_mid_tokens: usize,
    cur_tail: String,
    hot_count: usize,
    suffix_tokens: usize,
    pin_jsons: Vec<String>,
}

impl IncrementalHot {
    fn from_shell_and_pins(
        shell: &ShellSplit,
        pins: &[BootHotItem],
    ) -> Result<Option<Self>, DomainError> {
        let mut st = Self {
            cur_bytes: shell.shell.len(),
            cur_mid_tokens: shell.prefix_tokens,
            cur_tail: PREFIX_TAIL.to_owned(),
            hot_count: 0,
            suffix_tokens: shell.suffix_tokens,
            pin_jsons: Vec::with_capacity(pins.len()),
        };
        for pin in pins {
            let json = serde_json::to_string(pin).map_err(|_| {
                DomainError::new(ErrorCode::InternalError, "boot pin encode failed")
            })?;
            let Some((mid_tokens, tail_start)) = cl100k::split_json_object_tokens(&json) else {
                return Ok(None);
            };
            let Some(tail) = json.get(tail_start..) else {
                return Ok(None);
            };
            let sep = if st.hot_count > 0 { ",{\"" } else { "{\"" };
            st.cur_bytes += json.len() + usize::from(st.hot_count > 0);
            st.cur_mid_tokens += cl100k::count_joined(&st.cur_tail, sep) + mid_tokens;
            st.cur_tail.clear();
            st.cur_tail.push_str(tail);
            st.hot_count += 1;
            st.pin_jsons.push(json);
        }
        Ok(Some(st))
    }

    fn cannot_fit_any_more(&self, budget: EffectiveBudget) -> bool {
        let sep_byte = usize::from(self.hot_count > 0);
        self.cur_bytes.saturating_add(MIN_HOT_ITEM_BYTES + sep_byte) > budget.bytes
            || self
                .cur_mid_tokens
                .saturating_add(self.suffix_tokens)
                .saturating_add(MIN_HOT_ITEM_TOKEN_DELTA)
                > budget.tokens
    }

    fn try_accept(
        &mut self,
        json_len: usize,
        mid_tokens: usize,
        tail: &str,
        budget: EffectiveBudget,
    ) -> bool {
        let added_bytes = json_len + usize::from(self.hot_count > 0);
        if self.cur_bytes.saturating_add(added_bytes) > budget.bytes {
            return false;
        }
        let sep = if self.hot_count > 0 { ",{\"" } else { "{\"" };
        let bridge_tokens = cl100k::count_joined(&self.cur_tail, sep);
        let close_tokens = cl100k::count_joined(tail, SUFFIX_HEAD);
        let cand_tokens =
            self.cur_mid_tokens + bridge_tokens + mid_tokens + close_tokens + self.suffix_tokens;
        if cand_tokens > budget.tokens {
            return false;
        }
        self.cur_bytes += added_bytes;
        self.cur_mid_tokens += bridge_tokens + mid_tokens;
        self.cur_tail.clear();
        self.cur_tail.push_str(tail);
        self.hot_count += 1;
        true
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
        debug_assert_eq!(
            count_tokens(&out),
            self.cur_mid_tokens
                + cl100k::count_joined(&self.cur_tail, SUFFIX_HEAD)
                + self.suffix_tokens
        );
        Some(out)
    }
}

/// Packs ranked `ordinary` hot items in strict greedy priority order using exact incremental
/// `cl100k_base` token accounting. Returns early when `early_exit_on_truncate` is set and any
/// candidate fails to fit.
pub(crate) fn pack_ordinary_hot(
    st: &mut PackState,
    ordinary: &[BootHotItem],
    cache: &mut PreparedHotCache,
    early_exit_on_truncate: bool,
) -> Result<(), DomainError> {
    if ordinary.is_empty() {
        return Ok(());
    }
    let Some(shell) = prepare_shell(&mut st.data, st.truncated)? else {
        return pack_ordinary_fallback(st, ordinary, early_exit_on_truncate);
    };
    let Some(mut inc) = IncrementalHot::from_shell_and_pins(&shell, &st.data.hot)? else {
        return pack_ordinary_fallback(st, ordinary, early_exit_on_truncate);
    };

    let mut accepted = Vec::new();
    for (idx, item) in ordinary.iter().enumerate() {
        if inc.cannot_fit_any_more(st.budget) {
            st.truncated = true;
            if early_exit_on_truncate {
                return Ok(());
            }
            break;
        }
        let sep_byte = usize::from(inc.hot_count > 0);
        let min_item_bytes = MIN_HOT_ITEM_BYTES
            .saturating_add(item.id.len())
            .saturating_add(item.text.len())
            .saturating_add(sep_byte);
        let mut entry = if let Some(existing) = cache.take_entry(idx) {
            existing
        } else if inc.cur_bytes.saturating_add(min_item_bytes) > st.budget.bytes {
            st.truncated = true;
            if early_exit_on_truncate {
                return Ok(());
            }
            continue;
        } else {
            let json = serde_json::to_string(item).map_err(|_| {
                DomainError::new(ErrorCode::InternalError, "boot item encode failed")
            })?;
            CachedHotItem { json, split: None }
        };
        let json_len = entry.json.len();
        let added_bytes = json_len + sep_byte;
        if inc.cur_bytes.saturating_add(added_bytes) > st.budget.bytes {
            st.truncated = true;
            if early_exit_on_truncate {
                cache.store_entry(idx, entry);
                return Ok(());
            }
            // Final pass: release rejected candidate immediately rather than retaining it.
            continue;
        }
        let split = *entry
            .split
            .get_or_insert_with(|| cl100k::split_json_object_tokens(&entry.json));
        let Some((mid_tokens, tail_start)) = split else {
            apply_accepted(st, &shell, &inc, &accepted, ordinary, cache)?;
            return pack_ordinary_fallback(st, &ordinary[idx..], early_exit_on_truncate);
        };
        let Some(tail) = entry.json.get(tail_start..) else {
            apply_accepted(st, &shell, &inc, &accepted, ordinary, cache)?;
            return pack_ordinary_fallback(st, &ordinary[idx..], early_exit_on_truncate);
        };
        if inc.try_accept(json_len, mid_tokens, tail, st.budget) {
            cache.store_entry(idx, entry);
            accepted.push(idx);
        } else {
            st.truncated = true;
            if early_exit_on_truncate {
                cache.store_entry(idx, entry);
                return Ok(());
            }
            // Final pass: drop rejected candidate so cache memory stays within output budget.
        }
    }
    apply_accepted(st, &shell, &inc, &accepted, ordinary, cache)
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

fn pack_ordinary_fallback(
    st: &mut PackState,
    ordinary: &[BootHotItem],
    early_exit_on_truncate: bool,
) -> Result<(), DomainError> {
    for item in ordinary {
        st.data.hot.push(item.clone());
        if let Some(enc) = try_fit_boot(&st.data, st.truncated, st.budget)? {
            st.best_encoded = enc;
        } else {
            st.data.hot.pop();
            st.truncated = true;
            if early_exit_on_truncate {
                return Ok(());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "unit test verifying rejected boot candidates are released outside output budget"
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
            focus: None,
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        };
        let mut cache = PreparedHotCache::new(ordinary.len());

        // Pass 1 (truncated=false): stops at the very first oversized item (BIG-0000).
        let mut st1 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(&base_data, false, budget).unwrap().unwrap(),
            truncated: false,
            budget,
        };
        pack_ordinary_hot(&mut st1, &ordinary, &mut cache, true).unwrap();
        assert!(st1.truncated);
        assert!(cache.retained_count() <= 2);

        // Pass 2 (truncated=true, final pass): rejects all 512 BIG-* items and accepts FIT-LAST.
        let mut st2 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(&base_data, true, budget).unwrap().unwrap(),
            truncated: true,
            budget,
        };
        pack_ordinary_hot(&mut st2, &ordinary, &mut cache, false).unwrap();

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
            // ~520 bytes (well under 16 KiB byte cap) but >256 cl100k tokens so rejection
            // happens strictly on the token branch (`inc.try_accept == false`).
            ordinary.push(make_item(&format!("TOK-{i:03}"), "a!b@c#d$".repeat(64)));
        }
        ordinary.push(make_item("FIT-LAST", "ok".to_owned()));

        let base_data = BootData {
            snapshot: "b".repeat(64),
            as_of: "2026-12-07T12:00:00Z".to_owned(),
            hot: Vec::new(),
            ready: Vec::new(),
            focus: None,
            latest_handoff: None,
            scoped_omitted: 0,
            agent_rows_omitted: 0,
        };
        let mut cache = PreparedHotCache::new(ordinary.len());

        let mut st1 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(&base_data, false, budget).unwrap().unwrap(),
            truncated: false,
            budget,
        };
        pack_ordinary_hot(&mut st1, &ordinary, &mut cache, true).unwrap();
        assert!(st1.truncated);

        let mut st2 = PackState {
            data: base_data.clone(),
            best_encoded: try_fit_boot(&base_data, true, budget).unwrap().unwrap(),
            truncated: true,
            budget,
        };
        pack_ordinary_hot(&mut st2, &ordinary, &mut cache, false).unwrap();

        let kept_ids: Vec<&str> = st2.data.hot.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(kept_ids, vec!["FIT-FIRST", "FIT-LAST"]);
        assert_eq!(cache.retained_count(), 2);
        assert!(
            cache.retained_bytes() < 512,
            "token-rejected candidates leaked into cache ({} bytes)",
            cache.retained_bytes()
        );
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
            let json = serde_json::to_string(&item).unwrap();
            assert!(
                json.len() >= MIN_HOT_ITEM_BYTES,
                "kind {kind:?} serialized to {} bytes < floor {}",
                json.len(),
                MIN_HOT_ITEM_BYTES
            );
            let (mid_tokens, tail_start) = cl100k::split_json_object_tokens(&json).unwrap();
            let tail = &json[tail_start..];
            let bridge = cl100k::count_joined(PREFIX_TAIL, "{\"");
            let close = cl100k::count_joined(tail, SUFFIX_HEAD);
            assert!(
                bridge + mid_tokens + close >= MIN_HOT_ITEM_TOKEN_DELTA,
                "kind {kind:?} token delta {} < floor {}",
                bridge + mid_tokens + close,
                MIN_HOT_ITEM_TOKEN_DELTA
            );
        }
    }
}
