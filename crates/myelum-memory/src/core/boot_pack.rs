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

    fn ensure_json(&mut self, idx: usize, item: &BootHotItem) -> Result<usize, DomainError> {
        let slot = self
            .entries
            .get_mut(idx)
            .ok_or_else(|| DomainError::new(ErrorCode::InternalError, "boot cache index error"))?;
        if let Some(entry) = slot {
            return Ok(entry.json.len());
        }
        let json = serde_json::to_string(item)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "boot item encode failed"))?;
        let len = json.len();
        *slot = Some(CachedHotItem { json, split: None });
        Ok(len)
    }

    fn ensure_split(&mut self, idx: usize) -> Option<(usize, &str)> {
        let entry = self.entries.get_mut(idx)?.as_mut()?;
        let split = *entry
            .split
            .get_or_insert_with(|| cl100k::split_json_object_tokens(&entry.json));
        let (mid_tokens, tail_start) = split?;
        let tail = entry.json.get(tail_start..)?;
        Some((mid_tokens, tail))
    }

    fn json_at(&self, idx: usize) -> Option<&str> {
        self.entries.get(idx)?.as_ref().map(|e| e.json.as_str())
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
        let json_len = cache.ensure_json(idx, item)?;
        let added_bytes = json_len + usize::from(inc.hot_count > 0);
        if inc.cur_bytes.saturating_add(added_bytes) > st.budget.bytes {
            st.truncated = true;
            if early_exit_on_truncate {
                return Ok(());
            }
            continue;
        }
        let Some((mid_tokens, tail)) = cache.ensure_split(idx) else {
            apply_accepted(st, &shell, &inc, &accepted, ordinary, cache)?;
            return pack_ordinary_fallback(st, &ordinary[idx..], early_exit_on_truncate);
        };
        if inc.try_accept(json_len, mid_tokens, tail, st.budget) {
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
