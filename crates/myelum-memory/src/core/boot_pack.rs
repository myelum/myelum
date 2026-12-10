//! Incremental O(N) `boot.data.hot` packer with exact `bytes/4` token accounting.
//!
//! Each ordinary candidate is serialized at most once and accepted in strict greedy priority order
//! whenever the resulting byte length satisfies both `cur_bytes <= budget.bytes` and
//! `cur_bytes.div_ceil(4) <= budget.tokens`.

use crate::contract::{
    BootData, BootHotItem, DomainError, EffectiveBudget, EnvelopeMeasurement, EnvelopeOk,
    ErrorCode, WIRE_VERSION, count_tokens, encode_envelope_if_fits, encode_envelope_with_lf,
};
use crate::core::boot::PackState;

const HOT_EMPTY_MARKER: &str = ",\"hot\":[],\"ready\":[";
const HOT_OPEN_PREFIX: &str = ",\"hot\":[";
/// Shortest possible serialized `BootHotItem`: `{"id":"","kind":"file","text":"","heat":0}` (42 B).
const MIN_HOT_ITEM_BYTES: usize = 42;

/// Per-request cache of serialized `ordinary` hot items reused across Pass 1 (`truncated: false`)
/// and Pass 2 (`truncated: true`) so no candidate is serialized twice.
pub(crate) struct PreparedHotCache {
    entries: Vec<Option<String>>,
}

impl PreparedHotCache {
    pub(crate) fn new(len: usize) -> Self {
        let mut entries = Vec::with_capacity(len);
        entries.resize_with(len, || None);
        Self { entries }
    }

    fn take_entry(&mut self, idx: usize) -> Option<String> {
        self.entries.get_mut(idx)?.take()
    }

    fn store_entry(&mut self, idx: usize, json: String) {
        if let Some(slot) = self.entries.get_mut(idx) {
            *slot = Some(json);
        }
    }

    fn json_at(&self, idx: usize) -> Option<&str> {
        self.entries.get(idx)?.as_deref()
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

    fn cannot_fit_any_more(&self, budget: EffectiveBudget) -> bool {
        let sep_byte = usize::from(self.hot_count > 0);
        let min_bytes = self.cur_bytes.saturating_add(MIN_HOT_ITEM_BYTES + sep_byte);
        min_bytes > budget.bytes || min_bytes.div_ceil(4) > budget.tokens
    }

    fn try_accept(&mut self, json_len: usize, budget: EffectiveBudget) -> bool {
        let added_bytes = json_len + usize::from(self.hot_count > 0);
        let cand_bytes = self.cur_bytes.saturating_add(added_bytes);
        if cand_bytes > budget.bytes || cand_bytes.div_ceil(4) > budget.tokens {
            return false;
        }
        self.cur_bytes = cand_bytes;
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
        debug_assert_eq!(count_tokens(&out), self.cur_bytes.div_ceil(4));
        Some(out)
    }
}

/// Packs ranked `ordinary` hot items in strict greedy priority order using exact incremental
/// `bytes/4` token accounting. Returns early when `early_exit_on_truncate` is set and any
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
    let mut inc = IncrementalHot::from_shell_and_pins(&shell, &st.data.hot)?;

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
        let min_total = inc.cur_bytes.saturating_add(min_item_bytes);
        let json = if let Some(existing) = cache.take_entry(idx) {
            existing
        } else if min_total > st.budget.bytes || min_total.div_ceil(4) > st.budget.tokens {
            st.truncated = true;
            if early_exit_on_truncate {
                return Ok(());
            }
            continue;
        } else {
            serde_json::to_string(item).map_err(|_| {
                DomainError::new(ErrorCode::InternalError, "boot item encode failed")
            })?
        };
        if inc.try_accept(json.len(), st.budget) {
            cache.store_entry(idx, json);
            accepted.push(idx);
        } else {
            st.truncated = true;
            if early_exit_on_truncate {
                cache.store_entry(idx, json);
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
            // ~1,280 bytes (well under 16 KiB byte cap) but >256 bytes/4 tokens so rejection
            // happens strictly on the token branch (`inc.try_accept == false`).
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
        }
    }
}
