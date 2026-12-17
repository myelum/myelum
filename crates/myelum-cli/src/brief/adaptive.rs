//! Optional helper budget based on observed input reuse, never a cache validity claim.
use super::{Args, Ledger, Policy, Source, Tokenizer, Windows, pack};
use serde_json::{Value, json};
use std::str::FromStr;

#[derive(Clone, Copy, Debug)]
pub(super) struct CacheWindow {
    cached: u64,
    total: u64,
}

impl FromStr for CacheWindow {
    type Err = &'static str;
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (a, b) = raw.split_once('/').ok_or("expected cached/total")?;
        let parse = |s: &str| s.parse::<u64>().map_err(|_| "invalid token count");
        let (cached, total) = (parse(a)?, parse(b)?);
        if cached > total {
            return Err("cached input exceeds total");
        }
        Ok(Self { cached, total })
    }
}

impl CacheWindow {
    pub(super) fn annotate(self, stats: &mut Value, reason: &str, policy: Policy) {
        if policy != Policy::Auto {
            return;
        }
        stats["cache_window"] = json!({"cached":self.cached,"total":self.total});
        let hint = match reason {
            "already_covered" => {
                "Selected ranges match earlier reads. Reuse prior conclusions still supported by them. Check only new requirements or gaps."
            }
            "bundle_delta" => {
                "Only missing ranges follow. Keep prior decisions that still apply. Verify the change and report only new results or blockers unless asked for detail."
            }
            "direct_helpers" | "cross_file" => {
                "Use the evidence once. Batch gaps. Check the change and report results or blockers briefly unless asked for detail."
            }
            _ => return,
        };
        stats["guidance"] = json!(hint);
    }
}
pub(super) fn bundle(
    sources: &[Source],
    lines: &[Vec<&str>],
    args: &Args,
    codec: Tokenizer,
    predictions: &crate::predict::Signals,
    primary: (String, Windows),
) -> (String, Windows, &'static str) {
    let (mut text, mut chosen) = primary;
    let extra = predictions.bundle(&chosen);
    let mut reason = "cross_file";
    if !extra.is_empty() {
        let size = crate::compute::count(codec, &text);
        let budget = args.budget.min(size + (size / 2).min(MAX_CAP));
        let cap = args.cache_window.map_or(MAX_CAP, |w| {
            helper_cap(size, w.total, w.cached, extra.len())
        });
        // Rechecking a previously sent helper must not reopen the
        // speculative budget for unrelated names.
        let ledger = args
            .cache_window
            .and(args.session.as_deref())
            .map(|key| Ledger::open(Some(key)));
        let (prior, new): (Vec<_>, Vec<_>) = extra.into_iter().partition(|h| {
            ledger
                .as_ref()
                .is_some_and(|l| l.touched(&sources[h.file].path, h.start, h.end))
        });
        for (candidates, limit) in [(prior, budget), (new, budget.min(size + cap))] {
            if candidates.is_empty() || limit <= size {
                continue;
            }
            let next = pack(sources, lines, candidates, limit, codec, chosen.clone());
            if !next.0.is_empty() {
                (text, chosen) = next;
                reason = "direct_helpers";
            }
        }
    }
    // Derive the dependency set before subtracting receipts. A helper
    // can change while every caller remains byte-for-byte identical.
    if let Some(session) = args.session.as_deref()
        && let Some(hits) = crate::predict::missing(&chosen, lines, |i| &sources[i].path, session)
    {
        if hits.is_empty() {
            return (String::new(), Windows::new(), "already_covered");
        }
        (text, chosen) = pack(sources, lines, hits, args.budget, codec, Windows::new());
        if text.is_empty() {
            return (text, chosen, "budget_or_layout");
        }
        reason = "bundle_delta";
    }
    (text, chosen, reason)
}

const MAX_CAP: usize = 160;
const UNKNOWN_CAP: usize = 96;

pub(crate) fn helper_cap(
    primary: usize,
    total_input: u64,
    cached_input: u64,
    helpers: usize,
) -> usize {
    if helpers == 0 || cached_input > total_input {
        return 0;
    }
    if total_input == 0 {
        return (primary / 3).min(UNKNOWN_CAP);
    }
    let base = (primary / 2).min(MAX_CAP);
    let total = u128::from(total_input);
    let cached = u128::from(cached_input);
    if cached * 5 >= total * 4 {
        0
    } else if cached * 2 >= total {
        base / 2
    } else {
        base
    }
}

#[cfg(test)]
mod tests {
    use super::helper_cap;

    #[test]
    fn zero_unknown_and_impossible() {
        assert_eq!(helper_cap(400, 100, 0, 0), 0);
        assert_eq!(helper_cap(0, 0, 0, 2), 0);
        assert_eq!(helper_cap(0, 100, 0, 2), 0);
        assert_eq!(helper_cap(285, 0, 0, 2), 95);
        assert_eq!(helper_cap(400, 0, 0, 2), 96);
        assert_eq!(helper_cap(400, 0, 1, 1), 0);
        assert_eq!(helper_cap(400, u64::MAX - 1, u64::MAX, 1), 0);
    }

    #[test]
    fn ratio_and_cap_boundaries() {
        assert_eq!(helper_cap(318, 5, 2, 2), 159);
        assert_eq!(helper_cap(400, 100, 49, 1), 160);
        assert_eq!(helper_cap(400, 100, 50, 1), 80);
        assert_eq!(helper_cap(400, 100, 79, 1), 80);
        assert_eq!(helper_cap(400, 100, 80, 1), 0);
        assert_eq!(helper_cap(10, 100, 50, 3), 2);
        assert_eq!(helper_cap(3, 2, 1, 1), 0);
    }

    #[test]
    fn max_value_overflow_safety() {
        let eighty = (u64::MAX / 5) * 4;
        assert_eq!(helper_cap(usize::MAX, 0, 0, usize::MAX), 96);
        assert_eq!(helper_cap(usize::MAX, u64::MAX, 0, usize::MAX), 160);
        assert_eq!(helper_cap(usize::MAX, u64::MAX, u64::MAX / 2, 1), 160);
        assert_eq!(helper_cap(usize::MAX, u64::MAX, u64::MAX / 2 + 1, 1), 80);
        assert_eq!(helper_cap(usize::MAX, u64::MAX, eighty - 1, 1), 80);
        assert_eq!(helper_cap(usize::MAX, u64::MAX, eighty, 1), 0);
        assert_eq!(helper_cap(usize::MAX, u64::MAX, u64::MAX, 1), 0);
    }
}
