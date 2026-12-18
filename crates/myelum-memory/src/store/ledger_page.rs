//! Shared bounded keyset-paginated list packing: filter digests, cursor validation and exact
//! budget-fitting page envelopes.

use sha2::{Digest, Sha256};

use crate::contract::{
    CursorPayload, DomainError, EffectiveBudget, EnvelopeMeasurement, EnvelopeOk, ErrorCode,
    ErrorDetails, MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS, WIRE_VERSION, decode_cursor, encode_cursor,
    encode_envelope_if_fits, encode_envelope_with_lf,
};

/// Computes a short deterministic filter digest for cursor binding.
#[must_use]
pub fn digest_filter(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0u8]);
    }
    hex::encode(h.finalize())[..16].to_owned()
}

/// Validates an optional opaque cursor against expected operation, filters, snapshot, and time.
pub fn validate_cursor_if_present(
    cursor: Option<&str>,
    expected_op: &str,
    expected_filter: &str,
    expected_snapshot: Option<&str>,
    expected_as_of: Option<i64>,
) -> Result<Option<String>, DomainError> {
    let Some((key, parsed_as_of)) =
        validate_cursor_pinning_as_of(cursor, expected_op, expected_filter, expected_snapshot)?
    else {
        return Ok(None);
    };
    if parsed_as_of != expected_as_of {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "cursor does not match operation, filters, snapshot, or timestamp",
        ));
    }
    Ok(Some(key))
}

/// Validates an optional opaque cursor against expected operation, filters, and snapshot while
/// returning the cursor's pinned `as_of` timestamp (if any) so callers like `memory_search` can
/// evaluate every page against the exact timestamp encoded on page 1.
pub fn validate_cursor_pinning_as_of(
    cursor: Option<&str>,
    expected_op: &str,
    expected_filter: &str,
    expected_snapshot: Option<&str>,
) -> Result<Option<(String, Option<i64>)>, DomainError> {
    let Some(tok) = cursor else {
        return Ok(None);
    };
    let parsed = decode_cursor(tok)
        .map_err(|_| DomainError::new(ErrorCode::StaleCursor, "malformed or invalid cursor"))?;
    if parsed.op != expected_op
        || parsed.filter_hash != expected_filter
        || parsed.snapshot.as_deref() != expected_snapshot
    {
        return Err(DomainError::new(
            ErrorCode::StaleCursor,
            "cursor does not match operation, filters, snapshot, or timestamp",
        ));
    }
    Ok(Some((parsed.key, parsed.as_of)))
}

/// Packs a bounded keyset-paginated list envelope, honoring exact full-envelope token/byte ceilings
/// and advancing cursor over delivered or trailing examined keys; returns `BudgetTooSmall` if even
/// 1 item cannot fit on an empty page.
pub fn pack_paged_list<T, D, FC, FD>(
    candidates: Vec<(String, T)>,
    limit: usize,
    budget: EffectiveBudget,
    make_cursor: FC,
    make_data: FD,
) -> Result<String, DomainError>
where
    T: Clone + serde::Serialize,
    D: serde::Serialize,
    FC: Fn(&str) -> CursorPayload,
    FD: Fn(Vec<T>, Option<String>) -> D,
{
    pack_paged_list_with_tail(candidates, limit, None, budget, make_cursor, make_data)
}

/// Variant of `pack_paged_list` that accepts an optional `trailing_cursor_key` for windows where
/// unexamined candidates remain beyond `candidates` (including when all examined items were skipped).
pub fn pack_paged_list_with_tail<T, D, FC, FD>(
    mut candidates: Vec<(String, T)>,
    limit: usize,
    trailing_cursor_key: Option<String>,
    budget: EffectiveBudget,
    make_cursor: FC,
    make_data: FD,
) -> Result<String, DomainError>
where
    T: Clone + serde::Serialize,
    D: serde::Serialize,
    FC: Fn(&str) -> CursorPayload,
    FD: Fn(Vec<T>, Option<String>) -> D,
{
    let more_beyond_limit = candidates.len() > limit;
    if candidates.len() > limit {
        candidates.truncate(limit);
    }
    if candidates.is_empty() {
        return encode_empty_paged_envelope(
            trailing_cursor_key.as_deref(),
            budget,
            make_cursor,
            make_data,
        );
    }

    let total = candidates.len();
    let take_max = byte_viable_take_max(&candidates, budget.bytes, &make_data)?;
    let build_env = |take: usize| -> Result<EnvelopeOk<D>, DomainError> {
        let clipped_by_budget = take < total;
        let has_more = more_beyond_limit || clipped_by_budget || trailing_cursor_key.is_some();
        let next_cursor =
            if has_more {
                let cursor_key = if clipped_by_budget || more_beyond_limit {
                    candidates[take - 1].0.as_str()
                } else {
                    trailing_cursor_key
                        .as_deref()
                        .unwrap_or(candidates[take - 1].0.as_str())
                };
                Some(encode_cursor(&make_cursor(cursor_key)).map_err(|_| {
                    DomainError::new(ErrorCode::InternalError, "cursor encode failed")
                })?)
            } else {
                None
            };
        let items: Vec<T> = candidates[..take].iter().map(|(_, v)| v.clone()).collect();
        Ok(EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: make_data(items, next_cursor),
            truncated: has_more,
        })
    };
    let try_build_page = |take: usize| -> Result<Option<String>, DomainError> {
        let env = build_env(take)?;
        encode_envelope_if_fits(&env, budget)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "list encode failed"))
    };
    // The full no-cursor final page can be smaller than any clipped page: try it first.
    let final_page = !more_beyond_limit && trailing_cursor_key.is_none();
    if final_page
        && take_max == total
        && let Some(encoded) = try_build_page(total)?
    {
        return Ok(encoded);
    }
    // Every remaining prefix carries a cursor whose length depends on the last item's sort key,
    // so fitting is not strictly monotone in `take`. First tighten the upper bound via O(log N)
    // binary search on the strictly monotone cursor-free lower bound (`next_cursor: None` always
    // uses strictly fewer bytes and tokens than `Some(cursor)`), then scan downward from that
    // tight ceiling to preserve 100% exactness under variable-length cursors.
    let clipped_hi = take_max.min(total - usize::from(final_page));
    let tight_hi =
        binary_search_no_cursor_upper_bound(&candidates, clipped_hi, budget, &make_data)?;
    for take in (1..=tight_hi).rev() {
        if let Some(encoded) = try_build_page(take)? {
            return Ok(encoded);
        }
    }
    let single_env = build_env(1)?;
    let (_, meas) = encode_envelope_with_lf(&single_env)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "list encode failed"))?;
    Err(budget_too_small(meas, "next item exceeds requested budget"))
}

/// Binary-searches `0..=upper` for the largest prefix whose cursor-free `truncated:true`
/// envelope fits `budget`. Because omitting `nextCursor` strictly reduces both bytes and tokens
/// and prefix size is monotone, no `take > result` can ever fit with a cursor.
fn binary_search_no_cursor_upper_bound<T, D, FD>(
    candidates: &[(String, T)],
    upper: usize,
    budget: EffectiveBudget,
    make_data: &FD,
) -> Result<usize, DomainError>
where
    T: Clone + serde::Serialize,
    D: serde::Serialize,
    FD: Fn(Vec<T>, Option<String>) -> D,
{
    if upper <= 4 {
        return Ok(upper);
    }
    let mut lo = 0usize;
    let mut hi = upper;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let items: Vec<T> = candidates[..mid].iter().map(|(_, v)| v.clone()).collect();
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: make_data(items, None),
            truncated: true,
        };
        let fits_mid = encode_envelope_if_fits(&env, budget)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "list encode failed"))?
            .is_some();
        if fits_mid {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Ok(lo)
}

/// Precomputes each item's serialized byte length once and returns the largest prefix length
/// whose lower-bound envelope bytes can fit `budget_bytes`. The bound charges the empty
/// `truncated:true` envelope without a cursor plus trailing LF, cumulative item bytes, and `k-1`
/// separators; real cursors and `truncated:false` only add bytes, so this never over-charges.
/// Computing bytes directly avoids cold BPE initialization when bytes already prove fit.
fn byte_viable_take_max<T, D, FD>(
    candidates: &[(String, T)],
    budget_bytes: usize,
    make_data: &FD,
) -> Result<usize, DomainError>
where
    T: serde::Serialize,
    D: serde::Serialize,
    FD: Fn(Vec<T>, Option<String>) -> D,
{
    let empty_env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data: make_data(Vec::new(), None),
        truncated: true,
    };
    let empty_bytes = serde_json::to_string(&empty_env)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "list encode failed"))?
        .len()
        .saturating_add(1);
    let mut take_max = 0usize;
    let mut cum_bytes = empty_bytes;
    for (idx, (_, item)) in candidates.iter().enumerate() {
        let item_bytes = serde_json::to_string(item)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "list item encode failed"))?
            .len();
        let separator = usize::from(idx > 0);
        cum_bytes = cum_bytes
            .saturating_add(item_bytes)
            .saturating_add(separator);
        if cum_bytes > budget_bytes {
            break;
        }
        take_max = idx + 1;
    }
    Ok(take_max)
}

/// Builds a `BudgetTooSmall` error carrying retry hints clamped to wire budget floors.
fn budget_too_small(meas: EnvelopeMeasurement, message: &str) -> DomainError {
    DomainError::new(ErrorCode::BudgetTooSmall, message).with_details(ErrorDetails {
        needed_tokens: Some(meas.tokens.max(MIN_BUDGET_TOKENS)),
        needed_bytes: Some(meas.bytes.max(MIN_BUDGET_BYTES)),
        ..ErrorDetails::default()
    })
}

fn encode_empty_paged_envelope<T, D, FC, FD>(
    trailing_key: Option<&str>,
    budget: EffectiveBudget,
    make_cursor: FC,
    make_data: FD,
) -> Result<String, DomainError>
where
    D: serde::Serialize,
    FC: Fn(&str) -> CursorPayload,
    FD: Fn(Vec<T>, Option<String>) -> D,
{
    let next_cursor = trailing_key
        .map(|k| {
            encode_cursor(&make_cursor(k))
                .map_err(|_| DomainError::new(ErrorCode::InternalError, "cursor encode failed"))
        })
        .transpose()?;
    let env = EnvelopeOk {
        v: WIRE_VERSION,
        ok: true,
        data: make_data(Vec::new(), next_cursor.clone()),
        truncated: next_cursor.is_some(),
    };
    if let Some(encoded) = encode_envelope_if_fits(&env, budget)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "list encode failed"))?
    {
        return Ok(encoded);
    }
    let (_, meas) = encode_envelope_with_lf(&env)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "list encode failed"))?;
    Err(budget_too_small(meas, "empty response exceeds budget"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test assertions fail loudly")]
mod tests {
    use super::*;
    use crate::contract::{count_tokens, fits};
    use proptest::prelude::*;
    use serde::Serialize;

    #[derive(Debug, Clone, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct TestPageItem {
        id: String,
        epic: String,
        title: String,
        priority: u8,
        owner: Option<String>,
        neighbors: Vec<String>,
    }

    #[derive(Debug, Clone, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct TestPageData {
        snapshot: String,
        items: Vec<TestPageItem>,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    }

    fn make_cursor_for(snap: &str, filter: &str, key: &str) -> CursorPayload {
        CursorPayload {
            v: 1,
            op: "ready".to_owned(),
            filter_hash: filter.to_owned(),
            snapshot: Some(snap.to_owned()),
            as_of: None,
            incarnation: None,
            generation: None,
            epoch: None,
            key: key.to_owned(),
        }
    }

    /// Independent reference oracle: exhaustively evaluates every prefix `1..=total` and returns
    /// the largest fitting prefix `(take, encoded)`, or `None` when no prefix fits.
    fn exhaustive_oracle(
        candidates: &[(String, TestPageItem)],
        limit: usize,
        trailing: Option<&str>,
        budget: EffectiveBudget,
        snap: &str,
        filter: &str,
    ) -> Option<(usize, String)> {
        let more_beyond = candidates.len() > limit;
        let capped = &candidates[..candidates.len().min(limit)];
        let total = capped.len();
        let mut best = None;
        for take in 1..=total {
            let clipped = take < total;
            let has_more = more_beyond || clipped || trailing.is_some();
            let cursor_key = if clipped || more_beyond {
                capped[take - 1].0.as_str()
            } else {
                trailing.unwrap_or(capped[take - 1].0.as_str())
            };
            let next_cursor = has_more
                .then(|| encode_cursor(&make_cursor_for(snap, filter, cursor_key)).unwrap());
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
            let (encoded, meas) = encode_envelope_with_lf(&env).unwrap();
            if fits(meas, budget) {
                best = Some((take, encoded));
            }
        }
        best
    }

    fn test_pair(id: &str, prio: u8) -> (String, TestPageItem) {
        (
            format!("{}:{id}", 3u8.saturating_sub(prio)),
            TestPageItem {
                id: id.to_owned(),
                epic: "E".to_owned(),
                title: "x".to_owned(),
                priority: prio,
                owner: None,
                neighbors: Vec::new(),
            },
        )
    }

    #[test]
    fn non_monotone_three_story_555_byte_witness_returns_two_items() {
        let snap = "a".repeat(64);
        let filter = digest_filter(&["", "0"]);
        let long_id = "B".repeat(64);
        let pairs = vec![test_pair(&long_id, 3), test_pair("C", 2), test_pair("D", 1)];
        let budget = EffectiveBudget {
            tokens: 32_768,
            bytes: 555,
        };
        let expected = exhaustive_oracle(&pairs, 2, None, budget, &snap, &filter)
            .expect("2-item prefix with short cursor must fit 555 bytes");
        assert_eq!(expected.0, 2);
        assert_eq!(expected.1.len(), 552);

        let actual = pack_paged_list(
            pairs,
            2,
            budget,
            |k| make_cursor_for(&snap, &filter, k),
            |items, next_cursor| TestPageData {
                snapshot: snap.clone(),
                items,
                next_cursor,
            },
        )
        .expect("packer must cross the 1-item non-monotone gap");
        assert_eq!(actual, expected.1);
    }

    proptest! {
        #[test]
        fn proptest_pack_paged_list_matches_exhaustive_prefix_oracle(
            key_lens in prop::collection::vec(1usize..=80, 1..=12),
            limit in 1usize..=12,
            has_trailing in any::<bool>(),
            budget_bytes in 320usize..=1600,
            budget_tokens in 90usize..=600,
        ) {
            let snap = "0".repeat(64);
            let filter = "0123456789abcdef";
            let pairs: Vec<(String, TestPageItem)> = key_lens
                .into_iter()
                .enumerate()
                .map(|(i, klen)| {
                    let id = format!("S{i}");
                    let key = format!("{i:02}:{}", "k".repeat(klen));
                    (
                        key,
                        TestPageItem {
                            id,
                            epic: "E".to_owned(),
                            title: "t".to_owned(),
                            priority: 1,
                            owner: None,
                            neighbors: Vec::new(),
                        },
                    )
                })
                .collect();
            let trailing = has_trailing.then(|| "zz:tail".to_owned());
            let budget = EffectiveBudget {
                tokens: budget_tokens,
                bytes: budget_bytes,
            };
            let expected = exhaustive_oracle(
                &pairs,
                limit,
                trailing.as_deref(),
                budget,
                &snap,
                filter,
            );
            let actual = pack_paged_list_with_tail(
                pairs,
                limit,
                trailing,
                budget,
                |k| make_cursor_for(&snap, filter, k),
                |items, next_cursor| TestPageData {
                    snapshot: snap.clone(),
                    items,
                    next_cursor,
                },
            );
            match (expected, actual) {
                (Some((_, exp_json)), Ok(got_json)) => {
                    prop_assert_eq!(got_json.len(), exp_json.len());
                    prop_assert_eq!(&got_json, &exp_json);
                    prop_assert!(count_tokens(&exp_json) <= budget.tokens);
                    prop_assert!(exp_json.len() <= budget.bytes);
                }
                (None, Err(err)) => {
                    prop_assert_eq!(err.code, ErrorCode::BudgetTooSmall);
                }
                (exp, got) => {
                    prop_assert!(false, "oracle/packer mismatch: oracle={exp:?} got={got:?}");
                }
            }
        }
    }
}
