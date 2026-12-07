//! Pure lease liveness, fencing, heartbeat sequence, and clock-skew state machine.

use crate::contract::{
    CanonicalValue, ClaimArgs, ClaimHealthStats, ClaimState, DEFAULT_BOOT_TOKENS, DomainError,
    ErrorCode, ErrorDetails, LeaseMode, StatusHealth, canonical_obj, format_utc_timestamp,
};
use crate::core::ledger::hash_domain;

/// Grace period (24 hours) past `expires_at` before stale claims are auto-swept on claim writes.
pub const STALE_CLAIM_AUTO_PRUNE_GRACE_SECS: i64 = 86_400;

/// Pin-budget warning threshold (`2048` tokens = 50% of default `4096` boot budget).
pub const BOOT_PIN_WARNING_THRESHOLD_TOKENS: u64 = (DEFAULT_BOOT_TOKENS / 2) as u64;

/// Computes the canonical idempotency digest for a `claim` request.
///
/// Preserves the v1.0 preimage when `args.ttl_seconds` is `None`, and includes `"ttlSeconds"`
/// when `Some` so conflicting TTL overrides under the same `requestId` fail idempotency checks.
#[must_use]
pub fn hash_claim_request(args: &ClaimArgs, worktree: &str) -> [u8; 32] {
    let mut val = canonical_obj([
        ("harness", CanonicalValue::String(args.harness.clone())),
        (
            "leaseMode",
            CanonicalValue::String(args.lease_mode.as_str().to_owned()),
        ),
        ("model", CanonicalValue::String(args.model.clone())),
        ("run", CanonicalValue::String(args.run.clone())),
        ("session", CanonicalValue::String(args.session.clone())),
        ("story", CanonicalValue::String(args.story.clone())),
        ("turn", CanonicalValue::String(args.turn.clone())),
        ("worktree", CanonicalValue::String(worktree.to_owned())),
    ]);
    if let (CanonicalValue::Object(map), Some(ttl)) = (&mut val, args.ttl_seconds) {
        map.insert("ttlSeconds".to_owned(), CanonicalValue::Int(ttl));
    }
    hash_domain("engram.v1.request.claim", &val)
}

/// Live mutable row stored in `claim_heads` for `(epoch, story)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveClaimRow {
    pub epoch: i64,
    pub story: String,
    pub claim_id: i64,
    pub run: String,
    pub turn: String,
    pub session: String,
    pub harness: String,
    pub model: String,
    pub worktree: String,
    pub lease_mode: LeaseMode,
    pub last_heartbeat_at: i64,
    pub expires_at: i64,
    pub beat_seq: u64,
    pub last_beat_model: Option<String>,
}

/// Decision produced by evaluating a new `claim` attempt against an optional existing head row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimDecision {
    /// No active row existed; grant immediately.
    GrantFresh,
    /// An existing fence expired (`now >= expires_at`); emit `expired(old_claim_id)` then grant.
    ExpireAndGrant { expired_claim_id: i64 },
}

/// Evaluates whether a new `claim` can acquire `(epoch, story)` at `now_secs`.
pub fn evaluate_claim_acquisition(
    existing: Option<&LiveClaimRow>,
    now_secs: i64,
) -> Result<ClaimDecision, DomainError> {
    let Some(row) = existing else {
        return Ok(ClaimDecision::GrantFresh);
    };
    if now_secs < row.last_heartbeat_at {
        return Err(DomainError::new(
            ErrorCode::ClockSkew,
            "system clock moved behind last heartbeat; takeover frozen until clock recovers or operator revokes",
        ));
    }
    if now_secs < row.expires_at {
        return Err(
            DomainError::new(ErrorCode::AlreadyClaimed, "story is currently claimed").with_details(
                ErrorDetails {
                    holder: Some(format!("{}:{}", row.harness, row.session)),
                    expires_at: Some(format_utc_timestamp(row.expires_at)),
                    ..ErrorDetails::default()
                },
            ),
        );
    }
    Ok(ClaimDecision::ExpireAndGrant {
        expired_claim_id: row.claim_id,
    })
}

/// Decision produced by evaluating a `heartbeat` against the live row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeartbeatDecision {
    /// Exact replay of the last accepted beat sequence without extending TTL.
    ReplayWithoutExtend { expires_at: i64 },
    /// Accepted next monotonic sequence; updates expiry and optionally emits `model_changed`.
    Advance {
        new_expires_at: i64,
        new_model: String,
        model_changed: bool,
    },
}

/// Validated inputs for evaluating one `heartbeat` transition.
#[derive(Debug, Clone, Copy)]
pub struct HeartbeatInput<'a> {
    pub claim_id: i64,
    pub run: &'a str,
    pub beat_seq: u64,
    pub incoming_model: Option<&'a str>,
    pub ttl_override: Option<i64>,
    pub now_secs: i64,
}

/// Evaluates a `heartbeat` transition (`ARCHITECTURE.md:113, 115`).
///
/// Precedence:
/// 1. Row must exist and match `(claim_id, run)`.
/// 2. Backward clock jump (`now < last_heartbeat_at`) freezes renewal (`ClockSkew`).
/// 3. Expiry check (`now >= expires_at`) runs **before** sequence replay (`LeaseLost`).
/// 4. `beat_seq == row.beat_seq` replays only if payload model and effective TTL match, without
///    extending TTL (omitted `ttlSeconds` and an explicit value equal to `lease_mode.ttl_seconds()`
///    share the same effective TTL).
/// 5. `beat_seq == row.beat_seq + 1` advances expiry by `ttl_override` or `lease_mode.ttl_seconds()`.
/// 6. Any older or skipped sequence is rejected.
pub fn evaluate_heartbeat(
    existing: Option<&LiveClaimRow>,
    input: HeartbeatInput<'_>,
) -> Result<HeartbeatDecision, DomainError> {
    let Some(row) = existing else {
        return Err(DomainError::new(
            ErrorCode::LeaseLost,
            "claim does not exist in current epoch",
        ));
    };
    if row.claim_id != input.claim_id || row.run != input.run {
        return Err(DomainError::new(
            ErrorCode::LeaseLost,
            "claim fence or run does not match current holder",
        ));
    }
    if input.now_secs < row.last_heartbeat_at {
        return Err(DomainError::new(
            ErrorCode::ClockSkew,
            "system clock moved behind last heartbeat; renewal frozen",
        ));
    }
    if input.now_secs >= row.expires_at {
        return Err(DomainError::new(
            ErrorCode::LeaseLost,
            "claim lease has expired",
        ));
    }
    let normalized_model = input
        .incoming_model
        .map(str::to_owned)
        .unwrap_or_else(|| "unknown".to_owned());
    let effective_ttl = input
        .ttl_override
        .unwrap_or_else(|| row.lease_mode.ttl_seconds());

    if input.beat_seq == row.beat_seq {
        if row.last_beat_model.as_deref() != Some(normalized_model.as_str()) {
            return Err(DomainError::new(
                ErrorCode::IdempotencyMismatch,
                "replayed beatSeq carries a different model payload",
            ));
        }
        let recorded_ttl = row.expires_at.saturating_sub(row.last_heartbeat_at);
        if recorded_ttl != effective_ttl {
            return Err(DomainError::new(
                ErrorCode::IdempotencyMismatch,
                "replayed beatSeq carries a different ttlSeconds payload",
            ));
        }
        return Ok(HeartbeatDecision::ReplayWithoutExtend {
            expires_at: row.expires_at,
        });
    }

    let next_seq = row
        .beat_seq
        .checked_add(1)
        .filter(|&seq| seq <= i64::MAX as u64);
    if Some(input.beat_seq) != next_seq {
        let mut allowed = vec![format!("{} (replay)", row.beat_seq)];
        if let Some(next) = next_seq {
            allowed.push(next.to_string());
        }
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            "heartbeat beatSeq must advance monotonically by 1",
        )
        .with_transition(format!("beatSeq={}", row.beat_seq), allowed, None));
    }

    let model_changed = row.model != normalized_model;
    let new_expires_at = input.now_secs.checked_add(effective_ttl).ok_or_else(|| {
        DomainError::new(
            ErrorCode::ClockSkew,
            "system clock out of representable timestamp range",
        )
    })?;
    Ok(HeartbeatDecision::Advance {
        new_expires_at,
        new_model: normalized_model,
        model_changed,
    })
}

/// Validates an explicit `release` or atomic `commit.releaseClaim` against an unexpired fence.
pub fn validate_fenced_release(
    existing: Option<&LiveClaimRow>,
    claim_id: i64,
    run: &str,
    now_secs: i64,
) -> Result<(), DomainError> {
    let Some(row) = existing else {
        return Err(DomainError::new(
            ErrorCode::LeaseLost,
            "claim does not exist in current epoch",
        ));
    };
    if row.claim_id != claim_id || row.run != run {
        return Err(DomainError::new(
            ErrorCode::LeaseLost,
            "claim fence or run does not match current holder",
        ));
    }
    if now_secs < row.last_heartbeat_at {
        return Err(DomainError::new(
            ErrorCode::ClockSkew,
            "system clock moved behind last heartbeat",
        ));
    }
    if now_secs >= row.expires_at {
        return Err(DomainError::new(
            ErrorCode::LeaseLost,
            "claim lease has already expired",
        ));
    }
    Ok(())
}

/// Computes live claim state (`active` vs `stale`) at observation time `observed_at`.
#[must_use]
pub const fn compute_claim_state(expires_at: i64, observed_at: i64) -> ClaimState {
    if observed_at < expires_at {
        ClaimState::Active
    } else {
        ClaimState::Stale
    }
}

/// Returns `true` when a `claim_heads` row is safely prunable at `now_secs` with `grace_secs`.
///
/// Honors the backward-clock-skew invariant (`now_secs >= last_heartbeat_at`) so uncertain time
/// never expires or sweeps a live lease.
#[must_use]
pub const fn is_claim_prunable(row: &LiveClaimRow, now_secs: i64, grace_secs: i64) -> bool {
    let grace = if grace_secs < 0 { 0 } else { grace_secs };
    now_secs >= row.last_heartbeat_at && now_secs >= row.expires_at.saturating_add(grace)
}

/// Raw claim lifecycle counts aggregated from `activity_events`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClaimActivityCounts {
    pub claimed: u64,
    pub released: u64,
    pub revoked: u64,
    pub expired: u64,
}

/// Draft and dispute counts over HEAD's active memories (v1.6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReviewQueueCounts {
    /// All active drafts, expired ones included.
    pub drafts: u64,
    /// Drafts already expired at the status time.
    pub expired_drafts: u64,
    pub disputed_memories: u64,
}

/// Pure inputs for deriving `engram status` adoption and lease-health telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusHealthInput {
    pub active_memories: u64,
    pub pinned_memories: u64,
    pub pinned_tokens: u64,
    pub open_handoffs: u64,
    pub latest_handoff_at: Option<i64>,
    pub claims: ClaimActivityCounts,
    pub queue: ReviewQueueCounts,
}

fn rounded_pct(numerator: u128, denominator: u128) -> u8 {
    if denominator == 0 {
        return 100;
    }
    let rounded = numerator
        .saturating_mul(100)
        .saturating_add(denominator / 2)
        / denominator;
    u8::try_from(rounded.min(100)).unwrap_or(100)
}

/// Derives `StatusHealth` counters, explicit release / non-expired rates, and operator hints.
#[must_use]
pub fn compute_status_health(input: StatusHealthInput) -> StatusHealth {
    let total = u128::from(input.claims.claimed);
    let released = u128::from(input.claims.released);
    let non_expired = released.saturating_add(u128::from(input.claims.revoked));
    let clean_rate_pct = rounded_pct(released, total);
    let non_expired_rate_pct = rounded_pct(non_expired, total);
    let mut hints = Vec::new();
    if input.active_memories < 5 {
        hints.push(
            "Low memory capture (<5 active memories): use 'engram remember' to persist findings and decisions."
                .to_owned(),
        );
    }
    if input.open_handoffs == 0 {
        hints.push(
            "No open handoff checkpoint: run 'engram handoff-save --notes ...' before session resets."
                .to_owned(),
        );
    }
    if input.claims.claimed > 0
        && u128::from(input.claims.expired).saturating_mul(100)
            > u128::from(input.claims.claimed).saturating_mul(15)
    {
        hints.push(
            "High lease expiry rate (>15%): pass '--ttl <seconds>' for long tasks and release claims via 'commit --release-claim' or 'engram release' on abort."
                .to_owned(),
        );
    }
    if input.claims.claimed > 0 && input.claims.released == 0 && input.claims.revoked > 0 {
        hints.push(
            "No explicit claim releases recorded (all closed leases were revoked): pass '--release-claim' on commit or call 'engram release'."
                .to_owned(),
        );
    }
    if input.queue.drafts > 0 {
        hints.push(format!(
            "{} drafts await review: engram admin review",
            input.queue.drafts
        ));
    }
    let boot_budget_tokens = DEFAULT_BOOT_TOKENS as u64;
    if input.pinned_tokens > BOOT_PIN_WARNING_THRESHOLD_TOKENS {
        hints.push(format!(
            "Pinned memories use {}/{boot_budget_tokens} tokens (>50% of default boot budget): unpin stale findings/blockers with 'engram unpin --id <ID>'.",
            input.pinned_tokens
        ));
    }
    StatusHealth {
        active_memories: input.active_memories,
        pinned_memories: input.pinned_memories,
        pinned_count: input.pinned_memories,
        pinned_tokens: input.pinned_tokens,
        boot_budget_tokens,
        open_handoffs: input.open_handoffs,
        latest_handoff_at: input.latest_handoff_at,
        claims: ClaimHealthStats {
            claimed: input.claims.claimed,
            released: input.claims.released,
            revoked: input.claims.revoked,
            expired: input.claims.expired,
            clean_rate_pct,
            non_expired_rate_pct,
        },
        hints,
        drafts: input.queue.drafts,
        expired_drafts: input.queue.expired_drafts,
        disputed_memories: input.queue.disputed_memories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_claim(last_hb: i64, exp: i64) -> LiveClaimRow {
        LiveClaimRow {
            epoch: 1,
            story: "S42".to_owned(),
            claim_id: 81,
            run: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            turn: "t1".to_owned(),
            session: "sess-1".to_owned(),
            harness: "pi".to_owned(),
            model: "qwen4-max".to_owned(),
            worktree: "wt1".to_owned(),
            lease_mode: LeaseMode::Timer,
            last_heartbeat_at: last_hb,
            expires_at: exp,
            beat_seq: 1,
            last_beat_model: Some("qwen4-max".to_owned()),
        }
    }

    #[test]
    fn expiry_beats_heartbeat_replay_and_clock_skew_freezes_takeover() {
        let row = sample_claim(1000, 1090);
        // Duplicate beat while live -> replay without extend.
        assert_eq!(
            evaluate_heartbeat(
                Some(&row),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row.run,
                    beat_seq: 1,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: None,
                    now_secs: 1050,
                },
            )
            .unwrap(),
            HeartbeatDecision::ReplayWithoutExtend { expires_at: 1090 }
        );
        // Duplicate beat AFTER expiry -> LeaseLost!
        assert_eq!(
            evaluate_heartbeat(
                Some(&row),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row.run,
                    beat_seq: 1,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: None,
                    now_secs: 1090,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::LeaseLost
        );
        // Backward clock jump -> ClockSkew on heartbeat and takeover!
        assert_eq!(
            evaluate_heartbeat(
                Some(&row),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row.run,
                    beat_seq: 2,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: None,
                    now_secs: 999,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::ClockSkew
        );
        assert_eq!(
            evaluate_claim_acquisition(Some(&row), 999)
                .unwrap_err()
                .code,
            ErrorCode::ClockSkew
        );
        // Takeover after expiry succeeds with ExpireAndGrant(81).
        assert_eq!(
            evaluate_claim_acquisition(Some(&row), 1091).unwrap(),
            ClaimDecision::ExpireAndGrant {
                expired_claim_id: 81
            }
        );
    }

    #[test]
    fn skipped_beat_rejected_and_model_change_flagged() {
        let row = sample_claim(1000, 1090);
        assert_eq!(
            evaluate_heartbeat(
                Some(&row),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row.run,
                    beat_seq: 3,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: None,
                    now_secs: 1020,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidTransition
        );
        assert_eq!(
            evaluate_heartbeat(
                Some(&row),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row.run,
                    beat_seq: 2,
                    incoming_model: Some("gpt-6.2-sol"),
                    ttl_override: None,
                    now_secs: 1020,
                },
            )
            .unwrap(),
            HeartbeatDecision::Advance {
                new_expires_at: 1110,
                new_model: "gpt-6.2-sol".to_owned(),
                model_changed: true,
            }
        );
        // Explicit TTL override supersedes lease_mode.ttl_seconds().
        assert_eq!(
            evaluate_heartbeat(
                Some(&row),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row.run,
                    beat_seq: 2,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: Some(1800),
                    now_secs: 1020,
                },
            )
            .unwrap(),
            HeartbeatDecision::Advance {
                new_expires_at: 2820,
                new_model: "qwen4-max".to_owned(),
                model_changed: false,
            }
        );
    }

    #[test]
    fn skipped_beat_names_current_seq_and_allowed_targets() {
        let row = sample_claim(1000, 1090);
        let err = evaluate_heartbeat(
            Some(&row),
            HeartbeatInput {
                claim_id: 81,
                run: &row.run,
                beat_seq: 3,
                incoming_model: Some("qwen4-max"),
                ttl_override: None,
                now_secs: 1020,
            },
        )
        .unwrap_err();
        let details = err.details.expect("transition details");
        assert_eq!(details.current_state.as_deref(), Some("beatSeq=1"));
        assert_eq!(
            details.allowed,
            Some(vec!["1 (replay)".to_owned(), "2".to_owned()])
        );
        assert!(details.hint.is_none());
    }

    #[test]
    fn heartbeat_replay_checks_effective_ttl_identity() {
        // Beat 1 accepted with ttlSeconds=30 at t=1000 (expires 1030).
        let row_30 = sample_claim(1000, 1030);
        // Same effective TTL replays without extending.
        assert_eq!(
            evaluate_heartbeat(
                Some(&row_30),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row_30.run,
                    beat_seq: 1,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: Some(30),
                    now_secs: 1010,
                },
            )
            .unwrap(),
            HeartbeatDecision::ReplayWithoutExtend { expires_at: 1030 }
        );
        // Conflicting explicit TTL (7200) fails with IdempotencyMismatch.
        assert_eq!(
            evaluate_heartbeat(
                Some(&row_30),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row_30.run,
                    beat_seq: 1,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: Some(7200),
                    now_secs: 1010,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::IdempotencyMismatch
        );
        // Omitted TTL (effective 90 != 30) also fails with IdempotencyMismatch.
        assert_eq!(
            evaluate_heartbeat(
                Some(&row_30),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row_30.run,
                    beat_seq: 1,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: None,
                    now_secs: 1010,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::IdempotencyMismatch
        );

        // Beat 1 accepted with default timer TTL (90s): omitted and explicit 90 match.
        let row_90 = sample_claim(1000, 1090);
        assert_eq!(
            evaluate_heartbeat(
                Some(&row_90),
                HeartbeatInput {
                    claim_id: 81,
                    run: &row_90.run,
                    beat_seq: 1,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: Some(90),
                    now_secs: 1010,
                },
            )
            .unwrap(),
            HeartbeatDecision::ReplayWithoutExtend { expires_at: 1090 }
        );
    }

    #[test]
    fn heartbeat_checked_timestamp_and_i64_max_seq_boundaries_never_overflow() {
        let near_max = sample_claim(i64::MAX - 20, i64::MAX);
        assert_eq!(
            evaluate_heartbeat(
                Some(&near_max),
                HeartbeatInput {
                    claim_id: 81,
                    run: &near_max.run,
                    beat_seq: 2,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: Some(30),
                    now_secs: i64::MAX - 10,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::ClockSkew
        );

        let mut max_seq = sample_claim(1000, 1090);
        max_seq.beat_seq = i64::MAX as u64;
        assert_eq!(
            evaluate_heartbeat(
                Some(&max_seq),
                HeartbeatInput {
                    claim_id: 81,
                    run: &max_seq.run,
                    beat_seq: (i64::MAX as u64) + 1,
                    incoming_model: Some("qwen4-max"),
                    ttl_override: None,
                    now_secs: 1010,
                },
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidTransition
        );
    }

    #[test]
    fn status_health_clean_rate_rounding_and_hint_boundaries() {
        let empty = compute_status_health(StatusHealthInput {
            active_memories: 4,
            pinned_memories: 1,
            pinned_tokens: 40,
            open_handoffs: 0,
            latest_handoff_at: None,
            claims: ClaimActivityCounts::default(),
            queue: ReviewQueueCounts::default(),
        });
        assert_eq!(empty.claims.clean_rate_pct, 100);
        assert_eq!(empty.hints.len(), 2);

        // Exact 15% expiry (3/20) does NOT trigger >15% warning; 4/20 (20%) DOES.
        // Revocations are NOT counted as explicit clean releases (`clean_rate_pct`).
        let at_15 = compute_status_health(StatusHealthInput {
            active_memories: 5,
            pinned_memories: 2,
            pinned_tokens: 2048,
            open_handoffs: 1,
            latest_handoff_at: Some(1_795_800_000),
            claims: ClaimActivityCounts {
                claimed: 20,
                released: 15,
                revoked: 2,
                expired: 3,
            },
            queue: ReviewQueueCounts::default(),
        });
        assert_eq!(at_15.claims.clean_rate_pct, 75);
        assert_eq!(at_15.claims.non_expired_rate_pct, 85);
        assert!(at_15.hints.is_empty());

        let over_15 = compute_status_health(StatusHealthInput {
            active_memories: 5,
            pinned_memories: 2,
            pinned_tokens: 100,
            open_handoffs: 1,
            latest_handoff_at: Some(1_795_800_000),
            claims: ClaimActivityCounts {
                claimed: 20,
                released: 14,
                revoked: 2,
                expired: 4,
            },
            queue: ReviewQueueCounts::default(),
        });
        assert_eq!(over_15.claims.clean_rate_pct, 70);
        assert_eq!(over_15.claims.non_expired_rate_pct, 80);
        assert_eq!(over_15.hints.len(), 1);
        assert!(over_15.hints[0].contains("High lease expiry rate"));

        // Revoked-only closure (0 explicit releases, 37 revoked, 13 expired) must report 0% clean.
        let revoked_only = compute_status_health(StatusHealthInput {
            active_memories: 14,
            pinned_memories: 8,
            pinned_tokens: 400,
            open_handoffs: 3,
            latest_handoff_at: Some(1_795_889_280),
            claims: ClaimActivityCounts {
                claimed: 50,
                released: 0,
                revoked: 37,
                expired: 13,
            },
            queue: ReviewQueueCounts::default(),
        });
        assert_eq!(revoked_only.claims.clean_rate_pct, 0);
        assert_eq!(revoked_only.claims.non_expired_rate_pct, 74);
        assert!(
            revoked_only
                .hints
                .iter()
                .any(|h| h.contains("No explicit claim releases"))
        );
    }

    #[test]
    fn status_health_rounding_and_pin_budget_hint_threshold() {
        // Rounding check: 2/3 -> 67, 1/3 -> 33, 7/8 -> 88.
        let r23 = compute_status_health(StatusHealthInput {
            active_memories: 5,
            pinned_memories: 0,
            pinned_tokens: 0,
            open_handoffs: 1,
            latest_handoff_at: Some(10),
            claims: ClaimActivityCounts {
                claimed: 3,
                released: 2,
                revoked: 0,
                expired: 0,
            },
            queue: ReviewQueueCounts::default(),
        });
        assert_eq!(r23.claims.clean_rate_pct, 67);
        assert_eq!(r23.claims.non_expired_rate_pct, 67);

        let over_pin = compute_status_health(StatusHealthInput {
            active_memories: 5,
            pinned_memories: 2,
            pinned_tokens: 2049,
            open_handoffs: 1,
            latest_handoff_at: Some(1_795_800_000),
            claims: ClaimActivityCounts::default(),
            queue: ReviewQueueCounts::default(),
        });
        assert_eq!(over_pin.pinned_count, 2);
        assert_eq!(over_pin.pinned_tokens, 2049);
        assert_eq!(over_pin.boot_budget_tokens, 4096);
        assert_eq!(over_pin.hints.len(), 1);
        assert!(over_pin.hints[0].contains("engram unpin --id <ID>"));
    }
}
