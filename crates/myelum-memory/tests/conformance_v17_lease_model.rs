//! Bounded lease state-machine exploration against an independent reference oracle.
//!
//! This checks the pure `core::activity` functions only. It does not open SQLite; the
//! real dispatcher replay is in `conformance_v17_lease_sqlite.rs`. The alphabet is the
//! 15 actions in `Action::ALL`, and the graph is explored to `MAX_DEPTH` actions per
//! trace (deduplicating identical states, not truncating a single hand-written trace).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "model assertions name the failing trace and action"
)]

mod v17_lease_common;

use std::collections::{BTreeSet, VecDeque};

use v17_lease_common::{Action, Expected, MAX_DEPTH, ModelState};

const MAX_STATES: usize = 50_000;

fn coverage(expected: Expected) -> &'static str {
    match expected {
        Expected::TimeAdvanced => "time",
        Expected::GrantFresh => "grant-fresh",
        Expected::ExpireAndGrant => "expire-and-grant",
        Expected::AlreadyClaimed => "already-claimed",
        Expected::ClockSkew => "clock-skew",
        Expected::BeatAdvance { .. } => "beat-advance",
        Expected::BeatReplay { .. } => "beat-replay",
        Expected::IdempotencyMismatch => "idempotency-mismatch",
        Expected::InvalidTransition => "invalid-transition",
        Expected::LeaseLost => "lease-lost",
        Expected::Released => "released",
        Expected::RolledBack => "rolled-back",
    }
}

#[test]
fn v17_lease_oracle_explores_every_action_trace_to_depth_five() {
    let initial = ModelState::new();
    let mut queue = VecDeque::from([(initial.clone(), Vec::<Action>::new())]);
    let mut seen = BTreeSet::from([initial]);
    let mut covered = BTreeSet::new();
    let mut transitions = 0_usize;

    while let Some((state, trace)) = queue.pop_front() {
        if trace.len() == MAX_DEPTH {
            continue;
        }
        for action in Action::ALL {
            let (expected, next) = state.step(action);
            let observed = state.observe_pure(action);
            assert_eq!(
                observed, expected,
                "pure divergence at trace {trace:?} action {action:?}"
            );
            covered.insert(coverage(expected));
            transitions += 1;

            if matches!(expected, Expected::Released | Expected::RolledBack) {
                assert!(
                    next.lease.is_none(),
                    "release/rollback kept a lease: {trace:?} {action:?}"
                );
            }
            if matches!(
                expected,
                Expected::GrantFresh | Expected::ExpireAndGrant | Expected::BeatAdvance { .. }
            ) {
                assert!(
                    next.lease.is_some(),
                    "successful lease action produced no lease: {trace:?} {action:?}"
                );
            }
            if seen.insert(next.clone()) {
                assert!(
                    seen.len() <= MAX_STATES,
                    "state bound exceeded before depth {MAX_DEPTH}: {}",
                    seen.len()
                );
                let mut next_trace = trace.clone();
                next_trace.push(action);
                queue.push_back((next, next_trace));
            }
        }
    }

    // A non-vacuous run: every decision family must be reachable within the horizon.
    for required in [
        "time",
        "grant-fresh",
        "expire-and-grant",
        "already-claimed",
        "clock-skew",
        "beat-advance",
        "beat-replay",
        "idempotency-mismatch",
        "invalid-transition",
        "lease-lost",
        "released",
        "rolled-back",
    ] {
        assert!(
            covered.contains(required),
            "depth {MAX_DEPTH} never reached {required}; covered={covered:?}"
        );
    }
    assert!(
        transitions > 1_000,
        "exploration was suspiciously shallow: {transitions} transitions"
    );
}
