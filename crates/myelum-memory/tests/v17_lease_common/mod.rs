//! A bounded, independent lease state machine shared by the V17 pure and SQLite checks.
//!
//! The model has one story, two holders, one timer TTL, explicit time moves, heartbeat
//! retry/skip/mismatch, release, and rollback/epoch. It never calls product code to decide
//! the next state: `step` computes the reference answer first. `observe_pure` is the only
//! adapter that calls the real pure lease functions, so a model change cannot silently
//! follow the implementation it is meant to check.

#![allow(
    dead_code,
    clippy::excessive_nesting,
    reason = "each integration test compiles this shared module with only its own entry points; table-style transitions stay linear"
)]

use engram::contract::{ErrorCode, LeaseMode};
use engram::core::activity::{
    ClaimDecision, HeartbeatDecision, HeartbeatInput, LiveClaimRow, evaluate_claim_acquisition,
    evaluate_heartbeat, validate_fenced_release,
};

pub const STORY: &str = "S42";
pub const T0: i64 = 1_795_700_000;
pub const TTL: i64 = 90;
pub const CUSTOM_TTL: i64 = 60;
pub const TIME_STEP: i64 = 30;
/// Finite exploration horizon. A trace has at most this many actions.
pub const MAX_DEPTH: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Holder {
    A,
    B,
}

impl Holder {
    pub const ALL: [Self; 2] = [Self::A, Self::B];

    pub const fn run(self) -> &'static str {
        match self {
            Self::A => "bbbb0000-0000-4000-8000-000000000001",
            Self::B => "bbbb0000-0000-4000-8000-000000000002",
        }
    }

    pub const fn session(self) -> &'static str {
        match self {
            Self::A => "session-a",
            Self::B => "session-b",
        }
    }

    pub const fn harness(self) -> &'static str {
        match self {
            Self::A => "pi",
            Self::B => "codex",
        }
    }

    pub const fn model(self) -> &'static str {
        match self {
            Self::A => "model-a",
            Self::B => "model-b",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Claim(Holder),
    BeatNext(Holder),
    BeatNextCustomTtl(Holder),
    BeatReplay(Holder),
    BeatReplayCustomTtl(Holder),
    BeatReplayChangedModel(Holder),
    BeatSkip(Holder),
    Tick,
    Rewind,
    Release(Holder),
    Rollback,
}

impl Action {
    pub const ALL: [Self; 19] = [
        Self::Claim(Holder::A),
        Self::Claim(Holder::B),
        Self::BeatNext(Holder::A),
        Self::BeatNext(Holder::B),
        Self::BeatNextCustomTtl(Holder::A),
        Self::BeatNextCustomTtl(Holder::B),
        Self::BeatReplay(Holder::A),
        Self::BeatReplay(Holder::B),
        Self::BeatReplayCustomTtl(Holder::A),
        Self::BeatReplayCustomTtl(Holder::B),
        Self::BeatReplayChangedModel(Holder::A),
        Self::BeatReplayChangedModel(Holder::B),
        Self::BeatSkip(Holder::A),
        Self::BeatSkip(Holder::B),
        Self::Tick,
        Self::Rewind,
        Self::Release(Holder::A),
        Self::Release(Holder::B),
        Self::Rollback,
    ];

    pub const fn holder(self) -> Option<Holder> {
        match self {
            Self::Claim(h)
            | Self::BeatNext(h)
            | Self::BeatNextCustomTtl(h)
            | Self::BeatReplay(h)
            | Self::BeatReplayCustomTtl(h)
            | Self::BeatReplayChangedModel(h)
            | Self::BeatSkip(h)
            | Self::Release(h) => Some(h),
            Self::Tick | Self::Rewind | Self::Rollback => None,
        }
    }

    pub const fn ttl_override(self) -> Option<i64> {
        match self {
            Self::BeatNextCustomTtl(_) | Self::BeatReplayCustomTtl(_) => Some(CUSTOM_TTL),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Expected {
    TimeAdvanced,
    GrantFresh,
    ExpireAndGrant,
    AlreadyClaimed,
    ClockSkew,
    BeatAdvance { new_expires_at: i64 },
    BeatReplay { expires_at: i64 },
    IdempotencyMismatch,
    InvalidTransition,
    LeaseLost,
    Released,
    RolledBack,
}

impl Expected {
    pub const fn error_code(self) -> Option<ErrorCode> {
        match self {
            Self::AlreadyClaimed => Some(ErrorCode::AlreadyClaimed),
            Self::ClockSkew => Some(ErrorCode::ClockSkew),
            Self::IdempotencyMismatch => Some(ErrorCode::IdempotencyMismatch),
            Self::InvalidTransition => Some(ErrorCode::InvalidTransition),
            Self::LeaseLost => Some(ErrorCode::LeaseLost),
            Self::TimeAdvanced
            | Self::GrantFresh
            | Self::ExpireAndGrant
            | Self::BeatAdvance { .. }
            | Self::BeatReplay { .. }
            | Self::Released
            | Self::RolledBack => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Lease {
    pub token: u64,
    pub holder: Holder,
    pub beat_seq: u64,
    pub last_heartbeat_at: i64,
    pub expires_at: i64,
    pub model: String,
    pub last_beat_model: Option<String>,
    /// Explicitly tracked accepted effective TTL for the last beat (independent of `expires_at - last_heartbeat_at`).
    pub last_beat_ttl: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModelState {
    pub now: i64,
    pub epoch: i64,
    pub next_token: u64,
    pub lease: Option<Lease>,
}

impl ModelState {
    pub const fn new() -> Self {
        Self {
            now: T0,
            epoch: 1,
            next_token: 1,
            lease: None,
        }
    }

    pub fn row(&self) -> Option<LiveClaimRow> {
        self.lease.as_ref().map(|lease| LiveClaimRow {
            epoch: self.epoch,
            story: STORY.to_owned(),
            claim_id: i64::try_from(lease.token).unwrap_or(i64::MAX),
            run: lease.holder.run().to_owned(),
            turn: "turn-1".to_owned(),
            session: lease.holder.session().to_owned(),
            harness: lease.holder.harness().to_owned(),
            model: lease.model.clone(),
            worktree: "wt".to_owned(),
            lease_mode: LeaseMode::Timer,
            last_heartbeat_at: lease.last_heartbeat_at,
            expires_at: lease.expires_at,
            beat_seq: lease.beat_seq,
            last_beat_model: lease.last_beat_model.clone(),
        })
    }

    pub fn beat_seq(&self, action: Action) -> u64 {
        let current = self.lease.as_ref().map_or(0, |lease| lease.beat_seq);
        match action {
            Action::BeatNext(_) | Action::BeatNextCustomTtl(_) => current.saturating_add(1),
            Action::BeatReplay(_)
            | Action::BeatReplayCustomTtl(_)
            | Action::BeatReplayChangedModel(_) => current,
            Action::BeatSkip(_) => current.saturating_add(2),
            _ => 1,
        }
    }

    fn incoming_model(&self, action: Action) -> Option<&'static str> {
        match action {
            Action::BeatReplayChangedModel(_) => Some("other-model"),
            Action::BeatNext(h)
            | Action::BeatNextCustomTtl(h)
            | Action::BeatReplay(h)
            | Action::BeatReplayCustomTtl(h)
            | Action::BeatSkip(h) => Some(h.model()),
            _ => None,
        }
    }

    /// Reference answer from the model alone.
    pub fn expected(&self, action: Action) -> Expected {
        match action {
            Action::Tick | Action::Rewind => Expected::TimeAdvanced,
            Action::Rollback => Expected::RolledBack,
            Action::Claim(_) => {
                let Some(lease) = &self.lease else {
                    return Expected::GrantFresh;
                };
                if self.now < lease.last_heartbeat_at {
                    Expected::ClockSkew
                } else if self.now < lease.expires_at {
                    Expected::AlreadyClaimed
                } else {
                    Expected::ExpireAndGrant
                }
            }
            Action::BeatNext(h)
            | Action::BeatNextCustomTtl(h)
            | Action::BeatReplay(h)
            | Action::BeatReplayCustomTtl(h)
            | Action::BeatReplayChangedModel(h)
            | Action::BeatSkip(h) => {
                let Some(lease) = &self.lease else {
                    return Expected::LeaseLost;
                };
                if lease.holder != h {
                    return Expected::LeaseLost;
                }
                if self.now < lease.last_heartbeat_at {
                    return Expected::ClockSkew;
                }
                if self.now >= lease.expires_at {
                    return Expected::LeaseLost;
                }
                let seq = self.beat_seq(action);
                let effective_ttl = action.ttl_override().unwrap_or(TTL);
                if seq == lease.beat_seq {
                    if lease.last_beat_model.as_deref() == self.incoming_model(action)
                        && lease.last_beat_ttl == Some(effective_ttl)
                    {
                        Expected::BeatReplay {
                            expires_at: lease.expires_at,
                        }
                    } else {
                        Expected::IdempotencyMismatch
                    }
                } else if seq != lease.beat_seq.saturating_add(1) {
                    Expected::InvalidTransition
                } else {
                    Expected::BeatAdvance {
                        new_expires_at: self.now.saturating_add(effective_ttl),
                    }
                }
            }
            Action::Release(h) => {
                let Some(lease) = &self.lease else {
                    return Expected::LeaseLost;
                };
                if lease.holder != h {
                    return Expected::LeaseLost;
                }
                if self.now < lease.last_heartbeat_at {
                    Expected::ClockSkew
                } else if self.now >= lease.expires_at {
                    Expected::LeaseLost
                } else {
                    Expected::Released
                }
            }
        }
    }

    /// Reference transition. The returned state is computed from the action and model only.
    pub fn step(&self, action: Action) -> (Expected, Self) {
        let expected = self.expected(action);
        let mut next = self.clone();
        match (action, expected) {
            (Action::Tick, Expected::TimeAdvanced) => next.now = self.now.saturating_add(TIME_STEP),
            (Action::Rewind, Expected::TimeAdvanced) => {
                next.now = self.now.saturating_sub(TIME_STEP);
            }
            (Action::Claim(holder), Expected::GrantFresh | Expected::ExpireAndGrant) => {
                next.lease = Some(Lease {
                    token: self.next_token,
                    holder,
                    beat_seq: 0,
                    last_heartbeat_at: self.now,
                    expires_at: self.now.saturating_add(TTL),
                    model: holder.model().to_owned(),
                    last_beat_model: None,
                    last_beat_ttl: None,
                });
                next.next_token = self.next_token.saturating_add(1);
            }
            (
                Action::BeatNext(holder)
                | Action::BeatNextCustomTtl(holder)
                | Action::BeatReplay(holder)
                | Action::BeatReplayCustomTtl(holder),
                Expected::BeatAdvance { new_expires_at },
            ) => {
                next.lease = Some(Lease {
                    token: self.lease.as_ref().map_or(0, |lease| lease.token),
                    holder,
                    beat_seq: self.beat_seq(action),
                    last_heartbeat_at: self.now,
                    expires_at: new_expires_at,
                    model: holder.model().to_owned(),
                    last_beat_model: Some(holder.model().to_owned()),
                    last_beat_ttl: Some(action.ttl_override().unwrap_or(TTL)),
                });
            }
            (Action::Release(_), Expected::Released) => next.lease = None,
            (Action::Rollback, Expected::RolledBack) => {
                next.epoch = self.epoch.saturating_add(1);
                next.lease = None;
            }
            _ => {}
        }
        (expected, next)
    }

    /// Adapter from a model state to the real pure functions. This is the only product call
    /// site; the expected answer and transition above are computed without it.
    pub fn observe_pure(&self, action: Action) -> Expected {
        let row = self.row();
        match action {
            Action::Claim(_) => match evaluate_claim_acquisition(row.as_ref(), self.now) {
                Ok(ClaimDecision::GrantFresh) => Expected::GrantFresh,
                Ok(ClaimDecision::ExpireAndGrant { .. }) => Expected::ExpireAndGrant,
                Err(err) => expected_error(err.code),
            },
            Action::BeatNext(h)
            | Action::BeatNextCustomTtl(h)
            | Action::BeatReplay(h)
            | Action::BeatReplayCustomTtl(h)
            | Action::BeatReplayChangedModel(h)
            | Action::BeatSkip(h) => {
                let input = HeartbeatInput {
                    claim_id: row.as_ref().map_or(1, |row| row.claim_id),
                    run: h.run(),
                    beat_seq: self.beat_seq(action),
                    incoming_model: self.incoming_model(action),
                    ttl_override: action.ttl_override(),
                    now_secs: self.now,
                };
                match evaluate_heartbeat(row.as_ref(), input) {
                    Ok(HeartbeatDecision::ReplayWithoutExtend { expires_at }) => {
                        Expected::BeatReplay { expires_at }
                    }
                    Ok(HeartbeatDecision::Advance { new_expires_at, .. }) => {
                        Expected::BeatAdvance { new_expires_at }
                    }
                    Err(err) => expected_error(err.code),
                }
            }
            Action::Release(h) => {
                let claim_id = row.as_ref().map_or(1, |row| row.claim_id);
                match validate_fenced_release(row.as_ref(), claim_id, h.run(), self.now) {
                    Ok(()) => Expected::Released,
                    Err(err) => expected_error(err.code),
                }
            }
            Action::Tick | Action::Rewind => Expected::TimeAdvanced,
            Action::Rollback => Expected::RolledBack,
        }
    }
}

fn expected_error(code: ErrorCode) -> Expected {
    match code {
        ErrorCode::AlreadyClaimed => Expected::AlreadyClaimed,
        ErrorCode::ClockSkew => Expected::ClockSkew,
        ErrorCode::IdempotencyMismatch => Expected::IdempotencyMismatch,
        ErrorCode::InvalidTransition => Expected::InvalidTransition,
        ErrorCode::LeaseLost => Expected::LeaseLost,
        other => panic!("unexpected lease error {other:?}"),
    }
}

/// A small set of traces that together visit every required lease feature. They are
/// checked against the model before any SQLite request is sent by the replay test.
pub fn feature_traces() -> Vec<Vec<Action>> {
    use Action::{
        BeatNext, BeatNextCustomTtl, BeatReplay, BeatReplayCustomTtl, Claim, Release, Rollback,
        Tick,
    };
    use Holder::{A, B};
    vec![
        vec![
            Claim(A),
            BeatNext(A),
            BeatReplay(A),
            BeatReplayCustomTtl(A),
            Claim(B),
            Release(A),
            Claim(B),
            Release(B),
        ],
        vec![
            Claim(A),
            BeatNextCustomTtl(A),
            BeatReplayCustomTtl(A),
            BeatReplay(A),
            Tick,
            Tick,
            Claim(B),
            BeatNext(A),
            BeatNext(B),
            Release(B),
        ],
        vec![
            Claim(A),
            BeatNext(A),
            Rollback,
            BeatNext(A),
            Claim(B),
            BeatNext(B),
            Release(B),
        ],
    ]
}
