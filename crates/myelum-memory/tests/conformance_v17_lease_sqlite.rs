//! Real-dispatcher replay of three representative lease traces over SQLite.
//!
//! The oracle in `v17_lease_common` supplies the expected outcome and next state for every
//! action; each action then becomes a real `RequestV1` against a temp `engram.db`. This is
//! a single-trace-per-feature replay, not the depth-five exploration in
//! `conformance_v17_lease_model.rs`. The contention case uses two independent connections;
//! it does not exercise crash recovery or multi-process schedules.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "replay adapter keeps each externally observed response assertion beside its action"
)]

mod v17_lease_common;

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc::sync_channel;
use std::thread;

use engram::app::{AppDispatcher, Capabilities, Clock};
use engram::contract::{decode_and_validate_request, format_utc_timestamp};
use engram::store::ledger::LedgerStore;
use engram::store::{ProjectPaths, build_project_paths, compute_project_key, compute_root_id};
use serde_json::{Value, json};
use tempfile::TempDir;

use v17_lease_common::{Action, Expected, Holder, ModelState, STORY, T0, feature_traces};

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now_utc_secs(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn fixture_paths(tmp: &TempDir) -> ProjectPaths {
    let canonical = fs::canonicalize(tmp.path().join("repo")).unwrap();
    build_project_paths(
        tmp.path().join("data"),
        compute_project_key(None, &canonical),
        compute_root_id(&canonical),
        canonical,
    )
}

fn setup(t0: i64) -> (TempDir, AppDispatcher, Arc<TestClock>, String) {
    let tmp = TempDir::new().unwrap();
    fs::create_dir(tmp.path().join("repo")).unwrap();
    let paths = fixture_paths(&tmp);
    let (_, genesis, _) = LedgerStore::init_or_register_root(&paths, t0).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(t0)));
    let mut app = AppDispatcher::open(paths, Capabilities::full(), clock.clone()).unwrap();
    let (seed, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "commit",
            "args": {
                "expectHead": genesis,
                "requestId": "aaaa0000-0000-4000-8000-000000000001",
                "message": "seed lease story",
                "changes": [
                    {"type":"ticket.put","id":"E1","kind":"epic","title":"E1"},
                    {"type":"ticket.put","id":STORY,"kind":"story","epic":"E1",
                     "title":"Lease target","status":"todo","priority":1}
                ]
            }
        }),
    );
    assert_eq!(rc, 0, "{seed}");
    let head = seed["data"]["snapshot"].as_str().unwrap().to_owned();
    (tmp, app, clock, head)
}

fn run_json(app: &mut AppDispatcher, value: Value) -> (Value, u8) {
    let raw = serde_json::to_vec(&value).unwrap();
    let request = decode_and_validate_request(&raw).unwrap();
    let response = app.dispatch(request);
    let parsed: Value = serde_json::from_str(&response.json_with_lf).unwrap();
    (parsed, response.exit_code)
}

struct Ids(u64);

impl Ids {
    fn next(&mut self) -> String {
        self.0 += 1;
        format!("17000000-0000-4000-8000-{:012x}", self.0)
    }
}

fn error_wire(expected: Expected) -> &'static str {
    match expected {
        Expected::AlreadyClaimed => "already_claimed",
        Expected::ClockSkew => "clock_skew",
        Expected::IdempotencyMismatch => "idempotency_mismatch",
        Expected::InvalidTransition => "invalid_transition",
        Expected::LeaseLost => "lease_lost",
        other => panic!("not an error outcome: {other:?}"),
    }
}

fn assert_claims(
    app: &mut AppDispatcher,
    state: &ModelState,
    last_claim: &BTreeMap<Holder, String>,
) {
    let (claims, rc) = run_json(
        app,
        json!({"v": 1, "op": "claims", "args": {"story": STORY}}),
    );
    assert_eq!(rc, 0, "{claims}");
    let items = claims["data"]["items"].as_array().unwrap();
    let Some(lease) = &state.lease else {
        assert!(
            items.is_empty(),
            "released/rolled-back state leaked {claims}"
        );
        return;
    };
    assert_eq!(items.len(), 1, "{claims}");
    let item = &items[0];
    let known = last_claim
        .get(&lease.holder)
        .unwrap_or_else(|| panic!("no concrete claim id for {:?}", lease.holder));
    assert_eq!(item["story"], STORY);
    assert_eq!(item["claimId"], known.as_str(), "{claims}");
    assert_eq!(item["harness"], lease.holder.harness());
    assert_eq!(item["session"], lease.holder.session());
    assert_eq!(item["model"], lease.model);
    assert_eq!(
        item["expiresAt"],
        format_utc_timestamp(lease.expires_at),
        "{claims}"
    );
    let expected_state = if state.now < lease.expires_at {
        "active"
    } else {
        "stale"
    };
    assert_eq!(item["state"], expected_state, "{claims}");
}

fn assert_response(
    action: Action,
    expected: Expected,
    next: &ModelState,
    last_claim: &BTreeMap<Holder, String>,
    response: &Value,
    rc: u8,
) {
    if expected.error_code().is_some() {
        assert_eq!(rc, 3, "{action:?}: {response}");
        assert_eq!(
            response["error"]["code"],
            error_wire(expected),
            "{response}"
        );
        return;
    }
    assert_eq!(rc, 0, "{action:?}: {response}");
    assert_eq!(response["ok"], true, "{response}");
    match expected {
        Expected::GrantFresh | Expected::ExpireAndGrant => {
            let lease = next.lease.as_ref().unwrap();
            assert_eq!(response["data"]["story"], STORY);
            assert_eq!(response["data"]["leaseMode"], "timer");
            assert_eq!(
                response["data"]["expiresAt"],
                format_utc_timestamp(lease.expires_at)
            );
            assert!(
                response["data"]["claimId"]
                    .as_str()
                    .unwrap()
                    .parse::<i64>()
                    .unwrap()
                    > 0
            );
        }
        Expected::BeatAdvance { .. } | Expected::BeatReplay { .. } => {
            let lease = next.lease.as_ref().unwrap();
            assert_eq!(
                response["data"]["claimId"],
                last_claim[&lease.holder].as_str(),
                "{response}"
            );
            assert_eq!(response["data"]["beatSeq"], lease.beat_seq);
            assert_eq!(
                response["data"]["expiresAt"],
                format_utc_timestamp(lease.expires_at)
            );
        }
        Expected::Released => assert_eq!(response["data"]["state"], "released"),
        Expected::RolledBack => {
            assert_eq!(response["data"]["snapshot"].as_str().unwrap().len(), 64);
            assert_eq!(response["data"]["parent"].as_str().unwrap().len(), 64);
        }
        Expected::TimeAdvanced
        | Expected::AlreadyClaimed
        | Expected::ClockSkew
        | Expected::IdempotencyMismatch
        | Expected::InvalidTransition
        | Expected::LeaseLost => unreachable!("handled above: {expected:?}"),
    }
}

fn claim_request(holder: Holder, request_id: &str) -> Value {
    json!({
        "v": 1, "op": "claim",
        "args": {
            "story": STORY, "requestId": request_id,
            "run": holder.run(), "turn": "turn-1", "session": holder.session(),
            "harness": holder.harness(), "model": holder.model(), "leaseMode": "timer"
        }
    })
}

fn replay(trace: &[Action]) {
    let (_tmp, mut app, clock, seed_head) = setup(T0);
    let mut state = ModelState::new();
    let mut ids = Ids(0);
    let mut last_claim: BTreeMap<Holder, String> = BTreeMap::new();
    let mut head = seed_head.clone();

    for (step, action) in trace.iter().copied().enumerate() {
        clock.0.store(state.now, Ordering::SeqCst);
        let (expected, next) = state.step(action);
        let holder = action.holder();
        let claim_id = holder
            .and_then(|h| last_claim.get(&h))
            .cloned()
            .unwrap_or_else(|| "999999".to_owned());

        let response = match action {
            Action::Tick | Action::Rewind => None,
            Action::Claim(h) => Some(run_json(&mut app, claim_request(h, &ids.next()))),
            Action::BeatNext(_)
            | Action::BeatNextCustomTtl(_)
            | Action::BeatReplay(_)
            | Action::BeatReplayCustomTtl(_)
            | Action::BeatReplayChangedModel(_)
            | Action::BeatSkip(_) => {
                let model = match action {
                    Action::BeatReplayChangedModel(_) => "other-model",
                    _ => holder.unwrap().model(),
                };
                let mut args = json!({
                    "story": STORY, "claimId": claim_id,
                    "run": holder.unwrap().run(), "beatSeq": state.beat_seq(action),
                    "model": model
                });
                if let Some(ttl) = action.ttl_override() {
                    args["ttlSeconds"] = json!(ttl);
                }
                Some(run_json(
                    &mut app,
                    json!({ "v": 1, "op": "heartbeat", "args": args }),
                ))
            }
            Action::Release(h) => Some(run_json(
                &mut app,
                json!({
                    "v": 1, "op": "release",
                    "args": {
                        "story": STORY, "claimId": claim_id, "run": h.run(),
                        "requestId": ids.next()
                    }
                }),
            )),
            Action::Rollback => Some(run_json(
                &mut app,
                json!({
                    "v": 1, "op": "rollback",
                    "args": {
                        "expectHead": head, "requestId": ids.next(), "target": seed_head
                    }
                }),
            )),
        };

        if let Some((response, rc)) = &response {
            assert_response(action, expected, &next, &last_claim, response, *rc);
            match expected {
                Expected::GrantFresh | Expected::ExpireAndGrant => {
                    let h = holder.unwrap();
                    let id = response["data"]["claimId"].as_str().unwrap().to_owned();
                    last_claim.insert(h, id);
                }
                Expected::RolledBack => {
                    head = response["data"]["snapshot"].as_str().unwrap().to_owned();
                }
                _ => {}
            }
        }

        clock.0.store(next.now, Ordering::SeqCst);
        assert_claims(&mut app, &next, &last_claim);
        state = next;
        assert!(
            head.len() == 64,
            "trace {trace:?} step {step} lost the head hash"
        );
    }
}

#[test]
fn v17_lease_sqlite_replays_three_feature_traces() {
    for trace in feature_traces() {
        // The same trace must be model-valid before it becomes a stream of SQLite requests.
        let mut state = ModelState::new();
        for action in &trace {
            let (_, next) = state.step(*action);
            state = next;
        }
        replay(&trace);
    }
}

#[test]
fn v17_two_connections_serialize_competing_claims() {
    let (tmp, mut first, clock, _) = setup(T0);
    let paths = fixture_paths(&tmp);
    let mut ids = Ids(0);
    let request_a = claim_request(Holder::A, &ids.next());
    let request_b = claim_request(Holder::B, &ids.next());
    let (a, b) = thread::scope(|scope| {
        let (ready, wait) = sync_channel(0);
        let worker = scope.spawn(move || {
            let mut second = AppDispatcher::open(paths, Capabilities::full(), clock).unwrap();
            ready.send(()).unwrap();
            run_json(&mut second, request_b)
        });
        wait.recv().unwrap();
        (run_json(&mut first, request_a), worker.join().unwrap())
    });
    let (winner, won, loser, lost) = if a.1 == 0 {
        (Holder::A, a, Holder::B, b)
    } else {
        (Holder::B, b, Holder::A, a)
    };
    let grant = Action::Claim(winner);
    let deny = Action::Claim(loser);
    let (expected, granted) = ModelState::new().step(grant);
    assert_response(grant, expected, &granted, &BTreeMap::new(), &won.0, won.1);
    let (expected, final_state) = granted.step(deny);
    let fence = won.0["data"]["claimId"].as_str().unwrap();
    let claims = BTreeMap::from([(winner, fence.to_owned())]);
    assert_response(deny, expected, &final_state, &claims, &lost.0, lost.1);
    assert_claims(&mut first, &final_state, &claims);

    let (events, rc) = run_json(
        &mut first,
        json!({"v": 1, "op": "activity", "args": {"afterEventId": "0"}}),
    );
    assert_eq!(rc, 0, "{events}");
    let granted_events: Vec<_> = events["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == "claimed")
        .collect();
    assert_eq!(granted_events.len(), 1, "{events}");
    assert_eq!(granted_events[0]["claimId"], fence, "{events}");
}

#[test]
fn v172_heartbeat_replay_rejects_conflicting_ttl_and_accepts_equal_effective_ttl() {
    let (_tmp, mut app, clock, _) = setup(T0);
    let mut ids = Ids(0);
    let (claimed, rc) = run_json(&mut app, claim_request(Holder::A, &ids.next()));
    assert_eq!(rc, 0, "{claimed}");
    let claim_id = claimed["data"]["claimId"].as_str().unwrap().to_owned();

    // Beat 1 with ttlSeconds=30.
    let (hb1, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": STORY, "claimId": claim_id, "run": Holder::A.run(),
                "beatSeq": 1, "model": Holder::A.model(), "ttlSeconds": 30
            }
        }),
    );
    assert_eq!(rc, 0, "{hb1}");
    let exp1 = hb1["data"]["expiresAt"].as_str().unwrap().to_owned();

    // Exact replay with ttlSeconds=30 succeeds without extending expiry.
    clock.0.store(T0 + 10, Ordering::SeqCst);
    let (replay_ok, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": STORY, "claimId": claim_id, "run": Holder::A.run(),
                "beatSeq": 1, "model": Holder::A.model(), "ttlSeconds": 30
            }
        }),
    );
    assert_eq!(rc, 0, "{replay_ok}");
    assert_eq!(replay_ok["data"]["expiresAt"], exp1);

    // Conflicting replay with ttlSeconds=7200 must fail with idempotency_mismatch.
    let (conflict_hi, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": STORY, "claimId": claim_id, "run": Holder::A.run(),
                "beatSeq": 1, "model": Holder::A.model(), "ttlSeconds": 7200
            }
        }),
    );
    assert_eq!(rc, 3, "{conflict_hi}");
    assert_eq!(conflict_hi["error"]["code"], "idempotency_mismatch");

    // Conflicting replay omitting ttlSeconds (effective 90 != 30) also fails.
    let (conflict_omitted, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": STORY, "claimId": claim_id, "run": Holder::A.run(),
                "beatSeq": 1, "model": Holder::A.model()
            }
        }),
    );
    assert_eq!(rc, 3, "{conflict_omitted}");
    assert_eq!(conflict_omitted["error"]["code"], "idempotency_mismatch");

    // Beat 2 omitting ttlSeconds (effective 90s for timer mode); explicit 90 replays cleanly.
    let (hb2, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": STORY, "claimId": claim_id, "run": Holder::A.run(),
                "beatSeq": 2, "model": Holder::A.model()
            }
        }),
    );
    assert_eq!(rc, 0, "{hb2}");
    let exp2 = hb2["data"]["expiresAt"].as_str().unwrap().to_owned();

    clock.0.store(T0 + 20, Ordering::SeqCst);
    let (replay_eq, rc) = run_json(
        &mut app,
        json!({
            "v": 1, "op": "heartbeat",
            "args": {
                "story": STORY, "claimId": claim_id, "run": Holder::A.run(),
                "beatSeq": 2, "model": Holder::A.model(), "ttlSeconds": 90
            }
        }),
    );
    assert_eq!(rc, 0, "{replay_eq}");
    assert_eq!(replay_eq["data"]["expiresAt"], exp2);
}
