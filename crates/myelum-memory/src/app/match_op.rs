//! Application dispatch for `match`: active memories anchored, scoped, or evidence-verified on
//! one file path under a shared deadline.

use std::cell::Cell;
use std::time::Instant;

use crate::app::AppDispatcher;
use crate::contract::{
    DomainError, EffectiveBudget, ErrorCode, EvidenceFreshness, EvidenceProbe, EvidenceRef,
    MatchArgs,
};
use crate::core::heat::floor_to_minute_secs;
use crate::core::matching::{MatchCandidate, pack_match_envelope, rank_matches};
use crate::source::{L2_SERVICE_DEADLINE, SourceEngine};
use crate::store::ledger_sets::StoredMemoryRev;
use crate::store::match_store::{candidate, match_reason};

/// Evidence probes for one `match` or `impact --blast` call. All checks share one deadline; a late
/// probe is skipped and reads as unknown, which drops a dead end.
pub(super) struct Probes<'a> {
    source: &'a SourceEngine,
    deadline: Instant,
    pub(super) skipped: Cell<bool>,
}

impl<'a> Probes<'a> {
    pub(super) fn with_deadline(source: &'a SourceEngine, deadline: Instant) -> Self {
        Self {
            source,
            deadline,
            skipped: Cell::new(false),
        }
    }

    /// True once the deadline has passed; remembers that a check was skipped.
    fn expired(&self) -> bool {
        let is_expired = Instant::now() >= self.deadline;
        self.skipped.set(self.skipped.get() || is_expired);
        is_expired
    }

    pub(super) fn evidence(&self, ev: &EvidenceRef) -> EvidenceProbe {
        if self.expired() {
            EvidenceFreshness::Unknown.into()
        } else {
            self.source.probe_evidence(ev)
        }
    }

    /// What `match` says about `path`.
    pub(super) fn matches(
        &self,
        live: &[StoredMemoryRev],
        path: &str,
        as_of: i64,
    ) -> Vec<MatchCandidate> {
        let mut evidence = |ev: &EvidenceRef| self.evidence(ev);
        live.iter()
            .filter_map(|m| {
                let reason = match_reason(m, path, &mut evidence)?;
                Some(candidate(m.clone(), reason, as_of))
            })
            .collect()
    }
}

impl AppDispatcher {
    /// Handles `match`: live memories anchored or scoped to one path, judged at the current minute
    /// like `boot`.
    pub(super) fn match_op(
        &mut self,
        args: MatchArgs,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        // One bound for all probes together: a hook waits on this at every file tool call.
        let deadline = Instant::now() + 3 * L2_SERVICE_DEADLINE;
        self.match_before(&args, budget, deadline)
    }

    /// `match` with its probe deadline given. A probe due at or after `deadline` is skipped and
    /// reads as unknown, which drops a dead end and sets `truncated`.
    fn match_before(
        &mut self,
        args: &MatchArgs,
        budget: EffectiveBudget,
        deadline: Instant,
    ) -> Result<String, DomainError> {
        let as_of_secs = floor_to_minute_secs(self.clock.now_utc_secs());
        let source = &self.source;
        let probes = Probes::with_deadline(source, deadline);
        // Not `ledger_mut()`: it borrows the whole dispatcher, and the closure holds `source`.
        let ledger = self.ledger.as_mut().ok_or_else(|| {
            DomainError::new(
                ErrorCode::Corrupt,
                "ledger closed after integrity failure; restore from verified backup",
            )
        })?;
        let candidates = ledger
            .match_candidates(&args.path, as_of_secs, |evidence| probes.evidence(evidence))?;
        let ranked = rank_matches(candidates, &args.exclude);
        pack_match_envelope(ranked, probes.skipped.get(), budget)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test fixture setup")]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use tempfile::TempDir;

    use crate::app::{AppDispatcher, Capabilities, Clock};
    use crate::contract::{EffectiveBudget, MatchArgs, decode_and_validate_request};
    use crate::source::git::{BlobHashAlg, hash_working_blob};
    use crate::store::ledger::LedgerStore;
    use crate::store::{build_project_paths, compute_project_key, compute_root_id};

    const T0: i64 = 1_795_700_000;
    const DEMO: &str = "fn rt4a_demo() {}\n";

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_utc_secs(&self) -> i64 {
            T0
        }
    }

    fn dispatch(app: &mut AppDispatcher, op: &str, args: &Value) {
        let raw = serde_json::to_vec(&json!({"v": 1, "op": op, "args": args})).unwrap();
        let res = app.dispatch(decode_and_validate_request(&raw).unwrap());
        assert!(res.ok, "{op} must succeed: {}", res.json_with_lf);
    }

    /// A ledger with a dead end and a plain finding, both anchored on `src/a.rs`.
    fn project() -> (TempDir, AppDispatcher) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), DEMO).unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        LedgerStore::init_or_register_root(&paths, T0).unwrap();
        let mut app =
            AppDispatcher::open(paths, Capabilities::full(), Arc::new(FixedClock)).unwrap();
        let on_a = json!({"path": "src/a.rs",
                          "blob": hash_working_blob(BlobHashAlg::Sha256, DEMO.as_bytes())});
        let put = |id: &str, kind: &str| json!({"type": "memory.put", "id": id, "kind": kind, "text": id, "evidence": on_a});
        let commit = json!({
            "expectHead": app.head_hash().unwrap(),
            "requestId": "164a0000-0000-4000-8000-000000000001",
            "message": "rt4a deadline",
            "changes": [
                put("DEAD", "dead_end"),
                put("FND", "finding"),
            ],
        });
        dispatch(&mut app, "commit", &commit);
        (tmp, app)
    }

    fn matched(app: &mut AppDispatcher, path: &str, deadline: Instant) -> Value {
        let args = MatchArgs {
            path: path.to_owned(),
            exclude: Vec::new(),
        };
        let budget = EffectiveBudget {
            tokens: 4_096,
            bytes: 16_384,
        };
        let encoded = app.match_before(&args, budget, deadline).unwrap();
        serde_json::from_str(&encoded).unwrap()
    }

    fn ids(env: &Value) -> Vec<&str> {
        env["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["id"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn an_expired_deadline_probes_nothing_and_says_so() {
        let (_tmp, mut app) = project();

        let in_time = matched(
            &mut app,
            "src/a.rs",
            Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(ids(&in_time), ["DEAD", "FND"]);
        assert_eq!(in_time["truncated"], false);

        let late = matched(&mut app, "src/a.rs", Instant::now());
        assert_eq!(ids(&late), ["FND"], "{late}");
        assert_eq!(late["truncated"], true, "{late}");

        // Nothing here needed a probe, so nothing can be missing.
        let idle = matched(&mut app, "README.md", Instant::now());
        assert_eq!(idle["truncated"], false, "{idle}");
    }
}
