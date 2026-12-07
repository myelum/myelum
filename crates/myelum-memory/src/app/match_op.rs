//! Application dispatch for `match` (v1.6): what memory says about one file path, plus the probes
//! and machine quirks (B5) that the live `brief` answers share with it.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;

use crate::app::AppDispatcher;
use crate::contract::{
    DomainError, EffectiveBudget, ErrorCode, EvidenceFreshness, EvidenceProbe, EvidenceRef,
    MachineQuirksPolicy, MatchArgs, Predicate, PredicateStatus, QuirkItem, detect_secret,
};
use crate::core::heat::floor_to_minute_secs;
use crate::core::matching::{MatchCandidate, pack_match_envelope, rank_matches};
use crate::source::commits::WITHHELD;
use crate::source::facts::SourceFacts;
use crate::source::{L2_SERVICE_DEADLINE, SourceEngine};
use crate::store::ledger_sets::StoredMemoryRev;
use crate::store::match_store::{candidate, match_reason};
use crate::store::quirks::load_quirks;
use crate::store::settings_store::load_settings_tx;

/// Most machine quirks one answer carries.
const MAX_DELIVERED_QUIRKS: usize = 5;
/// `quirksError` when the quirks file cannot be read.
const QUIRKS_UNREADABLE: &str = "unreadable";

/// The `match` probes of one brief. All checks share one deadline; a late one is skipped and reads
/// as unknown, which drops a dead end.
pub(super) struct Probes<'a> {
    source: &'a SourceEngine,
    deadline: Instant,
    pub(super) skipped: Cell<bool>,
}

impl<'a> Probes<'a> {
    pub(super) fn new(source: &'a SourceEngine) -> Self {
        Self::with_deadline(source, Instant::now() + 3 * L2_SERVICE_DEADLINE)
    }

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

    pub(super) fn predicate(&self, p: &Predicate) -> PredicateStatus {
        if self.expired() {
            PredicateStatus::Unknown
        } else {
            #[cfg(test)]
            tests::record_predicate_entered();
            let status = crate::core::predicate::evaluate(
                p,
                &SourceFacts::with_deadline(self.source, self.deadline),
            );
            if Instant::now() >= self.deadline {
                #[cfg(test)]
                tests::record_predicate_expired_after_eval();
                self.skipped.set(true);
            }
            status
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
        let mut predicate = |p: &Predicate| self.predicate(p);
        live.iter()
            .filter_map(|m| {
                let (reason, status) = match_reason(m, path, &mut evidence, &mut predicate)?;
                Some(candidate(m.clone(), reason, status, as_of))
            })
            .collect()
    }
}

impl AppDispatcher {
    /// The machine quirks that go with an answer about `paths`, and its `quirksError`. Nothing
    /// unless `machineQuirks` is on; an unreadable file is reported and never fails the call.
    pub(super) fn delivered_quirks(
        &self,
        paths: &[&str],
    ) -> Result<(Vec<QuirkItem>, Option<String>), DomainError> {
        if !self.quirks_enabled()? {
            return Ok((Vec::new(), None));
        }
        Ok(self.stored_quirks(paths))
    }

    /// Whether the owner turned `machineQuirks` on.
    fn quirks_enabled(&self) -> Result<bool, DomainError> {
        let settings = load_settings_tx(&self.ledger()?.conn)?;
        Ok(settings.machine_quirks == MachineQuirksPolicy::On)
    }

    /// [`Self::delivered_quirks`] once the setting is known to be on.
    fn stored_quirks(&self, paths: &[&str]) -> (Vec<QuirkItem>, Option<String>) {
        // Its error must not reach the dispatcher, which would treat it as a ledger fault.
        let Ok(quirks) = load_quirks(&self.paths.data_dir) else {
            return (Vec::new(), Some(QUIRKS_UNREADABLE.to_owned()));
        };
        (self.pick_quirks(quirks, paths), None)
    }

    /// At most five quirks, screened (one with a secret-like id or date is dropped): those tagged with a path's extension or ecosystem first,
    /// then the rest, each newest first. `quirks` arrives oldest first, as stored.
    fn pick_quirks(&self, mut quirks: Vec<QuirkItem>, paths: &[&str]) -> Vec<QuirkItem> {
        let mut labels = BTreeSet::new();
        for path in paths {
            let extension = Path::new(path).extension().and_then(|e| e.to_str());
            labels.extend(extension.map(str::to_ascii_lowercase));
            let item = self.source.resolve_impact_item(path);
            labels.extend(item.and_then(|i| i.ecosystem));
        }
        quirks.retain(|q| {
            [&q.id, &q.added_at]
                .iter()
                .all(|v| detect_secret(v).is_none())
        });
        quirks.reverse();
        // Stable: newest stays first inside each group.
        quirks.sort_by_key(|q| !q.tags.iter().any(|tag| labels.contains(tag)));
        quirks.truncate(MAX_DELIVERED_QUIRKS);
        quirks.into_iter().map(screened).collect()
    }

    /// Handles `match`: the live memories anchored, scoped or checked at one path, judged at the
    /// current minute like `boot`. A read: stored predicates are evaluated, never executed.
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
    /// reads as unknown, which drops a dead end; the quirk lookup is skipped the same way. The
    /// answer then says `truncated`.
    fn match_before(
        &mut self,
        args: &MatchArgs,
        budget: EffectiveBudget,
        deadline: Instant,
    ) -> Result<String, DomainError> {
        let as_of_secs = floor_to_minute_secs(self.clock.now_utc_secs());
        let source = &self.source;
        let probes = Probes::with_deadline(source, deadline);
        // Not `ledger_mut()`: it borrows the whole dispatcher, and the closures hold `source`.
        let ledger = self.ledger.as_mut().ok_or_else(|| {
            DomainError::new(
                ErrorCode::Corrupt,
                "ledger closed after integrity failure; restore from verified backup",
            )
        })?;
        let candidates = ledger.match_candidates(
            &args.path,
            as_of_secs,
            |evidence| probes.evidence(evidence),
            |predicate| probes.predicate(predicate),
        )?;
        let mut ranked = rank_matches(candidates, &args.exclude);
        // `expired` also marks the answer, so ask only when there is a lookup to skip.
        if self.quirks_enabled()? && !probes.expired() {
            (ranked.quirks, ranked.quirks_error) = self.stored_quirks(&[args.path.as_str()]);
        }
        pack_match_envelope(ranked, probes.skipped.get(), budget)
    }
}

/// A hand edit can bypass the screening of `quirk_add`, so stored text is screened on the way out.
fn screened(mut quirk: QuirkItem) -> QuirkItem {
    quirk.tags.retain(|tag| detect_secret(tag).is_none());
    if detect_secret(&quirk.text).is_some() {
        WITHHELD.clone_into(&mut quirk.text);
    }
    quirk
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

    thread_local! {
        static PREDICATE_ENTERED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static PREDICATE_EXPIRED_AFTER_EVAL: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    pub(super) fn record_predicate_entered() {
        PREDICATE_ENTERED.with(|c| c.set(c.get() + 1));
    }

    pub(super) fn record_predicate_expired_after_eval() {
        PREDICATE_EXPIRED_AFTER_EVAL.with(|c| c.set(c.get() + 1));
    }

    fn reset_probe_counters() {
        PREDICATE_ENTERED.with(|c| c.set(0));
        PREDICATE_EXPIRED_AFTER_EVAL.with(|c| c.set(0));
    }

    fn probe_counters() -> (usize, usize) {
        (
            PREDICATE_ENTERED.with(std::cell::Cell::get),
            PREDICATE_EXPIRED_AFTER_EVAL.with(std::cell::Cell::get),
        )
    }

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

    /// A ledger with a dead end, a plain finding and a checked invariant, all on `src/a.rs`.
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
        let holds = json!({"type": "symbol_exists", "path": "src/a.rs", "symbol": "rt4a_demo"});
        let put = |id: &str, kind: &str, key: &str, value: &Value| {
            let mut change = json!({"type": "memory.put", "id": id, "kind": kind, "text": id});
            change[key] = value.clone();
            change
        };
        let commit = json!({
            "expectHead": app.head_hash().unwrap(),
            "requestId": "164a0000-0000-4000-8000-000000000001",
            "message": "rt4a deadline",
            "changes": [
                put("DEAD", "dead_end", "evidence", &on_a),
                put("FND", "finding", "evidence", &on_a),
                put("INV", "invariant", "predicate", &holds),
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

    fn rows(env: &Value) -> Vec<(&str, &str)> {
        env["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let status = i["status"].as_str().unwrap_or("-");
                (i["id"].as_str().unwrap(), status)
            })
            .collect()
    }

    #[test]
    fn an_expired_deadline_skips_the_quirk_lookup_and_says_so() {
        let (_tmp, mut app) = project();
        app.caps = Capabilities::operator();
        let on = json!({"requestId": "164a0000-0000-4000-8000-000000000002",
                        "key": "machineQuirks", "value": "on"});
        dispatch(&mut app, "settings_set", &on);
        let quirk = json!({"requestId": "164a0000-0000-4000-8000-000000000003",
                           "text": "a quirk", "tags": []});
        dispatch(&mut app, "quirk_add", &quirk);

        // README.md needs no probe, so only the quirk lookup can be skipped.
        let later = Instant::now() + Duration::from_secs(60);
        let in_time = matched(&mut app, "README.md", later);
        assert_eq!(in_time["data"]["quirks"][0]["text"], "a quirk");
        assert_eq!(in_time["truncated"], false, "{in_time}");

        let late = matched(&mut app, "README.md", Instant::now());
        assert!(late["data"].get("quirks").is_none(), "{late}");
        assert_eq!(late["truncated"], true, "{late}");
    }

    #[test]
    fn an_expired_deadline_probes_nothing_and_says_so() {
        let (_tmp, mut app) = project();

        let in_time = matched(
            &mut app,
            "src/a.rs",
            Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(
            rows(&in_time),
            [("DEAD", "-"), ("INV", "holds"), ("FND", "-")]
        );
        assert_eq!(in_time["truncated"], false);

        let late = matched(&mut app, "src/a.rs", Instant::now());
        assert_eq!(rows(&late), [("INV", "unknown"), ("FND", "-")], "{late}");
        assert_eq!(late["truncated"], true, "{late}");

        // Nothing here needed a probe, so nothing can be missing.
        let idle = matched(&mut app, "README.md", Instant::now());
        assert_eq!(idle["truncated"], false, "{idle}");
    }

    fn init_cache_and_hold_close_lock(
        paths: &crate::store::ProjectPaths,
        project_id: &str,
    ) -> fs::File {
        drop(
            crate::store::cache::WorktreeCache::open_or_rebuild_quiesced(
                &paths.cache_db,
                project_id,
                &paths.root_id,
            )
            .unwrap(),
        );
        let mut os = paths.cache_db.as_os_str().to_os_string();
        os.push(".close.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(std::path::PathBuf::from(os))
            .unwrap();
        file.lock().unwrap();
        file
    }

    #[test]
    fn match_before_marks_truncated_when_final_symbol_predicate_expires_during_eval() {
        let (_tmp, app) = project();
        let paths = app.paths.clone();
        let project_id = app.ledger().unwrap().project_id().to_owned();
        drop(app);
        let held_lock = init_cache_and_hold_close_lock(&paths, &project_id);
        let mut ro = AppDispatcher::open_strict_read_only(paths, Arc::new(FixedClock)).unwrap();

        // machine_quirks is off (default): `INV` is the final predicate, starts BEFORE the 30 ms
        // deadline, and expires actively inside `acquire_sidecar_close_shared_until`'s lock wait.
        reset_probe_counters();
        crate::store::clear_recorded_close_lock_events();
        let deadline = Instant::now() + Duration::from_millis(30);
        let resp = matched(&mut ro, "src/a.rs", deadline);
        drop(held_lock);

        let (entered, expired_after_eval) = probe_counters();
        assert_eq!(
            entered, 1,
            "final predicate must enter evaluation BEFORE the deadline expires"
        );
        assert_eq!(
            expired_after_eval, 1,
            "final predicate must observe deadline expiry AFTER evaluation returns"
        );
        assert_eq!(
            crate::store::take_recorded_close_lock_events(),
            vec![(
                Some(deadline),
                crate::store::CloseLockOutcomeKind::BusyInWait
            )],
            "final predicate must expire actively inside the close-lock wait using exact deadline"
        );
        assert_eq!(
            resp["truncated"], true,
            "expiry during final predicate with machine_quirks=off must mark truncated: {resp}"
        );
        assert!(
            rows(&resp).contains(&("INV", "unknown")),
            "expired symbol predicate must evaluate to unknown: {resp}"
        );
    }

    #[test]
    fn probes_with_deadline_shares_single_window_across_inner_cache_opens() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/a.rs"),
            "pub fn alpha() {}\npub fn beta() {}\npub fn gamma() {}\n",
        )
        .unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        let (project_id, _, _) = LedgerStore::init_or_register_root(&paths, T0).unwrap();
        let mut writer =
            AppDispatcher::open(paths.clone(), Capabilities::full(), Arc::new(FixedClock)).unwrap();
        let changes: Vec<Value> = ["alpha", "beta", "gamma"]
            .iter()
            .enumerate()
            .map(|(i, sym)| {
                json!({
                    "type": "memory.put",
                    "id": format!("INV-P-{i}"),
                    "kind": "invariant",
                    "text": sym,
                    "predicate": {"type": "symbol_exists", "path": "src/a.rs", "symbol": sym},
                })
            })
            .collect();
        let head = writer.head_hash().unwrap();
        dispatch(
            &mut writer,
            "commit",
            &json!({
                "expectHead": head,
                "requestId": "164a0000-0000-4000-8000-000000000009",
                "message": "three symbol predicates",
                "changes": changes,
            }),
        );
        drop(writer);

        let held_lock = init_cache_and_hold_close_lock(&paths, &project_id);
        let mut ro = AppDispatcher::open_strict_read_only(paths, Arc::new(FixedClock)).unwrap();
        let live: Vec<_> = ro
            .ledger_mut()
            .unwrap()
            .head_live_memories(T0)
            .unwrap()
            .into_iter()
            .map(|lm| lm.memory)
            .collect();

        // Enter the inner `acquire_sidecar_close_shared_until` BEFORE deadline expiry with a
        // concrete shared deadline; verify exact `Instant` + `BusyInWait` and single wait loop.
        reset_probe_counters();
        crate::store::clear_recorded_close_lock_events();
        let shared_deadline = Instant::now() + Duration::from_millis(250);
        let probes = super::Probes::with_deadline(&ro.source, shared_deadline);
        let candidates = probes.matches(&live, "src/a.rs", T0);
        drop(held_lock);

        let (entered, expired_after_eval) = probe_counters();
        assert_eq!((entered, expired_after_eval), (1, 1));
        assert_eq!(
            crate::store::take_recorded_close_lock_events(),
            vec![(
                Some(shared_deadline),
                crate::store::CloseLockOutcomeKind::BusyInWait
            )],
        );
        assert!(probes.skipped.get(), "deadline expiry must set skipped");
        assert_eq!(candidates.len(), 3);
        assert!(
            candidates
                .iter()
                .all(|c| c.item.status == Some(crate::contract::PredicateStatus::Unknown)),
        );
    }
}
