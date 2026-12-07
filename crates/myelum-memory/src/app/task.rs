//! Live-worktree `brief`: for a task (RT5), the verified symbols it names, their memories and one
//! evidenced test; with no argument (RT7), what the dirty tree touches. Reads only: predicates are
//! evaluated and test commands printed, never executed.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::app::AppDispatcher;
use crate::app::match_op::Probes;
use crate::contract::{
    BootArgs, BootHandoffHint, CommitFactItem, DirtyBriefData, DirtyFileItem, DomainError,
    EffectiveBudget, ErrorCode, EvidenceFreshness, EvidenceProbe, EvidenceRef, MAX_BUDGET_BYTES,
    MAX_BUDGET_TOKENS, MAX_CAPTURE_COMMITS, MAX_LIST_LIMIT, MatchReason, MemoryKind,
    MemorySearchArgs, MemorySetStatus, OutlineArgs, RecallArgs, SkippedCounts, SymbolHit,
    TaskBriefData, TaskBriefOmitted, TaskBriefTest, detect_secret,
};
use crate::core::heat::floor_to_minute_secs;
use crate::core::matching::{MatchCandidate, rank_matches};
use crate::core::task_brief::{RelaxedReads, pack_dirty_brief, pack_task_brief};
use crate::source::commits::CommitWalk;
use crate::source::dirty::{DirtyState, MAX_UNTRACKED};
use crate::source::paths::language_for_path;
use crate::store::ledger_sets::StoredMemoryRev;
use crate::store::match_store::candidate;

/// Symbol hits a task brief asks `recall` for.
const SYMBOL_LIMIT: usize = 5;
/// Distinct hit files whose memories are looked up, in hit order.
const HIT_PATHS: usize = 4;
/// Live memories taken from the task-text search.
const SEARCH_HITS: usize = 3;
/// Commits a task brief shows when asked for them.
const BRIEF_COMMITS: usize = 5;
/// Dirty files a zero-arg brief details.
const DIRTY_FILES: usize = 8;
/// Memories a zero-arg brief shows per dirty file.
const FILE_MEMORIES: usize = 3;
/// Outline names a zero-arg brief shows per dirty file.
const FILE_SYMBOLS: usize = 5;
/// What a zero-arg brief says on a clean tree.
const CLEAN_HINT: &str = r#"engram brief "<task>" or engram brief --story <ID>"#;
/// Room for the inner reads; the caller's budget applies only to the final pack.
const INNER_BUDGET: EffectiveBudget = EffectiveBudget {
    tokens: MAX_BUDGET_TOKENS,
    bytes: MAX_BUDGET_BYTES,
};

/// The part of a `memory_search` envelope a task brief reads.
#[derive(Deserialize)]
struct SearchPage {
    data: SearchData,
}

#[derive(Deserialize)]
struct SearchData {
    items: Vec<SearchRow>,
    #[serde(default)]
    relaxed: bool,
}

#[derive(Deserialize)]
struct SearchRow {
    rev: String,
}

/// The part of an `outline` envelope a zero-arg brief reads.
#[derive(Deserialize)]
struct OutlinePage {
    data: OutlineData,
}

#[derive(Deserialize)]
struct OutlineData {
    items: Vec<OutlineRow>,
    skipped: SkippedCounts,
}

#[derive(Deserialize)]
struct OutlineRow {
    name: String,
}

/// The part of a `boot` envelope a zero-arg brief reads.
#[derive(Deserialize)]
struct BootPage {
    data: BootHandoff,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BootHandoff {
    latest_handoff: Option<BootHandoffHint>,
}

impl AppDispatcher {
    /// Handles `brief` with a `task`, judged at the current minute like `match`.
    pub(super) fn task_brief_op(
        &mut self,
        task: String,
        body: bool,
        with_commits: bool,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let now_secs = self.clock.now_utc_secs();
        let (symbols, unread, loose_symbols) = self.task_symbols(&task, body, now_secs)?;
        let (candidates, probes_skipped, loose_search) =
            self.task_memories(&task, &symbols, now_secs)?;
        let ranked = rank_matches(candidates, &[]);
        let paths = hit_paths(&symbols);
        let (commits, commits_cut) = if with_commits && !paths.is_empty() {
            let walk = self.source.walk_recent_commits(MAX_CAPTURE_COMMITS);
            commits_touching(walk, &paths)
        } else {
            (Vec::new(), false)
        };
        let (quirks, quirks_error) = self.delivered_quirks(&paths)?;
        let data = TaskBriefData {
            task,
            relaxed: false, // The packer sets it.
            test: self.task_test(&symbols),
            symbols,
            memories: ranked.items,
            commits,
            quirks,
            quirks_error,
            omitted: TaskBriefOmitted {
                memories: ranked.omitted,
                ..TaskBriefOmitted::default()
            },
        };
        let reads = RelaxedReads {
            symbols: loose_symbols,
            search: loose_search,
        };
        pack_task_brief(data, unread || probes_skipped || commits_cut, reads, budget)
    }

    /// The verified symbol hits for the task text. The first flag is true when the code index was
    /// cold, busy, out of time or unreadable, so hits may be missing; the second when the hits come
    /// from a relaxed retry.
    fn task_symbols(
        &self,
        task: &str,
        body: bool,
        now_secs: i64,
    ) -> Result<(Vec<SymbolHit>, bool, bool), DomainError> {
        let recall = RecallArgs {
            query: task.to_owned(),
            path: None,
            include_calls: false,
            limit: Some(SYMBOL_LIMIT),
            cursor: None,
            graph: true,
            body,
            story: None,
        };
        let refresh = self.caps.allow_cache_refresh;
        match self
            .source
            .recall_page(&recall, refresh, now_secs, INNER_BUDGET)
        {
            Ok(page) => {
                let skipped = &page.skipped;
                let unread =
                    skipped.busy > 0 || skipped.discovery_limit > 0 || skipped.needs_index > 0;
                let loose = page.relaxed && !page.items.is_empty();
                Ok((page.items, unread, loose))
            }
            // A code index fault is not a ledger fault: passed on, it would make the dispatcher
            // drop and reopen the ledger.
            Err(e) if matches!(e.code, ErrorCode::IoError | ErrorCode::Corrupt) => {
                Ok((Vec::new(), true, false))
            }
            Err(e) => Err(e),
        }
    }

    /// What `match` says about each hit file, plus the top live search hits for the task text.
    /// Drafts, expired and superseded rows are out of both. The first flag is true when the shared
    /// probe deadline skipped a check; the second when the search answered from its relaxed retry.
    fn task_memories(
        &mut self,
        task: &str,
        symbols: &[SymbolHit],
        now_secs: i64,
    ) -> Result<(Vec<MatchCandidate>, bool, bool), DomainError> {
        let as_of_secs = floor_to_minute_secs(now_secs);
        let searched = self.search_page(task, now_secs)?;
        let live = self.live_memories(as_of_secs)?;
        let probes = Probes::new(&self.source);
        let mut candidates = Vec::new();
        for path in hit_paths(symbols) {
            candidates.extend(probes.matches(&live, path, as_of_secs));
        }
        let by_rev: BTreeMap<String, &StoredMemoryRev> =
            live.iter().map(|m| (hex::encode(m.rev), m)).collect();
        let found = searched
            .items
            .iter()
            .filter_map(|row| by_rev.get(&row.rev).copied())
            .filter(|m| dead_end_stands(m, &mut |ev| probes.evidence(ev)))
            .take(SEARCH_HITS);
        for m in found {
            let status = m.predicate.as_ref().map(|p| probes.predicate(p));
            candidates.push(candidate(
                m.clone(),
                MatchReason::Search,
                status,
                as_of_secs,
            ));
        }
        Ok((candidates, probes.skipped.get(), searched.relaxed))
    }

    /// The memories `match` may speak of: no drafts, expired or superseded rows.
    fn live_memories(&mut self, as_of_secs: i64) -> Result<Vec<StoredMemoryRev>, DomainError> {
        let live = self.ledger_mut()?.head_live_memories(as_of_secs)?;
        Ok(live.into_iter().map(|l| l.memory).collect())
    }

    /// The first `memory_search` page for the task text, best first. The page still holds drafts,
    /// expired and superseded rows.
    fn search_page(&mut self, task: &str, now_secs: i64) -> Result<SearchData, DomainError> {
        let args = MemorySearchArgs {
            query: task.to_owned(),
            snapshot: None,
            kind: None,
            story: None,
            path: None,
            status: MemorySetStatus::Active,
            limit: Some(MAX_LIST_LIMIT),
            cursor: None,
        };
        let encoded = self
            .ledger_mut()?
            .memory_search(&args, now_secs, INNER_BUDGET)?;
        let page: SearchPage = decode_page(&encoded)?;
        Ok(page.data)
    }

    /// The first graph test of the top hit with the `impact` commands for its file; without one,
    /// the commands for the top hit's own file.
    fn task_test(&self, symbols: &[SymbolHit]) -> Option<TaskBriefTest> {
        let top = symbols.first()?;
        let found = top.graph.as_ref().and_then(|g| g.tests.first());
        let path = found.map_or(&top.path, |t| &t.path);
        let test = TaskBriefTest {
            name: found.map(|t| t.name.clone()),
            path: found.map(|t| t.path.clone()),
            line: found.map(|t| t.line),
            commands: self
                .source
                .resolve_impact_item(path)
                .map(|item| item.commands)
                .unwrap_or_default(),
        };
        (!test.is_empty()).then_some(test)
    }

    /// Handles `brief` with neither story nor task: what the dirty working tree touches. A tree
    /// that cannot be read is an error, never a clean one.
    pub(super) fn dirty_brief_op(
        &mut self,
        budget: EffectiveBudget,
    ) -> Result<String, DomainError> {
        let dirty = self.source.dirty_state()?;
        if dirty.is_clean() {
            let (quirks, quirks_error) = self.delivered_quirks(&[])?;
            let data = DirtyBriefData {
                clean: true,
                hint: Some(CLEAN_HINT.to_owned()),
                quirks,
                quirks_error,
                ..DirtyBriefData::default()
            };
            return pack_dirty_brief(data, false, budget);
        }
        let now_secs = self.clock.now_utc_secs();
        let (files, mut cut) = self.dirty_files(&dirty, now_secs)?;
        let changed = dirty.modified.len() + dirty.deleted.len() + dirty.untracked.len();
        cut |= dirty.truncated || changed > files.len();
        // Git accepts a token as a branch name; it must not reach the wire.
        let mut branch = dirty.branch;
        cut |= branch.take_if(|b| detect_secret(b).is_some()).is_some();
        let detailed: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        let (quirks, quirks_error) = self.delivered_quirks(&detailed)?;
        let data = DirtyBriefData {
            branch,
            modified: listed(dirty.modified, &mut cut),
            deleted: listed(dirty.deleted, &mut cut),
            untracked: listed(dirty.untracked, &mut cut),
            files,
            latest_handoff: self.latest_handoff(now_secs)?,
            quirks,
            quirks_error,
            ..DirtyBriefData::default()
        };
        pack_dirty_brief(data, cut, budget)
    }

    /// The first dirty files with their memories and outline names. The flag is true when a cap or
    /// a deadline may have hidden memories or names.
    fn dirty_files(
        &mut self,
        dirty: &DirtyState,
        now_secs: i64,
    ) -> Result<(Vec<DirtyFileItem>, bool), DomainError> {
        let as_of_secs = floor_to_minute_secs(now_secs);
        let live = self.live_memories(as_of_secs)?;
        let probes = Probes::new(&self.source);
        let mut files = Vec::new();
        let mut cut = false;
        for path in dirty.touched_files(DIRTY_FILES) {
            let ranked = rank_matches(probes.matches(&live, &path, as_of_secs), &[]);
            let mut memories = ranked.items;
            cut |= ranked.omitted > 0 || memories.len() > FILE_MEMORIES;
            memories.truncate(FILE_MEMORIES);
            files.push(DirtyFileItem {
                path,
                memories,
                symbols: Vec::new(),
            });
        }
        cut |= probes.skipped.get();
        // After every memory probe, so slow parsing never costs a memory.
        for file in &mut files {
            if !dirty.deleted.contains(&file.path) {
                let (symbols, partial) = self.outline_names(&file.path, now_secs)?;
                file.symbols = symbols;
                cut |= partial;
            }
        }
        Ok((files, cut))
    }

    /// The first symbol names of a file in source order; none for a language `outline` does not
    /// parse. The flag is true when `outline` skipped or could not read the file, so names may be
    /// missing.
    fn outline_names(&self, path: &str, now_secs: i64) -> Result<(Vec<String>, bool), DomainError> {
        if language_for_path(path).is_none() {
            return Ok((Vec::new(), false));
        }
        let args = OutlineArgs {
            path: path.to_owned(),
            include_calls: false,
            limit: Some(FILE_SYMBOLS),
            cursor: None,
        };
        let refresh = self.caps.allow_cache_refresh;
        match self.source.outline(&args, refresh, now_secs, INNER_BUDGET) {
            Ok(encoded) => {
                let data = decode_page::<OutlinePage>(&encoded)?.data;
                let partial = data.skipped.any();
                Ok((
                    data.items.into_iter().map(|row| row.name).collect(),
                    partial,
                ))
            }
            // The file changed since the dirty probe, or the code index failed. Neither is a
            // ledger fault (see `task_symbols`), and one file never fails the whole brief.
            Err(e)
                if matches!(
                    e.code,
                    ErrorCode::NotFound
                        | ErrorCode::InvalidInput
                        | ErrorCode::IoError
                        | ErrorCode::Corrupt
                ) =>
            {
                Ok((Vec::new(), true))
            }
            Err(e) => Err(e),
        }
    }

    /// The checkpoint global `boot` points at, under the same size caps.
    fn latest_handoff(&mut self, now_secs: i64) -> Result<Option<BootHandoffHint>, DomainError> {
        let args = BootArgs::default();
        let encoded = self.ledger_mut()?.boot(&args, now_secs, INNER_BUDGET)?;
        Ok(decode_page::<BootPage>(&encoded)?.data.latest_handoff)
    }
}

/// Reads back the envelope an inner read encoded.
fn decode_page<T: DeserializeOwned>(encoded: &str) -> Result<T, DomainError> {
    serde_json::from_str(encoded)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "inner page decode failed"))
}

/// The first [`MAX_UNTRACKED`] paths of one state; `cut` turns true when there were more.
fn listed(mut paths: Vec<String>, cut: &mut bool) -> Vec<String> {
    *cut |= paths.len() > MAX_UNTRACKED;
    paths.truncate(MAX_UNTRACKED);
    paths
}

/// The first distinct files among the symbol hits.
fn hit_paths(symbols: &[SymbolHit]) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    symbols
        .iter()
        .map(|s| s.path.as_str())
        .filter(|path| seen.insert(*path))
        .take(HIT_PATHS)
        .collect()
}

/// The newest [`BRIEF_COMMITS`] commits of `walk` that touched one of `paths`. The flag is true
/// when a matching one may be missing: the walk stopped early, or a commit with unlisted paths was
/// passed over. No Git means an empty walk: no commits and no flag.
fn commits_touching(walk: CommitWalk, paths: &[&str]) -> (Vec<CommitFactItem>, bool) {
    let mut found = Vec::new();
    let mut cut = walk.stopped_early;
    for fact in walk.facts {
        if found.len() == BRIEF_COMMITS {
            break;
        }
        if fact.item.paths.iter().any(|p| paths.contains(&p.as_str())) {
            found.push(fact.item);
        } else {
            cut |= fact.omitted_paths != Some(0);
        }
    }
    (found, cut)
}

/// A search hit follows the `match` rule for dead ends: one tied to code shows only while the code
/// of its primary evidence still stands.
fn dead_end_stands(
    m: &StoredMemoryRev,
    evidence: &mut impl FnMut(&EvidenceRef) -> EvidenceProbe,
) -> bool {
    let tied_to_code = m.evidence.is_some() || !m.extra_evidence.is_empty();
    if m.kind != MemoryKind::DeadEnd || !tied_to_code {
        return true;
    }
    matches!(
        m.evidence.as_ref().map(|ev| evidence(ev).freshness),
        Some(EvidenceFreshness::Matching | EvidenceFreshness::Relocated)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test fixture setup")]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use tempfile::TempDir;

    use super::commits_touching;
    use crate::app::{AppDispatcher, Capabilities, Clock};
    use crate::source::commits::CommitWalk;
    use crate::store::ledger::LedgerStore;
    use crate::store::{build_project_paths, compute_project_key, compute_root_id};

    const T0: i64 = 1_795_700_000;

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_utc_secs(&self) -> i64 {
            T0
        }
    }

    #[test]
    fn a_walk_that_stopped_early_marks_the_commits_incomplete() {
        for stopped_early in [false, true] {
            let walk = CommitWalk {
                facts: Vec::new(),
                stopped_early,
            };
            let (_, cut) = commits_touching(walk, &["src/lib.rs"]);
            assert_eq!(cut, stopped_early, "stopped_early {stopped_early}");
        }
    }

    #[test]
    fn a_file_gone_since_the_dirty_probe_has_no_names_and_says_so() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("here.rs"), "pub fn here() {}\n").unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let paths = build_project_paths(
            tmp.path().join("data"),
            compute_project_key(None, &canonical),
            compute_root_id(&canonical),
            canonical,
        );
        LedgerStore::init_or_register_root(&paths, T0).unwrap();
        let app = AppDispatcher::open(paths, Capabilities::full(), Arc::new(FixedClock)).unwrap();

        // The outline deadline is 50 ms. A saturated runner can return an empty partial
        // before tree-sitter finishes; that is the deadline, not a missing file.
        let (names, partial) = (0..8)
            .map(|_| app.outline_names("here.rs", T0).unwrap())
            .find(|(_, partial)| !*partial)
            .unwrap_or_else(|| app.outline_names("here.rs", T0).unwrap());
        assert_eq!((names, partial), (vec!["here".to_owned()], false));
        let (names, partial) = app.outline_names("gone.rs", T0).unwrap();
        assert_eq!((names, partial), (Vec::new(), true));
        let (names, partial) = app.outline_names("notes.txt", T0).unwrap();
        assert_eq!((names, partial), (Vec::new(), false));
    }
}
