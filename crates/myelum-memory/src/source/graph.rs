//! RT1: opt-in recall enrichment with a bounded 1-hop symbol graph (callers, siblings, tests)
//! and a verified, capped, secret-screened body. Graph entries are live-validated against the
//! page's file-validation cap; every unvalidated drop is counted in `skipped.graphCapped`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use crate::contract::{
    DEFAULT_LIST_LIMIT, DomainError, GraphNeighbor, RecallArgs, SkippedCounts, SymbolGraph,
    SymbolHit, detect_secret, validate_limit,
};
use crate::source::cursors::verify_live_blob;
use crate::source::git::hash_working_blob;
use crate::source::parser::PARSER_VERSION;
use crate::source::paths::read_confined_file;
use crate::source::recall::VerifiedRecallOutcome;
use crate::source::{L2_SERVICE_DEADLINE, MAX_FILE_VALIDATIONS_PER_PAGE, SourceEngine};
use crate::store::cache::{CacheOpenResult, CachedSymbolRow, WorktreeCache};

/// Per-hit graph caps (RT1).
const MAX_CALLERS: usize = 3;
const MAX_SIBLINGS: usize = 5;
const MAX_TESTS: usize = 2;
/// Bounded overfetch of call rows for the callers list.
const CALL_FETCH: usize = 16;
/// Test-path callers and declarations get their own bounded fetches, so a wall of `src/`
/// callers cannot hide the test caller (review fix 4).
const TEST_CALL_FETCH: usize = 8;
const TEST_DECL_FETCH: usize = 16;
/// Body caps: 80 lines and 4 KiB (RT1).
const MAX_BODY_LINES: usize = 80;
const MAX_BODY_BYTES: usize = 4096;

/// Shared enrichment context: skip counters, the number of files recall already validated
/// (seeds the shared `MAX_FILE_VALIDATIONS_PER_PAGE` budget) and the service deadline.
pub(super) struct EnrichCtx<'a> {
    pub(super) skipped: &'a mut SkippedCounts,
    pub(super) validated_files: usize,
    pub(super) deadline: Instant,
}

impl<'a> EnrichCtx<'a> {
    /// Bundles the skip counters, recall's validated-file count and the service deadline.
    pub(super) fn new(
        skipped: &'a mut SkippedCounts,
        validated_files: usize,
        deadline: Instant,
    ) -> Self {
        Self {
            skipped,
            validated_files,
            deadline,
        }
    }
}

/// Per-page graph query cache keyed by hit name: same-named hits reuse one bounded fetch.
#[derive(Default)]
struct GraphQueries {
    calls: BTreeMap<String, Vec<CachedSymbolRow>>,
    test_calls: BTreeMap<String, Vec<CachedSymbolRow>>,
    decls: BTreeMap<String, Vec<CachedSymbolRow>>,
}

impl SourceEngine {
    /// Global-mode hook: truncates the outcome to the packer's `limit + 1` window, then
    /// enriches with the open recall cache and recall's validated-file count (review fix 1/2).
    pub(super) fn enrich_global_outcome(
        &self,
        outcome: &mut VerifiedRecallOutcome,
        args: &RecallArgs,
        cache: &mut WorktreeCache,
        skipped: &mut SkippedCounts,
        start: Instant,
    ) {
        let mut ctx = EnrichCtx::new(skipped, outcome.verified_files, start + L2_SERVICE_DEADLINE);
        self.enrich_recall_hits(&mut outcome.pairs, args, Some(cache), &mut ctx);
    }

    /// Path-mode hook: one live file was validated; the graph uses a read-only warm checkout.
    pub(super) fn enrich_path_pairs(
        &self,
        pairs: &mut Vec<(String, SymbolHit)>,
        args: &RecallArgs,
        skipped: &mut SkippedCounts,
        deadline: Instant,
    ) {
        let mut ctx = EnrichCtx::new(skipped, 1, deadline);
        self.enrich_recall_hits(pairs, args, None, &mut ctx);
    }

    /// Enriches verified recall hits with the opt-in graph and body (RT1); a no-op unless one
    /// is requested. Truncates to the packer's `limit + 1` window first, so enrichment cost is
    /// bounded by the page, not the match count. Enrichment is best-effort: failures are
    /// counted, never fatal, and stop at the deadline.
    pub(super) fn enrich_recall_hits(
        &self,
        pairs: &mut Vec<(String, SymbolHit)>,
        args: &RecallArgs,
        cache: Option<&mut WorktreeCache>,
        ctx: &mut EnrichCtx<'_>,
    ) {
        if (!args.graph && !args.body) || pairs.is_empty() {
            return;
        }
        let limit = validate_limit(args.limit).unwrap_or(DEFAULT_LIST_LIMIT);
        pairs.truncate(limit + 1);
        let mut owned = None;
        let mut cache_ref = match cache {
            Some(c) => Some(c),
            None if args.graph => match self.checkout_cache(false) {
                Ok(CacheOpenResult::Ready(c)) => {
                    owned = Some(c);
                    owned.as_mut()
                }
                Ok(CacheOpenResult::Busy) => {
                    ctx.skipped.busy += 1;
                    None
                }
                _ => {
                    ctx.skipped.graph_capped += 1;
                    None
                }
            },
            None => None,
        };
        let mut state = GraphState::new(pairs, ctx.validated_files);
        let mut queries = GraphQueries::default();
        let mut bodies: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();
        for (_, hit) in pairs.iter_mut() {
            if Instant::now() >= ctx.deadline {
                ctx.skipped.discovery_limit += 1;
                break;
            }
            if args.body {
                self.attach_body(hit, &mut bodies);
            }
            if args.graph {
                hit.graph =
                    self.hit_graph(hit, cache_ref.as_deref_mut(), &mut state, &mut queries, ctx);
            }
        }
        if let Some(c) = owned {
            self.return_cache(false, c);
        }
    }

    /// Builds the bounded 1-hop graph for one hit from index rows, live-validating each entry.
    /// `None` (graph omitted, `graphCapped` counted) when the cache is unavailable or a query
    /// fails, so a hit never shows a silently empty graph with `coverage: verified`.
    fn hit_graph(
        &self,
        hit: &SymbolHit,
        cache: Option<&mut WorktreeCache>,
        state: &mut GraphState,
        queries: &mut GraphQueries,
        ctx: &mut EnrichCtx<'_>,
    ) -> Option<SymbolGraph> {
        let cache = cache?;
        let calls = cached_graph_rows(
            &mut queries.calls,
            &hit.name,
            || cache.graph_call_sites(&hit.name, CALL_FETCH),
            ctx.skipped,
        )?;
        let callers = state.take_callers(self, &calls, ctx.skipped);
        let sib_rows = match cache.graph_siblings(hit, MAX_SIBLINGS) {
            Ok(rows) => rows,
            Err(_) => {
                ctx.skipped.graph_capped += 1;
                return None;
            }
        };
        let siblings = state.take_siblings(self, &sib_rows, ctx.skipped);
        let test_calls = cached_graph_rows(
            &mut queries.test_calls,
            &hit.name,
            || cache.graph_test_call_sites(&hit.name, TEST_CALL_FETCH),
            ctx.skipped,
        )?;
        let decls = cached_graph_rows(
            &mut queries.decls,
            &hit.name,
            || cache.graph_test_symbols(&hit.name, TEST_DECL_FETCH),
            ctx.skipped,
        )?;
        let mut test_rows: Vec<&CachedSymbolRow> = test_calls
            .iter()
            .chain(decls.iter())
            .filter(|r| is_test_path(&r.path_key))
            .collect();
        test_rows.sort_by(|a, b| {
            a.path_key
                .cmp(&b.path_key)
                .then_with(|| a.first_line.cmp(&b.first_line))
                .then_with(|| a.rowid.cmp(&b.rowid))
        });
        let tests = state.take_tests(self, &test_rows, ctx.skipped);
        Some(SymbolGraph {
            callers,
            siblings,
            tests,
        })
    }

    /// Reads the hit's live file once per path and attaches the capped, screened body (RT1).
    /// The read bytes must still hash to the hit's verified blob; mid-page drift yields no body.
    fn attach_body(&self, hit: &mut SymbolHit, bodies: &mut BTreeMap<String, Option<Vec<String>>>) {
        let lines = bodies
            .entry(hit.path.clone())
            .or_insert_with(|| self.read_body_lines(&hit.path, &hit.blob));
        let Some(lines) = lines else {
            return;
        };
        let Some(span) = extract_body(lines, hit.first_line, hit.last_line) else {
            return;
        };
        if detect_secret(&span).is_some() {
            hit.body_redacted = true;
            return;
        }
        let (body, truncated) = cap_body(&span);
        hit.body = Some(body);
        hit.body_truncated = truncated;
    }

    /// Confined UTF-8 read split into lines once per file; the working-byte hash must equal
    /// the hit's verified blob.
    fn read_body_lines(&self, path: &str, expected_blob: &str) -> Option<Vec<String>> {
        let policy = Some(self.git.common_dir.as_deref());
        let read = read_confined_file(&self.root, path, true, policy).ok()?;
        if hash_working_blob(self.git.blob_alg, &read.bytes) != expected_blob {
            return None;
        }
        let text = String::from_utf8(read.bytes).ok()?;
        Some(text.lines().map(str::to_owned).collect())
    }
}

/// Fetches one graph query per name per page; a failure counts `graphCapped` and omits the
/// hit's graph instead of silently returning empty lists.
fn cached_graph_rows(
    map: &mut BTreeMap<String, Vec<CachedSymbolRow>>,
    name: &str,
    fetch: impl FnOnce() -> Result<Vec<CachedSymbolRow>, DomainError>,
    skipped: &mut SkippedCounts,
) -> Option<Vec<CachedSymbolRow>> {
    if let Some(rows) = map.get(name) {
        return Some(rows.clone());
    }
    match fetch() {
        Ok(rows) => {
            map.insert(name.to_owned(), rows.clone());
            Some(rows)
        }
        Err(_) => {
            skipped.graph_capped += 1;
            None
        }
    }
}

/// Per-page live-verification state shared with recall: the counter starts at the number of
/// files recall already validated, so graph files count toward the same
/// `MAX_FILE_VALIDATIONS_PER_PAGE` budget (RT1, review fix 2).
struct GraphState {
    live: BTreeMap<String, Option<String>>,
    new_files: usize,
}

impl GraphState {
    /// Seeds the map with the page's verified hit files and recall's validated-file count.
    fn new(pairs: &[(String, SymbolHit)], validated_files: usize) -> Self {
        Self {
            live: pairs
                .iter()
                .map(|(_, h)| (h.path.clone(), Some(h.blob.clone())))
                .collect(),
            new_files: validated_files,
        }
    }

    /// True when `row`'s file verifies live at the row's blob and parser version; every
    /// unvalidated drop (over cap, stale, missing or old parser) counts `graphCapped`.
    fn entry_verified(
        &mut self,
        engine: &SourceEngine,
        row: &CachedSymbolRow,
        skipped: &mut SkippedCounts,
    ) -> bool {
        if row.parser_version != PARSER_VERSION {
            skipped.graph_capped += 1;
            return false;
        }
        if !self.live.contains_key(&row.path_key) {
            if self.new_files >= MAX_FILE_VALIDATIONS_PER_PAGE {
                skipped.graph_capped += 1;
                return false;
            }
            self.new_files += 1;
            let blob = verify_live_blob(&engine.root, &engine.git, &row.path_key).ok();
            self.live.insert(row.path_key.clone(), blob);
        }
        let ok =
            self.live.get(&row.path_key).and_then(|b| b.as_deref()) == Some(row.blob_id.as_str());
        if !ok {
            skipped.graph_capped += 1;
        }
        ok
    }

    /// First validated call sites, named by their enclosing symbol (RT1 callers).
    fn take_callers(
        &mut self,
        engine: &SourceEngine,
        rows: &[CachedSymbolRow],
        skipped: &mut SkippedCounts,
    ) -> Vec<GraphNeighbor> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for row in rows {
            if out.len() >= MAX_CALLERS {
                break;
            }
            if self.entry_verified(engine, row, skipped) {
                push_neighbor(&mut out, &mut seen, caller_neighbor(row));
            }
        }
        out
    }

    /// Nearest same-file declarations, carrying their kind (RT1 siblings).
    fn take_siblings(
        &mut self,
        engine: &SourceEngine,
        rows: &[CachedSymbolRow],
        skipped: &mut SkippedCounts,
    ) -> Vec<GraphNeighbor> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for row in rows {
            if out.len() >= MAX_SIBLINGS {
                break;
            }
            if self.entry_verified(engine, row, skipped) {
                push_neighbor(
                    &mut out,
                    &mut seen,
                    GraphNeighbor {
                        name: row.name.clone(),
                        path: row.path_key.clone(),
                        line: row.first_line,
                        kind: Some(row.kind.clone()),
                    },
                );
            }
        }
        out
    }

    /// Validated callers or same-name declarations under test paths (RT1 tests).
    fn take_tests(
        &mut self,
        engine: &SourceEngine,
        rows: &[&CachedSymbolRow],
        skipped: &mut SkippedCounts,
    ) -> Vec<GraphNeighbor> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for row in rows {
            if out.len() >= MAX_TESTS {
                break;
            }
            if self.entry_verified(engine, row, skipped) {
                push_neighbor(&mut out, &mut seen, test_neighbor(row));
            }
        }
        out
    }
}

/// A caller/test location: the enclosing symbol (or the called name at top level) and call line.
fn caller_neighbor(row: &CachedSymbolRow) -> GraphNeighbor {
    GraphNeighbor {
        name: row
            .enclosing_symbol
            .clone()
            .unwrap_or_else(|| row.name.clone()),
        path: row.path_key.clone(),
        line: row.first_line,
        kind: None,
    }
}

/// A test location: the enclosing caller for call rows, the declaration itself otherwise.
fn test_neighbor(row: &CachedSymbolRow) -> GraphNeighbor {
    if row.is_call {
        return caller_neighbor(row);
    }
    GraphNeighbor {
        name: row.name.clone(),
        path: row.path_key.clone(),
        line: row.first_line,
        kind: None,
    }
}

/// Appends a neighbor unless the same (name, path, line) location is already present.
fn push_neighbor(
    out: &mut Vec<GraphNeighbor>,
    seen: &mut BTreeSet<(String, String, u32)>,
    n: GraphNeighbor,
) {
    if seen.insert((n.name.clone(), n.path.clone(), n.line)) {
        out.push(n);
    }
}

/// True for conventional test locations: a `tests`/`test`/`__tests__` directory component, or
/// a `*_test.*`, `*.test.*`, `*.spec.*` or `test_*.py` file name (RT1).
fn is_test_path(path: &str) -> bool {
    let mut components = path.split('/');
    let file = components.next_back().unwrap_or("");
    components.any(|c| matches!(c, "tests" | "test" | "__tests__"))
        || file.contains("_test.")
        || file.contains(".test.")
        || file.contains(".spec.")
        || (file.starts_with("test_") && file.ends_with(".py"))
}

/// Joins 1-based inclusive pre-split source lines `first..=last`; `None` when the span is
/// empty or starts past EOF (clamped at EOF otherwise).
fn extract_body(lines: &[String], first_line: u32, last_line: u32) -> Option<String> {
    let first = usize::try_from(first_line).ok()?.checked_sub(1)?;
    let count = usize::try_from(last_line).ok()?.checked_sub(first)?;
    let rest = lines.get(first..)?;
    let kept = &rest[..count.min(rest.len())];
    if kept.is_empty() {
        return None;
    }
    Some(kept.join("\n"))
}

/// Clips a body to 80 lines then 4 KiB (on a UTF-8 boundary), reporting any clipping.
fn cap_body(span: &str) -> (String, bool) {
    let mut lines = span.lines();
    let kept: Vec<&str> = lines.by_ref().take(MAX_BODY_LINES).collect();
    let mut truncated = lines.next().is_some();
    let mut body = kept.join("\n");
    if body.len() > MAX_BODY_BYTES {
        let mut end = MAX_BODY_BYTES;
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        body.truncate(end);
        truncated = true;
    }
    (body, truncated)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test setup")]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::store::path_fs_identity;

    #[test]
    fn test_path_patterns() {
        for p in [
            "tests/a.rs",
            "src/tests/a.rs",
            "test/a.rs",
            "web/__tests__/a.ts",
            "src/foo_test.rs",
            "src/foo.test.ts",
            "src/foo.spec.js",
            "test_foo.py",
        ] {
            assert!(is_test_path(p), "{p} should be a test path");
        }
        for p in [
            "src/lib.rs",
            "src/contest.rs",
            "src/latest.rs",
            "src/test_helpers.rs",
            "src/foo_testy.rs",
            "test_foo.rs",
        ] {
            assert!(!is_test_path(p), "{p} should not be a test path");
        }
    }

    #[test]
    fn body_caps_lines_then_bytes_on_char_boundary() {
        let span = (0..100)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let (body, truncated) = cap_body(&span);
        assert!(truncated);
        assert_eq!(body.lines().count(), 80);

        // A multi-byte char straddling the 4 KiB edge must be dropped whole.
        let wide = "é".repeat(3000); // 6000 bytes
        let (body, truncated) = cap_body(&wide);
        assert!(truncated);
        assert!(body.len() <= 4096);
        assert_eq!(body.len(), 4096); // 4096 is even, lands on a boundary

        let odd = format!("{}é", "x".repeat(4095)); // boundary at 4095, char ends at 4097
        let (body, truncated) = cap_body(&odd);
        assert!(truncated);
        assert_eq!(body.len(), 4095);

        let (body, truncated) = cap_body("one\ntwo");
        assert!(!truncated);
        assert_eq!(body, "one\ntwo");
    }

    #[test]
    fn extract_body_uses_inclusive_1_based_lines() {
        let lines: Vec<String> = "a\nb\nc\nd\n".lines().map(str::to_owned).collect();
        assert_eq!(extract_body(&lines, 2, 3).as_deref(), Some("b\nc"));
        assert_eq!(extract_body(&lines, 1, 1).as_deref(), Some("a"));
        assert_eq!(extract_body(&lines, 9, 10), None);
        assert_eq!(extract_body(&lines, 0, 2), None);
    }

    #[test]
    fn enrichment_stops_at_the_service_deadline() {
        let (_tmp, engine) = engine_in_tmp();
        let hit = SymbolHit {
            path: "src/a.rs".to_owned(),
            blob: "b1".to_owned(),
            kind: "fn".to_owned(),
            name: "target".to_owned(),
            signature: "fn target()".to_owned(),
            first_line: 1,
            last_line: 1,
            enclosing_symbol: None,
            graph: None,
            body: None,
            body_truncated: false,
            body_redacted: false,
        };
        let mut pairs = vec![("k".to_owned(), hit.clone())];
        let args = RecallArgs {
            query: "target".to_owned(),
            path: None,
            include_calls: false,
            limit: None,
            cursor: None,
            graph: true,
            body: true,
            story: None,
        };
        let mut skipped = SkippedCounts::default();
        let expired = Instant::now()
            .checked_sub(std::time::Duration::from_secs(5))
            .unwrap_or_else(Instant::now);
        engine.enrich_recall_hits(
            &mut pairs,
            &args,
            None,
            &mut EnrichCtx {
                skipped: &mut skipped,
                validated_files: 1,
                deadline: expired,
            },
        );
        assert!(
            pairs[0].1.graph.is_none(),
            "expired deadline must stop enrichment"
        );
        assert!(pairs[0].1.body.is_none());
        assert_eq!(skipped.discovery_limit, 1);
    }

    fn engine_in_tmp() -> (TempDir, SourceEngine) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        let canon = fs::canonicalize(&root).unwrap();
        let fs_id = path_fs_identity(&canon).unwrap();
        let engine = SourceEngine::new(
            canon,
            tmp.path().join("cache.db"),
            "p1".to_owned(),
            "r1".to_owned(),
            fs_id,
        )
        .unwrap();
        (tmp, engine)
    }

    fn row_at(path: &str, blob: &str) -> CachedSymbolRow {
        CachedSymbolRow {
            rowid: 1,
            path_key: path.to_owned(),
            blob_id: blob.to_owned(),
            parser_version: PARSER_VERSION,
            kind: "call".to_owned(),
            is_call: true,
            name: "target".to_owned(),
            enclosing_symbol: Some("caller".to_owned()),
            signature: "target".to_owned(),
            first_line: 1,
            last_line: 1,
            ordinal: 0,
            span_hash: None,
        }
    }

    #[test]
    fn graph_state_drops_over_cap_stale_and_old_parser_rows() {
        let (_tmp, engine) = engine_in_tmp();
        let mut skipped = SkippedCounts::default();
        let mut state = GraphState {
            live: BTreeMap::new(),
            new_files: MAX_FILE_VALIDATIONS_PER_PAGE,
        };
        // Over cap: an unseen file is dropped without any read.
        assert!(!state.entry_verified(&engine, &row_at("src/over.rs", "b1"), &mut skipped));
        assert_eq!(skipped.graph_capped, 1);

        // Seeded hit file with a stale row blob: dropped without counting against the cap.
        let mut state = GraphState {
            live: BTreeMap::from([("src/hit.rs".to_owned(), Some("live".to_owned()))]),
            new_files: 0,
        };
        assert!(!state.entry_verified(&engine, &row_at("src/hit.rs", "stale"), &mut skipped));
        assert_eq!(state.new_files, 0);
        assert_eq!(skipped.graph_capped, 2);

        // Old parser version: dropped before any file access.
        let mut old = row_at("src/hit.rs", "live");
        old.parser_version = PARSER_VERSION - 1;
        assert!(!state.entry_verified(&engine, &old, &mut skipped));
        assert_eq!(skipped.graph_capped, 3);

        // Matching seeded blob verifies with no new-file budget spent.
        assert!(state.entry_verified(&engine, &row_at("src/hit.rs", "live"), &mut skipped));
        assert_eq!(skipped.graph_capped, 3);
    }
}
