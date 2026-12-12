//! Pure D923 blast-radius & pre-flight gate domain logic (`engram impact --blast`).
//!
//! Zero SQL, filesystem, git subprocess, harness names, or system clock access.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{
    DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails, ImpactCaller,
    ImpactCoChange, ImpactData, ImpactSymbol, MatchItem, MatchReason, MemoryKind, WIRE_VERSION,
    detect_secret, encode_envelope_if_fits, encode_envelope_with_lf, retry_hint,
    validate_relative_path,
};
use crate::core::boot::truncate_utf8_bytes;
pub use crate::core::impact_gates::{
    GateContext, HARD_LINE_LIMIT, LineBudgetPolicy, SOFT_LINE_LIMIT, SPLIT_THRESHOLD,
    compute_gates, compute_gates_with_policy, compute_line_budget, compute_line_budget_with_policy,
    measure_product_lines,
};
use crate::core::matching::MatchCandidate;

/// Per-file caps for bounded `--blast` envelopes.
pub const MAX_BLAST_SYMBOLS: usize = 20;
pub const MAX_BLAST_CALLERS: usize = 12;
pub const MAX_BLAST_COCHANGED: usize = 5;
pub const MAX_BLAST_MEMORIES: usize = 8;
/// Commits touching more than this many files are treated as bulk sweeps and ignored for coupling.
pub const MAX_COCHANGE_COMMIT_FILES: usize = 200;

const MAX_CALLERS_PER_FILE_PASS: usize = 3;
const MAX_MEMORY_TEXT_BYTES: usize = 400;

/// Ultra-generic lifecycle/trait method names skipped when querying cross-file callers
/// unless no domain-specific symbols exist in the file.
const GENERIC_CALLER_NAMES: &[&str] = &[
    "new",
    "default",
    "fmt",
    "from",
    "into",
    "clone",
    "drop",
    "eq",
    "ne",
    "cmp",
    "partial_cmp",
    "hash",
    "as_ref",
    "as_mut",
    "deref",
    "deref_mut",
    "index",
    "next",
    "main",
    "test",
];

/// Pure input representation of one declared symbol from L2 `cache.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSymbol {
    pub name: String,
    pub kind: String,
    pub signature: String,
    pub first_line: u32,
    pub enclosing_symbol: Option<String>,
}

/// Pure input representation of one syntactic call site from L2 `cache.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCaller {
    pub path: String,
    pub symbol: String,
    pub enclosing_symbol: Option<String>,
    pub line: u32,
}

/// Selects public and top-level symbols in source order, deduplicated and capped.
#[must_use]
pub fn select_blast_symbols(raw: &[RawSymbol]) -> Vec<ImpactSymbol> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for sym in raw {
        let is_top_level = sym.enclosing_symbol.is_none();
        let sig = sym.signature.trim_start();
        let is_public =
            sig.starts_with("pub ") || sig.starts_with("pub(") || sig.starts_with("export ");
        if !is_top_level && !is_public {
            continue;
        }
        if seen.insert((sym.name.clone(), sym.kind.clone(), sym.first_line)) {
            out.push(ImpactSymbol {
                name: sym.name.clone(),
                kind: sym.kind.clone(),
                line: sym.first_line,
                enclosing_symbol: sym.enclosing_symbol.clone(),
            });
            if out.len() >= MAX_BLAST_SYMBOLS {
                break;
            }
        }
    }
    out
}

/// Picks distinct symbol names to query for cross-file callers, skipping generic trait/lifecycle
/// names unless the file declares only generic names.
#[must_use]
pub fn caller_query_names(symbols: &[ImpactSymbol], cap: usize) -> Vec<String> {
    let mut specific = Vec::new();
    let mut generic = Vec::new();
    let mut seen = BTreeSet::new();
    for sym in symbols {
        if !seen.insert(sym.name.as_str()) {
            continue;
        }
        if GENERIC_CALLER_NAMES.contains(&sym.name.as_str()) {
            generic.push(sym.name.clone());
        } else {
            specific.push(sym.name.clone());
        }
    }
    let chosen = if specific.is_empty() {
        generic
    } else {
        specific
    };
    chosen.into_iter().take(cap).collect()
}

/// Deduplicates, excludes self-calls, classifies test callers, and ranks cross-file call sites.
#[must_use]
pub fn rank_blast_callers(target_path: &str, raw: Vec<RawCaller>) -> Vec<ImpactCaller> {
    let mut deduped = Vec::new();
    let mut seen = BTreeSet::new();
    for c in raw {
        if c.path == target_path {
            continue;
        }
        if seen.insert((c.path.clone(), c.symbol.clone(), c.line)) {
            let is_test = is_test_path(&c.path);
            deduped.push(ImpactCaller {
                path: c.path,
                symbol: c.symbol,
                enclosing_symbol: c.enclosing_symbol,
                line: c.line,
                is_test,
            });
        }
    }
    deduped.sort_by(|a, b| {
        b.is_test
            .cmp(&a.is_test)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
    // First pass: at most MAX_CALLERS_PER_FILE_PASS per caller file so distinct files surface.
    let mut per_file: BTreeMap<String, usize> = BTreeMap::new();
    let mut primary = Vec::new();
    let mut overflow = Vec::new();
    for caller in deduped {
        let count = per_file.entry(caller.path.clone()).or_insert(0);
        if *count < MAX_CALLERS_PER_FILE_PASS {
            *count += 1;
            primary.push(caller);
        } else {
            overflow.push(caller);
        }
    }
    primary.extend(overflow);
    primary.truncate(MAX_BLAST_CALLERS);
    primary
}

/// Parses NUL-delimited (`-z`) `\x1e`-separated `git log --format=%x1e --name-only -z` bytes into
/// top-5 historically coupled files per target path, ignoring bulk mega-commits (`> 200` files).
///
/// Parses raw filename bytes without trimming so leading/trailing spaces and non-ASCII UTF-8
/// paths match verbatim, explicitly rejects non-UTF-8 names, and ignores any non-NUL-terminated
/// trailing fragment (e.g. if stdout hit a byte cap mid-path).
#[must_use]
pub fn parse_co_changed(
    git_log_stdout: &[u8],
    target_paths: &[String],
) -> BTreeMap<String, Vec<ImpactCoChange>> {
    let target_set: BTreeSet<&str> = target_paths.iter().map(String::as_str).collect();
    let mut counts: BTreeMap<&str, BTreeMap<String, u32>> = BTreeMap::new();

    // Only parse NUL-terminated tokens; drop any partial trailing slice after the final NUL.
    let mut tokens = git_log_stdout.split(|&b| b == 0);
    let _ = tokens.next_back();

    let mut in_commit = false;
    let mut first_file_in_commit = false;
    let mut commit_files: BTreeSet<&str> = BTreeSet::new();

    for token in tokens {
        if token == b"\x1e" {
            flush_commit(&mut commit_files, &target_set, &mut counts);
            in_commit = true;
            first_file_in_commit = true;
            continue;
        }
        if !in_commit {
            continue;
        }
        // `git log --format=%x1e --name-only -z` emits one leading `\n` before the first path.
        let raw_path = if first_file_in_commit {
            first_file_in_commit = false;
            token.strip_prefix(b"\n").unwrap_or(token)
        } else {
            token
        };
        if raw_path.is_empty() {
            continue;
        }
        let Ok(path) = std::str::from_utf8(raw_path) else {
            continue;
        };
        if validate_relative_path(path, "coChanged").is_ok() && detect_secret(path).is_none() {
            commit_files.insert(path);
        }
    }
    flush_commit(&mut commit_files, &target_set, &mut counts);

    let mut out = BTreeMap::new();
    for target in target_paths {
        let target_parent = parent_dir(target);
        let mut items: Vec<ImpactCoChange> = counts
            .remove(target.as_str())
            .unwrap_or_default()
            .into_iter()
            .map(|(path, commits)| ImpactCoChange {
                is_test: is_test_path(&path),
                path,
                commits,
            })
            .collect();
        items.sort_by(|a, b| {
            b.commits
                .cmp(&a.commits)
                .then_with(|| b.is_test.cmp(&a.is_test))
                .then_with(|| {
                    (parent_dir(&b.path) == target_parent)
                        .cmp(&(parent_dir(&a.path) == target_parent))
                })
                .then_with(|| a.path.cmp(&b.path))
        });
        items.truncate(MAX_BLAST_COCHANGED);
        out.insert(target.clone(), items);
    }
    out
}

fn flush_commit<'a>(
    files: &mut BTreeSet<&str>,
    target_set: &BTreeSet<&'a str>,
    counts: &mut BTreeMap<&'a str, BTreeMap<String, u32>>,
) {
    if (2..=MAX_COCHANGE_COMMIT_FILES).contains(&files.len()) {
        for &target in target_set {
            if files.contains(target) {
                record_commit_siblings(counts.entry(target).or_default(), target, files);
            }
        }
    }
    files.clear();
}

fn record_commit_siblings(
    entry: &mut BTreeMap<String, u32>,
    target: &str,
    commit_files: &BTreeSet<&str>,
) {
    for sibling in commit_files {
        if *sibling != target {
            let counter = entry.entry((*sibling).to_owned()).or_insert(0);
            *counter = counter.saturating_add(1);
        }
    }
}

/// Ranks matched ledger memories for `--blast`: dead ends, invariants, decisions (`D*`),
/// anchored rows, then scoped rows, breaking ties by heat DESC then id ASC.
#[must_use]
pub fn rank_blast_memories(mut candidates: Vec<MatchCandidate>) -> Vec<MatchItem> {
    candidates.sort_by(|a, b| {
        blast_memory_tier(&a.item)
            .cmp(&blast_memory_tier(&b.item))
            .then_with(|| b.heat.cmp(&a.heat))
            .then_with(|| a.item.id.cmp(&b.item.id))
    });
    let mut seen = BTreeSet::new();
    candidates.retain(|c| seen.insert(c.item.id.clone()));
    candidates
        .into_iter()
        .take(MAX_BLAST_MEMORIES)
        .map(|c| trim_memory_text(c.item))
        .collect()
}

fn blast_memory_tier(item: &MatchItem) -> u8 {
    match item.reason {
        MatchReason::DeadEnd => 1,
        _ if item.kind == MemoryKind::Invariant => 2,
        _ if item.kind == MemoryKind::Decision || item.id.starts_with('D') => 3,
        MatchReason::Anchor => 4,
        MatchReason::Scope => 5,
    }
}

fn trim_memory_text(mut item: MatchItem) -> MatchItem {
    let body = item
        .title
        .as_deref()
        .and_then(|title| item.text.strip_prefix(title)?.strip_prefix('\n'));
    item.text = truncate_utf8_bytes(body.unwrap_or(&item.text), MAX_MEMORY_TEXT_BYTES);
    item
}

/// Encodes `ImpactData` into a budget-fitting `EnvelopeOk`, trimming optional `--blast` lists
/// in priority order before failing with `BudgetTooSmall`.
///
/// Uses [`encode_envelope_if_fits`] on the fast path so ordinary payloads whose UTF-8 byte length
/// already fits both token and byte ceilings never pay `cl100k_base` BPE startup latency.
pub fn pack_impact_envelope(
    mut data: ImpactData,
    mut truncated: bool,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    loop {
        {
            let env = EnvelopeOk {
                v: WIRE_VERSION,
                ok: true,
                data: &data,
                truncated,
            };
            if let Some(encoded) = encode_envelope_if_fits(&env, budget)
                .map_err(|_| DomainError::new(ErrorCode::InternalError, "impact encode failed"))?
            {
                return Ok(encoded);
            }
        }
        if trim_one_blast_entry(&mut data) {
            truncated = true;
            continue;
        }
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            data: &data,
            truncated,
        };
        let (_, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "impact encode failed"))?;
        let needed = retry_hint(meas);
        return Err(
            DomainError::new(ErrorCode::BudgetTooSmall, "impact payload exceeds budget")
                .with_details(ErrorDetails {
                    needed_tokens: Some(needed.tokens),
                    needed_bytes: Some(needed.bytes),
                    ..ErrorDetails::default()
                }),
        );
    }
}

/// Drops one lowest-priority `--blast` or `--reverse` entry, keeping `lineBudget`, `gates`, and `commands`.
fn trim_one_blast_entry(data: &mut ImpactData) -> bool {
    if let Some(cands) = data.root_candidates.as_mut()
        && cands.len() > 1
    {
        cands.pop();
        return true;
    }
    for item in data.items.iter_mut().rev() {
        if let Some(ranked) = item.ranked_blast.as_mut()
            && ranked.pop().is_some()
        {
            return true;
        }
    }
    for item in data.items.iter_mut().rev() {
        if let Some(callers) = item.callers.as_mut()
            && callers.pop().is_some()
        {
            return true;
        }
    }
    for item in data.items.iter_mut().rev() {
        if let Some(symbols) = item.symbols.as_mut()
            && symbols.pop().is_some()
        {
            return true;
        }
    }
    for item in data.items.iter_mut().rev() {
        if let Some(co) = item.co_changed.as_mut()
            && co.pop().is_some()
        {
            return true;
        }
    }
    for item in data.items.iter_mut().rev() {
        if let Some(memories) = item.memories.as_mut()
            && memories.pop().is_some()
        {
            return true;
        }
    }
    for item in data.items.iter_mut().rev() {
        if item.targeted_tests.pop().is_some() || item.cfg_gates.pop().is_some() {
            return true;
        }
    }
    false
}

/// Conventional test path classifier matching `source::graph::is_test_path`.
#[must_use]
pub fn is_test_path(path: &str) -> bool {
    let mut components = path.split('/');
    let file = components.next_back().unwrap_or("");
    components.any(|c| matches!(c, "tests" | "test" | "__tests__"))
        || file.contains("_test.")
        || file.contains(".test.")
        || file.contains(".spec.")
        || (file.starts_with("test_") && file.ends_with(".py"))
}

fn parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{ImpactLineBudget, LineBudgetStatus};

    #[test]
    fn line_budget_thresholds_and_rust_inline_tests() {
        let ok_src = "pub fn a() {}\n".repeat(100);
        let b = compute_line_budget("src/ok.rs", &ok_src);
        assert_eq!(b.total_lines, 100);
        assert_eq!(b.product_lines, 100);
        assert_eq!(b.headroom_to_hard, 500);
        assert_eq!(b.status, LineBudgetStatus::Ok);

        let watch_src = "pub fn a() {}\n".repeat(450);
        assert_eq!(
            compute_line_budget("src/watch.rs", &watch_src).status,
            LineBudgetStatus::Watch
        );

        // By default, files >= 550 lines stay advisory WATCH (no hard-coded universal blocker).
        let split_src = "pub fn a() {}\n".repeat(550);
        assert_eq!(
            compute_line_budget("src/split.rs", &split_src).status,
            LineBudgetStatus::Watch
        );
        let strict_policy = LineBudgetPolicy::strict(450, 550, 600);
        assert_eq!(
            compute_line_budget_with_policy("src/split.rs", &split_src, Some(&strict_policy))
                .status,
            LineBudgetStatus::SplitRequired
        );

        // Standalone #[cfg(test)] item before product code must NOT cut product_lines early.
        let with_seam = format!(
            "#[cfg(test)]\nthread_local!(static X: u8 = const {{ 0 }});\n{}#[cfg(test)]\n#[allow(\n    clippy::unwrap_used\n)]\nmod tests {{\n{}}}\n",
            "pub fn p() {}\n".repeat(100),
            "    #[test] fn t() {}\n".repeat(50),
        );
        let b_seam = compute_line_budget("src/seam.rs", &with_seam);
        assert_eq!(b_seam.product_lines, 102);
        assert_eq!(b_seam.total_lines, 158);
        assert_eq!(b_seam.status, LineBudgetStatus::Ok);

        // Large inline #[cfg(test)] module must NOT trigger a false WATCH or SPLIT_REQUIRED.
        let big_tests = format!(
            "{}#[cfg(test)]\nmod tests {{\n{}}}\n",
            "pub fn p() {}\n".repeat(300),
            "    #[test] fn t() {}\n".repeat(400),
        );
        let b_big_tests = compute_line_budget("src/big_tests.rs", &big_tests);
        assert_eq!(b_big_tests.product_lines, 300);
        assert_eq!(b_big_tests.total_lines, 703);
        assert_eq!(b_big_tests.status, LineBudgetStatus::Ok);

        // Product code AFTER an inline #[cfg(test)] module (with tricky braces in strings/comments)
        // MUST still be counted in product_lines.
        let after_test_mod = format!(
            "{}#[cfg(test)]\nmod tests {{\n    const S: &str = \"}}}}\";\n    const R: &str = r#\"}}}}\"#;\n    const C: char = '}}';\n    /* nested /* }} */ }} */\n    // }}\n}}\n{}",
            "pub fn before() {}\n".repeat(250),
            "pub fn after() {}\n".repeat(220),
        );
        let b_after = compute_line_budget("src/after.rs", &after_test_mod);
        assert_eq!(b_after.product_lines, 470);
        assert_eq!(b_after.status, LineBudgetStatus::Watch);
    }

    #[test]
    fn line_budget_lexical_comments_same_line_and_closing_line_code() {
        // #[cfg(test)] inside a /* ... */ block comment or r#"..."# raw string must NOT be skipped.
        let in_comment_and_raw = concat!(
            "/*\n",
            "#[cfg(test)]\n",
            "mod fake_commented {\n",
            "    fn f() {}\n",
            "}\n",
            "*/\n",
            "pub const DOC: &str = r#\"\n",
            "#[cfg(test)]\n",
            "mod fake_in_raw_str {\n",
            "    fn g() {}\n",
            "}\n",
            "\"#;\n",
            "pub fn real_fn() {}\n",
        );
        let b_lit = compute_line_budget("src/lit.rs", in_comment_and_raw);
        assert_eq!(b_lit.product_lines, b_lit.total_lines);
        assert_eq!(b_lit.product_lines, 13);

        // Same-line `#[cfg(test)] mod tests { ... }` and `#[cfg(test)] pub mod tests { ... }`.
        let same_line_tests = concat!(
            "pub fn a() {}\n",
            "#[cfg(test)] mod t1 {\n",
            "    #[test] fn x() {}\n",
            "}\n",
            "pub fn b() {}\n",
            "#[cfg(test)] #[allow(dead_code)] pub mod t2 { #[test] fn y() {} }\n",
            "pub fn c() {}\n",
        );
        let b_same = compute_line_budget("src/same.rs", same_line_tests);
        assert_eq!(b_same.total_lines, 7);
        assert_eq!(b_same.product_lines, 3);

        // Product code on a test module's closing line must be counted; trailing comments alone must not.
        assert_eq!(
            compute_line_budget(
                "src/c1.rs",
                "#[cfg(test)] mod tests {} pub fn product() {}\n"
            )
            .product_lines,
            1
        );
        assert_eq!(
            compute_line_budget(
                "src/c2.rs",
                "#[cfg(test)]\nmod tests {\n    #[test] fn t() {}\n} pub fn after() {}\n",
            )
            .product_lines,
            1
        );
        assert_eq!(
            compute_line_budget(
                "src/c3.rs",
                "#[cfg(test)]\nmod tests {\n    #[test] fn t() {}\n} // just a comment\n",
            )
            .product_lines,
            0
        );
        assert_eq!(
            compute_line_budget(
                "src/c4.rs",
                "#[cfg(test)]\nmod tests {\n    #[test] fn t() {}\n} /* c */ pub fn after_comment() {}\n",
            )
            .product_lines,
            1
        );
    }

    #[test]
    fn parse_co_changed_skips_mega_commits_and_handles_nul_utf8_and_spaces() {
        let mut log = Vec::new();
        log.extend_from_slice(b"\x1e\0\nsrc/a.rs\0tests/a_test.rs\0src/b.rs\0");
        log.extend_from_slice(b"\x1e\0\nsrc/a.rs\0tests/a_test.rs\0");
        // Non-ASCII UTF-8, leading/trailing spaces, invalid UTF-8 rejected, partial tail ignored.
        log.extend_from_slice(
            b"\x1e\0\nsrc/a.rs\0src/caf\xc3\xa9.rs\0src/ lead.rs\0src/trail.rs \0src/\xffbad.rs\0",
        );
        log.extend_from_slice(b"src/unterminated_partial.rs");
        let targets = vec!["src/a.rs".to_owned()];
        let map = parse_co_changed(&log, &targets);
        let items = &map["src/a.rs"];
        assert_eq!(items.len(), 5);
        assert_eq!(items[0].path, "tests/a_test.rs");
        assert_eq!(items[0].commits, 2);
        assert!(items[0].is_test);
        let paths: Vec<&str> = items.iter().map(|i| i.path.as_str()).collect();
        assert!(paths.contains(&"src/café.rs"), "paths={paths:?}");
        assert!(paths.contains(&"src/ lead.rs"), "paths={paths:?}");
        assert!(paths.contains(&"src/trail.rs "), "paths={paths:?}");
        assert!(
            !paths
                .iter()
                .any(|p| p.contains("bad") || p.contains("unterminated")),
            "paths={paths:?}"
        );
    }

    #[test]
    fn compute_gates_emits_all_four_rust_checks_and_discovered_wincheck_path() {
        let split_budget = ImpactLineBudget {
            total_lines: 560,
            product_lines: 560,
            soft_limit: 450,
            hard_limit: 600,
            headroom_to_hard: 40,
            status: LineBudgetStatus::SplitRequired,
        };
        let ctx = GateContext {
            path: "src/durable_replace_windows.rs",
            ecosystem: Some("cargo"),
            commands: &["cargo nextest run -p navo".to_owned()],
            line_budget: Some(&split_budget),
            has_no_egress_sentinel: true,
            wincheck_script: Some("scripts/wincheck.sh"),
        };
        let gates = compute_gates(&ctx);
        let ids: Vec<&str> = gates.iter().map(|g| g.id.as_str()).collect();
        assert!(ids.contains(&"file-size-watch"));
        assert!(!ids.contains(&"file-size-split"));
        assert!(ids.contains(&"tests"));
        assert!(ids.contains(&"cargo-fmt"));
        assert!(ids.contains(&"cargo-clippy"));
        assert!(ids.contains(&"cargo-nextest"));
        assert!(ids.contains(&"cargo-deny"));
        assert!(ids.contains(&"wincheck"));
        assert!(ids.contains(&"no-egress"));
        let win_gate = gates.iter().find(|g| g.id == "wincheck").unwrap();
        assert_eq!(win_gate.command.as_deref(), Some("scripts/wincheck.sh"));

        let strict_policy = LineBudgetPolicy::strict(450, 550, 600);
        let strict_gates = compute_gates_with_policy(&ctx, Some(&strict_policy));
        assert!(strict_gates.iter().any(|g| g.id == "file-size-split"
            && g.severity == crate::contract::ImpactGateSeverity::Blocker));

        let wf_gates = compute_gates(&GateContext {
            path: ".github/workflows/ci.yml",
            ecosystem: None,
            commands: &[],
            line_budget: None,
            has_no_egress_sentinel: false,
            wincheck_script: None,
        });
        assert!(wf_gates.iter().any(|g| g.id == "workflow-40-sha"));
    }

    #[test]
    fn pack_impact_envelope_trims_reverse_root_candidates_instead_of_budget_too_small() {
        use crate::contract::ImpactRankedPath;

        let candidates: Vec<ImpactRankedPath> = (0..20_u32)
            .map(|i| ImpactRankedPath {
                path: format!("crates/module_{i:02}/src/service_handler_{i:02}.rs"),
                score: 2_000 - i * 50,
            })
            .collect();
        let data = ImpactData {
            items: Vec::new(),
            unknown: Vec::new(),
            root_candidates: Some(candidates),
        };
        let tight = EffectiveBudget {
            tokens: 4_096,
            bytes: 280,
        };
        let encoded = pack_impact_envelope(data.clone(), false, tight)
            .expect("reverse candidates must trim to fit tight budget instead of BudgetTooSmall");
        assert!(encoded.len() <= 280, "encoded len={}", encoded.len());
        let val: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(val["truncated"], true, "{val}");
        let kept = val["data"]["rootCandidates"].as_array().unwrap();
        assert!(
            !kept.is_empty() && kept.len() < 20,
            "expected partial top-ranked prefix, got len={}",
            kept.len()
        );
        assert_eq!(
            kept[0]["path"],
            "crates/module_00/src/service_handler_00.rs"
        );

        let impossible = EffectiveBudget {
            tokens: 4_096,
            bytes: 40,
        };
        let err = pack_impact_envelope(data, false, impossible).unwrap_err();
        assert_eq!(err.code, ErrorCode::BudgetTooSmall);
    }
}
