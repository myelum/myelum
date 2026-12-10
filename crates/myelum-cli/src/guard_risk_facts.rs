//! Single-pass diff telemetry and micro-deadline caller lookup for `myelum guard risk`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use engram::source::SourceEngine;
use engram::store::{resolve_data_dir, resolve_registered_root};
use myelum_core::detect_secret;

use crate::guard_lexer::is_test_path;
use crate::guard_platform::discover_crate_name;

const BLAST_MICRO_DEADLINE: Duration = Duration::from_micros(400);
const MAX_SYMBOLS: usize = 4;

/// Compact single-pass telemetry extracted from unified diff text.
#[derive(Default)]
pub(crate) struct DiffFacts {
    pub(crate) files: Vec<(String, usize, usize, bool)>,
    pub(crate) symbols: Vec<String>,
    pub(crate) total_add: usize,
    pub(crate) total_del: usize,
    pub(crate) prod_files: usize,
    pub(crate) test_lines: usize,
    pub(crate) docs_only: bool,
    pub(crate) langs: [usize; 3], // [rust, js_ts, py]
    pub(crate) branch_ops: (usize, usize),
    pub(crate) unsafe_or_ffi: usize,
    pub(crate) unsafe_files: BTreeSet<String>,
    pub(crate) unwrap_or_panic: usize,
    pub(crate) concurrency_ops: usize,
    pub(crate) hunks: usize,
}

impl DiffFacts {
    #[must_use]
    pub(crate) fn top_prod_file(&self) -> Option<&str> {
        self.files
            .iter()
            .filter(|f| !f.3)
            .max_by_key(|f| f.1 + f.2)
            .or_else(|| self.files.first())
            .map(|f| f.0.as_str())
    }
}

/// Scans unified diff lines in a single linear pass to collect concrete grounding facts.
#[must_use]
pub(crate) fn scan_diff_facts(diff: &str) -> DiffFacts {
    let mut facts = DiffFacts {
        docs_only: true,
        ..DiffFacts::default()
    };
    let mut cur_idx: Option<usize> = None;
    let mut sym_seen = BTreeSet::new();
    let mut file_map: BTreeMap<String, usize> = BTreeMap::new();

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.split('\t').next().unwrap_or(rest).trim();
            cur_idx = (trimmed != "/dev/null").then(|| {
                let p = trimmed.strip_prefix("b/").unwrap_or(trimmed).to_owned();
                register_file(&mut facts, &mut file_map, p)
            });
        } else if line.starts_with("@@ ") {
            facts.hunks += 1;
            if let Some(after) = line.strip_prefix("@@ ").and_then(|s| s.split_once(" @@"))
                && let Some(sym) = extract_decl_symbol(after.1.trim())
            {
                push_symbol(&mut facts.symbols, &mut sym_seen, sym);
            }
        } else if !line.starts_with("--- ")
            && !line.starts_with("diff --git ")
            && let Some(idx) = cur_idx
        {
            ingest_body_line(line, idx, &mut facts, &mut sym_seen);
        }
    }
    if facts.files.is_empty() {
        facts.docs_only = false;
    }
    facts
}

fn register_file(
    facts: &mut DiffFacts,
    file_map: &mut BTreeMap<String, usize>,
    path: String,
) -> usize {
    if let Some(&idx) = file_map.get(&path) {
        return idx;
    }
    let low = path.to_ascii_lowercase();
    let is_doc = low.ends_with(".md")
        || low.ends_with(".txt")
        || low.ends_with(".rst")
        || low.starts_with("docs/")
        || low.contains("/docs/");
    let is_test = is_test_path(&path) || low.contains(".test.") || low.contains(".spec.");
    if !is_doc {
        facts.docs_only = false;
        if !is_test {
            facts.prod_files += 1;
        }
    }
    if low.ends_with(".rs") {
        facts.langs[0] += 1;
    } else if [".ts", ".tsx", ".js", ".jsx"]
        .iter()
        .any(|e| low.ends_with(e))
    {
        facts.langs[1] += 1;
    } else if low.ends_with(".py") {
        facts.langs[2] += 1;
    }
    let idx = facts.files.len();
    file_map.insert(path.clone(), idx);
    facts.files.push((path, 0, 0, is_test));
    idx
}

fn ingest_body_line(
    line: &str,
    idx: usize,
    facts: &mut DiffFacts,
    sym_seen: &mut BTreeSet<String>,
) {
    let (is_add, body) = match line.as_bytes().first() {
        Some(b'+') => (true, &line[1..]),
        Some(b'-') => (false, &line[1..]),
        _ => return,
    };
    let is_test = facts.files[idx].3;
    if is_add {
        facts.files[idx].1 += 1;
        facts.total_add += 1;
        scan_added_hazards(body, idx, is_test, facts);
    } else {
        facts.files[idx].2 += 1;
        facts.total_del += 1;
        if has_branch_kw(body) {
            facts.branch_ops.1 += 1;
        }
    }
    if is_test {
        facts.test_lines += 1;
    }
    if let Some(sym) = extract_decl_symbol(body) {
        push_symbol(&mut facts.symbols, sym_seen, sym);
    }
}

fn scan_added_hazards(body: &str, idx: usize, is_test: bool, facts: &mut DiffFacts) {
    let t = body.trim_start();
    if t.starts_with("//") || t.starts_with('#') {
        return;
    }
    if has_branch_kw(t) {
        facts.branch_ops.0 += 1;
    }
    if [
        "unsafe {",
        "unsafe fn ",
        "extern \"",
        "as *const",
        "as *mut",
    ]
    .iter()
    .any(|n| t.contains(n))
    {
        facts.unsafe_or_ffi += 1;
        facts.unsafe_files.insert(facts.files[idx].0.clone());
    }
    if !is_test
        && [".unwrap()", ".expect(", "panic!("]
            .iter()
            .any(|n| t.contains(n))
    {
        facts.unwrap_or_panic += 1;
    }
    if ["Mutex", "RwLock", "Atomic", "tokio::spawn"]
        .iter()
        .any(|n| t.contains(n))
    {
        facts.concurrency_ops += 1;
    }
}

fn has_branch_kw(s: &str) -> bool {
    ["if ", "match ", "return ", "throw ", "catch ", "Err("]
        .iter()
        .any(|k| s.contains(k))
}

fn extract_decl_symbol(line: &str) -> Option<String> {
    for kw in ["fn ", "def ", "function ", "struct ", "impl ", "class "] {
        if let Some(pos) = line.find(kw) {
            let ident: String = line[pos + kw.len()..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if (2..=48).contains(&ident.len()) {
                return Some(ident);
            }
        }
    }
    None
}

pub(crate) fn has_any_secret(s: &str) -> bool {
    detect_secret(s).is_some()
        || s.match_indices('_')
            .any(|(i, _)| detect_secret(&s[i + 1..]).is_some())
}

fn push_symbol(out: &mut Vec<String>, seen: &mut BTreeSet<String>, sym: String) {
    if out.len() < MAX_SYMBOLS && !has_any_secret(&sym) && seen.insert(sym.clone()) {
        out.push(sym);
    }
}

/// Discovers distinct Cargo crate names covering modified `.rs` files inside `canon_root`.
#[must_use]
pub(crate) fn collect_crates(canon_root: Option<&Path>, facts: &DiffFacts) -> Vec<String> {
    let Some(root) = canon_root else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (path, _, _, _) in &facts.files {
        if path.ends_with(".rs")
            && let Some(pkg) = discover_crate_name(root, path)
            && seen.insert(pkg.clone())
        {
            out.push(pkg);
        }
    }
    out
}

/// Opportunistic strict-read-only caller count under a hard `400 us` micro-deadline.
#[must_use]
pub(crate) fn fast_caller_count(canon_root: &Path, top_rel: &str) -> Option<usize> {
    let deadline = Instant::now() + BLAST_MICRO_DEADLINE;
    let data_dir = resolve_data_dir().ok()?;
    let paths = resolve_registered_root(&data_dir, canon_root).ok()?;
    if Instant::now() >= deadline {
        return None;
    }
    let mut engine = SourceEngine::new(
        paths.root_path,
        paths.cache_db,
        paths.project_key,
        paths.root_id,
        String::new(),
    )
    .ok()?;
    engine.set_strict_zero_write(true);
    let live = engine.read_live_blast_file(top_rel)?;
    if Instant::now() >= deadline {
        return None;
    }
    let targets = vec![(top_rel.to_owned(), Some(&live))];
    let (res, _) = engine.collect_cache_blast(&targets, deadline);
    res.first().map(|r| r.callers.len())
}
