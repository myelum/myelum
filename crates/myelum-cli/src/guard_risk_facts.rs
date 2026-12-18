//! Single-pass diff telemetry and micro-deadline caller lookup for `myelum guard risk`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use engram::store::cache::{CacheOpenResult, WorktreeCache};
use engram::store::{resolve_data_dir, resolve_registered_root};
use myelum_core::detect_secret;
use myelum_noci::{FeatureSet, classify_file};

pub(crate) use crate::guard_diff_parse::parse_and_collect_facts;
use crate::guard_lexer::is_test_path;
use crate::guard_platform::discover_crate_name;

const BLAST_MICRO_DEADLINE: Duration = Duration::from_micros(3_000);
const MAX_SYMBOLS: usize = 4;

/// Per-file diff telemetry entry.
pub(crate) struct FileStat {
    pub(crate) path: String,
    pub(crate) add: usize,
    pub(crate) del: usize,
    pub(crate) is_test: bool,
    pub(crate) is_doc: bool,
}

/// Compact single-pass telemetry extracted from unified diff text.
#[derive(Default)]
pub(crate) struct DiffFacts {
    pub(crate) files: Vec<FileStat>,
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
            .filter(|f| !f.is_test && !f.is_doc)
            .max_by_key(|f| f.add + f.del)
            .or_else(|| self.files.iter().max_by_key(|f| f.add + f.del))
            .map(|f| f.path.as_str())
    }
}

#[derive(Default)]
pub(crate) struct SymbolBucket {
    pub(crate) items: Vec<String>,
    seen: BTreeSet<String>,
}

impl SymbolBucket {
    fn push(&mut self, sym: String) {
        if self.items.len() < MAX_SYMBOLS && !has_any_secret(&sym) && self.seen.insert(sym.clone())
        {
            self.items.push(sym);
        }
    }
}

#[cfg(test)]
#[must_use]
pub(crate) fn scan_diff_facts(diff: &str) -> DiffFacts {
    parse_and_collect_facts(diff).0
}

fn has_test_dir(path: &str) -> bool {
    let mut it = path.split('/').peekable();
    while let Some(seg) = it.next() {
        if it.peek().is_some()
            && (seg.eq_ignore_ascii_case("test")
                || seg.eq_ignore_ascii_case("tests")
                || seg.eq_ignore_ascii_case("__tests__")
                || seg.eq_ignore_ascii_case("benches"))
        {
            return true;
        }
    }
    false
}

/// Polyglot test-file classifier aligned with `myelum_noci::classify_file(_, FeatureSet::V11)`
/// plus Rust/Python `tests.*`, Kotlin `*.kt`/`*.kts`, `__tests__/`, and multi-dot `*.test.*`/`*.spec.*`.
#[must_use]
pub(crate) fn is_risk_test_path(path: &str) -> bool {
    if classify_file(path, FeatureSet::V11).0.is_test || is_test_path(path) {
        return true;
    }
    let fname = path.rsplit('/').next().unwrap_or(path);
    let (stem, ext) = fname.rsplit_once('.').unwrap_or((fname, ""));
    let low_fname = fname.to_ascii_lowercase();
    if low_fname.contains(".test.")
        || low_fname.contains(".spec.")
        || path.starts_with("__tests__/")
        || path.contains("/__tests__/")
    {
        return true;
    }
    if ext.eq_ignore_ascii_case("py") && stem.eq_ignore_ascii_case("tests") {
        return true;
    }
    if ext.eq_ignore_ascii_case("kt") || ext.eq_ignore_ascii_case("kts") {
        return has_test_dir(path)
            || stem.starts_with("Test")
            || stem.ends_with("Test")
            || stem.ends_with("Tests")
            || stem.ends_with("TestCase")
            || stem.ends_with("IT")
            || stem.eq_ignore_ascii_case("test")
            || stem.eq_ignore_ascii_case("tests");
    }
    false
}

pub(crate) fn register_file<'a>(
    facts: &mut DiffFacts,
    file_map: &mut BTreeMap<Cow<'a, str>, usize>,
    path: Cow<'a, str>,
) -> usize {
    if let Some(&idx) = file_map.get(path.as_ref()) {
        return idx;
    }
    let p = path.as_ref();
    let low = p.to_ascii_lowercase();
    let is_doc = low.ends_with(".md")
        || low.ends_with(".txt")
        || low.ends_with(".rst")
        || low.starts_with("docs/")
        || low.contains("/docs/");
    let is_test = !is_doc && is_risk_test_path(p);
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
    let owned = path.as_ref().to_owned();
    file_map.insert(path, idx);
    facts.files.push(FileStat {
        path: owned,
        add: 0,
        del: 0,
        is_test,
        is_doc,
    });
    idx
}

pub(crate) fn needs_symbol(
    file: &FileStat,
    prod_syms: &SymbolBucket,
    test_syms: &SymbolBucket,
) -> bool {
    if file.is_doc {
        return false;
    }
    if file.is_test {
        test_syms.items.len() < MAX_SYMBOLS
    } else {
        prod_syms.items.len() < MAX_SYMBOLS
    }
}

pub(crate) fn ingest_body_line(
    is_add: bool,
    body: &str,
    idx: usize,
    facts: &mut DiffFacts,
    prod_syms: &mut SymbolBucket,
    test_syms: &mut SymbolBucket,
) {
    let is_test = facts.files[idx].is_test;
    let is_doc = facts.files[idx].is_doc;
    if is_add {
        facts.files[idx].add += 1;
        facts.total_add += 1;
        if !is_doc {
            scan_added_hazards(body, idx, is_test, facts);
        }
    } else {
        facts.files[idx].del += 1;
        facts.total_del += 1;
        if !is_doc && has_branch_kw(body) {
            facts.branch_ops.1 += 1;
        }
    }
    if is_test {
        facts.test_lines += 1;
    }
    if needs_symbol(&facts.files[idx], prod_syms, test_syms)
        && let Some(sym) = extract_decl_symbol(body)
    {
        record_symbol(&facts.files[idx], sym, prod_syms, test_syms);
    }
}

const HAZ_BRANCH: u8 = 1 << 0;
const HAZ_UNSAFE: u8 = 1 << 1;
const HAZ_UNWRAP: u8 = 1 << 2;
const HAZ_CONC: u8 = 1 << 3;

const fn build_hazard_anchor_table() -> [bool; 256] {
    let mut t = [false; 256];
    let anchors = b"fhwnEx*.!MRA:";
    let mut i = 0;
    while i < anchors.len() {
        t[anchors[i] as usize] = true;
        i += 1;
    }
    t
}

const HAZARD_ANCHORS: [bool; 256] = build_hazard_anchor_table();

fn scan_added_hazards(body: &str, idx: usize, is_test: bool, facts: &mut DiffFacts) {
    let t = body.trim_start();
    if t.starts_with("//") || t.starts_with('#') {
        return;
    }
    let mask = scan_hazard_mask(t.as_bytes());
    if (mask & HAZ_BRANCH) != 0 {
        facts.branch_ops.0 += 1;
    }
    if (mask & HAZ_UNSAFE) != 0 {
        facts.unsafe_or_ffi += 1;
        if !facts.unsafe_files.contains(&facts.files[idx].path) {
            facts.unsafe_files.insert(facts.files[idx].path.clone());
        }
    }
    if !is_test && (mask & HAZ_UNWRAP) != 0 {
        facts.unwrap_or_panic += 1;
    }
    if (mask & HAZ_CONC) != 0 {
        facts.concurrency_ops += 1;
    }
}

fn scan_hazard_mask(b: &[u8]) -> u8 {
    let all = HAZ_BRANCH | HAZ_UNSAFE | HAZ_UNWRAP | HAZ_CONC;
    let mut mask = 0u8;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if !HAZARD_ANCHORS[ch as usize] {
            i += 1;
            continue;
        }
        mask |= match_hazard_anchor(b, i, ch);
        if mask == all {
            break;
        }
        i += 1;
    }
    mask
}

#[inline]
fn match_hazard_anchor(b: &[u8], i: usize, ch: u8) -> u8 {
    match ch {
        b'f' => {
            let mut m = 0u8;
            if i >= 1 && b[i - 1] == b'i' && b.get(i + 1) == Some(&b' ') {
                m |= HAZ_BRANCH;
            }
            if i >= 4
                && (b[i - 4..].starts_with(b"unsafe {") || b[i - 4..].starts_with(b"unsafe fn "))
            {
                m |= HAZ_UNSAFE;
            }
            m
        }
        b'h' if b.get(i + 1) == Some(&b' ')
            && i >= 4
            && (&b[i - 4..=i] == b"match" || &b[i - 4..=i] == b"catch") =>
        {
            HAZ_BRANCH
        }
        b'w' if b.get(i + 1) == Some(&b' ') && i >= 4 && &b[i - 4..=i] == b"throw" => HAZ_BRANCH,
        b'n' if b.get(i + 1) == Some(&b' ') && i >= 5 && &b[i - 5..=i] == b"return" => HAZ_BRANCH,
        b'E' if b[i..].starts_with(b"Err(") => HAZ_BRANCH,
        b'x' if i >= 1 && b[i - 1..].starts_with(b"extern \"") => HAZ_UNSAFE,
        b'*' if i >= 3
            && &b[i - 3..i] == b"as "
            && (b[i..].starts_with(b"*const") || b[i..].starts_with(b"*mut")) =>
        {
            HAZ_UNSAFE
        }
        b'.' if b[i..].starts_with(b".unwrap()") || b[i..].starts_with(b".expect(") => HAZ_UNWRAP,
        b'!' if i >= 5 && b.get(i + 1) == Some(&b'(') && &b[i - 5..i] == b"panic" => HAZ_UNWRAP,
        b'M' if b[i..].starts_with(b"Mutex") => HAZ_CONC,
        b'R' if b[i..].starts_with(b"RwLock") => HAZ_CONC,
        b'A' if b[i..].starts_with(b"Atomic") => HAZ_CONC,
        b':' if i >= 5 && b[i - 5..].starts_with(b"tokio::spawn") => HAZ_CONC,
        _ => 0,
    }
}

fn has_branch_kw(s: &str) -> bool {
    (scan_hazard_mask(s.as_bytes()) & HAZ_BRANCH) != 0
}

pub(crate) fn extract_decl_symbol(line: &str) -> Option<String> {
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

pub(crate) fn record_symbol(
    file: &FileStat,
    sym: String,
    prod_syms: &mut SymbolBucket,
    test_syms: &mut SymbolBucket,
) {
    if file.is_doc {
        return;
    }
    if file.is_test {
        test_syms.push(sym);
    } else {
        prod_syms.push(sym);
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
    for file in &facts.files {
        if file.path.ends_with(".rs")
            && let Some(pkg) = discover_crate_name(root, &file.path)
            && seen.insert(pkg.clone())
        {
            out.push(pkg);
        }
    }
    out
}

/// Opportunistic strict-read-only caller count under a hard `3 ms` micro-deadline.
/// Queries `cache.db` graph tables directly without re-reading target source bytes.
#[must_use]
pub(crate) fn fast_caller_count(canon_root: &Path, top_rel: &str) -> Option<usize> {
    let deadline = Instant::now() + BLAST_MICRO_DEADLINE;
    let data_dir = resolve_data_dir().ok()?;
    let paths = resolve_registered_root(&data_dir, canon_root).ok()?;
    if Instant::now() >= deadline {
        return None;
    }
    let cache = match WorktreeCache::open_strict_read_only_until(
        &paths.cache_db,
        &paths.project_key,
        &paths.root_id,
        Some(deadline),
    ) {
        Ok(CacheOpenResult::Ready(c)) => c,
        _ => return None,
    };
    if Instant::now() >= deadline {
        return None;
    }
    let file_row = cache.get_file(top_rel).ok()??;
    let symbols = cache
        .list_file_symbols(top_rel, &file_row.blob_id, file_row.parser_version, 32)
        .ok()??;
    let mut callers = BTreeSet::new();
    for sym in symbols {
        if Instant::now() >= deadline {
            return None;
        }
        if sym.is_call
            || sym.name.len() < 3
            || crate::verify_plan::is_generic_symbol_name(&sym.name)
            || matches!(
                sym.kind.as_str(),
                "local" | "variable" | "parameter" | "field" | "import"
            )
        {
            continue;
        }
        let Ok(rows) = cache.graph_call_sites_excluding(&sym.name, top_rel, 32) else {
            continue;
        };
        for row in rows {
            callers.insert(row.path_key);
        }
    }
    Some(callers.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polyglot_test_paths_are_detected_without_false_positives() {
        let positives = [
            "m42_code/test_phase1_family_cpu.py",
            "conftest.py",
            "m42_code/conftest.py",
            "pkg/foo_test.py",
            "pkg/foo_tests.py",
            "test.py",
            "app/tests.py",
            "pkg/foo_test.go",
            "foo_test.go",
            "src/app.test.ts",
            "src/app.spec.tsx",
            "src/app.test.d.ts",
            "__tests__/foo.ts",
            "src/__tests__/Widget.svelte",
            "src/main/java/TestFoo.java",
            "src/main/java/FooTest.java",
            "src/main/java/FooTests.java",
            "src/main/java/FooTestCase.java",
            "src/main/java/FooIT.java",
            "src/test/java/com/acme/Helper.java",
            "src/main/kotlin/FooTest.kt",
            "src/main/kotlin/TestFoo.kt",
            "src/main/kotlin/FooIT.kt",
            "src/test/kotlin/com/acme/Helper.kt",
            "tests/integration.rs",
            "crates/core/tests/smoke.rs",
            "src/foo_test.rs",
            "src/foo_tests.rs",
            "src/tests.rs",
            "benches/perf.rs",
            "test_parser.c",
            "src/parser_test.cc",
            "src/parser_test.cpp",
        ];
        for path in positives {
            assert!(is_risk_test_path(path), "expected test path: {path}");
        }

        let negatives = [
            "m42_code/train_m4_alora.py",
            "m42_code/pytorch_alora/benchmarks/bench_cache_fork.py",
            "src/attest.rs",
            "src/latest.py",
            "src/contest.go",
            "src/protest.java",
            "src/testimonial.ts",
            "src/main/kotlin/Kit.kt",
            "my.test.project/src/auth.rs",
            "src/lib.rs",
        ];
        for path in negatives {
            assert!(!is_risk_test_path(path), "unexpected test path: {path}");
        }
    }

    #[test]
    fn guard_lexer_is_test_path_stays_rust_scoped_for_antibodies() {
        assert!(!is_test_path("m42_code/test_phase1_family_cpu.py"));
        assert!(!is_test_path("conftest.py"));
        assert!(!is_test_path("pkg/foo_test.go"));
        assert!(!is_test_path("src/FooTest.java"));
        assert!(!is_test_path("__tests__/foo.ts"));
    }

    #[test]
    fn scan_diff_facts_counts_polyglot_test_lines_and_prefers_prod_locus() {
        let diff = "\
diff --git a/m42_code/test_phase1_family_cpu.py b/m42_code/test_phase1_family_cpu.py
--- a/m42_code/test_phase1_family_cpu.py
+++ b/m42_code/test_phase1_family_cpu.py
@@ -1,2 +1,7 @@ def test_alpha():
-    assert old_val == 1
+    def test_one(): pass
+    def test_two(): pass
+    def test_three(): pass
+    def test_four(): pass
+    def test_five(): pass
+    assert new_val == 2
diff --git a/m42_code/train_m4_alora.py b/m42_code/train_m4_alora.py
--- a/m42_code/train_m4_alora.py
+++ b/m42_code/train_m4_alora.py
@@ -10,2 +10,4 @@ def train_step():
+def build_loss():
+    return 0
diff --git a/tests/README.md b/tests/README.md
--- a/tests/README.md
+++ b/tests/README.md
@@ -1,1 +1,3 @@
+# Test Notes
+fn fake_doc_symbol()
";
        let facts = scan_diff_facts(diff);
        assert_eq!(facts.prod_files, 1);
        assert_eq!(facts.test_lines, 7); // 6 added + 1 deleted in test_phase1_family_cpu.py
        assert_eq!(facts.total_add, 10);
        assert_eq!(facts.total_del, 1);
        assert_eq!(facts.top_prod_file(), Some("m42_code/train_m4_alora.py"));
        assert_eq!(
            facts.symbols,
            vec!["train_step".to_owned(), "build_loss".to_owned()]
        );
    }

    #[test]
    fn test_only_diff_falls_back_to_test_symbols_and_file() {
        let diff = "\
diff --git a/pkg/foo_test.go b/pkg/foo_test.go
--- a/pkg/foo_test.go
+++ b/pkg/foo_test.go
@@ -1,1 +1,3 @@
+func TestAuth() {}
+function helper_check() {}
";
        let facts = scan_diff_facts(diff);
        assert_eq!(facts.prod_files, 0);
        assert_eq!(facts.test_lines, 2);
        assert_eq!(facts.top_prod_file(), Some("pkg/foo_test.go"));
        assert_eq!(facts.symbols, vec!["helper_check".to_owned()]);
    }
}
