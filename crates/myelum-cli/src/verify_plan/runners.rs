//! Polyglot offline test-runner command synthesis for `verify_plan`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use engram::store::cache::{CacheOpenResult, WorktreeCache};
use engram::store::{resolve_data_dir, resolve_registered_root};

use crate::guard_risk_facts::is_risk_test_path;
use crate::verify_plan::{
    ext, family, is_generic_symbol_name, is_test_target, join, manifest, parent, safe, stem,
};

type Names = BTreeSet<String>;
const GRAPH_OPEN_DEADLINE: Duration = Duration::from_millis(15);
const GRAPH_DIRECT_LIMIT: usize = 16;
const GRAPH_HOP2_CALLER_LIMIT: usize = 16;
const GRAPH_HOP2_TEST_LIMIT: usize = 8;

pub(crate) fn is_gradlew(runner: &str) -> bool {
    runner == "./gradlew" || (runner.starts_with("./") && runner.ends_with("/gradlew"))
}

pub(crate) fn is_vitest(runner: &str) -> bool {
    runner == "./node_modules/.bin/vitest"
        || (runner.starts_with("./") && runner.ends_with("/node_modules/.bin/vitest"))
}

pub(super) fn has_in_crate_unit_test_module(cargo_manifest: &str, files: &Names) -> bool {
    let dir = parent(cargo_manifest);
    let src_prefix = join(dir, "src/");
    files
        .iter()
        .any(|p| p.starts_with(&src_prefix) && ext(p) == "rs" && is_risk_test_path(p))
}

fn has_pytest_def(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with("def test_")
            || t.starts_with("async def test_")
            || t.starts_with("class Test")
    })
}

fn has_bun_lock(path: &str, files: &Names) -> bool {
    manifest(path, files, "bun.lock").is_some() || manifest(path, files, "bun.lockb").is_some()
}

fn find_vitest_runner(path: &str, files: &Names) -> Option<String> {
    Path::new(path).ancestors().skip(1).find_map(|dir| {
        let rel = dir
            .join("node_modules/.bin/vitest")
            .to_str()?
            .replace('\\', "/");
        if files.contains(&rel) && !rel.contains("..") {
            Some(format!("./{rel}"))
        } else {
            None
        }
    })
}

fn gradle_prefix(wrapper: &str) -> Vec<String> {
    let mut argv = vec![format!("./{wrapper}")];
    if parent(wrapper) != "." {
        argv.extend(["-p".into(), parent(wrapper).into()]);
    }
    argv
}

pub(super) fn gradle_project_cmd(wrapper: &str) -> Vec<String> {
    let mut cmd = gradle_prefix(wrapper);
    cmd.extend([
        "--offline".into(),
        "test".into(),
        "--rerun".into(),
        "--no-daemon".into(),
        "--console=plain".into(),
    ]);
    cmd
}

fn gradle(path: &str, text: &str, files: &Names, wrapper: &str) -> Option<Vec<String>> {
    if !safe(wrapper) {
        return None;
    }
    let project_dir = parent(wrapper);
    let rel_path = if project_dir == "." {
        path
    } else {
        path.strip_prefix(&format!("{project_dir}/"))?
    };
    let (module, _) = rel_path.split_once("src/test/")?;
    if !text.contains("@Test")
        && !text.contains("@org.junit.")
        && !text.contains("@ParameterizedTest")
        && !text.contains("@kotlin.test.Test")
    {
        return None;
    }
    let package = text
        .lines()
        .map(str::trim)
        .find_map(|s| s.strip_prefix("package "))?
        .trim_end_matches(';');
    if !package
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"._".contains(&c))
    {
        return None;
    }
    if package.is_empty() || package.len() > 180 || myelum_core::detect_secret(package).is_some() {
        return None;
    }
    let android = files.contains(&join(project_dir, "AndroidManifest.xml"))
        || files.contains(&join(
            project_dir,
            &format!("{module}src/main/AndroidManifest.xml"),
        ));
    let task = if android { "testDebugUnitTest" } else { "test" };
    let mut argv = gradle_prefix(wrapper);
    argv.extend([
        "--offline".into(),
        format!(":{}{task}", module.replace('/', ":")),
        "--rerun".into(),
        "--no-daemon".into(),
        "--console=plain".into(),
        "--tests".into(),
        format!("{package}.{}", stem(path)),
    ]);
    Some(argv)
}

// Cargo discovers tests/name.rs and tests/name/main.rs. A
// tests/helper/mod.rs alone is not a runnable test target.
fn cargo_target<'a>(tests: &str, path: &'a str, files: &Names) -> Option<&'a str> {
    let target = if let Some((dir, _)) = path.split_once('/') {
        if !files.contains(&format!("{tests}{dir}/main.rs"))
            && !files.contains(&format!("{tests}{dir}.rs"))
        {
            return None;
        }
        dir
    } else {
        path.strip_suffix(".rs")?
    };
    (!matches!(target, "common" | "mod" | "")).then_some(target)
}

pub(super) fn command(path: &str, text: &str, files: &Names) -> Option<Vec<String>> {
    let argv = match ext(path) {
        "py" if matches!(stem(path), "conftest" | "__init__") => return None,
        "py" if text.contains("import pytest") || text.contains("from pytest") => {
            vec!["python3", "-B", "-m", "pytest", "-q", path]
        }
        "py" if text.contains("unittest") => vec![
            "python3",
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            parent(path),
            "-p",
            path.rsplit('/').next()?,
        ],
        "py" if has_pytest_def(text) => vec!["python3", "-B", "-m", "pytest", "-q", path],
        "rs" => {
            let cargo = manifest(path, files, "Cargo.toml")?;
            let dir = parent(&cargo);
            let tests = join(dir, "tests/");
            let mut args = vec!["cargo", "test", "--offline", "--manifest-path", &cargo];
            if let Some(t) = path.strip_prefix(&tests) {
                let target = cargo_target(&tests, t, files)?;
                args.extend(["--test", target]);
            } else if path == join(dir, "src/main.rs") {
                args.push("--bins");
            } else if files.contains(&join(dir, "src/lib.rs")) {
                args.push("--lib");
            } else if files.contains(&join(dir, "src/main.rs")) {
                args.push("--bins");
            } else {
                return None;
            }
            return Some(args.into_iter().map(str::to_owned).collect());
        }
        "go" => {
            return Some(vec![
                "go".into(),
                "test".into(),
                format!("./{}", parent(path)),
            ]);
        }
        "ts" | "tsx" | "jsx" | "js" | "mjs" | "cjs" | "mts" | "cts" => {
            if has_bun_lock(path, files) {
                return Some(vec!["bun".into(), "test".into(), path.into()]);
            }
            if text.contains("node:test") {
                return Some(vec!["node".into(), "--test".into(), path.into()]);
            }
            let vitest = find_vitest_runner(path, files)?;
            return Some(vec![vitest, "run".into(), path.into()]);
        }
        "kt" | "java" => {
            let wrapper = manifest(path, files, "gradlew")?;
            return gradle(path, text, files, &wrapper);
        }
        _ => return None,
    };
    Some(argv.into_iter().map(str::to_owned).collect())
}

fn open_graph_cache() -> Option<(WorktreeCache, Instant)> {
    let deadline = Instant::now() + GRAPH_OPEN_DEADLINE;
    let canon_root = crate::brief::active_cwd().ok()?.canonicalize().ok()?;
    let data_dir = resolve_data_dir().ok()?;
    let paths = resolve_registered_root(&data_dir, &canon_root).ok()?;
    if Instant::now() >= deadline {
        return None;
    }
    match WorktreeCache::open_strict_read_only_until(
        &paths.cache_db,
        &paths.project_key,
        &paths.root_id,
        Some(deadline),
    ) {
        Ok(CacheOpenResult::Ready(cache)) => Some((cache, deadline)),
        _ => None,
    }
}

fn leaf_symbol(sym: &str) -> &str {
    let tail = sym.rsplit_once("::").map_or(sym, |(_, s)| s);
    tail.rsplit_once('.').map_or(tail, |(_, s)| s)
}

fn record_graph_hit<'a>(
    hits: &mut BTreeMap<String, Vec<&'a String>>,
    path: String,
    src: &'a String,
    files: &Names,
) {
    if files.contains(&path) && safe(&path) && is_test_target(&path) && family(&path) == family(src)
    {
        let srcs = hits.entry(path).or_default();
        if !srcs.contains(&src) {
            srcs.push(src);
        }
    }
}

struct GraphHitCollector<'a, 'b> {
    cache: &'a WorktreeCache,
    deadline: Instant,
    files: &'a Names,
    seen_hop2: BTreeSet<String>,
    hits: BTreeMap<String, Vec<&'b String>>,
}

impl<'a, 'b> GraphHitCollector<'a, 'b> {
    fn collect_sym(&mut self, src: &'b String, sym: &str) {
        if sym.len() < 3 || is_generic_symbol_name(sym) {
            return;
        }
        if let Ok(direct) = self.cache.graph_test_call_sites(sym, GRAPH_DIRECT_LIMIT) {
            for row in direct {
                record_graph_hit(&mut self.hits, row.path_key, src, self.files);
            }
        }
        if Instant::now() >= self.deadline {
            return;
        }
        let Ok(callers) = self
            .cache
            .graph_call_sites_excluding(sym, src, GRAPH_HOP2_CALLER_LIMIT)
        else {
            return;
        };
        for caller in callers {
            if Instant::now() >= self.deadline {
                break;
            }
            if is_test_target(&caller.path_key) {
                record_graph_hit(&mut self.hits, caller.path_key, src, self.files);
                continue;
            }
            let Some(ref enc) = caller.enclosing_symbol else {
                continue;
            };
            let leaf = leaf_symbol(enc);
            if leaf.len() < 3
                || is_generic_symbol_name(leaf)
                || !self.seen_hop2.insert(leaf.to_owned())
            {
                continue;
            }
            let Ok(trows) = self
                .cache
                .graph_test_call_sites(leaf, GRAPH_HOP2_TEST_LIMIT)
            else {
                continue;
            };
            for trow in trows {
                record_graph_hit(&mut self.hits, trow.path_key, src, self.files);
            }
        }
    }
}

pub(super) fn collect_graph_test_hits<'a>(
    anchors: &BTreeMap<&'a String, Names>,
    files: &Names,
) -> BTreeMap<String, Vec<&'a String>> {
    if anchors.is_empty() {
        return BTreeMap::new();
    }
    let Some((cache, deadline)) = open_graph_cache() else {
        return BTreeMap::new();
    };
    let mut collector = GraphHitCollector {
        cache: &cache,
        deadline,
        files,
        seen_hop2: BTreeSet::new(),
        hits: BTreeMap::new(),
    };
    for (src, keys) in anchors {
        if Instant::now() >= collector.deadline {
            break;
        }
        collector.seen_hop2.clear();
        for sym in keys {
            if Instant::now() >= collector.deadline {
                break;
            }
            collector.collect_sym(src, sym);
        }
    }
    collector.hits
}
