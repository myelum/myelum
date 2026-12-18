//! Purely structural repository pack, runner, exception, and pin auto-detection for Evalkit.

mod helpers;

use std::collections::BTreeMap;
use std::path::Path;

use helpers::{
    MAX_WALK_ENTRIES, MAX_WALK_FILES, classify_bench_json, collect_files_bounded, count_rough_nbnc,
    detect_project_name, is_bench_dir_rel, is_prod_loc_ext, is_python_test_rel, is_scannable_text,
    is_test_rel, iso_date_plus_days, parse_sha256_manifest, read_bounded,
};

const MAX_READ_BYTES: u64 = 128 * 1024;
const SOFT_LOC_CAP: usize = 450;
const HARD_LOC_CAP: usize = 600;
const EXCEPTION_DAYS: i64 = 90;

/// Bounded legacy-file LOC exception synthesized during `--eval-init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocException {
    pub(crate) path: String,
    pub(crate) max_loc: usize,
    pub(crate) expires: String,
    pub(crate) reason: &'static str,
}

/// Purely structural repository profile used to scaffold `eval.toml` and select invariant cards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepoProfile {
    pub(crate) project: String,
    pub(crate) packs: Vec<String>,
    pub(crate) offline_test_cmd: Option<Vec<String>>,
    pub(crate) rust_firewall_cmd: Option<Vec<String>>,
    pub(crate) loc_exceptions: Vec<LocException>,
    pub(crate) external_pins: BTreeMap<String, String>,
    pub(crate) bench_reports: Vec<String>,
    pub(crate) bench_pin_manifest: Option<String>,
    pub(crate) bench_base_dir: Option<String>,
    pub(crate) detection_incomplete: bool,
}

/// Detect repository packs, runners, legacy LOC exceptions, and SHA-256 pins without network I/O.
pub(crate) fn detect_repo_profile(root: &Path) -> RepoProfile {
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let walk = collect_files_bounded(&canon, MAX_WALK_FILES, MAX_WALK_ENTRIES);
    let mut files = walk.files;
    files.sort();
    let detection_incomplete = walk.truncated;

    let project = detect_project_name(&canon);
    let mut flags = DetectFlags::default();
    let mut loc_exceptions = Vec::new();
    let mut external_pins = BTreeMap::new();
    let mut bench_reports = Vec::new();
    let mut bench_pin_manifest = None;
    let expires = iso_date_plus_days(EXCEPTION_DAYS);

    let has_cargo = canon.join("Cargo.toml").is_file();
    flags.systems |=
        has_cargo || canon.join("go.mod").is_file() || canon.join("CMakeLists.txt").is_file();
    flags.web_manifest =
        canon.join("package.json").is_file() || canon.join("tsconfig.json").is_file();

    for (rel, full) in &files {
        flags.observe_path(rel);
        if rel.ends_with(".sha256") {
            flags.has_sha256_manifest = true;
            if let Some(text) = read_bounded(full, MAX_READ_BYTES) {
                parse_sha256_manifest(&canon, &text, &mut external_pins);
            }
            continue;
        }
        if is_bench_dir_rel(rel) && rel.ends_with(".json") {
            flags.has_bench_json = true;
            if let Some(text) = read_bounded(full, MAX_READ_BYTES) {
                classify_bench_json(rel, &text, &mut bench_reports, &mut bench_pin_manifest);
            }
            continue;
        }
        if !is_scannable_text(rel) {
            continue;
        }
        let Some(text) = read_bounded(full, MAX_READ_BYTES) else {
            continue;
        };
        flags.observe_text(rel, &text);
        if is_python_test_rel(rel) && (text.contains("unittest") || text.contains("def test_")) {
            flags.has_py_tests = true;
            if text.contains("import pytest") || text.contains("from pytest") {
                flags.has_pytest = true;
            }
        }
        if !is_test_rel(rel) && is_prod_loc_ext(rel) {
            let nbnc = count_rough_nbnc(&text, rel);
            if nbnc > SOFT_LOC_CAP && nbnc <= HARD_LOC_CAP {
                loc_exceptions.push(LocException {
                    path: rel.clone(),
                    max_loc: nbnc,
                    expires: expires.clone(),
                    reason: "existing legacy file >450 NBNC at eval-init",
                });
            }
        }
    }

    let packs = build_packs(&flags);
    let rust_firewall_cmd = detect_rust_cmd(&canon, has_cargo);
    let offline_test_cmd = detect_python_cmd(&canon, &flags);
    let bench_base_dir = bench_pin_manifest.as_ref().map(|_| ".".to_owned());

    RepoProfile {
        project,
        packs,
        offline_test_cmd,
        rust_firewall_cmd,
        loc_exceptions,
        external_pins,
        bench_reports,
        bench_pin_manifest,
        bench_base_dir,
        detection_incomplete,
    }
}

fn build_packs(flags: &DetectFlags) -> Vec<String> {
    let mut packs = vec!["universal".to_owned()];
    if flags.systems {
        packs.push("systems".to_owned());
    }
    if flags.ml_gpu {
        packs.push("ml_gpu".to_owned());
    }
    if flags.has_bench_dir && (flags.has_bench_json || flags.has_sha256_manifest) {
        packs.push("bench_hygiene".to_owned());
    }
    if flags.web_manifest && flags.web_asset {
        packs.push("web_ui".to_owned());
    }
    if flags.agent_guard {
        packs.push("agent_guard".to_owned());
    }
    packs
}

fn detect_rust_cmd(canon: &Path, has_cargo: bool) -> Option<Vec<String>> {
    if canon.join("tools/ci/check_firewall.py").is_file() {
        return Some(vec![
            "python3".to_owned(),
            "tools/ci/check_firewall.py".to_owned(),
        ]);
    }
    if !has_cargo {
        return None;
    }
    let argv: &[&str] = if canon.join("src/lib.rs").is_file() {
        &["cargo", "test", "--offline", "--lib"]
    } else {
        &["cargo", "test", "--offline"]
    };
    Some(argv.iter().map(|s| (*s).to_owned()).collect())
}

fn detect_python_cmd(canon: &Path, flags: &DetectFlags) -> Option<Vec<String>> {
    let argv: &[&str] = if flags.has_pytest {
        &["python3", "-m", "pytest", "-q"]
    } else if flags.has_py_tests
        && canon.join("tests").is_dir()
        && !canon.join("tests/__init__.py").is_file()
    {
        &["python3", "-m", "unittest", "discover", "-s", "tests", "-q"]
    } else if flags.has_py_tests {
        &["python3", "-m", "unittest", "discover", "-q"]
    } else if canon.join("pyproject.toml").is_file() || canon.join("setup.py").is_file() {
        &["python3", "-c", "pass"]
    } else {
        return None;
    };
    Some(argv.iter().map(|s| (*s).to_owned()).collect())
}

#[derive(Default)]
struct DetectFlags {
    systems: bool,
    ml_gpu: bool,
    has_bench_dir: bool,
    has_bench_json: bool,
    has_sha256_manifest: bool,
    web_manifest: bool,
    web_asset: bool,
    agent_guard: bool,
    has_py_tests: bool,
    has_pytest: bool,
}

impl DetectFlags {
    fn observe_path(&mut self, rel: &str) {
        if rel.ends_with(".sql") {
            self.systems = true;
        }
        if [".valence1", ".mbt", ".safetensors", ".onnx"]
            .iter()
            .any(|ext| rel.ends_with(ext))
        {
            self.ml_gpu = true;
        }
        if is_bench_dir_rel(rel) {
            self.has_bench_dir = true;
        }
        if [".html", ".htm", ".css", ".tsx", ".jsx"]
            .iter()
            .any(|ext| rel.ends_with(ext))
        {
            self.web_asset = true;
        }
        let base = rel.rsplit('/').next().unwrap_or(rel);
        if base == "hooks.json"
            || base == "route-manifest.json"
            || rel.starts_with("playbooks/")
            || rel.contains("/playbooks/")
            || rel.contains("mcp")
        {
            self.agent_guard = true;
        }
    }

    fn observe_text(&mut self, rel: &str, text: &str) {
        if !self.systems
            && (text.contains("rusqlite")
                || text.contains("sqlite3")
                || text.contains("flock")
                || text.contains("openat")
                || text.contains("tokio::net")
                || (text.contains("SELECT ") && text.contains("FROM ")))
        {
            self.systems = true;
        }
        if !self.ml_gpu
            && !rel.ends_with(".md")
            && (text.contains("import torch")
                || text.contains("import triton")
                || text.contains("import jax")
                || text.contains("safetensors")
                || text.contains("onnx")
                || text.contains("cuda"))
        {
            self.ml_gpu = true;
        }
        if self.web_manifest
            && !self.web_asset
            && (text.contains("playwright") || text.contains("webgl") || text.contains("WebGL"))
        {
            self.web_asset = true;
        }
    }
}
