//! Strictly read-only, root-confined repository scanner for `myelum map` (`Pilon 4`).
//!
//! Walks source files without following symlinks, extracts metrics, reads bounded git
//! commit snapshots with scrubbed `GIT_*` env vars, and aggregates antibody scar signals.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::guard_antibodies::{read_bounded_utf8, scan_repo_root};
use crate::map_imports::resolve_import_edges;

/// Maximum source files included in a repository map.
pub(crate) const MAX_MAP_FILES: usize = 2_048;
/// Maximum file size read per source file (512 KiB).
const MAX_MAP_FILE_BYTES: u64 = 512 * 1024;
/// Maximum recursion depth when walking a repository tree.
const MAX_WALK_DEPTH: usize = 24;
/// Maximum bytes read from `git log` stdout (2 MiB).
const MAX_GIT_LOG_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum commits inspected for churn/staleness signals.
const CHURN_LOG_LIMIT: usize = 64;

pub(crate) const SCAR_LARGE_FILE: u8 = 1 << 0;
pub(crate) const SCAR_ANTIBODY: u8 = 1 << 1;
pub(crate) const SCAR_CYCLE: u8 = 1 << 2;
pub(crate) const SCAR_UPWARD_DEP: u8 = 1 << 3;
pub(crate) const SCAR_STALE: u8 = 1 << 4;
pub(crate) const SCAR_HIGH_CHURN: u8 = 1 << 5;

/// Metadata extracted for one source file in the repository.
#[derive(Debug, Clone)]
pub(crate) struct ScannedFile {
    pub(crate) rel_path: String,
    pub(crate) crate_name: String,
    pub(crate) dir_path: String,
    pub(crate) stem: String,
    pub(crate) lang: &'static str,
    pub(crate) loc: u32,
    pub(crate) symbol_count: u16,
    /// Optional architectural layer tier: `0=core/contract, 1=store/source, 2=app/pack, 3=transport/cli`.
    pub(crate) arch_layer: Option<u8>,
    pub(crate) scar_flags: u8,
    pub(crate) antibody_hits: u16,
    pub(crate) churn_commits: u16,
    pub(crate) last_touch_rank: u16,
}

/// Directed intra-repository dependency edge (`src` imports `dst`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RawEdge {
    pub(crate) src: u32,
    pub(crate) dst: u32,
}

/// Recent commit snapshot touching mapped files.
#[derive(Debug, Clone)]
pub(crate) struct CommitSnapshot {
    pub(crate) hash: String,
    pub(crate) subject: String,
    pub(crate) touched: Vec<u32>,
}

/// Complete deterministic read-only repository scan result.
#[derive(Debug, Clone)]
pub(crate) struct RepoScan {
    pub(crate) files: Vec<ScannedFile>,
    pub(crate) edges: Vec<RawEdge>,
    pub(crate) snapshots: Vec<CommitSnapshot>,
}

/// Scan `root` read-only and extract files, intra-repo import edges, git snapshots, and scars.
pub(crate) fn scan_repository(root: &Path, max_snapshots: usize) -> Result<RepoScan, String> {
    let canon_root = root
        .canonicalize()
        .map_err(|err| format!("failed to canonicalize root: {err}"))?;
    if !canon_root.is_dir() {
        return Err("map --root target must be a directory".to_owned());
    }

    let mut entries = Vec::new();
    collect_source_files(&canon_root, &canon_root, 0, &mut entries);
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files = Vec::with_capacity(entries.len());
    let mut raw_texts = Vec::with_capacity(entries.len());
    for (rel, full, lang) in entries {
        let Some(text) = read_bounded_utf8(&full, MAX_MAP_FILE_BYTES) else {
            continue;
        };
        let (loc, symbol_count) = count_loc_and_symbols(&text, lang);
        let scar_flags = if loc > 450 { SCAR_LARGE_FILE } else { 0 };
        files.push(ScannedFile {
            crate_name: infer_crate_name(&rel),
            dir_path: parent_dir(&rel).to_owned(),
            stem: file_stem(&rel).to_owned(),
            arch_layer: infer_arch_layer(&rel),
            rel_path: rel,
            lang,
            loc,
            symbol_count,
            scar_flags,
            antibody_hits: 0,
            churn_commits: 0,
            last_touch_rank: u16::MAX,
        });
        raw_texts.push(text);
    }

    let edges = resolve_import_edges(&files, &raw_texts);
    apply_antibody_scars(&canon_root, &mut files);
    let (snapshots, git_ok) = collect_git_history(&canon_root, &mut files, max_snapshots);
    mark_churn_and_stale_scars(&mut files, git_ok);

    Ok(RepoScan {
        files,
        edges,
        snapshots,
    })
}

fn collect_source_files(
    canon_root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf, &'static str)>,
) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_MAP_FILES {
        return;
    }
    if dir
        .canonicalize()
        .map_or(true, |c| !c.starts_with(canon_root))
    {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);

    for entry in entries {
        if out.len() >= MAX_MAP_FILES {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(rel_path) = path.strip_prefix(canon_root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if ft.is_dir() {
            if !is_skipped_dir(name_str, &rel) {
                collect_source_files(canon_root, &path, depth + 1, out);
            }
            continue;
        }
        if ft.is_file()
            && let Some(lang) = classify_source_lang(&rel)
        {
            out.push((rel, path, lang));
        }
    }
}

const SKIP_DIRS: &str = ".git target node_modules dist build .venv venv fixtures testdata \
    experiments __pycache__ .next .svelte-kit";

fn is_skipped_dir(name: &str, rel: &str) -> bool {
    SKIP_DIRS.split(' ').any(|d| d == name)
        || rel == "tools/rsi_oracle"
        || rel.starts_with("tools/rsi_oracle/")
        || rel == "data"
        || rel.starts_with("data/")
}

fn classify_source_lang(rel: &str) -> Option<&'static str> {
    if rel.ends_with(".rs") {
        Some("rs")
    } else if ".ts .tsx .js .jsx".split(' ').any(|e| rel.ends_with(e)) {
        Some("ts")
    } else if rel.ends_with(".py") {
        Some("py")
    } else {
        None
    }
}

fn count_loc_and_symbols(text: &str, lang: &str) -> (u32, u16) {
    let mut loc = 0u32;
    let mut syms = 0u16;
    for raw in text.lines() {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if lang == "rs" && t == "#[cfg(test)]" {
            break;
        }
        loc = loc.saturating_add(1);
        if is_decl_line(t, lang) {
            syms = syms.saturating_add(1);
        }
    }
    (loc, syms)
}

fn is_decl_line(t: &str, lang: &str) -> bool {
    match lang {
        "rs" => {
            let s = ["pub(crate) ", "pub(super) ", "pub ", "async "]
                .iter()
                .fold(t, |acc, p| acc.strip_prefix(p).unwrap_or(acc));
            ["fn ", "struct ", "enum ", "trait ", "type "]
                .iter()
                .any(|k| s.starts_with(k))
        }
        "ts" => {
            let s = ["export ", "default ", "async "]
                .iter()
                .fold(t, |acc, p| acc.strip_prefix(p).unwrap_or(acc));
            ["function ", "class ", "interface ", "type "]
                .iter()
                .any(|k| s.starts_with(k))
        }
        "py" => ["def ", "async def ", "class "]
            .iter()
            .any(|k| t.starts_with(k)),
        _ => false,
    }
}

fn infer_crate_name(rel: &str) -> String {
    if let Some(rest) = rel.strip_prefix("crates/") {
        return rest.split('/').next().unwrap_or("crates").to_owned();
    }
    rel.split_once('/')
        .map_or_else(|| "root".to_owned(), |(head, _)| head.to_owned())
}

fn infer_arch_layer(rel: &str) -> Option<u8> {
    if rel.contains("/tests/") || rel.starts_with("tests/") || rel.ends_with("_test.rs") {
        return None;
    }
    const RULES: &[(u8, &str)] = &[
        (
            0,
            "/src/core/ src/core/ /src/contract/ src/contract/ crates/myelum-core/",
        ),
        (1, "/src/store/ src/store/ /src/source/ src/source/"),
        (
            2,
            "/src/app/ src/app/ /src/pack/ crates/myelum-lens/ crates/myelum-reflex/",
        ),
        (
            3,
            "/src/transport/ src/transport/ crates/myelum-cli/ adapters/",
        ),
    ];
    RULES
        .iter()
        .find(|(_, pats)| {
            pats.split(' ')
                .any(|p| rel.contains(p) || rel.starts_with(p))
        })
        .map(|(layer, _)| *layer)
}

fn apply_antibody_scars(canon_root: &Path, files: &mut [ScannedFile]) {
    let Ok(hits) = scan_repo_root(canon_root) else {
        return;
    };
    if hits.is_empty() {
        return;
    }
    let mut counts: BTreeMap<String, u16> = BTreeMap::new();
    for hit in hits {
        let entry = counts.entry(hit.path).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    for file in files {
        if let Some(&count) = counts.get(&file.rel_path) {
            file.antibody_hits = count;
            file.scar_flags |= SCAR_ANTIBODY;
        }
    }
}

fn collect_git_history(
    canon_root: &Path,
    files: &mut [ScannedFile],
    max_snapshots: usize,
) -> (Vec<CommitSnapshot>, bool) {
    if max_snapshots == 0 {
        return (Vec::new(), false);
    }
    let Some(output) = run_git_log_bounded(canon_root, CHURN_LOG_LIMIT) else {
        return (Vec::new(), false);
    };
    let path_to_idx: BTreeMap<&str, u32> = files
        .iter()
        .enumerate()
        .filter_map(|(i, f)| u32::try_from(i).ok().map(|idx| (f.rel_path.as_str(), idx)))
        .collect();

    let commits = parse_git_log_commits(&output, &path_to_idx);
    let mut snapshots = Vec::new();
    for (rank, (hash, subject, mut touched)) in commits.into_iter().enumerate() {
        touched.sort_unstable();
        touched.dedup();
        let rank_u16 = u16::try_from(rank).unwrap_or(u16::MAX);
        apply_commit_churn(files, &touched, rank_u16);
        if !touched.is_empty() && snapshots.len() < max_snapshots {
            snapshots.push(CommitSnapshot {
                hash,
                subject,
                touched,
            });
        }
    }
    (snapshots, true)
}

fn parse_git_log_commits(
    output: &str,
    path_to_idx: &BTreeMap<&str, u32>,
) -> Vec<(String, String, Vec<u32>)> {
    let mut commits: Vec<(String, String, Vec<u32>)> = Vec::new();
    for line in output.lines() {
        if let Some(header) = line.strip_prefix("COMMIT:") {
            let (hash, subj) = header.split_once('|').unwrap_or((header, ""));
            commits.push((
                hash.chars().take(12).collect(),
                sanitize_subject(subj),
                Vec::new(),
            ));
            continue;
        }
        if let Some(last) = commits.last_mut()
            && let Some(&idx) = path_to_idx.get(line.trim())
        {
            last.2.push(idx);
        }
    }
    commits
}

fn apply_commit_churn(files: &mut [ScannedFile], touched: &[u32], rank_u16: u16) {
    for &idx in touched {
        let Some(f) = files.get_mut(idx as usize) else {
            continue;
        };
        f.churn_commits = f.churn_commits.saturating_add(1);
        f.last_touch_rank = f.last_touch_rank.min(rank_u16);
    }
}

fn run_git_log_bounded(canon_root: &Path, limit: usize) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.env_remove("GIT_DIR").env_remove("GIT_WORK_TREE");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let mut child = cmd
        .args(["-c", "core.quotePath=false"])
        .arg("-C")
        .arg(canon_root)
        .args([
            "log",
            "--no-renames",
            "--name-only",
            "--format=COMMIT:%h|%s",
            "-n",
            &limit.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<Option<Vec<u8>>>(1);
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let ok = stdout
            .take(MAX_GIT_LOG_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .is_ok();
        let _ = tx.send(ok.then_some(buf));
    });
    let deadline = std::time::Duration::from_secs(5);
    let buf = match rx.recv_timeout(deadline) {
        Ok(Some(b)) if (b.len() as u64) <= MAX_GIT_LOG_BYTES => b,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return None;
        }
    };
    let _ = reader.join();
    let status = child.wait().ok()?;
    status
        .success()
        .then(|| String::from_utf8(buf).ok())
        .flatten()
}

fn mark_churn_and_stale_scars(files: &mut [ScannedFile], has_git: bool) {
    if !has_git {
        return;
    }
    for f in files {
        let churn = u8::from(f.churn_commits >= 4) * SCAR_HIGH_CHURN;
        let stale = u8::from(f.last_touch_rank == u16::MAX && f.loc >= 120) * SCAR_STALE;
        f.scar_flags |= churn | stale;
    }
}

fn sanitize_subject(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(68)
        .collect::<String>()
        .trim()
        .to_owned()
}

pub(crate) fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

fn file_stem(path: &str) -> &str {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.rsplit_once('.').map_or(base, |(s, _)| s)
}
