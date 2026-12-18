//! Filesystem tree walker and non-Rust unit screeners for Thymic Antibodies.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::guard_antibodies::{AntibodyHit, ScanUnit};
use crate::guard_lexer::is_test_path;

/// Maximum files walked during `--root` repository screening.
const MAX_REPO_SCAN_FILES: usize = 2_048;
/// Maximum recursion depth when walking a repository tree.
const MAX_WALK_DEPTH: usize = 24;

const ADAPTER_TEXT_EXTS: &[&str] = &[
    ".rs", ".py", ".sh", ".ts", ".js", ".jq", ".json", ".toml", ".yml", ".yaml",
];

const NET_CRATES: &[&str] = &[
    "ureq",
    "ureq-proto",
    "reqwest",
    "hyper",
    "rustls",
    "rustls-webpki",
    "rustls-pki-types",
    "webpki",
    "webpki-roots",
    "native-tls",
    "openssl",
    "openssl-sys",
    "tungstenite",
    "tokio-rustls",
    "h2",
    "http",
    "http-body",
    "httparse",
    "surf",
    "isahc",
    "curl",
    "curl-sys",
];

pub(super) fn collect_repo_files(
    canon_root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
    incomplete: &mut bool,
) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_REPO_SCAN_FILES {
        *incomplete = true;
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        *incomplete = true;
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);

    for entry in entries {
        if out.len() >= MAX_REPO_SCAN_FILES {
            *incomplete = true;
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
                collect_repo_files(canon_root, &path, depth + 1, out, incomplete);
            }
            continue;
        }
        if ft.is_file() && is_scannable_repo_file(&rel) {
            out.push((rel, path));
        }
    }
}

fn is_skipped_dir(name: &str, rel: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | "dist"
            | "build"
            | ".venv"
            | "venv"
            | "tests"
            | "bench"
            | "benches"
            | "benchmarks"
            | "examples"
            | "fixtures"
            | "testdata"
            | "docs"
            | "experiments"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".next"
            | ".turbo"
    ) || rel == "tools/rsi_oracle"
        || rel.starts_with("tools/rsi_oracle/")
        || rel == "data"
        || rel.starts_with("data/")
}

fn is_eligible_adapter_file(rel: &str) -> bool {
    if !rel.starts_with("adapters/") {
        return false;
    }
    let base = rel.rsplit('/').next().unwrap_or(rel);
    if (base.starts_with("test_") && base.ends_with(".py")) || base.ends_with("_test.py") {
        return false;
    }
    ADAPTER_TEXT_EXTS.iter().any(|ext| rel.ends_with(ext))
}

fn is_scannable_repo_file(rel: &str) -> bool {
    if is_test_path(rel) || rel.starts_with("src/bin/") || rel.contains("/src/bin/") {
        return false;
    }
    rel.ends_with(".rs")
        || rel.ends_with("Cargo.toml")
        || is_eligible_adapter_file(rel)
        || (rel.starts_with(".github/workflows/")
            && (rel.ends_with(".yml") || rel.ends_with(".yaml")))
}

pub(crate) fn read_bounded_utf8(path: &Path, limit: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > limit {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.file_type().is_file() || !same_file_identity(&meta, &opened) {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > limit {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.len() == b.len()
    }
}

pub(super) fn screen_cargo_toml_unit(unit: &ScanUnit<'_>, hits: &mut Vec<AntibodyHit>) {
    if unit.path.contains("myelum-reflex/") {
        return;
    }
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let lhs = trimmed.split('=').next().unwrap_or("").trim();
        let renamed_net =
            extract_toml_package_alias(trimmed).is_some_and(|pkg| NET_CRATES.contains(&pkg));
        if NET_CRATES.contains(&lhs) || renamed_net {
            hits.push(AntibodyHit {
                rule: "ureq_firewall_breach",
                path: unit.path.as_ref().to_owned(),
                line: line.line_no,
                detail: "outbound HTTP crate added to air-gapped Cargo.toml",
            });
        }
    }
}

fn extract_toml_package_alias(line: &str) -> Option<&str> {
    let pos = line.find("package")?;
    let after = line[pos + 7..].trim_start().strip_prefix('=')?.trim_start();
    let quote = after.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &after[1..];
    let end = rest.find(quote as char)?;
    Some(&rest[..end])
}

pub(super) fn screen_adapter_unit(unit: &ScanUnit<'_>, hits: &mut Vec<AntibodyHit>) {
    const REMOVED: &str = "engram telemetry|myelum telemetry|engram resume|\
        engram brief|engram lease|myelum lease|engram recall|myelum recall|\
        engram graph|myelum graph|decide route|decide serve|--enable-visual";
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if REMOVED.split('|').any(|p| trimmed.contains(p))
            || (trimmed.contains("boot ") && trimmed.contains("--story"))
        {
            hits.push(AntibodyHit {
                rule: "removed_cli_adapter",
                path: unit.path.as_ref().to_owned(),
                line: line.line_no,
                detail: "adapter invokes removed/legacy CLI subcommand or flag",
            });
        }
    }
}

pub(super) fn screen_workflow_unit(unit: &ScanUnit<'_>, hits: &mut Vec<AntibodyHit>) {
    for line in &unit.lines {
        if !line.is_added {
            continue;
        }
        let trimmed = line.raw.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(after) = trimmed
            .strip_prefix("uses:")
            .or_else(|| trimmed.strip_prefix("- uses:"))
        else {
            continue;
        };
        let target = after
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['\'', '"']);
        if target.is_empty() || target.starts_with("./") || target.starts_with("docker://") {
            continue;
        }
        let pinned = target.split_once('@').is_some_and(|(_, git_ref)| {
            git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if !pinned {
            hits.push(AntibodyHit {
                rule: "gha_unpinned_action",
                path: unit.path.as_ref().to_owned(),
                line: line.line_no,
                detail: "third-party GitHub Action is not pinned to a 40-hex commit SHA",
            });
        }
    }
}
