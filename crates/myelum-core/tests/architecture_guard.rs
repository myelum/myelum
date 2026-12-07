#![allow(clippy::expect_used)]
//! Architecture guard tests enforcing single policy core in `myelum-core`.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn find_symbol_owners(needle: &str) -> Vec<String> {
    let crates_dir = workspace_crates_dir();
    let mut files = Vec::new();
    collect_rs_files(&crates_dir, &mut files);
    files.sort();
    let mut owners = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&crates_dir)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("myelum-core/tests/") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        if content.contains(needle) {
            owners.push(rel);
        }
    }
    owners
}

#[test]
fn sentinel_check_enum_and_max_symlink_hops_exist_only_in_myelum_core() {
    let sentinel_owners = find_symbol_owners("enum SentinelCheck");
    assert_eq!(
        sentinel_owners,
        vec!["myelum-core/src/egress.rs".to_owned()],
        "enum SentinelCheck must exist ONLY in crates/myelum-core/src/egress.rs"
    );

    let hops_owners = find_symbol_owners("MAX_SYMLINK_HOPS");
    assert_eq!(
        hops_owners,
        vec!["myelum-core/src/egress.rs".to_owned()],
        "MAX_SYMLINK_HOPS must exist ONLY in crates/myelum-core/src/egress.rs"
    );

    let scrub_owners = find_symbol_owners("pub fn scrub_home_paths(");
    assert_eq!(
        scrub_owners,
        vec!["myelum-core/src/redact.rs".to_owned()],
        "pub fn scrub_home_paths must exist ONLY in crates/myelum-core/src/redact.rs"
    );

    let sha_owners = find_symbol_owners("struct Sha256");
    assert_eq!(
        sha_owners,
        vec!["myelum-core/src/sha256.rs".to_owned()],
        "struct Sha256 must exist ONLY in crates/myelum-core/src/sha256.rs"
    );

    let secret_owners = find_symbol_owners("pub fn detect_secret(");
    assert_eq!(
        secret_owners,
        vec!["myelum-core/src/secrets.rs".to_owned()],
        "pub fn detect_secret must exist ONLY in crates/myelum-core/src/secrets.rs"
    );
}
