//! Source eligibility policy: unified language lookup, non-overridable VCS/secret/build
//! exclusions, and re-exports of the fail-closed `.gitignore` / `.git/info/exclude` evaluator
//! (`ARCHITECTURE.md:150, 176`).

use std::path::Path;

pub use myelum_core::language::SourceLanguage;

use crate::contract::detect_secret;
pub(crate) use crate::source::policy_ignore::MAX_IGNORE_FILE_BYTES;
pub use crate::source::policy_ignore::{
    IgnoreDecision, RepoIgnoreCache, is_ignored_by_repo_policy,
};

/// Non-overridable excluded directory component names.
pub(crate) const EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".svelte-kit",
    ".cache",
    "vendor",
];

/// Non-overridable excluded sensitive/binary filenames.
const EXCLUDED_FILENAMES: &[&str] = &[
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials.json",
    "secrets.json",
    "auth.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
];

/// Non-overridable excluded sensitive/DB extensions.
const EXCLUDED_EXTENSIONS: &[&str] = &[
    "pem", "key", "p12", "pfx", "jks", "kdbx", "db", "db-wal", "db-shm", "sqlite", "sqlite3",
    "exe", "dll", "so", "dylib", "wasm", "png", "jpg", "jpeg", "gif", "pdf", "zip", "tar", "gz",
];

/// Maps an allowed source extension to its compiled-in `SourceLanguage` via `myelum-core`.
#[must_use]
pub fn language_for_path(path: &str) -> Option<SourceLanguage> {
    myelum_core::language::supported_language_for_path(path)
}

/// Returns true if a directory component matches a non-overridable exclusion (ASCII case-insensitive).
#[must_use]
pub(crate) fn is_excluded_dir_name(name: &str) -> bool {
    EXCLUDED_DIRS
        .iter()
        .any(|excluded| name.eq_ignore_ascii_case(excluded))
}

/// Returns true if any component or filename falls under non-overridable exclusions.
#[must_use]
pub fn is_excluded_relative_path(rel_path: &str) -> bool {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.is_empty() {
        return true;
    }
    for dir in &parts[..parts.len().saturating_sub(1)] {
        if is_excluded_dir_name(dir) {
            return true;
        }
    }
    let file_name = parts[parts.len() - 1];
    let lower_name = file_name.to_ascii_lowercase();
    if lower_name.starts_with(".env") || EXCLUDED_FILENAMES.contains(&lower_name.as_str()) {
        return true;
    }
    if let Some(ext) = Path::new(file_name).extension().and_then(|e| e.to_str())
        && EXCLUDED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
    {
        return true;
    }
    detect_secret(rel_path).is_some()
}

/// Returns true when metadata indicates a symlink or Windows reparse point/junction.
pub(crate) fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "unit tests may panic on fixture setup failure"
)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn inv_mem_12_excluded_dirs_match_case_insensitively() {
        for path in [
            "TARGET/foo.rs",
            "Node_Modules/pkg/index.js",
            ".GIT/hooks/pre.rs",
            "src/Build/gen.rs",
            "VENDOR/lib.rs",
        ] {
            assert!(
                is_excluded_relative_path(path),
                "INV-MEM-12: case-variant excluded dir must be excluded: {path}"
            );
        }
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("TARGET")).expect("mkdir TARGET");
        fs::create_dir_all(root.join("src")).expect("mkdir src");
        fs::write(root.join("TARGET/hidden.rs"), "pub fn h() {}\n").expect("write hidden");
        fs::write(root.join("src/ok.rs"), "pub fn ok() {}\n").expect("write ok");
        let walked = crate::source::walk::walk_worktree_files(&root, None);
        assert_eq!(
            walked.files,
            vec!["src/ok.rs".to_owned()],
            "INV-MEM-12: walker must prune uppercase TARGET/ directory"
        );
    }

    #[test]
    fn language_for_path_matches_myelum_core_registry() {
        for (path, expected) in [
            ("src/lib.rs", Some(SourceLanguage::Rust)),
            ("src/a.mjs", Some(SourceLanguage::JavaScript)),
            ("src/a.cjs", Some(SourceLanguage::JavaScript)),
            ("src/a.mts", Some(SourceLanguage::TypeScript)),
            ("src/a.cts", Some(SourceLanguage::TypeScript)),
            ("src/a.pyi", Some(SourceLanguage::Python)),
            ("db/schema.sql", Some(SourceLanguage::Sql)),
            ("main.go", Some(SourceLanguage::Go)),
            ("Main.kt", Some(SourceLanguage::Kotlin)),
            ("main.dart", None),
            ("README.md", None),
        ] {
            assert_eq!(language_for_path(path), expected, "mismatch for {path}");
        }
    }
}
