//! Repository `.gitignore` and `.git/info/exclude` evaluation with per-operation caching,
//! Git excluded-parent semantics, no-follow reads, and fail-closed error handling
//! (`ARCHITECTURE.md:150, 159, 176`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ignore::gitignore::{Gitignore, GitignoreBuilder};

use crate::source::policy::{is_excluded_relative_path, is_reparse_or_symlink};

/// Maximum cached directory policy entries per operation before resetting cache memory.
const MAX_CACHED_DIR_ENTRIES: usize = 16_384;
/// Maximum allowed `.gitignore` / `info/exclude` file size (256 KiB); larger files fail closed.
pub(crate) const MAX_IGNORE_FILE_BYTES: u64 = 262_144;

/// Outcome of evaluating repository ignore policy on one relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreDecision {
    /// Path is eligible (not ignored and no policy failure).
    Allow,
    /// Path is excluded by `.gitignore`, `info/exclude`, or non-overridable rules.
    Ignored,
    /// Policy evaluation failed closed (unreadable/malformed/symlinked ignore file, unreadable
    /// ancestor, or invalid syntax): path must not be read and sweeps must treat coverage as partial.
    PolicyError,
}

#[derive(Clone)]
enum CachedDirPolicy {
    Ignored,
    PolicyError,
    Ready {
        dir_path: PathBuf,
        matcher_ids: Vec<usize>,
    },
}

enum DirStepOutcome {
    Continue,
    Ignored,
    PolicyError,
}

struct DirWalkState {
    path: PathBuf,
    matcher_ids: Vec<usize>,
    missing_ancestor: bool,
}

/// Per-operation cached repository ignore evaluator (`.git/info/exclude` + nested `.gitignore`).
///
/// Parses each `.gitignore` / `info/exclude` file and checks each existing directory's metadata
/// at most once per operation while preserving fail-closed, no-follow, and Git excluded-parent
/// semantics (`ARCHITECTURE.md:150, 159, 176`). Never caches `NotFound` directories, always
/// evaluates ancestor matchers even when directories do not exist yet, and fails closed on
/// invalid path syntax (`..`, `.`, empty, leading/trailing `/`, `\`, `\0`). Bounded to
/// `MAX_CACHED_DIR_ENTRIES` and dropped after use.
pub struct RepoIgnoreCache {
    root: PathBuf,
    git_common_dir: Option<PathBuf>,
    matchers: Vec<Gitignore>,
    dir_cache: HashMap<String, CachedDirPolicy>,
}

impl RepoIgnoreCache {
    /// Creates an empty per-operation ignore cache anchored at `root`.
    #[must_use]
    pub fn new(root: &Path, git_common_dir: Option<&Path>) -> Self {
        Self {
            root: root.to_path_buf(),
            git_common_dir: git_common_dir.map(Path::to_path_buf),
            matchers: Vec::new(),
            dir_cache: HashMap::new(),
        }
    }

    /// Evaluates `.gitignore` and `.git/info/exclude` rules top-down along `rel_path`,
    /// distinguishing ordinary exclusions from fail-closed policy errors.
    #[must_use]
    pub fn evaluate(&mut self, rel_path: &str) -> IgnoreDecision {
        if has_invalid_rel_path_syntax(rel_path) {
            return IgnoreDecision::PolicyError;
        }
        if is_excluded_relative_path(rel_path) {
            return IgnoreDecision::Ignored;
        }
        let (parent_key, leaf) = match rel_path.rsplit_once('/') {
            Some((parent, leaf)) => (parent, leaf),
            None => ("", rel_path),
        };
        if let Some(policy) = self.dir_cache.get(parent_key) {
            return match policy {
                CachedDirPolicy::Ignored => IgnoreDecision::Ignored,
                CachedDirPolicy::PolicyError => IgnoreDecision::PolicyError,
                CachedDirPolicy::Ready {
                    dir_path,
                    matcher_ids,
                } => eval_leaf_decision(&self.matchers, matcher_ids, dir_path, leaf),
            };
        }
        if self.dir_cache.len() >= MAX_CACHED_DIR_ENTRIES {
            self.dir_cache.clear();
            self.matchers.clear();
        }
        match self.resolve_parent_policy(parent_key) {
            Ok((dir_path, matcher_ids)) => {
                eval_leaf_decision(&self.matchers, &matcher_ids, &dir_path, leaf)
            }
            Err(decision) => decision,
        }
    }

    /// Evaluates `.gitignore` and `.git/info/exclude` rules top-down along `rel_path` with
    /// Git excluded-parent semantics, no-follow reads, and fail-closed error handling.
    #[must_use]
    pub fn is_ignored(&mut self, rel_path: &str) -> bool {
        self.evaluate(rel_path) != IgnoreDecision::Allow
    }

    fn ensure_root_policy(&mut self) {
        if self.dir_cache.contains_key("") {
            return;
        }
        let mut matcher_ids = Vec::new();
        if let Some(common) = self.git_common_dir.clone() {
            match load_optional_gitignore(&self.root, &common.join("info").join("exclude")) {
                Ok(Some(m)) => {
                    matcher_ids.push(self.matchers.len());
                    self.matchers.push(m);
                }
                Ok(None) => {}
                Err(()) => {
                    self.dir_cache
                        .insert(String::new(), CachedDirPolicy::PolicyError);
                    return;
                }
            }
        }
        match load_optional_gitignore(&self.root, &self.root.join(".gitignore")) {
            Ok(Some(m)) => {
                matcher_ids.push(self.matchers.len());
                self.matchers.push(m);
            }
            Ok(None) => {}
            Err(()) => {
                self.dir_cache
                    .insert(String::new(), CachedDirPolicy::PolicyError);
                return;
            }
        }
        self.dir_cache.insert(
            String::new(),
            CachedDirPolicy::Ready {
                dir_path: self.root.clone(),
                matcher_ids,
            },
        );
    }

    fn resolve_parent_policy(
        &mut self,
        parent_key: &str,
    ) -> Result<(PathBuf, Vec<usize>), IgnoreDecision> {
        self.ensure_root_policy();
        let (path, matcher_ids) = match self.dir_cache.get("") {
            Some(CachedDirPolicy::Ready {
                dir_path,
                matcher_ids,
            }) => (dir_path.clone(), matcher_ids.clone()),
            Some(CachedDirPolicy::Ignored) => return Err(IgnoreDecision::Ignored),
            _ => return Err(IgnoreDecision::PolicyError),
        };
        if parent_key.is_empty() {
            return Ok((path, matcher_ids));
        }
        let mut state = DirWalkState {
            path,
            matcher_ids,
            missing_ancestor: false,
        };
        let mut prev_end = 0usize;
        for (slash_idx, _) in parent_key.match_indices('/') {
            let prefix = &parent_key[..slash_idx];
            let comp = &parent_key[prev_end..slash_idx];
            match self.step_parent_component(prefix, comp, &mut state) {
                DirStepOutcome::Continue => {}
                DirStepOutcome::Ignored => return Err(IgnoreDecision::Ignored),
                DirStepOutcome::PolicyError => return Err(IgnoreDecision::PolicyError),
            }
            prev_end = slash_idx + 1;
        }
        let comp = &parent_key[prev_end..];
        match self.step_parent_component(parent_key, comp, &mut state) {
            DirStepOutcome::Continue => Ok((state.path, state.matcher_ids)),
            DirStepOutcome::Ignored => Err(IgnoreDecision::Ignored),
            DirStepOutcome::PolicyError => Err(IgnoreDecision::PolicyError),
        }
    }

    fn step_parent_component(
        &mut self,
        prefix: &str,
        comp: &str,
        state: &mut DirWalkState,
    ) -> DirStepOutcome {
        if !state.missing_ancestor
            && let Some(cached) = self.dir_cache.get(prefix)
        {
            return match cached {
                CachedDirPolicy::Ignored => DirStepOutcome::Ignored,
                CachedDirPolicy::PolicyError => DirStepOutcome::PolicyError,
                CachedDirPolicy::Ready {
                    dir_path,
                    matcher_ids,
                } => {
                    state.path = dir_path.clone();
                    state.matcher_ids = matcher_ids.clone();
                    DirStepOutcome::Continue
                }
            };
        }
        state.path.push(comp);
        if eval_matchers(&self.matchers, &state.matcher_ids, &state.path, true) {
            // Git excluded-parent semantics: ignored parent cannot be un-ignored by children.
            if !state.missing_ancestor {
                self.dir_cache
                    .insert(prefix.to_owned(), CachedDirPolicy::Ignored);
            }
            return DirStepOutcome::Ignored;
        }
        if state.missing_ancestor {
            return DirStepOutcome::Continue;
        }
        match std::fs::symlink_metadata(&state.path) {
            Ok(m) if !is_reparse_or_symlink(&m) && m.is_dir() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Never cache NotFound: continue checking ancestor rules for descendants without
                // memorizing absence in case the directory and a nested `.gitignore` appear later.
                state.missing_ancestor = true;
                return DirStepOutcome::Continue;
            }
            Ok(_) => {
                self.dir_cache
                    .insert(prefix.to_owned(), CachedDirPolicy::Ignored);
                return DirStepOutcome::Ignored;
            }
            Err(_) => {
                self.dir_cache
                    .insert(prefix.to_owned(), CachedDirPolicy::PolicyError);
                return DirStepOutcome::PolicyError;
            }
        }
        match load_optional_gitignore(&state.path, &state.path.join(".gitignore")) {
            Ok(Some(m)) => {
                state.matcher_ids.push(self.matchers.len());
                self.matchers.push(m);
            }
            Ok(None) => {}
            Err(()) => {
                self.dir_cache
                    .insert(prefix.to_owned(), CachedDirPolicy::PolicyError);
                return DirStepOutcome::PolicyError;
            }
        }
        self.dir_cache.insert(
            prefix.to_owned(),
            CachedDirPolicy::Ready {
                dir_path: state.path.clone(),
                matcher_ids: state.matcher_ids.clone(),
            },
        );
        DirStepOutcome::Continue
    }
}

fn has_invalid_rel_path_syntax(rel_path: &str) -> bool {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return true;
    }
    rel_path
        .split('/')
        .any(|comp| comp.is_empty() || comp == "." || comp == "..")
}

fn eval_leaf_decision(
    matchers: &[Gitignore],
    matcher_ids: &[usize],
    dir_path: &Path,
    leaf: &str,
) -> IgnoreDecision {
    if eval_leaf(matchers, matcher_ids, dir_path, leaf) {
        IgnoreDecision::Ignored
    } else {
        IgnoreDecision::Allow
    }
}

fn eval_leaf(matchers: &[Gitignore], matcher_ids: &[usize], dir_path: &Path, leaf: &str) -> bool {
    if matcher_ids.is_empty() {
        return false;
    }
    let mut full_path = dir_path.to_path_buf();
    full_path.push(leaf);
    eval_matchers(matchers, matcher_ids, &full_path, false)
}

/// Evaluates repository `.gitignore` and `.git/info/exclude` rules top-down along `rel_path`
/// with Git excluded-parent semantics, no-follow reads, and fail-closed error handling so direct
/// reads and discovery agree identically (`ARCHITECTURE.md:150, 159, 176`).
#[must_use]
pub fn is_ignored_by_repo_policy(
    root: &Path,
    git_common_dir: Option<&Path>,
    rel_path: &str,
) -> bool {
    let mut cache = RepoIgnoreCache::new(root, git_common_dir);
    cache.is_ignored(rel_path)
}

fn eval_matchers(matchers: &[Gitignore], matcher_ids: &[usize], path: &Path, is_dir: bool) -> bool {
    let mut ignored = false;
    for &id in matcher_ids {
        if let Some(m) = matchers.get(id) {
            apply_match(&mut ignored, m.matched(path, is_dir));
        }
    }
    ignored
}

fn apply_match(ignored: &mut bool, m: ignore::Match<&ignore::gitignore::Glob>) {
    match m {
        ignore::Match::Ignore(_) => *ignored = true,
        ignore::Match::Whitelist(_) => *ignored = false,
        ignore::Match::None => {}
    }
}

/// Loads a `.gitignore` / `info/exclude` file without following symlinks; returns `Ok(None)` if
/// absent and `Err(())` (fail closed!) if symlinked, unreadable, or malformed.
fn load_optional_gitignore(base_dir: &Path, ignore_file: &Path) -> Result<Option<Gitignore>, ()> {
    let meta = match std::fs::symlink_metadata(ignore_file) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if is_reparse_or_symlink(&meta) || !meta.is_file() || meta.len() > MAX_IGNORE_FILE_BYTES {
        return Err(());
    }
    let content = read_nofollow_text(ignore_file)?;
    let mut builder = GitignoreBuilder::new(base_dir);
    for line in content.lines() {
        if builder.add_line(None, line).is_err() {
            return Err(());
        }
    }
    builder.build().map(Some).map_err(|_| ())
}

fn read_nofollow_text(path: &Path) -> Result<String, ()> {
    use std::io::Read;
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags, fstat, open};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ())?;
        let st = fstat(&fd).map_err(|_| ())?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || u64::try_from(st.st_size).map_or(true, |sz| sz > MAX_IGNORE_FILE_BYTES)
        {
            return Err(());
        }
        let mut buf = String::new();
        std::fs::File::from(fd)
            .take(MAX_IGNORE_FILE_BYTES + 1)
            .read_to_string(&mut buf)
            .map_err(|_| ())?;
        if (buf.len() as u64) > MAX_IGNORE_FILE_BYTES {
            return Err(());
        }
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        let file = std::fs::File::open(path).map_err(|_| ())?;
        let meta = file.metadata().map_err(|_| ())?;
        if !meta.is_file() || meta.len() > MAX_IGNORE_FILE_BYTES {
            return Err(());
        }
        let mut buf = String::new();
        file.take(MAX_IGNORE_FILE_BYTES + 1)
            .read_to_string(&mut buf)
            .map_err(|_| ())?;
        if (buf.len() as u64) > MAX_IGNORE_FILE_BYTES {
            return Err(());
        }
        Ok(buf)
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
    fn repo_ignore_cache_matches_direct_policy_across_nested_negation_excluded_parent_and_exclude()
    {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().join("repo");
        let git_common = tmp.path().join("git_common");
        fs::create_dir_all(git_common.join("info")).expect("mkdir info");
        fs::create_dir_all(root.join("src/nested")).expect("mkdir nested");
        fs::create_dir_all(root.join("ignored_dir/sub")).expect("mkdir ignored");
        fs::create_dir_all(root.join("neg_dir")).expect("mkdir neg");

        fs::write(git_common.join("info/exclude"), "src/excluded_by_info.rs\n")
            .expect("write exclude");
        fs::write(
            root.join(".gitignore"),
            "*.gen.rs\nignored_dir/\nneg_dir/*.rs\n",
        )
        .expect("write root gitignore");
        fs::write(root.join("src/nested/.gitignore"), "local_skip.rs\n")
            .expect("write nested gitignore");
        fs::write(root.join("ignored_dir/.gitignore"), "!try_reinclude.rs\n")
            .expect("write ignored_dir gitignore");
        fs::write(root.join("neg_dir/.gitignore"), "!keep.rs\n").expect("write neg gitignore");

        let paths = [
            "src/main.rs",
            "src/foo.gen.rs",
            "src/excluded_by_info.rs",
            "src/nested/ok.rs",
            "src/nested/local_skip.rs",
            "ignored_dir/try_reinclude.rs",
            "ignored_dir/sub/deep.rs",
            "neg_dir/drop.rs",
            "neg_dir/keep.rs",
            "missing_dir/ghost.rs",
            "ignored_dir/missing_sub/ghost.rs",
            "target/debug.rs",
            ".env.local",
        ];

        let mut cache = RepoIgnoreCache::new(&root, Some(&git_common));
        // Query twice to exercise both cache-miss and cache-hit paths!
        for _ in 0..2 {
            for rel in paths {
                let direct = is_ignored_by_repo_policy(&root, Some(&git_common), rel);
                let cached = cache.is_ignored(rel);
                assert_eq!(
                    cached, direct,
                    "RepoIgnoreCache mismatch vs direct policy for {rel}"
                );
            }
        }
        assert!(!cache.is_ignored("src/main.rs"));
        assert!(cache.is_ignored("src/foo.gen.rs"));
        assert!(cache.is_ignored("src/excluded_by_info.rs"));
        assert!(cache.is_ignored("src/nested/local_skip.rs"));
        assert!(!cache.is_ignored("src/nested/ok.rs"));
        assert!(
            cache.is_ignored("ignored_dir/try_reinclude.rs"),
            "excluded-parent directory cannot be re-included by child .gitignore"
        );
        assert!(cache.is_ignored("neg_dir/drop.rs"));
        assert!(!cache.is_ignored("neg_dir/keep.rs"));
        assert!(!cache.is_ignored("missing_dir/ghost.rs"));
    }

    #[cfg(unix)]
    #[test]
    fn repo_ignore_cache_fails_closed_on_symlinked_gitignore_and_symlink_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().join("repo");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(root.join("sub")).expect("mkdir sub");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::write(outside.join("rules"), "!anything.rs\n").expect("write rules");
        std::os::unix::fs::symlink(outside.join("rules"), root.join("sub/.gitignore"))
            .expect("symlink gitignore");
        std::os::unix::fs::symlink(&outside, root.join("sym_dir")).expect("symlink dir");

        let mut cache = RepoIgnoreCache::new(&root, None);
        for rel in ["sub/a.rs", "sub/b.rs", "sym_dir/escape.rs"] {
            assert!(
                is_ignored_by_repo_policy(&root, None, rel),
                "direct must fail closed for {rel}"
            );
            assert!(cache.is_ignored(rel), "cache must fail closed for {rel}");
        }
    }

    #[test]
    fn repo_ignore_cache_rejects_traversal_and_never_caches_not_found() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("sub")).expect("mkdir sub");
        fs::write(root.join(".gitignore"), "*.gen.rs\n").expect("write gitignore");

        let mut cache = RepoIgnoreCache::new(&root, None);
        for bad in [
            "",
            "/abs.rs",
            "sub/",
            "../escape.rs",
            "sub/../escape.rs",
            "./ok.rs",
            "sub/./ok.rs",
            "sub//ok.rs",
            "sub\\ok.rs",
            "sub/bad\0.rs",
        ] {
            assert!(
                cache.is_ignored(bad),
                "RepoIgnoreCache must fail closed on invalid path syntax: {bad:?}"
            );
            assert!(
                is_ignored_by_repo_policy(&root, None, bad),
                "direct policy must fail closed on invalid path syntax: {bad:?}"
            );
        }

        // Ancestor `.gitignore` rules MUST still apply when intermediate directory does not exist yet!
        assert!(
            cache.is_ignored("future_dir/auto.gen.rs"),
            "ancestor *.gen.rs rule must still ignore file under missing dir"
        );
        // Non-matching file under missing dir returns false without caching NotFound.
        assert!(!cache.is_ignored("future_dir/secret.rs"));

        // Now create `future_dir/` + `future_dir/.gitignore` mid-sweep and re-query SAME cache!
        fs::create_dir_all(root.join("future_dir")).expect("mkdir future_dir");
        fs::write(root.join("future_dir/.gitignore"), "secret.rs\n")
            .expect("write future gitignore");
        assert!(
            cache.is_ignored("future_dir/secret.rs"),
            "RepoIgnoreCache must not cache NotFound when dir + .gitignore appear mid-sweep"
        );
    }

    #[test]
    fn inv_mem_12_read_nofollow_text_rejects_oversized_ignore_file() {
        let tmp = TempDir::new().expect("tempdir");
        let big = tmp.path().join(".gitignore");
        fs::write(&big, vec![b'a'; 262_145]).expect("write big ignore");
        assert!(
            read_nofollow_text(&big).is_err(),
            "INV-MEM-12: ignore file >256 KiB must return Err instead of silently truncating"
        );
    }
}
