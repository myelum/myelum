//! What the dirty probe holds each tracked path against: the bounded HEAD tree, whatever stands
//! between the root and a leaf, and the working file's mode and bytes.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::Path;

use gix::index::entry::Mode;
use gix::object::tree::EntryKind;

use crate::source::dirty::ProbeBudget;
use crate::source::discovery::MAX_DISCOVERY_INPUT_BYTES;
use crate::source::git::{BlobHashAlg, hash_working_blob};
use crate::source::paths::{RootHandle, metadata_mtime_ns, read_confined_file};
use crate::source::policy::is_reparse_or_symlink;
use crate::store::roots::GIT_ENTRY;

/// Bytes of a `.git` file read for its `gitdir:` line.
const MAX_GIT_FILE_BYTES: u64 = 8 * 1024;

/// One HEAD tree leaf.
pub(super) struct HeadEntry {
    id: gix::ObjectId,
    kind: EntryKind,
}

impl HeadEntry {
    /// True when the index stages another blob or another mode.
    fn differs(&self, entry: &gix::index::Entry) -> bool {
        let staged = entry.mode.to_tree_entry_mode().map(|mode| mode.kind());
        self.id != entry.id || staged != Some(self.kind)
    }
}

/// The HEAD side of one probe.
#[derive(Default)]
pub(super) struct HeadTree {
    /// Leaf paths with their blob and mode; submodules are left out.
    pub(super) entries: BTreeMap<String, HeadEntry>,
    /// The entry cap, the budget or an unreadable tree left paths out, so an absent path is
    /// unknown, not new.
    pub(super) incomplete: bool,
    /// A name was not UTF-8, so it is missing.
    pub(super) unnamed: bool,
}

/// Reads the HEAD tree (empty on unborn HEAD; an unreadable subtree is left out and marks the view
/// incomplete). Only object ids wait on the stack, and the deadline and each tree's size are
/// checked before it is loaded.
pub(super) fn head_tree(
    repo: &gix::Repository,
    max_entries: usize,
    budget: &ProbeBudget,
) -> HeadTree {
    let mut head = HeadTree::default();
    let Ok(root) = repo.head_tree_id_or_empty() else {
        return head;
    };
    let mut stack = vec![(root.detach(), String::new())];
    let mut visited = 0usize;
    let mut bytes_left = budget.tree_bytes;
    while let Some((id, prefix)) = stack.pop() {
        if budget.expired() {
            head.incomplete = true;
            break;
        }
        let Ok(header) = repo.find_header(id) else {
            head.incomplete = true;
            continue;
        };
        let Some(left) = bytes_left.checked_sub(header.size()) else {
            head.incomplete = true;
            break;
        };
        bytes_left = left;
        let Ok(tree) = repo.find_tree(id) else {
            head.incomplete = true;
            continue;
        };
        for entry in tree.iter().flatten() {
            if visited >= max_entries {
                head.incomplete = true;
                return head;
            }
            visited += 1;
            let Ok(name) = std::str::from_utf8(entry.filename().as_ref()) else {
                head.unnamed = true;
                continue;
            };
            let path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let kind = entry.mode().kind();
            if kind == EntryKind::Tree {
                stack.push((entry.object_id(), path));
            } else if kind != EntryKind::Commit {
                let id = entry.object_id();
                head.entries.insert(path, HeadEntry { id, kind });
            }
        }
    }
    head
}

/// What stands between the root and the leaf of a path.
enum Barrier {
    /// A link or junction: a plain stat or read would land wherever it points.
    Link,
    /// A directory whose `.git` entry reaches the asked [`DotGit`] level.
    NestedRepo,
}

/// What a directory's `.git` entry amounts to, weakest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DotGit {
    Absent,
    /// An entry Git would not take for a repository. The untracked walk still prunes it.
    Stray,
    /// Another repository's worktree.
    Repository,
}

/// Judges `dir`'s `.git` entry: a directory holding `HEAD` or a file with a `gitdir:` line is a
/// repository. A link is followed only when it resolves inside `root`. An entry that cannot be
/// stat'ed is absent: the path is then examined, not hidden.
fn dot_git(root: &Path, dir: &Path) -> DotGit {
    let mut entry = dir.join(GIT_ENTRY);
    let Ok(mut meta) = fs::symlink_metadata(&entry) else {
        return DotGit::Absent;
    };
    if is_reparse_or_symlink(&meta) {
        let Ok(target) = fs::canonicalize(&entry) else {
            return DotGit::Stray;
        };
        if !target.starts_with(root) {
            return DotGit::Stray;
        }
        let Ok(target_meta) = fs::symlink_metadata(&target) else {
            return DotGit::Stray;
        };
        (entry, meta) = (target, target_meta);
    }
    let repository = if meta.is_dir() {
        fs::symlink_metadata(entry.join("HEAD")).is_ok_and(|head| !head.is_dir())
    } else {
        meta.is_file() && has_gitdir_line(&entry)
    };
    if repository {
        DotGit::Repository
    } else {
        DotGit::Stray
    }
}

/// True when the first bytes of `file` hold a `gitdir:` line; an unreadable or irregular file does
/// not. The type is checked on the open handle, so a swap after the caller's stat cannot slip in.
fn has_gitdir_line(file: &Path) -> bool {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        // A swapped-in FIFO must not hang the probe, nor a link lead it elsewhere.
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed());
    }
    let Ok(open) = options.open(file) else {
        return false;
    };
    if !open.metadata().is_ok_and(|meta| meta.is_file()) {
        return false;
    }
    let mut bytes = Vec::new();
    open.take(MAX_GIT_FILE_BYTES)
        .read_to_end(&mut bytes)
        .is_ok()
        && bytes
            .split(|b| *b == b'\n')
            .any(|l| l.starts_with(b"gitdir:"))
}

/// Barrier lookup for one probe. Links are checked every time; `.git` entries are remembered.
pub(super) struct Barriers<'a> {
    root: &'a Path,
    git_dirs: HashMap<String, DotGit>,
}

impl<'a> Barriers<'a> {
    pub(super) fn new(root: &'a Path) -> Self {
        Self {
            root,
            git_dirs: HashMap::new(),
        }
    }

    /// The first barrier above `rel`'s leaf, found top-down so no stat passes through a link.
    /// A directory is a barrier when its `.git` entry is at least `level`.
    fn above(&mut self, rel: &str, level: DotGit) -> Option<Barrier> {
        for (end, _) in rel.match_indices('/') {
            let dir = &rel[..end];
            let full = self.root.join(dir);
            let meta = fs::symlink_metadata(&full).ok()?;
            if is_reparse_or_symlink(&meta) {
                return Some(Barrier::Link);
            }
            let nested = meta.is_dir()
                && *self
                    .git_dirs
                    .entry(dir.to_owned())
                    .or_insert_with(|| dot_git(self.root, &full))
                    >= level;
            if nested {
                return Some(Barrier::NestedRepo);
            }
        }
        None
    }

    /// `rel`'s own metadata, or `None` without a stat when a link or any `.git` entry stands above
    /// it: the untracked walk does not go there, so the path must not be left to it.
    pub(super) fn stat(&mut self, rel: &str) -> Option<fs::Metadata> {
        if self.above(rel, DotGit::Stray).is_some() {
            return None;
        }
        fs::symlink_metadata(self.root.join(rel)).ok()
    }
}

/// The working-tree modes Git is told to trust: `core.fileMode` and `core.symlinks`, both on
/// unless set false. Only Unix compares working modes.
#[derive(Clone, Copy)]
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "no working modes to compare off Unix")
)]
pub(super) struct ModeTrust {
    executable: bool,
    symlinks: bool,
}

impl ModeTrust {
    pub(super) fn of(repo: &gix::Repository) -> Self {
        let config = repo.config_snapshot();
        Self {
            executable: config.boolean("core.filemode").unwrap_or(true),
            symlinks: config.boolean("core.symlinks").unwrap_or(true),
        }
    }

    /// True when the working file's type or owner-executable bit is not what the index records.
    #[cfg(unix)]
    fn differs(self, mode: Mode, meta: &fs::Metadata) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let link = meta.file_type().is_symlink();
        if mode == Mode::SYMLINK {
            return !link && self.symlinks;
        }
        let executable = meta.permissions().mode() & 0o100 != 0;
        link || (self.executable && executable != (mode == Mode::FILE_EXECUTABLE))
    }

    #[cfg(not(unix))]
    fn differs(self, _mode: Mode, _meta: &fs::Metadata) -> bool {
        false
    }
}

/// What one tracked index entry turned out to be.
pub(super) enum Change {
    Clean,
    Modified,
    Deleted,
    StagedNew,
    /// The budget could not pay for the hash that would decide.
    Unchecked,
}

/// Everything one probe compares index entries with.
pub(super) struct EntryCheck<'a> {
    pub(super) root: &'a RootHandle,
    pub(super) alg: BlobHashAlg,
    pub(super) head: &'a HeadTree,
    pub(super) trust: ModeTrust,
    pub(super) barriers: Barriers<'a>,
}

impl EntryCheck<'_> {
    /// Classifies the entry at `rel` from staged (HEAD vs index) and worktree differences. A path
    /// behind a link is modified and not looked at. Inside a nested repository only the staged
    /// difference counts. A directory where a file is tracked is a deletion.
    pub(super) fn classify(
        &mut self,
        entry: &gix::index::Entry,
        rel: &str,
        budget: &mut ProbeBudget,
    ) -> Change {
        let committed = self.head.entries.get(rel);
        let new = committed.is_none() && !self.head.incomplete;
        let staged = committed.is_some_and(|head| head.differs(entry));
        match self.barriers.above(rel, DotGit::Repository) {
            Some(Barrier::Link) => return Change::Modified,
            Some(Barrier::NestedRepo) if new => return Change::StagedNew,
            Some(Barrier::NestedRepo) if staged => return Change::Modified,
            Some(Barrier::NestedRepo) => return Change::Clean,
            None => {}
        }
        let on_disk = fs::symlink_metadata(self.root.path().join(rel)).ok();
        let Some(meta) = on_disk.filter(|meta| !meta.is_dir()) else {
            return Change::Deleted;
        };
        if new {
            return Change::StagedNew;
        }
        if staged || self.trust.differs(entry.mode, &meta) {
            return Change::Modified;
        }
        if stat_unchanged(&entry.stat, &meta) {
            return Change::Clean;
        }
        if !budget.charge(meta.len()) {
            return Change::Unchecked;
        }
        if working_differs(entry, self.root, rel, &meta, self.alg) {
            Change::Modified
        } else {
            Change::Clean
        }
    }
}

/// Stat-first fast path: equal size and mtime mean the working file is treated as unchanged.
fn stat_unchanged(stat: &gix::index::entry::Stat, meta: &fs::Metadata) -> bool {
    let idx_mtime_ns =
        i64::from(stat.mtime.secs).saturating_mul(1_000_000_000) + i64::from(stat.mtime.nsecs);
    u64::from(stat.size) == meta.len() && idx_mtime_ns == metadata_mtime_ns(meta)
}

/// Hashes the working bytes (or symlink target) only after a stat mismatch and compares the blob
/// digest to the index object id. An oversize mismatch counts as modified without loading the file;
/// an unreadable file, or one the root-confined read refuses, counts as changed.
fn working_differs(
    entry: &gix::index::Entry,
    root: &RootHandle,
    rel: &str,
    meta: &fs::Metadata,
    alg: BlobHashAlg,
) -> bool {
    if meta.len() > MAX_DISCOVERY_INPUT_BYTES {
        return true;
    }
    let bytes = if meta.file_type().is_symlink() {
        match fs::read_link(root.path().join(rel)) {
            Ok(target) => target.to_string_lossy().into_owned().into_bytes(),
            Err(_) => return true,
        }
    } else {
        match read_confined_file(root, rel, false, None) {
            Ok(read) => read.bytes,
            Err(_) => return true,
        }
    };
    let blob = hash_working_blob(alg, &bytes);
    !blob.ends_with(&entry.id.to_hex().to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test fixture setup")]
mod tests {
    #[cfg(unix)]
    #[test]
    fn a_leaf_behind_a_linked_parent_is_never_stated() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (root, outside) = (tmp.path().join("root"), tmp.path().join("outside"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("lib.rs"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a")).unwrap();

        let meta = super::Barriers::new(&root).stat("a/lib.rs");

        assert!(meta.is_none(), "stat went through the link: {meta:?}");
    }

    /// The caller's type check can be stale, so the helper itself meets the swapped-in entry.
    #[cfg(unix)]
    #[test]
    fn a_fifo_swapped_in_for_a_git_file_never_blocks() {
        let tmp = tempfile::TempDir::new().unwrap();
        let fifo = tmp.path().join(".git");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || send.send(super::has_gitdir_line(&fifo)));

        let found = recv.recv_timeout(std::time::Duration::from_secs(2));

        assert_eq!(found, Ok(false), "the open blocked on the FIFO");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_swapped_in_for_a_git_file_is_not_followed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (target, link) = (tmp.path().join("target"), tmp.path().join(".git"));
        std::fs::write(&target, "gitdir: elsewhere\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(!super::has_gitdir_line(&link));
    }
}
