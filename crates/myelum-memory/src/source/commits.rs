//! RT9a: recent commit facts from first-parent history. In-process `gix` reads only, bounded in
//! time and size (headers are checked before bodies load); no subprocess, no blob reads, no diffs.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::path::Path;
use std::time::{Duration, Instant};

use gix::bstr::{BStr, BString, ByteSlice};
use gix::objs::tree::{EntryMode, EntryRef};
use gix::objs::{Data, Find, FindExt, Kind};
use gix::traverse::tree::{Recorder, Visit, breadthfirst, visit::Action};

use crate::contract::{
    CommitFactItem, MAX_CAPTURE_COMMITS, detect_secret, format_utc_timestamp,
    validate_relative_path,
};
use crate::source::SourceEngine;

/// Stored in place of commit text that looks like a credential.
pub const WITHHELD: &str = "[withheld by secret screening]";

const MAX_COMMIT_PATHS: usize = 32;
const MAX_SUMMARY_BYTES: usize = 120;
const MAX_COMMIT_OBJECT_BYTES: u64 = 1 << 20;
/// Largest tree object loaded: about 100,000 entries with short names.
const MAX_TREE_OBJECT_BYTES: u64 = 4 << 20;
/// `gix` ceiling for one allocation. A header reports only a delta's result size; this also bounds
/// its base and work buffers. Equals `gix`'s default for reduced-trust repositories.
const MAX_ALLOC_BYTES: u64 = 16 << 20;
const MAX_TREE_ENTRIES: usize = 100_000;
const WALK_BUDGET: Duration = Duration::from_millis(200);
/// Symbolic refs followed from HEAD, `gix`'s own depth limit.
const MAX_REF_HOPS: usize = 5;

/// File entries (blobs, links, submodules) of one commit tree by path.
type FileMap = BTreeMap<BString, (EntryMode, gix::ObjectId)>;

/// One commit fact plus what `item.paths` leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFact {
    /// The bounded, screened fact.
    pub item: CommitFactItem,
    /// Changed paths not listed in `item.paths`; `None` when they could not be computed.
    pub omitted_paths: Option<usize>,
}

/// One walk of recent history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitWalk {
    /// Newest first.
    pub facts: Vec<CommitFact>,
    /// The time budget ran out while commits remained under the limit.
    pub stopped_early: bool,
}

/// Limits of one walk.
#[derive(Debug, Clone, Copy)]
struct WalkBounds {
    deadline: Instant,
    tree_entries: usize,
}

impl SourceEngine {
    /// Newest-first facts for up to `n` (at most 20) first-parent commits from this worktree's
    /// HEAD. A non-Git root, an unborn HEAD, an unreadable commit or a spent 200 ms budget yields
    /// fewer facts, never an error; `stopped_early` marks the spent budget.
    #[must_use]
    pub fn walk_recent_commits(&self, n: usize) -> CommitWalk {
        if self.git.git_dir.is_none() {
            return CommitWalk::default();
        }
        let Some(repo) = open_repo(self.root.path()) else {
            return CommitWalk::default();
        };
        let bounds = WalkBounds {
            deadline: Instant::now() + WALK_BUDGET,
            tree_entries: MAX_TREE_ENTRIES,
        };
        walk_first_parent(&repo, n.min(MAX_CAPTURE_COMMITS), bounds)
    }

    /// The facts of [`Self::walk_recent_commits`].
    #[must_use]
    pub fn recent_commit_facts(&self, n: usize) -> Vec<CommitFact> {
        self.walk_recent_commits(n).facts
    }

    /// [`Self::recent_commit_facts`] as wire items.
    #[must_use]
    pub fn recent_commits(&self, n: usize) -> Vec<CommitFactItem> {
        let facts = self.recent_commit_facts(n);
        facts.into_iter().map(|f| f.item).collect()
    }
}

/// Opens with [`MAX_ALLOC_BYTES`], overriding repository config: `gix` sets no ceiling by default
/// for a repository the current user owns.
fn open_repo(root: &Path) -> Option<gix::Repository> {
    let ceiling = format!("gitoxide.objects.allocLimit={MAX_ALLOC_BYTES}");
    let options = gix::open::Options::default().config_overrides([ceiling]);
    gix::open_opts(root, options).ok()
}

/// HEAD's direct target, found through refs alone: `head_id` loads the target to peel it. A
/// target that is not a commit (a tag object) is refused later instead of peeled.
fn head_target(repo: &gix::Repository) -> Option<gix::ObjectId> {
    let mut reference = repo.find_reference("HEAD").ok()?;
    for _ in 0..=MAX_REF_HOPS {
        if let Some(id) = reference.try_id() {
            return Some(id.detach());
        }
        reference = reference.follow()?.ok()?;
    }
    None
}

fn walk_first_parent(repo: &gix::Repository, limit: usize, bounds: WalkBounds) -> CommitWalk {
    let mut walk = CommitWalk::default();
    let mut next = head_target(repo);
    // A parent's file map is the next commit's own map, so each tree is read once.
    let mut carried: Option<FileMap> = None;
    while walk.facts.len() < limit {
        let Some(id) = next else {
            break;
        };
        if Instant::now() >= bounds.deadline {
            walk.stopped_early = true;
            break;
        }
        let Some(commit) = load_commit(repo, id) else {
            break;
        };
        next = commit.parent_ids().next().map(gix::Id::detach);
        let own = carried.take().or_else(|| tree_files(&commit, bounds));
        carried = match next {
            None => Some(FileMap::new()),
            Some(id) => load_commit(repo, id).and_then(|parent| tree_files(&parent, bounds)),
        };
        let maps = own.as_ref().zip(carried.as_ref());
        let changed = maps.map(|(own, base)| changed_paths(own, base));
        walk.facts.push(commit_fact(&commit, changed));
    }
    walk
}

/// Whether the header shows a `kind` object of at most `cap` bytes. Every object load in this
/// module asks first, so nothing is inflated only to be rejected.
fn fits(repo: &gix::Repository, id: &gix::oid, kind: Kind, cap: u64) -> bool {
    repo.find_header(id)
        .is_ok_and(|header| header.kind() == kind && header.size() <= cap)
}

/// Loads a commit, refusing one that is missing (shallow clone), mistyped or oversized.
fn load_commit(repo: &gix::Repository, id: gix::ObjectId) -> Option<gix::Commit<'_>> {
    if !fits(repo, &id, Kind::Commit, MAX_COMMIT_OBJECT_BYTES) {
        return None;
    }
    repo.find_commit(id).ok()
}

/// The walk's only tree loader, for root and subtrees: a refused tree reads as missing, which
/// fails the traversal.
struct CappedTrees<'repo>(&'repo gix::Repository);

impl Find for CappedTrees<'_> {
    fn try_find<'a>(
        &self,
        id: &gix::oid,
        buffer: &'a mut Vec<u8>,
    ) -> gix::Result<Option<Data<'a>>> {
        if !fits(self.0, id, Kind::Tree, MAX_TREE_OBJECT_BYTES) {
            return Ok(None);
        }
        Find::try_find(self.0, id, buffer)
    }
}

/// All files of a commit's tree, or `None` when the whole tree cannot be read within `bounds`.
/// A partial map is never returned: it would report unchanged files as changed.
fn tree_files(commit: &gix::Commit<'_>, bounds: WalkBounds) -> Option<FileMap> {
    let trees = CappedTrees(commit.repo());
    let mut buffer = Vec::new();
    let root = trees.find_tree_iter(&commit.tree_id().ok()?, &mut buffer);
    let mut recorder = BoundedRecorder {
        inner: Recorder::default(),
        bounds,
    };
    let state = breadthfirst::State::default();
    breadthfirst(root.ok()?, state, &trees, &mut recorder).ok()?;
    let records = recorder.inner.records.into_iter();
    Some(
        records
            .filter(|e| !e.mode.is_tree())
            .map(|e| (e.filepath, (e.mode, e.oid)))
            .collect(),
    )
}

/// `Recorder` that cancels the traversal once the walk's bounds are spent.
struct BoundedRecorder {
    inner: Recorder,
    bounds: WalkBounds,
}

impl BoundedRecorder {
    fn within_bounds(&self, action: Action) -> Action {
        if self.inner.records.len() > self.bounds.tree_entries
            || Instant::now() >= self.bounds.deadline
        {
            return ControlFlow::Break(());
        }
        action
    }
}

impl Visit for BoundedRecorder {
    fn pop_back_tracked_path_and_set_current(&mut self) {
        self.inner.pop_back_tracked_path_and_set_current();
    }
    fn pop_front_tracked_path_and_set_current(&mut self) {
        self.inner.pop_front_tracked_path_and_set_current();
    }
    fn push_back_tracked_path_component(&mut self, component: &BStr) {
        self.inner.push_back_tracked_path_component(component);
    }
    fn push_path_component(&mut self, component: &BStr) {
        self.inner.push_path_component(component);
    }
    fn pop_path_component(&mut self) {
        self.inner.pop_path_component();
    }
    fn visit_tree(&mut self, entry: &EntryRef<'_>) -> Action {
        let action = self.inner.visit_tree(entry);
        self.within_bounds(action)
    }
    fn visit_nontree(&mut self, entry: &EntryRef<'_>) -> Action {
        let action = self.inner.visit_nontree(entry);
        self.within_bounds(action)
    }
}

/// Paths added, removed, or changed in content or mode, in byte order.
fn changed_paths<'a>(own: &'a FileMap, base: &'a FileMap) -> Vec<&'a BString> {
    let written = own.iter().filter(|(path, v)| base.get(*path) != Some(*v));
    let removed = base.keys().filter(|path| !own.contains_key(*path));
    let mut paths: Vec<&BString> = written.map(|(path, _)| path).chain(removed).collect();
    paths.sort_unstable();
    paths
}

/// Builds the screened, bounded fact for one commit.
fn commit_fact(commit: &gix::Commit<'_>, changed: Option<Vec<&BString>>) -> CommitFact {
    let total = changed.as_ref().map(Vec::len);
    let paths: Vec<String> = changed
        .into_iter()
        .flatten()
        .filter_map(|p| storable_path(p))
        .take(MAX_COMMIT_PATHS)
        .collect();
    let omitted_paths = total.map(|total| total - paths.len());
    let message = commit.message_raw().map(|m| m.as_bytes());
    CommitFact {
        item: CommitFactItem {
            id: commit.id.to_hex_with_len(12).to_string(),
            summary: summary_line(message.unwrap_or_default()),
            time: format_utc_timestamp(commit.time().map_or(0, |t| t.seconds)),
            truncated: omitted_paths != Some(0),
            paths,
        },
        omitted_paths,
    }
}

/// A path safe to store: UTF-8, clean root-relative and free of credential-like text.
fn storable_path(path: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(path).ok()?;
    validate_relative_path(text, "path").ok()?;
    Some(text.to_owned())
}

/// First message line with control characters blanked, withheld whole when it looks like a
/// credential, then cut to 120 bytes on a character boundary.
fn summary_line(message: &[u8]) -> String {
    let first = message.split(|b| *b == b'\n').next().unwrap_or_default();
    let clean: String = String::from_utf8_lossy(first)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    // Screen before cutting: a cut credential could pass the scan and still leak its head.
    if detect_secret(clean).is_some() {
        return WITHHELD.to_owned();
    }
    if clean.is_empty() {
        return "(no subject)".to_owned();
    }
    let cut = clean.floor_char_boundary(MAX_SUMMARY_BYTES);
    clean[..cut].trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use tempfile::TempDir;

    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        git_pipe(dir, args, "");
    }

    /// Runs git with `input` on stdin and returns its trimmed output.
    fn git_pipe(dir: &Path, args: &[&str], input: &str) -> String {
        let mut child = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir)
            .args(["-c", "user.name=admin"])
            .args(["-c", "user.email=admin@example.invalid"])
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn two_commit_repo() -> (TempDir, gix::Repository) {
        let tmp = TempDir::new().unwrap();
        git(tmp.path(), &["init", "-q"]);
        for name in ["one.txt", "two.txt"] {
            std::fs::write(tmp.path().join(name), name).unwrap();
            git(tmp.path(), &["add", name]);
            git(tmp.path(), &["commit", "-q", "-m", name]);
        }
        let repo = gix::open(tmp.path()).unwrap();
        (tmp, repo)
    }

    #[test]
    fn summary_is_cut_at_120_bytes_on_a_character_boundary() {
        for (len, kept) in [(119, 119), (120, 120), (121, 120)] {
            assert_eq!(summary_line("a".repeat(len).as_bytes()).len(), kept);
        }
        let split = format!("{}é tail", "a".repeat(119));
        assert_eq!(summary_line(split.as_bytes()), "a".repeat(119));
    }

    #[test]
    fn summary_takes_one_clean_line_and_withholds_secrets() {
        assert_eq!(summary_line(b"fix:\ttabs\r\nbody"), "fix: tabs");
        assert_eq!(summary_line(b""), "(no subject)");
        assert_eq!(summary_line(b"bad \xff byte"), "bad \u{fffd} byte");
        // The fake credential starts before byte 120 and ends after it.
        let long = format!("{} ghp_{}", "x".repeat(100), "0a".repeat(18));
        assert_eq!(summary_line(long.as_bytes()), WITHHELD);
    }

    #[test]
    fn head_is_followed_through_refs_and_never_peeled() {
        let (tmp, _) = two_commit_repo();
        let walk = || {
            let repo = gix::open(tmp.path()).unwrap();
            let bounds = WalkBounds {
                deadline: Instant::now() + Duration::from_secs(60),
                tree_entries: MAX_TREE_ENTRIES,
            };
            walk_first_parent(&repo, 20, bounds).facts.len()
        };
        git(tmp.path(), &["branch", "-M", "main"]);
        git(
            tmp.path(),
            &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
        );
        git(tmp.path(), &["symbolic-ref", "HEAD", "refs/heads/alias"]);
        assert_eq!(walk(), 2, "symbolic chain");
        git(tmp.path(), &["checkout", "-q", "--detach"]);
        assert_eq!(walk(), 2, "detached");
        // A HEAD naming an annotated tag object: peeling it would load unchecked objects.
        git(tmp.path(), &["tag", "-a", "-m", "v1", "v1"]);
        let dot_git = tmp.path().join(".git");
        std::fs::copy(dot_git.join("refs/tags/v1"), dot_git.join("HEAD")).unwrap();
        assert_eq!(walk(), 0, "tag object");
    }

    #[test]
    fn tree_delta_on_a_base_over_the_allocation_ceiling_reports_unknown_paths() {
        let (tmp, _) = two_commit_repo();
        let dir = tmp.path();
        let blob = git_pipe(dir, &["rev-parse", "HEAD:one.txt"], "");
        // 1 KiB per entry: the 2 MiB tree is under its cap, the 20 MiB one over the ceiling.
        let tree = |entries: usize| {
            let listing: String = (0..entries)
                .map(|n| format!("100644 blob {blob}\t{n:0>996}\n"))
                .collect();
            git_pipe(dir, &["mktree"], &listing)
        };
        let (small, big) = (tree(2048), tree(20_480));
        git(dir, &["update-ref", "refs/keep/big", &big]);
        let commit = git_pipe(dir, &["rev-parse", "HEAD"], "");
        let args = ["commit-tree", &small, "-p", &commit, "-m", "delta"];
        let head = git_pipe(dir, &args, "");
        git(dir, &["update-ref", "HEAD", &head]);
        git(dir, &["repack", "-adfq"]);
        git(dir, &["config", "gitoxide.objects.allocLimit", "0"]);

        // The test means nothing unless git stored the small tree as a delta of the big one.
        let packs = dir.join(".git/objects/pack");
        let index = std::fs::read_dir(packs)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "idx"))
            .unwrap();
        let listed = git_pipe(dir, &["verify-pack", "-v", index.to_str().unwrap()], "");
        let row = listed.lines().find(|l| l.starts_with(&small)).unwrap();
        assert!(row.ends_with(&big), "not a delta of the big tree: {row}");

        let bounds = WalkBounds {
            deadline: Instant::now() + Duration::from_secs(60),
            tree_entries: MAX_TREE_ENTRIES,
        };
        let facts = walk_first_parent(&open_repo(dir).unwrap(), 20, bounds).facts;
        assert_eq!(facts[0].item.summary, "delta");
        assert_eq!(facts[0].omitted_paths, None);
        assert_eq!(facts[2].omitted_paths, Some(0), "other commits stay known");
    }

    #[test]
    fn spent_deadline_yields_no_facts() {
        let (_tmp, repo) = two_commit_repo();
        let bounds = WalkBounds {
            deadline: Instant::now(),
            tree_entries: MAX_TREE_ENTRIES,
        };
        let walk = walk_first_parent(&repo, 20, bounds);
        assert!(walk.facts.is_empty());
        assert!(walk.stopped_early, "two commits were left unread");
        assert!(!walk_first_parent(&repo, 0, bounds).stopped_early, "limit");
    }

    #[test]
    fn a_walk_that_ends_in_time_is_not_stopped_early() {
        let (_tmp, repo) = two_commit_repo();
        let bounds = WalkBounds {
            deadline: Instant::now() + Duration::from_secs(60),
            tree_entries: MAX_TREE_ENTRIES,
        };
        for limit in [1, 2, 20] {
            assert!(!walk_first_parent(&repo, limit, bounds).stopped_early);
        }
    }

    #[test]
    fn shallow_clone_boundary_reports_unknown_paths_and_stops() {
        let (tmp, _) = two_commit_repo();
        let args = ["clone", "-q", "--depth", "1", "--no-local", ".", "shallow"];
        git(tmp.path(), &args);
        let repo = gix::open(tmp.path().join("shallow")).unwrap();
        let bounds = WalkBounds {
            deadline: Instant::now() + Duration::from_secs(60),
            tree_entries: MAX_TREE_ENTRIES,
        };
        let facts = walk_first_parent(&repo, 20, bounds).facts;
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].item.summary, "two.txt");
        assert_eq!(facts[0].omitted_paths, None);
    }

    #[test]
    fn tree_over_the_entry_bound_reports_unknown_paths_not_partial_ones() {
        let (_tmp, repo) = two_commit_repo();
        let bounds = WalkBounds {
            deadline: Instant::now() + Duration::from_secs(60),
            tree_entries: 1,
        };
        let facts = walk_first_parent(&repo, 20, bounds).facts;
        assert_eq!(facts.len(), 2);
        // HEAD's tree has two entries (over the bound); the root commit's tree has one.
        assert_eq!(facts[0].omitted_paths, None);
        assert!(facts[0].item.truncated && facts[0].item.paths.is_empty());
        assert_eq!(facts[1].omitted_paths, Some(0));
        assert_eq!(facts[1].item.paths, ["one.txt"]);
    }
}
