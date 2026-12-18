//! Fork-reduced Git worktree inspection (`gix` + single `git status --porcelain=v2`)
//! and content-keyed NOCI risk caching (`$XDG_CACHE_HOME/myelum/noci-risk-v1/`).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use engram::source::git::{WorktreeRootInspect, inspect_worktree_root_and_tracked};
use myelum_noci::{
    DEFAULT_WARN_THRESHOLD_BPS, MAX_GUARD_STDIN_BYTES, expected_weight_sha256, select_auto_profile,
    sha256_hex,
};

pub(crate) type Result<T> = std::result::Result<T, &'static str>;

const MAX_VERIFY_FILES: usize = 50_000;
const MAX_STATUS_BYTES: usize = 4 * 1024 * 1024;
const RISK_CACHE_MAX_ENTRIES: usize = 64;
const RISK_CACHE_ANALYZER_VER: &str = concat!(env!("CARGO_PKG_VERSION"), "/noci-risk-v2");

const GIT_ENV_KEYS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
];

pub(crate) struct Changes {
    pub files: BTreeSet<String>,
    pub changed: BTreeSet<String>,
    pub new: BTreeSet<String>,
    pub has_head: bool,
    pub has_tracked_diff: bool,
}

pub(crate) fn git_in(cwd: &Path, args: &[&str], limit: usize) -> Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    for key in GIT_ENV_KEYS {
        cmd.env_remove(key);
    }
    let mut proc = cmd
        .current_dir(cwd)
        .args(["-c", "core.fsmonitor=false", "-c", "core.trustctime=true"])
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cannot start git")?;
    let mut data = Vec::new();
    let result = proc
        .stdout
        .take()
        .ok_or("missing git output")?
        .take(limit as u64 + 1)
        .read_to_end(&mut data);
    if data.len() > limit || result.is_err() {
        let _ = proc.kill();
        let _ = proc.wait();
        return Err("git data unavailable or over limit");
    }
    if !proc.wait().is_ok_and(|s| s.success()) {
        return Err("git query failed");
    }
    Ok(data)
}

fn paths_in(cwd: &Path, args: &[&str]) -> Result<BTreeSet<String>> {
    let bytes = git_in(cwd, args, MAX_STATUS_BYTES)?;
    let names = std::str::from_utf8(&bytes).map_err(|_| "non-UTF8 paths")?;
    let files: BTreeSet<_> = names.split_terminator('\0').map(str::to_owned).collect();
    if files.len() > MAX_VERIFY_FILES {
        return Err("too many files");
    }
    Ok(files)
}

#[derive(Default)]
struct ParsedStatus {
    new: BTreeSet<String>,
    tracked_changed: BTreeSet<String>,
    needs_diff_fallback: bool,
}

fn parse_porcelain_v2(bytes: &[u8]) -> Result<ParsedStatus> {
    let text = std::str::from_utf8(bytes).map_err(|_| "non-UTF8 paths")?;
    let mut out = ParsedStatus::default();
    let mut iter = text.split_terminator('\0');
    while let Some(rec) = iter.next() {
        if let Some(path) = rec.strip_prefix("? ") {
            out.new.insert(path.to_owned());
        } else if let Some(rest) = rec.strip_prefix("1 ") {
            classify_ordinary_record(rest, &mut out);
        } else if rec.starts_with("2 ") {
            out.needs_diff_fallback = true;
            let _ = iter.next();
        } else if rec.starts_with("u ") {
            out.needs_diff_fallback = true;
        }
    }
    Ok(out)
}

fn classify_ordinary_record(rest: &str, out: &mut ParsedStatus) {
    let mut parts = rest.splitn(8, ' ');
    let (Some(xy), Some(sub), Some(path)) = (parts.next(), parts.next(), parts.nth(5)) else {
        out.needs_diff_fallback = true;
        return;
    };
    let xb = xy.as_bytes();
    if xb.len() != 2 || !sub.starts_with('N') || (xb[0] != b'.' && xb[1] != b'.') {
        out.needs_diff_fallback = true;
    } else {
        out.tracked_changed.insert(path.to_owned());
    }
}

/// Enumerates repository files, untracked files, and changed paths at Git worktree root `cwd`.
pub(crate) fn changes_in(cwd: &Path) -> Result<Changes> {
    let canon = cwd.canonicalize().map_err(|_| "run at Git root")?;
    let WorktreeRootInspect::WorktreeRoot {
        head_oid,
        tracked_paths,
    } = inspect_worktree_root_and_tracked(&canon, MAX_VERIFY_FILES)
    else {
        return Err("run at Git root");
    };
    let has_head = head_oid.is_some();
    let mut files = match tracked_paths {
        Some(Ok(set)) => set,
        Some(Err(())) => return Err("non-UTF8 paths"),
        None => paths_in(&canon, &["ls-files", "-z", "--cached"])?,
    };
    if files.len() > MAX_VERIFY_FILES {
        return Err("too many files");
    }
    let status_bytes = git_in(
        &canon,
        &[
            "status",
            "--porcelain=v2",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
        MAX_STATUS_BYTES,
    )?;
    let parsed = parse_porcelain_v2(&status_bytes)?;
    files.extend(parsed.new.iter().cloned());
    if files.len() > MAX_VERIFY_FILES {
        return Err("too many files");
    }
    let (changed, has_tracked_diff) = resolve_changed_paths(&canon, has_head, &files, &parsed)?;
    Ok(Changes {
        files,
        changed,
        new: parsed.new,
        has_head,
        has_tracked_diff,
    })
}

fn resolve_changed_paths(
    canon: &Path,
    has_head: bool,
    files: &BTreeSet<String>,
    parsed: &ParsedStatus,
) -> Result<(BTreeSet<String>, bool)> {
    if !has_head {
        return Ok((files.clone(), false));
    }
    let mut changed = if parsed.needs_diff_fallback {
        paths_in(
            canon,
            &["diff", "--name-only", "--no-renames", "-z", "HEAD", "--"],
        )?
    } else {
        parsed.tracked_changed.clone()
    };
    let has_tracked_diff = !changed.is_empty();
    changed.extend(parsed.new.iter().cloned());
    Ok((changed, has_tracked_diff))
}

pub(crate) fn changes() -> Result<Changes> {
    let cwd = crate::brief::active_cwd().map_err(|_| "run at Git root")?;
    changes_in(&cwd)
}

pub(crate) fn resume_risk() -> &'static str {
    let Ok(cwd) = crate::brief::active_cwd() else {
        return "unavailable";
    };
    resume_risk_in(&cwd)
}

pub(crate) fn resume_risk_in(cwd: &Path) -> &'static str {
    let Ok(canon) = cwd.canonicalize() else {
        return "unavailable";
    };
    let WorktreeRootInspect::WorktreeRoot { head_oid, .. } =
        inspect_worktree_root_and_tracked(&canon, 0)
    else {
        return "unavailable";
    };
    tracked_risk_in(&canon, head_oid.is_some(), None).unwrap_or("unavailable")
}

pub(crate) fn tracked_risk_for(
    has_head: bool,
    known_has_diff: Option<bool>,
) -> Result<&'static str> {
    let cwd = crate::brief::active_cwd().map_err(|_| "run at Git root")?;
    tracked_risk_in(&cwd, has_head, known_has_diff)
}

pub(crate) fn tracked_risk_in(
    cwd: &Path,
    has_head: bool,
    known_has_diff: Option<bool>,
) -> Result<&'static str> {
    if !has_head {
        return Ok("no_head");
    }
    if known_has_diff == Some(false) {
        return Ok("no_tracked_diff");
    }
    match git_in(
        cwd,
        &["diff", "--no-ext-diff", "--no-textconv", "HEAD", "--"],
        MAX_GUARD_STDIN_BYTES,
    ) {
        Ok(raw) => risk_from_diff_cached(&raw),
        Err(_) => Ok("unavailable"),
    }
}

/// Content-keyed NOCI risk evaluation: caches strictly by
/// `SHA-256(exact_diff_bytes || model_profile || weight_sha256 || threshold || analyzer_version || target_os_arch)`.
/// Never caches by `(mtime, size)`.
pub(crate) fn risk_from_diff_cached(diff: &[u8]) -> Result<&'static str> {
    if diff.is_empty() {
        return Ok("no_tracked_diff");
    }
    let key = risk_cache_key(diff);
    if let Some(cached) = read_cached_band(&key) {
        return Ok(cached);
    }
    let band = crate::verify::compute_risk_band(diff)?;
    write_cached_band(&key, band);
    Ok(band)
}

pub(crate) fn risk_cache_key(diff: &[u8]) -> String {
    let profile = select_auto_profile(diff);
    let host = myelum_core::HostTarget::current();
    let parts = [
        "myelum.noci.risk.v1",
        profile.wire_name(),
        expected_weight_sha256(profile),
        RISK_CACHE_ANALYZER_VER,
        host.os,
        host.family,
        std::env::consts::ARCH,
    ];
    let mut buf = Vec::with_capacity(diff.len().saturating_add(192));
    for part in parts {
        buf.extend_from_slice(part.as_bytes());
        buf.push(0);
    }
    buf.extend_from_slice(&DEFAULT_WARN_THRESHOLD_BPS.to_le_bytes());
    buf.extend_from_slice(&(diff.len() as u64).to_le_bytes());
    buf.extend_from_slice(diff);
    sha256_hex(&buf)
}

#[cfg(unix)]
fn resolve_risk_cache_dir(create: bool) -> Option<PathBuf> {
    use myelum_core::private_fs::{ensure_private_subdir_nofollow, verify_private_dir_nofollow};
    let base = cache_base_dir()?;
    if create {
        if !base.exists() {
            let _ =
                ensure_private_subdir_nofollow(base.parent()?, base.file_name()?.to_str()?, true);
        }
        let m = ensure_private_subdir_nofollow(&base, "myelum", true).ok()?;
        return ensure_private_subdir_nofollow(&m, "noci-risk-v1", false).ok();
    }
    let dir = base.join("myelum").join("noci-risk-v1");
    verify_private_dir_nofollow(&dir).ok()?;
    Some(dir)
}

#[cfg(unix)]
fn cache_base_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(xdg);
        return p.is_absolute().then_some(p);
    }
    let home = PathBuf::from(std::env::var_os("HOME").filter(|v| !v.is_empty())?);
    home.is_absolute().then(|| home.join(".cache"))
}

#[cfg(unix)]
fn read_cached_band(key: &str) -> Option<&'static str> {
    let dir = resolve_risk_cache_dir(false)?;
    let raw = myelum_core::private_fs::read_private_file_nofollow(&dir, &format!("{key}.band"), 32)
        .ok()??;
    match raw.as_slice() {
        b"low" => Some("low"),
        b"uncertain" => Some("uncertain"),
        b"high" => Some("high"),
        _ => None,
    }
}

#[cfg(unix)]
fn write_cached_band(key: &str, band: &'static str) {
    let Some(dir) = matches!(band, "low" | "uncertain" | "high")
        .then(|| resolve_risk_cache_dir(true))
        .flatten()
    else {
        return;
    };
    let _ = myelum_core::private_fs::prune_private_files_to_limit(
        &dir,
        ".band",
        RISK_CACHE_MAX_ENTRIES - 1,
    );
    let _ = myelum_core::private_fs::write_private_file_atomic_nofollow(
        &dir,
        &format!("{key}.band"),
        band.as_bytes(),
    );
}

#[cfg(not(unix))]
fn read_cached_band(_key: &str) -> Option<&'static str> {
    None
}

#[cfg(not(unix))]
fn write_cached_band(_key: &str, _band: &'static str) {}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn run_git(dir: &Path, args: &[&str]) {
        let mut cmd = Command::new("git");
        for key in GIT_ENV_KEYS {
            cmd.env_remove(key);
        }
        let st = cmd
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .args(args)
            .status()
            .expect("spawn git");
        assert!(st.success(), "git {args:?} failed in {}", dir.display());
    }

    type LegacyChanges = (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, bool);

    fn legacy_changes_in(cwd: &Path) -> Result<LegacyChanges> {
        if git_in(cwd, &["rev-parse", "--show-prefix"], 4096)? != b"\n" {
            return Err("run at Git root");
        }
        let files = paths_in(
            cwd,
            &[
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
        )?;
        let new = paths_in(cwd, &["ls-files", "-z", "--others", "--exclude-standard"])?;
        let has_head = git_in(cwd, &["rev-parse", "--verify", "HEAD"], 160).is_ok();
        let mut changed = if has_head {
            paths_in(
                cwd,
                &["diff", "--name-only", "--no-renames", "-z", "HEAD", "--"],
            )?
        } else {
            files.clone()
        };
        changed.extend(new.iter().cloned());
        Ok((files, changed, new, has_head))
    }

    fn assert_changes_parity(label: &str, dir: &Path) {
        let got = changes_in(dir);
        let exp = legacy_changes_in(dir);
        match (got, exp) {
            (Ok(g), Ok((ef, ec, en, eh))) => {
                assert_eq!(g.files, ef, "{label}: files mismatch");
                assert_eq!(g.changed, ec, "{label}: changed mismatch");
                assert_eq!(g.new, en, "{label}: new mismatch");
                assert_eq!(g.has_head, eh, "{label}: has_head mismatch");
                if eh {
                    let expected_risk = tracked_risk_in(dir, true, None);
                    let fast_risk = tracked_risk_in(dir, true, Some(g.has_tracked_diff));
                    assert_eq!(fast_risk, expected_risk, "{label}: risk mismatch");
                }
            }
            (Err(ge), Err(ee)) => assert_eq!(ge, ee, "{label}: error mismatch"),
            (g, e) => panic!(
                "{label}: result mismatch got={:?} exp={:?}",
                g.err(),
                e.err()
            ),
        }
    }

    fn init_committed_repo(dir: &Path) {
        run_git(dir, &["init", "-q"]);
        fs::write(dir.join(".gitignore"), "ignored.log\n").unwrap();
        fs::write(dir.join("src.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
        fs::write(dir.join("del_staged.rs"), "pub fn b() {}\n").unwrap();
        fs::write(dir.join("del_unstaged.rs"), "pub fn c() {}\n").unwrap();
        fs::write(dir.join("rename_me.rs"), "pub fn d() {}\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "init"]);
    }

    #[test]
    fn differential_parity_clean_unborn_staged_unstaged_deletes_renames_ignored_and_sub() {
        let tmp = TempDir::new().unwrap();
        let unborn = tmp.path().join("unborn");
        fs::create_dir_all(&unborn).unwrap();
        run_git(&unborn, &["init", "-q"]);
        fs::write(unborn.join(".gitignore"), "ign.txt\n").unwrap();
        fs::write(unborn.join("ign.txt"), "skip\n").unwrap();
        fs::write(unborn.join("staged.rs"), "fn s() {}\n").unwrap();
        fs::write(unborn.join("untracked.rs"), "fn u() {}\n").unwrap();
        run_git(&unborn, &["add", "staged.rs"]);
        assert_changes_parity("unborn_head", &unborn);
        assert_eq!(resume_risk_in(&unborn), "no_head");

        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("sub")).unwrap();
        init_committed_repo(&repo);
        assert_changes_parity("clean_repo", &repo);
        assert_eq!(changes_in(&repo.join("sub")).err(), Some("run at Git root"));
        assert_eq!(resume_risk_in(&repo.join("sub")), "unavailable");

        // Staged-only edit.
        fs::write(repo.join("src.rs"), "pub fn a() -> i32 { 2 }\n").unwrap();
        run_git(&repo, &["add", "src.rs"]);
        assert_changes_parity("staged_only", &repo);

        // Staged edit then reverted in worktree (MM cancelling change vs HEAD).
        fs::write(repo.join("src.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
        assert_changes_parity("staged_then_reverted_mm", &repo);

        // Unstaged edit + staged delete + unstaged delete + rename (--no-renames) + ignored + untracked.
        fs::write(repo.join("src.rs"), "pub fn a() -> i32 { 3 }\n").unwrap();
        run_git(&repo, &["rm", "-q", "del_staged.rs"]);
        fs::remove_file(repo.join("del_unstaged.rs")).unwrap();
        run_git(&repo, &["mv", "rename_me.rs", "renamed.rs"]);
        fs::write(repo.join("ignored.log"), "secret_ign\n").unwrap();
        fs::write(repo.join("sub/new_file.rs"), "pub fn n() {}\n").unwrap();
        assert_changes_parity("mixed_edits_deletes_renames_untracked", &repo);
        let c = changes_in(&repo).unwrap();
        assert!(c.changed.contains("rename_me.rs") && c.changed.contains("renamed.rs"));
        assert!(!c.files.contains("ignored.log") && !c.new.contains("ignored.log"));
    }

    #[test]
    fn differential_parity_worktree_and_submodules() {
        let tmp = TempDir::new().unwrap();
        let sub_src = tmp.path().join("sub_src");
        fs::create_dir_all(&sub_src).unwrap();
        run_git(&sub_src, &["init", "-q"]);
        fs::write(sub_src.join("lib.rs"), "pub fn sub() {}\n").unwrap();
        run_git(&sub_src, &["add", "."]);
        run_git(&sub_src, &["commit", "-q", "-m", "sub"]);

        let main = tmp.path().join("main");
        fs::create_dir_all(&main).unwrap();
        init_committed_repo(&main);
        run_git(
            &main,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub_src.to_str().unwrap(),
                "deps/sub",
            ],
        );
        run_git(&main, &["commit", "-q", "-m", "add submodule"]);
        assert_changes_parity("submodule_clean", &main);

        // Submodule with untracked file only: diff HEAD is empty, status v2 emits S..U.
        fs::write(main.join("deps/sub/untr.rs"), "fn u() {}\n").unwrap();
        assert_changes_parity("submodule_untracked_only", &main);

        // Submodule with modified tracked file.
        fs::write(
            main.join("deps/sub/lib.rs"),
            "pub fn sub() { let _ = 1; }\n",
        )
        .unwrap();
        assert_changes_parity("submodule_modified", &main);

        // Linked git worktree.
        let wt = tmp.path().join("linked_wt");
        run_git(
            &main,
            &["worktree", "add", "-q", "-b", "wt-br", wt.to_str().unwrap()],
        );
        assert_changes_parity("linked_worktree_clean", &wt);
        fs::write(wt.join("src.rs"), "pub fn a() -> i32 { 99 }\n").unwrap();
        assert_changes_parity("linked_worktree_dirty", &wt);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_filename_fails_closed_for_both_untracked_and_tracked() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_committed_repo(&repo);

        let bad_name = OsStr::from_bytes(b"bad_\xff_file.rs");
        fs::write(repo.join(bad_name), "fn bad() {}\n").unwrap();
        assert_changes_parity("non_utf8_untracked", &repo);
        assert_eq!(changes_in(&repo).err(), Some("non-UTF8 paths"));

        run_git(&repo, &["add", "-A"]);
        assert_changes_parity("non_utf8_tracked", &repo);
        assert_eq!(changes_in(&repo).err(), Some("non-UTF8 paths"));
    }

    #[cfg(unix)]
    #[test]
    fn same_size_restored_mtime_rewrite_never_serves_stale_risk_and_cache_bounds_64_entries() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        run_git(&repo, &["init", "-q"]);
        // Baseline tracked file.
        let base = "pub fn safe_entry() -> i32 { 0 }\n";
        fs::write(repo.join("lib.rs"), base).unwrap();
        run_git(&repo, &["add", "lib.rs"]);
        run_git(&repo, &["commit", "-q", "-m", "init"]);

        // Two equal-length payloads with completely different risk bands on Linux.
        let benign = "// benign_pad_12345678901234567890123456789012345678\n";
        let risky = "#[cfg(windows)]\npub unsafe fn dangerous_entry() {}\n";
        assert_eq!(benign.len(), risky.len() + 2);
        let risky_same_len = "#[cfg(windows)]\npub unsafe fn dangerous_entry() {  }\n";
        assert_eq!(benign.len(), risky_same_len.len());

        let file = repo.join("lib.rs");
        fs::write(&file, benign).unwrap();
        let saved_mtime = fs::metadata(&file).unwrap().modified().unwrap();
        let band_a = tracked_risk_in(&repo, true, Some(true)).unwrap();
        assert_ne!(band_a, "high");

        // Overwrite with exact same byte size AND restore original mtime!
        fs::write(&file, risky_same_len).unwrap();
        let f = fs::File::options().write(true).open(&file).unwrap();
        f.set_modified(saved_mtime).unwrap();
        drop(f);

        let band_b = tracked_risk_in(&repo, true, Some(true)).unwrap();
        assert_eq!(
            band_b, "high",
            "same-size restored-mtime rewrite must never serve stale risk (got {band_b}, prev {band_a})"
        );

        // Verify content-keyed cache directory permissions & 64-entry bound in isolated temp dir.
        let cache_dir = tmp.path().join("priv_cache");
        fs::create_dir(&cache_dir).unwrap();
        fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700)).unwrap();
        for i in 0..70usize {
            let _ = myelum_core::private_fs::prune_private_files_to_limit(
                &cache_dir,
                ".band",
                RISK_CACHE_MAX_ENTRIES - 1,
            );
            let key = risk_cache_key(format!("diff-{i}").as_bytes());
            myelum_core::private_fs::write_private_file_atomic_nofollow(
                &cache_dir,
                &format!("{key}.band"),
                b"low",
            )
            .unwrap();
        }
        let count = fs::read_dir(&cache_dir).unwrap().count();
        assert!(
            count <= RISK_CACHE_MAX_ENTRIES,
            "cache exceeded 64 cap: {count}"
        );
        for entry in fs::read_dir(&cache_dir).unwrap() {
            let mode = entry.unwrap().metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "cache entry must be 0600");
        }
    }
}
