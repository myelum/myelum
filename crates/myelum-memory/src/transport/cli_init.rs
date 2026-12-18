//! AI1: `init --auto` eligibility checks and registration (D13). An ineligible directory gets an
//! ok envelope naming the reason and no write; a doubtful registry or environment is an error.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::UNIX_EPOCH;

use serde_json::{Value, json};

use crate::contract::{DomainError, ErrorCode};
use crate::source::git::{discover_worktree_top, inspect_git_worktree};
use crate::store::ledger::LedgerStore;
use crate::store::{
    ProjectPaths, RegisteredRootEntry, build_project_paths, compute_project_key, compute_root_id,
    ensure_private_dir, load_root_registry, open_lock_file, path_fs_identity, resolve_data_dir,
    resolve_registered_root,
};
use crate::transport::cli_ops::{emit_domain_error, emit_ok_json, init_root, init_target};

/// Marker in the Git common dir that opts every worktree of one repository out.
const OPT_OUT_MARKER: &str = "engram-no-auto-init";

/// System temporary roots, refused in addition to `$TMPDIR` and `$XDG_RUNTIME_DIR`.
const SYSTEM_TEMP_DIRS: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];

/// Operator `engram init --auto [--root DIR]`.
pub(super) fn cmd_init_auto(root_arg: Option<PathBuf>) -> ExitCode {
    match init_auto(root_arg) {
        Ok(data) => emit_ok_json(data),
        Err(err) => emit_domain_error(&err),
    }
}

/// Registers the Git worktree enclosing the target, or reports why it was skipped.
pub(super) fn init_auto(root_arg: Option<PathBuf>) -> Result<Value, DomainError> {
    let target = init_target(root_arg)?;
    let Some((top, common_dir)) = discover_worktree_top(&target) else {
        return Ok(json!({"auto": true, "skipped": "not_git"}));
    };
    if let Some(reason) = skip_reason(&top, &common_dir)? {
        return Ok(json!({"auto": true, "skipped": reason, "root": top.to_string_lossy()}));
    }
    let data_dir = resolve_data_dir()?;
    let _lock = lock_auto_init(&data_dir)?;
    check_ledger_vouched(&data_dir, &top, &common_dir)?;
    let mut data = init_root(data_dir, top)?;
    data["auto"] = Value::Bool(true);
    Ok(data)
}

/// The first reason, in the documented order, not to register `top`; `None` when eligible.
fn skip_reason(top: &Path, common_dir: &Path) -> Result<Option<&'static str>, DomainError> {
    let (passwd, uid) = account_database()?;
    let homes = home_dirs(dirs::home_dir().unwrap_or_default(), &passwd, uid);
    if homes.is_empty() {
        return Err(DomainError::new(
            ErrorCode::IoError,
            "cannot resolve an absolute home directory; auto-init refused",
        ));
    }
    if let Some(reason) = location_skip(top, &homes, &temp_dirs()) {
        return Ok(Some(reason));
    }
    if is_opted_out(common_dir) {
        return Ok(Some("opted_out"));
    }
    Ok(is_registered(top, common_dir)?.then_some("registered"))
}

/// The passwd database and this process's uid.
#[cfg(unix)]
fn account_database() -> Result<(Vec<u8>, u32), DomainError> {
    let passwd = fs::read("/etc/passwd").map_err(|err| {
        let message = format!("cannot read /etc/passwd ({err}); auto-init refused");
        DomainError::new(ErrorCode::IoError, message)
    })?;
    Ok((passwd, rustix::process::getuid().as_raw()))
}

/// Windows has no passwd database, and its home lookup does not follow `$HOME`.
#[cfg(not(unix))]
fn account_database() -> Result<(Vec<u8>, u32), DomainError> {
    Ok((Vec::new(), 0))
}

/// Every spelling of the homes `init --auto` must never register: `$HOME`'s, plus each home
/// `passwd(5)` lists for `uid`, so a redirected `$HOME` hides none. A `$HOME` that is not
/// absolute yields nothing, which refuses auto-init.
fn home_dirs(env_home: PathBuf, passwd: &[u8], uid: u32) -> Vec<PathBuf> {
    let mut homes = spellings(env_home);
    if homes.is_empty() {
        return homes;
    }
    let uid = uid.to_string();
    for line in passwd.split(|byte| *byte == b'\n') {
        // name:password:uid:gid:comment:home:shell
        let mut fields = line.split(|byte| *byte == b':');
        if fields.nth(2) != Some(uid.as_bytes()) {
            continue;
        }
        if let Some(home) = fields.nth(2) {
            homes.extend(spellings(path_from_bytes(home)));
        }
    }
    homes
}

#[cfg(unix)]
fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn path_from_bytes(_: &[u8]) -> PathBuf {
    PathBuf::new()
}

/// Path-only rules: `home` (the home directory or an ancestor), `temp`, then `scratch`.
fn location_skip(top: &Path, homes: &[PathBuf], temps: &[PathBuf]) -> Option<&'static str> {
    if homes.iter().any(|home| home.starts_with(top)) {
        return Some("home");
    }
    if temps.iter().any(|temp| top.starts_with(temp)) {
        return Some("temp");
    }
    let is_cached = homes
        .iter()
        .flat_map(|home| spellings(home.join(".cache")))
        .any(|cache| top.starts_with(cache));
    let is_named_scratch = top
        .components()
        .any(|part| part.as_os_str() == "scratch" || part.as_os_str() == "scratchpad");
    (is_cached || is_named_scratch).then_some("scratch")
}

/// Every temporary root `init --auto` refuses.
fn temp_dirs() -> Vec<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    SYSTEM_TEMP_DIRS
        .into_iter()
        .map(PathBuf::from)
        .chain([std::env::temp_dir()])
        .chain(runtime)
        .flat_map(spellings)
        .collect()
}

/// A refused directory as written and as canonicalized, so a symlink cannot hide a match.
/// Relative and empty values are dropped: an empty path is a prefix of every path.
fn spellings(dir: PathBuf) -> Vec<PathBuf> {
    if !dir.is_absolute() {
        return Vec::new();
    }
    match fs::canonicalize(&dir) {
        Ok(canonical) => vec![canonical, dir],
        Err(_) => vec![dir],
    }
}

/// True when `ENGRAM_AUTO_INIT=off` or the marker exists. A marker that cannot be checked
/// counts as present.
fn is_opted_out(common_dir: &Path) -> bool {
    if std::env::var_os("ENGRAM_AUTO_INIT").is_some_and(|value| value == "off") {
        return true;
    }
    match fs::symlink_metadata(common_dir.join(OPT_OUT_MARKER)) {
        Ok(_) => true,
        Err(err) => err.kind() != ErrorKind::NotFound,
    }
}

/// True when `top` is already bound. A registry entry that no longer verifies (the directory
/// or its Git dir was replaced) stays an error: only an explicit `engram init` may rebind it.
fn is_registered(top: &Path, common_dir: &Path) -> Result<bool, DomainError> {
    let data_dir = resolve_data_dir()?;
    // Read before resolving: an entry a concurrent run adds in between must not look broken.
    let had_entry = load_root_registry(&data_dir)?
        .roots
        .contains_key(top.to_string_lossy().as_ref());
    match resolve_registered_root(&data_dir, top) {
        Ok(paths) => {
            // A root registered before `git init` has another key: its Git dir is rightly newer.
            let for_this_git_dir = paths.project_key == compute_project_key(Some(common_dir), top);
            if for_this_git_dir
                && paths.ledger_db.exists()
                && is_replaced_git_dir(&paths, common_dir)?
            {
                return Err(unvouched_ledger());
            }
            Ok(true)
        }
        Err(err) if !had_entry && err.code == ErrorCode::UnregisteredRoot => Ok(false),
        Err(err) => Err(err),
    }
}

/// Serializes eligible runs, so none sees another's new ledger before its registry entry.
fn lock_auto_init(data_dir: &Path) -> Result<File, DomainError> {
    ensure_private_dir(data_dir)?;
    let file = open_lock_file(&data_dir.join("auto-init.lock"), false)?;
    file.lock()
        .map_err(|_| DomainError::new(ErrorCode::Busy, "failed acquiring auto-init lock"))?;
    Ok(file)
}

/// A project key is only a path, so another repository at a reused path finds the previous
/// one's ledger. Joins an existing ledger only while a registry entry still vouches for it,
/// never past a main-worktree entry that no longer does, and never with a replaced Git dir.
fn check_ledger_vouched(data_dir: &Path, top: &Path, common_dir: &Path) -> Result<(), DomainError> {
    let key = compute_project_key(Some(common_dir), top);
    let paths = build_project_paths(
        data_dir.to_path_buf(),
        key.clone(),
        compute_root_id(top),
        top.to_path_buf(),
    );
    let exists = paths.ledger_db.try_exists().map_err(|err| {
        let message = format!("cannot check the project ledger ({err}); auto-init refused");
        DomainError::new(ErrorCode::IoError, message)
    })?;
    if !exists {
        return Ok(());
    }
    let main = common_dir.parent().filter(|_| common_dir.ends_with(".git"));
    let (mut vouched, mut main_failed) = (false, false);
    for (path, entry) in &load_root_registry(data_dir)?.roots {
        if entry.project_key == key {
            let root = Path::new(path);
            let verifies = still_verifies(root, entry, common_dir);
            vouched |= verifies;
            main_failed |= !verifies && main == Some(root);
        }
    }
    if vouched && !main_failed && !is_replaced_git_dir(&paths, common_dir)? {
        return Ok(());
    }
    Err(unvouched_ledger())
}

fn unvouched_ledger() -> DomainError {
    DomainError::new(
        ErrorCode::UnregisteredRoot,
        "a ledger exists for this repository path but its registered roots do not verify; \
         run `engram init` to bind it explicitly",
    )
}

/// True when the Git dir is not the one this ledger registered, as after a re-clone: the
/// filesystem may hand the new directory the old inode, so identity alone cannot tell.
fn is_replaced_git_dir(paths: &ProjectPaths, common_dir: &Path) -> Result<bool, DomainError> {
    let Some(born) = birth_secs(common_dir)? else {
        return Ok(false);
    };
    let registered = LedgerStore::latest_registration(paths)?;
    Ok(born_after_registration(born, registered))
}

/// Birth time of `dir` in whole Unix seconds; `None` where the platform or filesystem has none.
fn birth_secs(dir: &Path) -> Result<Option<i64>, DomainError> {
    let meta = fs::metadata(dir).map_err(|err| {
        let message = format!("cannot inspect the Git directory ({err}); auto-init refused");
        DomainError::new(ErrorCode::IoError, message)
    })?;
    let born = meta.created().ok();
    let since_epoch = born.and_then(|time| time.duration_since(UNIX_EPOCH).ok());
    Ok(since_epoch.and_then(|age| i64::try_from(age.as_secs()).ok()))
}

/// A Git dir born more than 1 s after the last registration is a replacement; 1 s absorbs
/// whole-second truncation. A ledger with no registration vouches for no Git dir.
fn born_after_registration(born: i64, registered: Option<i64>) -> bool {
    registered.is_none_or(|registered| born > registered.saturating_add(1))
}

/// True when `root` is still the registered directory and a worktree of this repository.
fn still_verifies(root: &Path, entry: &RegisteredRootEntry, common_dir: &Path) -> bool {
    path_fs_identity(root).is_ok_and(|id| id == entry.fs_identity)
        && inspect_git_worktree(root).common_dir.as_deref() == Some(common_dir)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn filesystem_root_and_home_ancestors_are_home() {
        let homes = [PathBuf::from("/nonexistent/users/admin")];
        for top in [
            "/",
            "/nonexistent",
            "/nonexistent/users",
            "/nonexistent/users/admin",
        ] {
            assert_eq!(
                location_skip(Path::new(top), &homes, &[]),
                Some("home"),
                "{top}"
            );
        }
        for top in [
            "/nonexistent/users/admin/code",
            "/nonexistent/users/administrator",
        ] {
            assert_eq!(location_skip(Path::new(top), &homes, &[]), None, "{top}");
        }
    }

    #[test]
    fn passwd_home_stays_protected_when_home_points_elsewhere() {
        let passwd = b"# comment\nbroken:line\n\
            root:x:0:0::/nonexistent/root:/bin/sh\n\
            admin:x:1234:1234:caf\xe9:/nonexistent/users/admin:/bin/sh\n";
        let homes = home_dirs(PathBuf::from("/nonexistent/elsewhere"), passwd, 1234);
        for (top, reason) in [
            ("/nonexistent/users/admin", Some("home")),
            ("/nonexistent/users", Some("home")),
            ("/nonexistent/elsewhere", Some("home")),
            ("/nonexistent/users/admin/.cache/x", Some("scratch")),
            ("/nonexistent/root", None),
        ] {
            assert_eq!(location_skip(Path::new(top), &homes, &[]), reason, "{top}");
        }
    }

    #[test]
    fn system_temp_dirs_match_whole_components_only() {
        let temps = temp_dirs();
        for top in ["/tmp/x", "/var/tmp/x", "/dev/shm", "/dev/shm/x"] {
            assert_eq!(
                location_skip(Path::new(top), &[], &temps),
                Some("temp"),
                "{top}"
            );
        }
        assert_eq!(
            location_skip(Path::new("/nonexistent/tmpfiles"), &[], &temps),
            None
        );
    }

    #[test]
    fn only_a_git_dir_born_over_a_second_late_counts_as_replaced() {
        for (born, replaced) in [(999, false), (1_000, false), (1_001, false), (1_002, true)] {
            assert_eq!(
                born_after_registration(born, Some(1_000)),
                replaced,
                "{born}"
            );
        }
        assert!(born_after_registration(1_000, None));
    }

    #[test]
    fn relative_and_empty_directories_are_never_prefixes() {
        for dir in ["", ".", "relative/tmp"] {
            assert!(spellings(PathBuf::from(dir)).is_empty(), "{dir:?}");
        }
    }
}
