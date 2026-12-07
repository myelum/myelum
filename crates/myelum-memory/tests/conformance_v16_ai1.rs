//! Conformance tests for AI1 (D13): `engram init --auto` registers only eligible Git worktrees,
//! skips everything else with an ok envelope and no write, and fails closed on a doubtful registry.
//!
//! Eligible fixtures live under `CARGO_TARGET_TMPDIR`, because `/tmp` itself is a skip reason.
//! Every child gets its own `HOME`, `TMPDIR` and `ENGRAM_DATA_DIR` inside the fixture.
//! Unix only: the cases use `/tmp`, symlinks and owner-only modes.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end conformance traces run multi-step workflows and may panic on failure"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::TempDir;

struct Sandbox {
    _dir: TempDir,
    base: PathBuf,
    home: PathBuf,
    tmp: PathBuf,
    data: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let home = base.join("users/admin");
        let tmp = base.join("fake-tmp");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        let data = base.join("engram-data");
        Self {
            _dir: dir,
            base,
            home,
            tmp,
            data,
        }
    }

    fn command(&self, cwd: &Path, env: &[(&str, &Path)]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_engram"));
        cmd.current_dir(cwd)
            .env("ENGRAM_DATA_DIR", &self.data)
            .env("HOME", &self.home)
            .env("TMPDIR", &self.tmp)
            .env_remove("XDG_RUNTIME_DIR")
            // Opt-ins from the parent shell change behaviour; a test sets them through `env`.
            .env_remove("ENGRAM_AUTO_INIT")
            .env_remove("ENGRAM_CMDLOG")
            .env_remove("ENGRAM_HANDOFF_START");
        for (key, value) in env {
            cmd.env(key, value);
        }
        cmd
    }

    fn run(&self, cwd: &Path, env: &[(&str, &Path)], args: &[&str]) -> (Value, i32) {
        let out = self.command(cwd, env).args(args).output().unwrap();
        let value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "CLI did not emit valid JSON ({e}): stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (value, out.status.code().unwrap_or(-1))
    }

    fn auto_env(&self, root: &Path, env: &[(&str, &Path)]) -> (Value, i32) {
        let root = root.to_str().unwrap();
        self.run(&self.base, env, &["init", "--auto", "--root", root])
    }

    fn auto(&self, root: &Path) -> (Value, i32) {
        self.auto_env(root, &[])
    }

    /// Runs `init --auto` and returns the data object of a successful registration.
    fn registers(&self, root: &Path) -> Value {
        let (resp, code) = self.auto(root);
        assert_eq!(code, 0, "{resp}");
        assert_eq!(resp["data"]["auto"], true, "{resp}");
        assert!(resp["data"].get("skipped").is_none(), "{resp}");
        resp["data"].clone()
    }

    fn registry(&self) -> serde_json::Map<String, Value> {
        let bytes = fs::read(self.data.join("roots.json")).unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        value["roots"].as_object().unwrap().clone()
    }

    fn project_count(&self) -> usize {
        fs::read_dir(self.data.join("projects")).map_or(0, Iterator::count)
    }
}

fn git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .args(["-c", "user.name=admin", "-c", "user.email=admin@localhost"])
        .args(args)
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Creates `dir` as a Git repository with one commit, so linked worktrees can be added.
fn repo_at(dir: PathBuf) -> PathBuf {
    fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["commit", "-q", "--allow-empty", "-m", "seed"]);
    dir
}

fn add_worktree(repo: &Path, dest: &Path, branch: &str) {
    git(
        repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            branch,
            dest.to_str().unwrap(),
        ],
    );
}

/// `init --auto` fails with `unregistered_root` and leaves the registry alone.
fn assert_refused(sb: &Sandbox, root: &Path) {
    let before = fs::read(sb.data.join("roots.json")).ok();
    let (resp, code) = sb.auto(root);
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], "unregistered_root", "{resp}");
    assert_eq!(fs::read(sb.data.join("roots.json")).ok(), before);
}

/// The exact skip envelope: no extra data keys, exit 0.
fn assert_skip(result: (Value, i32), reason: &str, root: Option<&Path>) {
    let (resp, code) = result;
    assert_eq!(code, 0, "{resp}");
    let mut data = json!({"auto": true, "skipped": reason});
    if let Some(root) = root {
        data["root"] = json!(root.to_str().unwrap());
    }
    assert_eq!(resp["ok"], true, "{resp}");
    assert_eq!(resp["data"], data, "{resp}");
}

#[test]
fn v16_init_auto_eligibility() {
    let sb = Sandbox::new();
    let outside = TempDir::new_in("/tmp").unwrap();
    let outside = fs::canonicalize(outside.path()).unwrap();

    // not_git: a plain directory and a bare repository.
    let plain = outside.join("plain");
    fs::create_dir_all(&plain).unwrap();
    assert_skip(sb.auto(&plain), "not_git", None);
    let bare = sb.base.join("bare.git");
    fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "-q", "--bare"]);
    assert_skip(sb.auto(&bare), "not_git", None);
    // A `core.worktree` redirect never registers some other place than the one asked for.
    let other = repo_at(sb.base.join("other"));
    let redirect = repo_at(sb.base.join("redirect"));
    git(
        &redirect,
        &["config", "core.worktree", other.to_str().unwrap()],
    );
    assert_skip(sb.auto(&redirect), "not_git", None);

    // home: $HOME itself and an ancestor of it.
    let users = repo_at(sb.base.join("users"));
    assert_skip(sb.auto(&users), "home", Some(&users));
    let home = repo_at(sb.home.clone());
    assert_skip(sb.auto(&home), "home", Some(&home));

    // temp: /tmp, $TMPDIR and $XDG_RUNTIME_DIR.
    let in_tmp = repo_at(outside.join("repo"));
    assert_skip(sb.auto(&in_tmp), "temp", Some(&in_tmp));
    let in_tmpdir = repo_at(sb.tmp.join("repo"));
    assert_skip(sb.auto(&in_tmpdir), "temp", Some(&in_tmpdir));
    let runtime = sb.base.join("run-user");
    let in_runtime = repo_at(runtime.join("repo"));
    let env = [("XDG_RUNTIME_DIR", runtime.as_path())];
    assert_skip(sb.auto_env(&in_runtime, &env), "temp", Some(&in_runtime));

    // scratch: $HOME/.cache and scratch/scratchpad components.
    for dir in [
        sb.home.join(".cache/tool/repo"),
        sb.base.join("scratch/repo"),
        sb.base.join("session/scratchpad/repo"),
        sb.base.join("scratchpad"),
    ] {
        let repo = repo_at(dir);
        assert_skip(sb.auto(&repo), "scratch", Some(&repo));
    }

    // opted_out: the environment switch, then the marker shared by every worktree.
    let opted = repo_at(sb.base.join("opted"));
    let opted_linked = sb.base.join("opted-linked");
    add_worktree(&opted, &opted_linked, "linked");
    let env = [("ENGRAM_AUTO_INIT", Path::new("off"))];
    assert_skip(sb.auto_env(&opted, &env), "opted_out", Some(&opted));
    fs::write(opted.join(".git/engram-no-auto-init"), "").unwrap();
    assert_skip(sb.auto(&opted), "opted_out", Some(&opted));
    assert_skip(sb.auto(&opted_linked), "opted_out", Some(&opted_linked));

    assert!(!sb.data.exists(), "a skip must not write anything");

    // Eligible (a name that only resembles `scratch`), default root is the cwd.
    let repo = repo_at(sb.base.join("scratch-notes"));
    let env = [("ENGRAM_AUTO_INIT", Path::new("on"))];
    let (resp, code) = sb.run(&repo, &env, &["init", "--auto"]);
    assert_eq!(code, 0, "{resp}");
    let first = resp["data"].clone();
    assert_eq!(first["auto"], true, "{resp}");
    assert_eq!(first["created"], true, "{resp}");
    let keys: Vec<&String> = first.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["auto", "created", "head", "projectId", "rootId"]);
    let (status, code) = sb.run(&repo, &[], &["status"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(status["data"]["head"], first["head"], "{status}");

    // A linked worktree joins the main ledger.
    let linked = sb.base.join("linked");
    add_worktree(&repo, &linked, "feature");
    let second = sb.registers(&linked);
    assert_eq!(second["projectId"], first["projectId"]);
    assert_eq!(second["created"], false);
    assert_ne!(second["rootId"], first["rootId"]);
    let registry = sb.registry();
    assert_eq!(registry.len(), 2, "{registry:?}");
    assert_eq!(sb.project_count(), 1);

    // A second run is `registered` and leaves the registry bytes alone.
    let before = fs::read(sb.data.join("roots.json")).unwrap();
    assert_skip(sb.auto(&repo), "registered", Some(&repo));
    assert_skip(sb.auto(&linked), "registered", Some(&linked));
    assert_eq!(fs::read(sb.data.join("roots.json")).unwrap(), before);

    // Plain `init` keeps its 1.5 shape.
    let (plain_init, code) = sb.run(&repo, &[], &["init"]);
    assert_eq!(code, 0, "{plain_init}");
    let keys: Vec<&String> = plain_init["data"].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["created", "head", "projectId", "rootId"]);
}

#[test]
fn v16_init_auto_registers_the_canonical_worktree_top() {
    let sb = Sandbox::new();
    let repo = repo_at(sb.base.join("project"));
    let sub = repo.join("src/deep");
    fs::create_dir_all(&sub).unwrap();
    let link = sb.base.join("link-to-sub");
    std::os::unix::fs::symlink(&sub, &link).unwrap();

    // An empty TMPDIR must not turn every path into a temp path.
    let env = [("TMPDIR", Path::new(""))];
    let (resp, code) = sb.auto_env(&link, &env);
    assert_eq!(code, 0, "{resp}");
    assert!(resp["data"].get("skipped").is_none(), "{resp}");
    let registry = sb.registry();
    let roots: Vec<&String> = registry.keys().collect();
    assert_eq!(roots, [repo.to_str().unwrap()]);
    assert_skip(sb.auto(&sub), "registered", Some(&repo));
}

#[test]
fn v16_init_auto_judges_symlinks_by_their_target() {
    let sb = Sandbox::new();

    // An innocent-looking link into a temp directory is still temp.
    let in_tmp = repo_at(sb.tmp.join("repo"));
    let link = sb.base.join("looks-permanent");
    std::os::unix::fs::symlink(&in_tmp, &link).unwrap();
    assert_skip(sb.auto(&link), "temp", Some(&in_tmp));

    // A symlinked $HOME still protects the real home directory.
    let real_home = repo_at(sb.base.join("real-home"));
    let home_link = sb.base.join("home-link");
    std::os::unix::fs::symlink(&real_home, &home_link).unwrap();
    let env = [("HOME", home_link.as_path())];
    assert_skip(sb.auto_env(&real_home, &env), "home", Some(&real_home));

    // A symlinked $HOME/.cache still marks its target as scratch.
    let cache_target = repo_at(sb.base.join("big-disk/cache-repo"));
    std::os::unix::fs::symlink(sb.base.join("big-disk"), sb.home.join(".cache")).unwrap();
    assert_skip(sb.auto(&cache_target), "scratch", Some(&cache_target));

    assert!(!sb.data.exists(), "a skip must not write anything");
}

#[test]
fn v16_init_auto_fails_closed_without_writing() {
    use std::os::unix::fs::PermissionsExt;

    let sb = Sandbox::new();
    let repo = repo_at(sb.base.join("project"));
    let root = repo.to_str().unwrap();

    // --read-only and a missing --root are errors, as for plain `init`.
    let (resp, code) = sb.run(
        &sb.base,
        &[],
        &["--read-only", "init", "--auto", "--root", root],
    );
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], "permission_denied", "{resp}");
    let (resp, code) = sb.auto(&sb.base.join("missing"));
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], "not_found", "{resp}");
    // A relative $HOME cannot prove the target is not the home directory.
    let env = [("HOME", Path::new("relative-home"))];
    let (resp, code) = sb.auto_env(&repo, &env);
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], "io_error", "{resp}");
    assert!(!sb.data.exists(), "a refusal must not write anything");

    // A corrupt registry stops before any ledger is created.
    fs::create_dir_all(&sb.data).unwrap();
    fs::set_permissions(&sb.data, fs::Permissions::from_mode(0o700)).unwrap();
    let registry = sb.data.join("roots.json");
    fs::write(&registry, "{").unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o600)).unwrap();
    let (resp, code) = sb.auto(&repo);
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], "corrupt", "{resp}");
    assert_eq!(fs::read(&registry).unwrap(), b"{");
    assert_eq!(sb.project_count(), 0);

    // A directory swapped in at a registered path is never rebound automatically.
    fs::remove_file(&registry).unwrap();
    sb.registers(&repo);
    let before = fs::read(&registry).unwrap();
    fs::rename(&repo, sb.base.join("moved-away")).unwrap();
    repo_at(repo.clone());
    let (resp, code) = sb.auto(&repo);
    assert_ne!(code, 0, "{resp}");
    assert_eq!(resp["error"]["code"], "unregistered_root", "{resp}");
    assert_eq!(fs::read(&registry).unwrap(), before);
}

#[test]
fn v16_init_auto_leaves_a_ledger_without_a_registry_entry_to_plain_init() {
    let sb = Sandbox::new();
    let repo = repo_at(sb.base.join("project"));
    let first = sb.registers(&repo);

    // The disk a crash leaves between the ledger commit and the registry write: nothing
    // vouches for the repository, so only an explicit `init` may bind it.
    fs::remove_file(sb.data.join("roots.json")).unwrap();
    assert_refused(&sb, &repo);
    let (again, code) = sb.run(&repo, &[], &["init"]);
    assert_eq!(code, 0, "{again}");
    assert_eq!(again["data"]["projectId"], first["projectId"]);
    assert_eq!(again["data"]["head"], first["head"]);
    assert_eq!(again["data"]["created"], false);
    assert_skip(sb.auto(&repo), "registered", Some(&repo));
}

#[test]
fn v16_init_auto_never_joins_a_ledger_through_a_new_repository() {
    // The main worktree was registered; another repository now sits at its path.
    let sb = Sandbox::new();
    let path = repo_at(sb.base.join("p"));
    sb.registers(&path);
    // The old repository stays alive elsewhere, so the new directory gets a new inode.
    fs::rename(&path, sb.base.join("old-a")).unwrap();
    repo_at(path.clone());
    let linked = sb.base.join("p-wt");
    add_worktree(&path, &linked, "side");
    assert_refused(&sb, &linked);

    // Only a linked worktree was registered; the new repository does not know it.
    let sb = Sandbox::new();
    let path = repo_at(sb.base.join("p"));
    let old_linked = sb.base.join("old-wt");
    add_worktree(&path, &old_linked, "old");
    sb.registers(&old_linked);
    fs::rename(&path, sb.base.join("old-a")).unwrap();
    repo_at(path.clone());
    assert_refused(&sb, &path);
}

#[test]
fn v16_init_auto_requires_the_main_worktree_entry_to_verify() {
    let sb = Sandbox::new();
    let path = repo_at(sb.base.join("p"));
    let first = sb.base.join("wt-1");
    add_worktree(&path, &first, "one");
    // A verifying linked entry is enough while the main worktree is unregistered.
    let project = sb.registers(&first)["projectId"].clone();
    assert_eq!(sb.registers(&path)["projectId"], project);

    // Same `.git`, new main directory: the linked entry verifies, the main one does not.
    let old = sb.base.join("old-p");
    fs::rename(&path, &old).unwrap();
    fs::create_dir(&path).unwrap();
    fs::rename(old.join(".git"), path.join(".git")).unwrap();
    let second = sb.base.join("wt-2");
    add_worktree(&path, &second, "two");
    assert_refused(&sb, &second);

    // An explicit `init` rebinds the main worktree; auto-init then works again.
    let (resp, code) = sb.run(&path, &[], &["init"]);
    assert_eq!(code, 0, "{resp}");
    assert_eq!(sb.registers(&second)["projectId"], project);
}

#[test]
fn v16_init_auto_concurrent_first_runs_all_succeed() {
    let sb = Sandbox::new();
    for round in 0..24 {
        // Staggered starts put later runs inside the first one's ledger-to-registry window.
        let stagger = Duration::from_millis(round % 8);
        let repo = repo_at(sb.base.join(format!("repo-{round}")));
        let linked = sb.base.join(format!("linked-{round}"));
        add_worktree(&repo, &linked, "side");
        let runs: Vec<_> = (0..8)
            .map(|run| {
                let root = if run % 2 == 0 { &repo } else { &linked };
                let child = sb
                    .command(root, &[])
                    .args(["init", "--auto"])
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                std::thread::sleep(stagger);
                child
            })
            .collect();
        for run in runs {
            let out = run.wait_with_output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "round {round}: {stdout}");
        }
    }
}

#[test]
fn v16_init_auto_refuses_a_git_dir_born_after_registration() {
    let sb = Sandbox::new();
    if fs::metadata(&sb.base)
        .and_then(|meta| meta.created())
        .is_err()
    {
        return; // no birth time on this filesystem: only the identity checks apply
    }
    let source = repo_at(sb.base.join("source"));
    let clone = |dest: &Path| {
        let (from, to) = (source.to_str().unwrap(), dest.to_str().unwrap());
        git(&sb.base, &["clone", "-q", from, to]);
    };
    let paths = [sb.base.join("whole"), sb.base.join("git-only")];
    for path in &paths {
        clone(path);
        sb.registers(path);
    }
    // 1 s of skew is tolerated; whole-second times need just over two seconds to be sure.
    std::thread::sleep(Duration::from_millis(2100));
    // `rm -rf` of the whole clone, then of `.git` alone, which keeps the directory identity.
    let doomed = [paths[0].clone(), paths[1].join(".git")];
    for (path, doomed) in paths.iter().zip(doomed) {
        fs::remove_dir_all(doomed).unwrap();
        clone(path);
        let linked = path.with_extension("wt");
        add_worktree(path, &linked, "side");
        assert_refused(&sb, &linked);
        assert_refused(&sb, path);

        // An explicit `init` rebinds, and auto-init then works again.
        let (resp, code) = sb.run(path, &[], &["init"]);
        assert_eq!(code, 0, "{resp}");
        sb.registers(&linked);
        assert_skip(sb.auto(path), "registered", Some(path));
    }
}

#[test]
fn v16_init_auto_keeps_a_root_registered_before_git_init() {
    let sb = Sandbox::new();
    let path = sb.base.join("plain-first");
    fs::create_dir(&path).unwrap();
    let (resp, code) = sb.run(&path, &[], &["init"]);
    assert_eq!(code, 0, "{resp}");
    std::thread::sleep(Duration::from_millis(2100));
    git(&path, &["init", "-q"]);
    assert_skip(sb.auto(&path), "registered", Some(&path));
}
