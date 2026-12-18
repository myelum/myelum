//! Native `myelum ensure [--quiet] [--wait] [PATH]` and multicall `myelum-ensure`.
//!
//! Registers the enclosing eligible Git or standalone project locally without printing
//! project data. Achieves exact parity with `~/.local/bin/myelum-ensure`.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use engram::contract::ErrorCode;
use engram::source::git::discover_worktree_top;
use engram::transport::cli_ops::{init_auto_value, init_root_value, status_value};
use serde_json::Value;

use crate::commands::ensure_detect::{
    detect_standalone_root, has_auto_init_opt_out, has_vendor_component, user_homes,
};

const LOCK_TIMEOUT: Duration = Duration::from_secs(1);
const LOCK_POLL: Duration = Duration::from_millis(10);
const INDEX_WAIT_TIMEOUT: Duration = Duration::from_secs(120);

const ENSURE_HELP: &str = "\
myelum ensure - Register the enclosing eligible project locally (zero-egress)

USAGE:
  myelum ensure [--quiet] [--wait] [PATH]
  myelum-ensure [--quiet] [--wait] [PATH]

OPTIONS:
  --quiet   Suppress single-word status output on stdout
  --wait    Wait up to 120s for initial L2 indexing to complete
";

/// Entrypoint for `myelum ensure ...` and multicall `argv[0] == "myelum-ensure"`.
pub fn run(args: &[OsString], allow_help: bool) -> ExitCode {
    let mut quiet = false;
    let mut wait = false;
    let mut paths: Vec<&OsString> = Vec::new();
    let mut after_dd = false;

    for arg in args {
        if !after_dd && let Some(s) = arg.to_str() {
            match s {
                "--" => {
                    after_dd = true;
                    continue;
                }
                "--quiet" => {
                    quiet = true;
                    continue;
                }
                "--wait" => {
                    wait = true;
                    continue;
                }
                "-h" | "--help" if allow_help => {
                    let _ = io::stdout().write_all(ENSURE_HELP.as_bytes());
                    return ExitCode::SUCCESS;
                }
                other if other.starts_with('-') => {
                    return ExitCode::from(2);
                }
                _ => {}
            }
        }
        paths.push(arg);
    }

    if paths.len() > 1 {
        return ExitCode::from(2);
    }

    let target = match paths.first() {
        Some(p) => PathBuf::from(p),
        None => match std::env::current_dir() {
            Ok(dir) => dir,
            Err(_) => {
                if !quiet {
                    let _ = writeln!(io::stdout(), "failed");
                }
                return ExitCode::from(1);
            }
        },
    };

    let status = ensure_path(&target, wait);
    if !quiet {
        let _ = writeln!(io::stdout(), "{status}");
    }
    exit_code_for_status(status)
}

/// Maps one of the 15 canonical `ensure` status words to its exact CLI exit code.
pub fn exit_code_for_status(status: &str) -> ExitCode {
    if matches!(
        status,
        "busy" | "invalid" | "failed" | "index_failed" | "unavailable"
    ) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// In-process `ensure` API called directly by `myelum ensure` and native hooks.
/// Returns one of the exact 15 status words:
/// `disabled|unavailable|invalid|no_project|busy|registered|not_git|opted_out|temp|home|scratch|skipped|failed|index_failed|initialized`.
#[must_use]
pub fn ensure_path(cwd: &Path, wait: bool) -> &'static str {
    if env_eq("ENGRAM_AUTO_INIT", "off") || env_eq("MYELUM_AUTO_INIT", "off") {
        return "disabled";
    }
    let Ok(exe) = std::env::current_exe() else {
        return "unavailable";
    };
    if !exe.is_file() {
        return "unavailable";
    }
    if !cwd.is_absolute() {
        return "invalid";
    }
    let Ok(path) = fs::canonicalize(cwd) else {
        return "failed";
    };
    if !path.is_dir() {
        return "invalid";
    }

    let homes = user_homes();
    let has_git = path
        .ancestors()
        .any(|dir| fs::symlink_metadata(dir.join(".git")).is_ok());

    let top = if has_git {
        let Some((git_top, _common)) = discover_worktree_top(&path) else {
            return "failed";
        };
        if !git_top.is_absolute() || !path.starts_with(&git_top) {
            return "invalid";
        }
        if has_auto_init_opt_out(&path, &homes) || has_auto_init_opt_out(&git_top, &homes) {
            return "opted_out";
        }
        if has_vendor_component(&git_top) {
            return "skipped";
        }
        git_top
    } else {
        match detect_standalone_root(&path, &homes) {
            Some(root) => root,
            None => return "no_project",
        }
    };

    let lock = match acquire_startup_lock() {
        Ok(lock) => lock,
        Err(status) => return status,
    };
    let child = match register_under_lock(has_git, &path, &top, &exe) {
        RegisterResult::Status(s) => {
            drop(lock);
            return s;
        }
        RegisterResult::SpawnedIndex(child) => {
            drop(lock);
            child
        }
    };

    if wait && !wait_for_index(child, INDEX_WAIT_TIMEOUT) {
        return "index_failed";
    }
    "initialized"
}

enum RegisterResult {
    Status(&'static str),
    SpawnedIndex(std::process::Child),
}

fn register_under_lock(has_git: bool, path: &Path, top: &Path, exe: &Path) -> RegisterResult {
    let outcome: Value = if has_git {
        match init_auto_value(Some(top.to_path_buf())) {
            Ok(val) => val,
            Err(_) => return RegisterResult::Status("failed"),
        }
    } else {
        match status_value(Some(path), true) {
            Ok(_) => return RegisterResult::Status("registered"),
            Err(err) if err.code == ErrorCode::UnregisteredRoot => {
                match init_root_value(Some(top.to_path_buf())) {
                    Ok(val) => val,
                    Err(_) => return RegisterResult::Status("failed"),
                }
            }
            Err(_) => return RegisterResult::Status("failed"),
        }
    };

    if let Some(skipped) = outcome.get("skipped")
        && is_truthy_json(skipped)
    {
        return match skipped.as_str() {
            Some("registered") => {
                // Verify actual engram DB status/accessibility, not just roots.json membership.
                if status_value(Some(top), true).is_ok() {
                    RegisterResult::Status("registered")
                } else {
                    RegisterResult::Status("failed")
                }
            }
            Some("not_git") => RegisterResult::Status("not_git"),
            Some("opted_out") => RegisterResult::Status("opted_out"),
            Some("temp") => RegisterResult::Status("temp"),
            Some("home") => RegisterResult::Status("home"),
            Some("scratch") => RegisterResult::Status("scratch"),
            _ => RegisterResult::Status("skipped"),
        };
    }

    if !outcome
        .get("rootId")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return RegisterResult::Status("failed");
    }

    match spawn_detached_index(exe, path, top) {
        Ok(child) => RegisterResult::SpawnedIndex(child),
        Err(_) => RegisterResult::Status("failed"),
    }
}

fn is_truthy_json(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64() != Some(0) && n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn spawn_detached_index(exe: &Path, cwd: &Path, top: &Path) -> io::Result<std::process::Child> {
    let mut cmd = Command::new(exe);
    cmd.env_clear();
    for (k, v) in std::env::vars_os() {
        let is_git = k.to_str().is_some_and(|s| s.starts_with("GIT_"));
        if !is_git {
            cmd.env(k, v);
        }
    }
    cmd.env("DECIDE_OFFLINE", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .current_dir(cwd)
        .args(["--offline", "memory", "index", "--root"])
        .arg(top)
        .arg("--all")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn()
}

fn wait_for_index(mut child: std::process::Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                thread::sleep(LOCK_POLL);
            }
            Err(_) => return false,
        }
    }
}

fn acquire_startup_lock() -> Result<File, &'static str> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Err("failed");
    };
    if !home.is_absolute() {
        return Err("failed");
    }
    let state = home.join(".local").join("state").join("myelum");
    let Some(file) = open_startup_lock_file(&state) else {
        return Err("failed");
    };
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        if file.try_lock().is_ok() {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            return Err("busy");
        }
        thread::sleep(LOCK_POLL);
    }
}

#[cfg(unix)]
fn open_startup_lock_file(state_dir: &Path) -> Option<File> {
    use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat};
    use std::os::unix::fs::DirBuilderExt;

    if !state_dir.exists() {
        let mut b = fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(state_dir).ok()?;
    }
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir_fd = openat(rustix::fs::CWD, state_dir, dir_flags, Mode::empty()).ok()?;
    let dir_st = fstat(&dir_fd).ok()?;
    let euid = rustix::process::geteuid().as_raw();
    if FileType::from_raw_mode(dir_st.st_mode) != FileType::Directory || dir_st.st_uid != euid {
        return None;
    }
    let _ = fchmod(&dir_fd, Mode::from_raw_mode(0o700));

    let lock_flags = OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(
        &dir_fd,
        "startup.lock",
        lock_flags,
        Mode::from_raw_mode(0o600),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != euid {
        return None;
    }
    let _ = fchmod(&fd, Mode::from_raw_mode(0o600));
    Some(File::from(fd))
}

#[cfg(not(unix))]
fn open_startup_lock_file(state_dir: &Path) -> Option<File> {
    fs::create_dir_all(state_dir).ok()?;
    fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(state_dir.join("startup.lock"))
        .ok()
}

fn env_eq(key: &str, expected: &str) -> bool {
    std::env::var_os(key).is_some_and(|v| v == expected)
}
