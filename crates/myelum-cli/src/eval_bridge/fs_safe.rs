//! Symlink-safe path resolution and atomic `eval.toml` publication (`#![forbid(unsafe_code)]`).

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use engram::transport::cli_ops::new_uuid_v4;

/// Resolve `--root` to a single absolute path without traversing symlinks, preventing double
/// resolution when the same path is used as both subprocess cwd and CLI argument.
pub(super) fn resolve_abs_root(raw: Option<PathBuf>) -> Result<PathBuf, String> {
    match raw {
        Some(p) => std::path::absolute(&p).map_err(|e| format!("failed to resolve --root: {e}")),
        None => std::env::current_dir().map_err(|e| format!("failed to read cwd: {e}")),
    }
}

/// Atomically create and publish `root/filename` without following symlinks at the target
/// directory, unpredictable temp file, or destination path.
pub(super) fn atomic_write_eval_toml(
    root: &Path,
    filename: &str,
    bytes: &[u8],
    force: bool,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        atomic_write_eval_toml_unix(root, filename, bytes, force)
    }
    #[cfg(not(unix))]
    {
        atomic_write_eval_toml_fallback(root, filename, bytes, force)
    }
}

#[cfg(unix)]
fn atomic_write_eval_toml_unix(
    root: &Path,
    filename: &str,
    bytes: &[u8],
    force: bool,
) -> Result<(), String> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, renameat, unlinkat};
    use rustix::io::Errno;

    let dflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir_fd = openat(rustix::fs::CWD, root, dflags, Mode::empty()).map_err(|e| {
        if e == Errno::LOOP || e == Errno::NOTDIR {
            "target --root must be a non-symlink directory".to_owned()
        } else {
            format!("open target --root: {e}")
        }
    })?;
    let dir_st = fstat(&dir_fd).map_err(|e| format!("stat target --root: {e}"))?;
    if FileType::from_raw_mode(dir_st.st_mode) != FileType::Directory {
        return Err("target --root must be a directory".to_owned());
    }

    check_dest_unix(&dir_fd, filename, force)?;

    let (tmp_name, mut file) = create_exclusive_tmp_unix(&dir_fd, filename)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(format!("write temp {filename}: {err}"));
    }
    drop(file);

    let publish_res = if force {
        match check_dest_unix(&dir_fd, filename, true) {
            Ok(()) => renameat(&dir_fd, &tmp_name, &dir_fd, filename)
                .map_err(|e| format!("publish {filename}: {e}")),
            Err(err) => Err(err),
        }
    } else {
        publish_no_clobber_unix(&dir_fd, &tmp_name, filename)
    };
    if let Err(err) = publish_res {
        let _ = unlinkat(&dir_fd, &tmp_name, AtFlags::empty());
        return Err(err);
    }
    Ok(())
}

#[cfg(unix)]
fn check_dest_unix(
    dir_fd: &rustix::fd::OwnedFd,
    filename: &str,
    force: bool,
) -> Result<(), String> {
    use rustix::fs::{AtFlags, FileType, statat};
    use rustix::io::Errno;

    match statat(dir_fd, filename, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => match FileType::from_raw_mode(st.st_mode) {
            FileType::Symlink => Err(format!("refusing to overwrite symlink {filename}")),
            FileType::RegularFile if !force => Err(format!(
                "{filename} already exists (pass --force to overwrite)"
            )),
            FileType::RegularFile => Ok(()),
            _ => Err(format!("refusing to overwrite non-regular {filename}")),
        },
        Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(format!("stat {filename}: {e}")),
    }
}

#[cfg(unix)]
fn create_exclusive_tmp_unix(
    dir_fd: &rustix::fd::OwnedFd,
    filename: &str,
) -> Result<(String, File), String> {
    use rustix::fs::{Mode, OFlags, openat};
    use rustix::io::Errno;

    let fflags =
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::from_raw_mode(0o644);
    let pid = std::process::id();
    for _ in 0..8 {
        let tmp_name = format!(".{filename}.tmp.{pid}.{}", new_uuid_v4());
        match openat(dir_fd, &tmp_name, fflags, mode) {
            Ok(fd) => return Ok((tmp_name, File::from(fd))),
            Err(Errno::EXIST) => continue,
            Err(e) => return Err(format!("create temp {filename}: {e}")),
        }
    }
    Err(format!(
        "failed to allocate unique temp file for {filename}"
    ))
}

#[cfg(unix)]
fn publish_no_clobber_unix(
    dir_fd: &rustix::fd::OwnedFd,
    tmp_name: &str,
    filename: &str,
) -> Result<(), String> {
    use rustix::io::Errno;

    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{RenameFlags, renameat_with};
        match renameat_with(dir_fd, tmp_name, dir_fd, filename, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(()),
            Err(Errno::EXIST) => Err(format!(
                "{filename} already exists (pass --force to overwrite)"
            )),
            Err(e) => Err(format!("publish {filename}: {e}")),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        use rustix::fs::{AtFlags, linkat, unlinkat};
        match linkat(dir_fd, tmp_name, dir_fd, filename, AtFlags::empty()) {
            Ok(()) => {
                let _ = unlinkat(dir_fd, tmp_name, AtFlags::empty());
                Ok(())
            }
            Err(Errno::EXIST) => Err(format!(
                "{filename} already exists (pass --force to overwrite)"
            )),
            Err(e) => Err(format!("publish {filename}: {e}")),
        }
    }
}

#[cfg(not(unix))]
fn atomic_write_eval_toml_fallback(
    root: &Path,
    filename: &str,
    bytes: &[u8],
    force: bool,
) -> Result<(), String> {
    use std::fs;
    let root_meta = fs::symlink_metadata(root).map_err(|e| format!("stat target --root: {e}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err("target --root must be a non-symlink directory".to_owned());
    }
    let dest = root.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to overwrite symlink {filename}"));
        }
        if !meta.file_type().is_file() {
            return Err(format!("refusing to overwrite non-regular {filename}"));
        }
        if !force {
            return Err(format!(
                "{filename} already exists (pass --force to overwrite)"
            ));
        }
    }
    let tmp = root.join(format!(
        ".{filename}.tmp.{}.{}",
        std::process::id(),
        new_uuid_v4()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create temp {filename}: {e}"))?;
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp {filename}: {err}"));
    }
    drop(f);
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("publish {filename}: {e}")
    })
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "unit tests assert loudly on symlink safety invariants"
)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn unpredictable_tmp_ignores_predictable_pid_symlink_and_refuses_symlink_dir() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).expect("mkdir repo");

        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "KEEP_ME").expect("write outside");

        // Pre-plant the old predictable temp symlink name `.eval.toml.tmp.<pid>`.
        let predictable = repo.join(format!(".eval.toml.tmp.{}", std::process::id()));
        symlink(&outside, &predictable).expect("symlink predictable tmp");

        atomic_write_eval_toml(&repo, "eval.toml", b"schema = \"evalkit.v1\"\n", false)
            .expect("unpredictable exclusive tmp must ignore predictable symlink");
        assert_eq!(fs::read_to_string(&outside).expect("read"), "KEEP_ME");
        assert_eq!(
            fs::read_to_string(repo.join("eval.toml")).expect("read eval.toml"),
            "schema = \"evalkit.v1\"\n"
        );

        // Symlinked target directory must be rejected.
        let sym_dir = tmp.path().join("sym-repo");
        symlink(&repo, &sym_dir).expect("symlink dir");
        let err = atomic_write_eval_toml(&sym_dir, "eval.toml", b"x", true)
            .expect_err("symlink dir must fail");
        assert!(err.contains("non-symlink"), "err={err}");
    }
}
