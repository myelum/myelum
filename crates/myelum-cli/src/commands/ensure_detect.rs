//! Project root detection, blocked-directory checks, and `O_NOFOLLOW` opt-out walks
//! for `myelum ensure`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// All 29 standalone project marker files recognized when a directory is not inside Git.
pub(crate) const STANDALONE_MARKERS: [&str; 29] = [
    ".myelum-project",
    "myelum.toml",
    "Cargo.toml",
    "pyproject.toml",
    "setup.py",
    "package.json",
    "deno.json",
    "composer.json",
    "go.mod",
    "go.work",
    "pom.xml",
    "settings.gradle",
    "settings.gradle.kts",
    "build.gradle",
    "build.gradle.kts",
    "CMakeLists.txt",
    "meson.build",
    "Package.swift",
    "pubspec.yaml",
    "Gemfile",
    "mix.exs",
    "build.zig",
    "Project.toml",
    "dune-project",
    "project.godot",
    "global.json",
    "flake.nix",
    "requirements.txt",
    "Makefile",
];

const BLOCKED_COMPONENTS: [&str; 7] = [
    "scratch",
    "scratchpad",
    "node_modules",
    ".venv",
    "venv",
    "site-packages",
    "vendor",
];

const VENDOR_COMPONENTS: [&str; 5] = ["node_modules", ".venv", "venv", "site-packages", "vendor"];

/// True if any component of `path` is a dependency/venv/vendor directory.
pub(crate) fn has_vendor_component(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| VENDOR_COMPONENTS.contains(&s))
    })
}

/// Returns all spellings of the user's home directory (`$HOME` + `/etc/passwd` entry for `getuid()`).
pub(crate) fn user_homes() -> Vec<PathBuf> {
    let mut set = BTreeSet::new();
    if let Some(env_home) = std::env::var_os("HOME") {
        insert_spellings(&mut set, PathBuf::from(env_home));
    }
    #[cfg(unix)]
    add_passwd_homes(&mut set);
    set.into_iter().collect()
}

#[cfg(unix)]
fn add_passwd_homes(set: &mut BTreeSet<PathBuf>) {
    use std::os::unix::ffi::OsStrExt;
    let uid_str = rustix::process::getuid().as_raw().to_string();
    let Ok(passwd) = fs::read("/etc/passwd") else {
        return;
    };
    for line in passwd.split(|b| *b == b'\n') {
        let mut fields = line.split(|b| *b == b':');
        if fields.nth(2) != Some(uid_str.as_bytes()) {
            continue;
        }
        if let Some(raw_home) = fields.nth(2) {
            let p = PathBuf::from(std::ffi::OsStr::from_bytes(raw_home));
            insert_spellings(set, p);
        }
    }
}

fn insert_spellings(set: &mut BTreeSet<PathBuf>, dir: PathBuf) {
    if !dir.is_absolute() {
        return;
    }
    if let Ok(canon) = fs::canonicalize(&dir) {
        set.insert(canon);
    }
    set.insert(dir);
}

/// Checks whether any ancestor of `path` or any home directory contains `.engram/no-auto-init`
/// or `.myelum/no-auto-init`, failing closed on symlinked `.engram`/`.myelum` dirs or I/O errors.
pub(crate) fn has_auto_init_opt_out(path: &Path, homes: &[PathBuf]) -> bool {
    for dir in path.ancestors() {
        if dir_has_auto_init_opt_out(dir) {
            return true;
        }
    }
    for home in homes {
        if dir_has_auto_init_opt_out(home) {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn dir_has_auto_init_opt_out(dir: &Path) -> bool {
    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat};
    use rustix::io::Errno;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir_fd = match openat(CWD, dir, dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR) => return false,
        Err(_) => return true,
    };
    for folder in [".engram", ".myelum"] {
        match statat(&dir_fd, folder, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT | Errno::NOTDIR) => continue,
            Err(_) => return true,
            Ok(st) => match FileType::from_raw_mode(st.st_mode) {
                FileType::Symlink => return true,
                FileType::Directory => {}
                _ => continue,
            },
        }
        let Ok(sub_fd) = openat(&dir_fd, folder, dir_flags | OFlags::NOFOLLOW, Mode::empty())
        else {
            return true;
        };
        match statat(&sub_fd, "no-auto-init", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return true,
            Err(Errno::NOENT | Errno::NOTDIR) => continue,
            Err(_) => return true,
        }
    }
    false
}

#[cfg(not(unix))]
fn dir_has_auto_init_opt_out(dir: &Path) -> bool {
    for folder in [".engram", ".myelum"] {
        let sub = dir.join(folder);
        match fs::symlink_metadata(&sub) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(_) => return true,
            Ok(m) if m.file_type().is_symlink() => return true,
            Ok(m) if !m.is_dir() => continue,
            Ok(_) => {}
        }
        match fs::symlink_metadata(sub.join("no-auto-init")) {
            Ok(_) => return true,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(_) => return true,
        }
    }
    false
}

/// Detect an eligible non-Git standalone project root enclosing canonical directory `path`.
pub(crate) fn detect_standalone_root(path: &Path, homes: &[PathBuf]) -> Option<PathBuf> {
    let mut blocked = BTreeSet::new();
    for base in ["/tmp", "/var/tmp", "/dev/shm"] {
        insert_spellings(&mut blocked, PathBuf::from(base));
    }
    insert_spellings(&mut blocked, std::env::temp_dir());
    for home in homes {
        insert_spellings(&mut blocked, home.join(".cache"));
    }
    for key in ["XDG_RUNTIME_DIR", "XDG_CACHE_HOME"] {
        if let Some(val) = std::env::var_os(key) {
            let p = PathBuf::from(val);
            if p.is_absolute() {
                insert_spellings(&mut blocked, p);
            }
        }
    }
    if blocked.iter().any(|b| path.starts_with(b)) {
        return None;
    }
    if path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| BLOCKED_COMPONENTS.contains(&s))
    }) {
        return None;
    }
    // Resolve opt-outs before choosing even a deeply nested project marker.
    if has_auto_init_opt_out(path, homes) {
        return None;
    }

    #[cfg(unix)]
    let uid = rustix::process::getuid().as_raw();

    for dir in path.ancestors() {
        if homes.iter().any(|h| h.starts_with(dir)) || dir.parent().is_none() {
            break;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = fs::metadata(dir) else {
                break;
            };
            if meta.uid() != uid {
                break;
            }
        }
        let has_marker = STANDALONE_MARKERS.iter().any(|marker| {
            fs::symlink_metadata(dir.join(marker)).is_ok_and(|meta| meta.file_type().is_file())
        });
        if has_marker {
            return Some(dir.to_path_buf());
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn test_base() -> tempfile::TempDir {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates")
            .parent()
            .expect("workspace")
            .join("target/test-tmp-hooks");
        fs::create_dir_all(&dir).expect("mkdir");
        tempfile::tempdir_in(&dir).expect("tempdir")
    }

    #[test]
    fn standalone_detects_all_29_markers_and_ignores_symlink_markers() {
        let base = test_base();
        let fake_homes = vec![base.path().join("fake-home")];
        for (idx, marker) in STANDALONE_MARKERS.iter().enumerate() {
            let proj = base.path().join(format!("p-{idx}"));
            let nested = proj.join("a/b");
            fs::create_dir_all(&nested).unwrap();
            fs::write(proj.join(marker), "x").unwrap();
            let got = detect_standalone_root(&nested, &fake_homes);
            assert_eq!(got.as_deref(), Some(proj.as_path()), "marker={marker}");
        }

        #[cfg(unix)]
        {
            let sym_proj = base.path().join("sym-marker");
            fs::create_dir_all(&sym_proj).unwrap();
            let real_m = base.path().join("real-cargo.toml");
            fs::write(&real_m, "x").unwrap();
            std::os::unix::fs::symlink(&real_m, sym_proj.join("Cargo.toml")).unwrap();
            assert!(detect_standalone_root(&sym_proj, &fake_homes).is_none());
        }
    }

    #[test]
    fn standalone_rejects_blocked_components_home_temp_and_opt_outs() {
        let base = test_base();
        let fake_home = base.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let homes = vec![fake_home.clone()];

        // Home itself
        fs::write(fake_home.join("Cargo.toml"), "x").unwrap();
        assert!(detect_standalone_root(&fake_home, &homes).is_none());

        // Blocked components
        for comp in ["scratch", "node_modules", ".venv", "vendor"] {
            let d = base.path().join(comp).join("pkg");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("package.json"), "{}").unwrap();
            assert!(
                detect_standalone_root(&d, &homes).is_none(),
                "must block {comp}"
            );
        }

        // .engram/no-auto-init and .myelum/no-auto-init
        for folder in [".engram", ".myelum"] {
            let d = base.path().join(format!("opt-{folder}"));
            fs::create_dir_all(d.join(folder)).unwrap();
            fs::write(d.join("Cargo.toml"), "x").unwrap();
            fs::write(d.join(folder).join("no-auto-init"), "").unwrap();
            assert!(detect_standalone_root(&d, &homes).is_none());
        }
    }
}
