//! Linux user-namespace (`PrivateTmp=yes`) host-root-attested `overflowuid` ancestor checks.
//!
//! Under `systemd --user` with `PrivateTmp=yes`, unmapped host root UID `0` and other unmapped
//! local users both report `/proc/sys/kernel/overflowuid` (`65534`). Inside an unmapped-root
//! Linux user namespace, `overflowuid` is trusted on ancestor directories ONLY when BOTH mode
//! invariants hold AND `(st_dev, st_ino)` matches a host-root-attested prefix verified with
//! `O_NOFOLLOW` from `/` (`/`, strict ancestors of `euid`-owned `pw_dir` from `/etc/passwd`,
//! strict ancestors of `euid`-owned `/run/user/<euid>` when `/run` is mounted, or exact sticky
//! `/tmp` when `allow_sticky_root` is true). Leaf files and private `0700` dirs MUST NEVER use
//! this helper and MUST always enforce `st_uid == euid`.

use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

/// Default Linux kernel `overflowuid` (`nobody`) when `/proc/sys/kernel/overflowuid` is unreadable.
pub const DEFAULT_OVERFLOW_UID: u32 = 65_534;

#[cfg(target_os = "linux")]
const MAX_PASSWD_BYTES: u64 = 4 * 1024 * 1024;

/// Unique Unix directory identity `(st_dev, st_ino)` used to pin host-root-attested prefixes.
pub type DirDevIno = (u64, u64);

/// Failure reason returned by [`check_ancestor_dir_policy`] and [`verify_ancestor_dir_stat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AncestorDirError {
    NotDirectory,
    UntrustedOwner,
    WritableByOthers,
}

/// Extracted metadata fields needed to evaluate ancestor directory trust deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AncestorDirStat {
    pub is_dir: bool,
    pub uid: u32,
    pub mode: u32,
    pub dev: u64,
    pub ino: u64,
}

/// Host-root-attested `(st_dev, st_ino)` identities trusted for `overflowuid` inside an
/// unmapped-root Linux user namespace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnmappedRootTrust {
    pub overflow_uid: u32,
    /// Non-writable `(dev, ino)` ancestors: `/`, strict ancestors of verified `pw_dir`, and
    /// strict ancestors of verified `/run/user/<euid>` (`/run`, `/run/user`).
    pub strict_ancestors: Vec<DirDevIno>,
    /// Exact `(dev, ino)` of `/tmp` itself (ONLY allowed when `allow_sticky_root` and sticky).
    pub sticky_tmp: Option<DirDevIno>,
}

/// Parses `/proc/self/uid_map` text and returns `true` if UID `0` is mapped (or fail-closed on
/// empty/malformed input), and `false` only when every non-empty line is valid and neither inside
/// nor outside UID `0` is mapped.
#[must_use]
pub fn parse_uid_map_maps_root(contents: &str) -> bool {
    let mut saw_entry = false;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(inside_s), Some(outside_s), Some(len_s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return true;
        };
        let (Ok(inside), Ok(outside), Ok(len)) = (
            inside_s.parse::<u32>(),
            outside_s.parse::<u32>(),
            len_s.parse::<u32>(),
        ) else {
            return true;
        };
        if len == 0 {
            return true;
        }
        saw_entry = true;
        if inside == 0 || outside == 0 {
            return true;
        }
    }
    !saw_entry
}

/// Parses `/proc/sys/kernel/overflowuid` text, defaulting to [`DEFAULT_OVERFLOW_UID`] (`65534`).
#[must_use]
pub fn parse_overflow_uid(contents: &str) -> u32 {
    contents
        .trim()
        .parse::<u32>()
        .unwrap_or(DEFAULT_OVERFLOW_UID)
}

/// Parses `/etc/passwd` bytes in pure Rust and returns the unique clean absolute home directory
/// (`pw_dir`) for `target_uid`, failing closed (`None`) on missing, conflicting, or unsafe paths.
#[must_use]
pub fn parse_passwd_home_for_uid(contents: &[u8], target_uid: u32) -> Option<PathBuf> {
    let mut found: Option<PathBuf> = None;
    for raw_line in contents.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let mut cols = line.split(|&b| b == b':');
        let _name = cols.next()?;
        let _pw = cols.next()?;
        let uid_b = cols.next()?;
        let _gid = cols.next()?;
        let _gecos = cols.next()?;
        let home_b = cols.next()?;
        let _shell = cols.next()?;
        let Ok(uid_s) = std::str::from_utf8(uid_b) else {
            continue;
        };
        let Ok(uid) = uid_s.parse::<u32>() else {
            continue;
        };
        if uid != target_uid {
            continue;
        }
        let Ok(home_s) = std::str::from_utf8(home_b) else {
            return None;
        };
        if home_s.is_empty() || home_s.contains('\0') {
            return None;
        }
        let path = Path::new(home_s);
        if !is_clean_nonroot_abs_path(path) {
            return None;
        }
        let pb = path.to_path_buf();
        if let Some(prev) = &found {
            if prev != &pb {
                return None;
            }
        } else {
            found = Some(pb);
        }
    }
    found
}

fn is_clean_nonroot_abs_path(path: &Path) -> bool {
    let mut saw_root = false;
    let mut normals = 0usize;
    for comp in path.components() {
        match comp {
            Component::RootDir => saw_root = true,
            Component::CurDir => {}
            Component::Normal(_) => normals += 1,
            Component::ParentDir | Component::Prefix(_) => return false,
        }
    }
    saw_root && normals > 0
}

/// Returns `true` when `/proc/self/mountinfo` contains a valid mount entry mounted at `target`.
#[must_use]
pub fn mountinfo_has_mountpoint(contents: &str, target: &str) -> bool {
    contents.lines().any(|line| {
        let Some((left, _right)) = line.split_once(" - ") else {
            return false;
        };
        left.split(' ').nth(4) == Some(target)
    })
}

#[cfg(target_os = "linux")]
fn stat_dev_ino(st: &rustix::fs::Stat) -> DirDevIno {
    #[allow(clippy::unnecessary_cast)]
    (st.st_dev as u64, st.st_ino as u64)
}

#[cfg(target_os = "linux")]
fn is_clean_attested_dir(st: &rustix::fs::Stat, euid: u32, overflow_uid: u32) -> bool {
    use rustix::fs::FileType;
    FileType::from_raw_mode(st.st_mode) == FileType::Directory
        && (st.st_uid == 0 || st.st_uid == euid || st.st_uid == overflow_uid)
        && (st.st_mode & 0o022) == 0
}

#[cfg(target_os = "linux")]
fn push_unique_id(out: &mut Vec<DirDevIno>, id: DirDevIno) {
    if !out.contains(&id) {
        out.push(id);
    }
}

#[cfg(target_os = "linux")]
fn dir_open_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK
}

#[cfg(target_os = "linux")]
fn read_confined_etc_passwd(
    root_fd: &rustix::fd::OwnedFd,
    euid: u32,
    overflow_uid: u32,
) -> Option<Vec<u8>> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use std::io::Read as _;

    let etc_fd = openat(root_fd, "etc", dir_open_flags(), Mode::empty()).ok()?;
    let etc_st = fstat(&etc_fd).ok()?;
    if !is_clean_attested_dir(&etc_st, euid, overflow_uid) {
        return None;
    }
    let fflags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let pw_fd = openat(&etc_fd, "passwd", fflags, Mode::empty()).ok()?;
    let pw_st = fstat(&pw_fd).ok()?;
    if FileType::from_raw_mode(pw_st.st_mode) != FileType::RegularFile
        || !(pw_st.st_uid == 0 || pw_st.st_uid == euid || pw_st.st_uid == overflow_uid)
        || (pw_st.st_mode & 0o022) != 0
        || pw_st.st_size < 0
        || (pw_st.st_size as u64) > MAX_PASSWD_BYTES
    {
        return None;
    }
    let mut buf = Vec::with_capacity(usize::try_from(pw_st.st_size).unwrap_or(0));
    fs::File::from(pw_fd)
        .take(MAX_PASSWD_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    ((buf.len() as u64) <= MAX_PASSWD_BYTES).then_some(buf)
}

#[cfg(target_os = "linux")]
fn attest_strict_ancestors_of_owned_dir(
    root_fd: &rustix::fd::OwnedFd,
    target_path: &Path,
    euid: u32,
    overflow_uid: u32,
    require_private_leaf: bool,
    out: &mut Vec<DirDevIno>,
) {
    use rustix::fs::{FileType, Mode, fstat, openat};

    let mut comps = Vec::new();
    for comp in target_path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(p) => comps.push(p),
            Component::ParentDir | Component::Prefix(_) => return,
        }
    }
    let Some((leaf, parents)) = comps.split_last() else {
        return;
    };
    let dflags = dir_open_flags();
    let Ok(mut cur_fd) = openat(root_fd, ".", dflags, Mode::empty()) else {
        return;
    };
    let mut staged = Vec::with_capacity(parents.len());
    for part in parents {
        let Ok(next_fd) = openat(&cur_fd, *part, dflags, Mode::empty()) else {
            return;
        };
        let Ok(st) = fstat(&next_fd) else {
            return;
        };
        if !is_clean_attested_dir(&st, euid, overflow_uid) {
            return;
        }
        staged.push(stat_dev_ino(&st));
        cur_fd = next_fd;
    }
    let Ok(leaf_fd) = openat(&cur_fd, *leaf, dflags, Mode::empty()) else {
        return;
    };
    let Ok(leaf_st) = fstat(&leaf_fd) else {
        return;
    };
    if FileType::from_raw_mode(leaf_st.st_mode) != FileType::Directory
        || leaf_st.st_uid != euid
        || (require_private_leaf && (leaf_st.st_mode & 0o077) != 0)
    {
        return;
    }
    for id in staged {
        push_unique_id(out, id);
    }
}

#[cfg(target_os = "linux")]
fn collect_unmapped_root_trust(euid: u32, overflow_uid: u32) -> UnmappedRootTrust {
    use rustix::fs::{CWD, FileType, Mode, fstat, openat};

    let mut trust = UnmappedRootTrust {
        overflow_uid,
        strict_ancestors: Vec::new(),
        sticky_tmp: None,
    };
    let dflags = dir_open_flags();
    let Ok(root_fd) = openat(CWD, "/", dflags, Mode::empty()) else {
        return trust;
    };
    let Ok(root_st) = fstat(&root_fd) else {
        return trust;
    };
    if !is_clean_attested_dir(&root_st, euid, overflow_uid) {
        return trust;
    }
    push_unique_id(&mut trust.strict_ancestors, stat_dev_ino(&root_st));

    if let Some(passwd_bytes) = read_confined_etc_passwd(&root_fd, euid, overflow_uid)
        && let Some(pw_dir) = parse_passwd_home_for_uid(&passwd_bytes, euid)
    {
        let out = &mut trust.strict_ancestors;
        attest_strict_ancestors_of_owned_dir(&root_fd, &pw_dir, euid, overflow_uid, false, out);
    }

    if fs::read_to_string("/proc/self/mountinfo")
        .is_ok_and(|mi| mountinfo_has_mountpoint(&mi, "/run"))
    {
        let run_user = PathBuf::from(format!("/run/user/{euid}"));
        let out = &mut trust.strict_ancestors;
        attest_strict_ancestors_of_owned_dir(&root_fd, &run_user, euid, overflow_uid, true, out);
    }

    if let Ok(tmp_fd) = openat(&root_fd, "tmp", dflags, Mode::empty())
        && let Ok(tmp_st) = fstat(&tmp_fd)
        && FileType::from_raw_mode(tmp_st.st_mode) == FileType::Directory
        && (tmp_st.st_uid == 0 || tmp_st.st_uid == euid || tmp_st.st_uid == overflow_uid)
        && (tmp_st.st_mode & 0o1000) != 0
    {
        trust.sticky_tmp = Some(stat_dev_ino(&tmp_st));
    }

    trust
}

#[cfg(target_os = "linux")]
fn process_unmapped_root_trust() -> Option<&'static (u32, UnmappedRootTrust)> {
    static TRUST: OnceLock<Option<(u32, UnmappedRootTrust)>> = OnceLock::new();
    TRUST
        .get_or_init(|| {
            let raw = fs::read_to_string("/proc/self/uid_map").ok()?;
            if parse_uid_map_maps_root(&raw) {
                return None;
            }
            let overflow_uid = fs::read_to_string("/proc/sys/kernel/overflowuid")
                .map(|s| parse_overflow_uid(&s))
                .unwrap_or(DEFAULT_OVERFLOW_UID);
            let euid = rustix::process::geteuid().as_raw();
            Some((euid, collect_unmapped_root_trust(euid, overflow_uid)))
        })
        .as_ref()
}

/// Returns `Some(overflowuid)` on Linux when running inside an unmapped-root user namespace
/// (such as `systemd --user` with `PrivateTmp=yes`), or `None` otherwise (fail closed).
#[must_use]
pub fn unmapped_root_overflow_uid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        process_unmapped_root_trust().map(|(_, t)| t.overflow_uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Evaluates ancestor directory ownership, write-permission, and host-root attestation invariants.
///
/// Accepts:
/// - `uid == 0 || uid == euid` when `(mode & 0o022) == 0`, OR when
///   `allow_sticky_root && (mode & 0o1000) != 0 && (uid == 0 || exact attested /tmp)`.
/// - Inside an unmapped-root Linux user namespace (`unmapped_trust == Some(trust)`),
///   `uid == trust.overflow_uid` ONLY when:
///   1. `(dev, ino)` is in `trust.strict_ancestors` AND `(mode & 0o022) == 0`, OR
///   2. `(dev, ino)` equals `trust.sticky_tmp` AND `allow_sticky_root && (mode & 0o1000) != 0`.
pub fn check_ancestor_dir_policy(
    stat: AncestorDirStat,
    euid: u32,
    allow_sticky_root: bool,
    unmapped_trust: Option<&UnmappedRootTrust>,
) -> Result<(), AncestorDirError> {
    if !stat.is_dir {
        return Err(AncestorDirError::NotDirectory);
    }
    let id = (stat.dev, stat.ino);
    let owner_ok = stat.uid == 0 || stat.uid == euid;
    let is_attested_tmp = unmapped_trust.is_some_and(|t| t.sticky_tmp == Some(id));
    let overflow_strict = !owner_ok
        && unmapped_trust
            .is_some_and(|t| t.overflow_uid == stat.uid && t.strict_ancestors.contains(&id));
    let overflow_tmp = !owner_ok
        && allow_sticky_root
        && (stat.mode & 0o1000) != 0
        && unmapped_trust.is_some_and(|t| t.overflow_uid == stat.uid && t.sticky_tmp == Some(id));

    if !owner_ok && !overflow_strict && !overflow_tmp {
        return Err(AncestorDirError::UntrustedOwner);
    }
    if (stat.mode & 0o022) != 0 {
        let sticky_ok =
            allow_sticky_root && (stat.mode & 0o1000) != 0 && (stat.uid == 0 || is_attested_tmp);
        if !sticky_ok {
            return Err(AncestorDirError::WritableByOthers);
        }
    }
    Ok(())
}

/// Verifies a live Unix `rustix::fs::Stat` for an ancestor directory using the process namespace.
#[cfg(unix)]
pub fn verify_ancestor_dir_stat(
    st: &rustix::fs::Stat,
    euid: u32,
    allow_sticky_root: bool,
) -> Result<(), AncestorDirError> {
    use rustix::fs::FileType;
    // `st_mode` is `u32` on Linux and `u16` on macOS/BSD; `st_dev`/`st_ino` widths vary by Unix.
    #[allow(clippy::useless_conversion)]
    let mode = u32::from(st.st_mode);
    #[allow(clippy::unnecessary_cast)]
    let stat = AncestorDirStat {
        is_dir: FileType::from_raw_mode(st.st_mode) == FileType::Directory,
        uid: st.st_uid,
        mode,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    };
    #[cfg(target_os = "linux")]
    let trust = process_unmapped_root_trust()
        .filter(|(cached_euid, _)| *cached_euid == euid)
        .map(|(_, t)| t);
    #[cfg(not(target_os = "linux"))]
    let trust: Option<&UnmappedRootTrust> = None;

    check_ancestor_dir_policy(stat, euid, allow_sticky_root, trust)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(uid: u32, mode: u32, dev: u64, ino: u64) -> AncestorDirStat {
        AncestorDirStat {
            is_dir: true,
            uid,
            mode,
            dev,
            ino,
        }
    }

    #[test]
    fn uid_map_parser_classifies_host_privatetmp_container_and_fails_closed_on_malformed() {
        assert!(parse_uid_map_maps_root(
            "         0          0 4294967295\n"
        ));
        assert!(!parse_uid_map_maps_root(
            "      1000       1000          1\n"
        ));
        assert!(!parse_uid_map_maps_root("1000 1000 1\n2000 2000 1\n"));
        assert!(parse_uid_map_maps_root("0 100000 65536\n"));
        assert!(parse_uid_map_maps_root("1000 1000 1\n0 100000 65536\n"));
        assert!(parse_uid_map_maps_root("1000 0 1\n"));

        for bad in [
            "",
            "   \n\t\n",
            "1000 1000\n",
            "1000 1000 1 2\n",
            "1000 nope 1\n",
            "0 0 0\n",
            "1000 1000 0\n",
            "1000 1000 1\nmalformed\n",
        ] {
            assert!(
                parse_uid_map_maps_root(bad),
                "empty/malformed uid_map must fail closed: {bad:?}"
            );
        }

        assert_eq!(parse_overflow_uid("65534\n"), 65_534);
        assert_eq!(parse_overflow_uid("99999\n"), 99_999);
        assert_eq!(parse_overflow_uid("not-a-number"), DEFAULT_OVERFLOW_UID);
    }

    #[test]
    fn passwd_and_mountinfo_parsers_validate_strictly_and_fail_closed() {
        let passwd = b"root:x:0:0:root:/root:/bin/bash\n\
                       other:x:1001:1001:\xffbadutf8:/home/mallory:/bin/sh\n\
                       alice:x:1000:1000:Alice:/home/alice:/bin/zsh\n";
        assert_eq!(
            parse_passwd_home_for_uid(passwd, 1000),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(parse_passwd_home_for_uid(passwd, 9999), None);

        // Conflicting duplicate entries for the same UID fail closed.
        let conflict = b"a:x:1000:1000::/home/a:/bin/sh\nb:x:1000:1000::/home/b:/bin/sh\n";
        assert_eq!(parse_passwd_home_for_uid(conflict, 1000), None);

        // Relative, root-only, or traversal homes fail closed.
        for bad in [
            &b"u:x:1000:1000::relative/home:/bin/sh\n"[..],
            b"u:x:1000:1000::/home/../etc:/bin/sh\n",
            b"u:x:1000:1000::/:/bin/sh\n",
            b"u:x:1000:1000:::/bin/sh\n",
        ] {
            assert_eq!(parse_passwd_home_for_uid(bad, 1000), None);
        }

        let mi = "43 1 0:36 /@ / rw,noatime shared:1 - btrfs /dev/nvme0n1p2 rw\n\
                  53 43 0:30 / /run rw,nosuid,nodev shared:12 - tmpfs tmpfs rw,mode=755\n";
        assert!(mountinfo_has_mountpoint(mi, "/run"));
        assert!(!mountinfo_has_mountpoint(mi, "/tmp"));
        assert!(!mountinfo_has_mountpoint("53 43 0:30 / /run rw\n", "/run"));
    }

    fn sample_trust() -> UnmappedRootTrust {
        UnmappedRootTrust {
            overflow_uid: DEFAULT_OVERFLOW_UID,
            strict_ancestors: vec![(10, 1), (10, 2), (20, 1)],
            sticky_tmp: Some((30, 1)),
        }
    }

    #[test]
    fn ancestor_policy_requires_host_root_attestation_and_rejects_unattested_mallory() {
        let euid = 1000;
        let trust = sample_trust();

        // Non-directory always rejected.
        assert_eq!(
            check_ancestor_dir_policy(
                AncestorDirStat {
                    is_dir: false,
                    uid: euid,
                    mode: 0o700,
                    dev: 10,
                    ino: 1,
                },
                euid,
                true,
                Some(&trust),
            ),
            Err(AncestorDirError::NotDirectory)
        );

        // 1. Attested `/`, `/home`, `/run` with overflowuid + 0555/0755 ACCEPTED when unmapped,
        //    REJECTED when root is mapped (None), and REJECTED on writable modes.
        for &(dev, ino) in &trust.strict_ancestors {
            for mode in [0o555, 0o755] {
                assert_eq!(
                    check_ancestor_dir_policy(
                        dir(DEFAULT_OVERFLOW_UID, mode, dev, ino),
                        euid,
                        false,
                        Some(&trust),
                    ),
                    Ok(())
                );
                assert_eq!(
                    check_ancestor_dir_policy(
                        dir(DEFAULT_OVERFLOW_UID, mode, dev, ino),
                        euid,
                        true,
                        None,
                    ),
                    Err(AncestorDirError::UntrustedOwner)
                );
            }
            for bad_mode in [0o775, 0o777, 0o1777] {
                assert_eq!(
                    check_ancestor_dir_policy(
                        dir(DEFAULT_OVERFLOW_UID, bad_mode, dev, ino),
                        euid,
                        true,
                        Some(&trust),
                    ),
                    Err(AncestorDirError::WritableByOthers)
                );
            }
        }

        // 2. Unattested (dev, ino) like `/home/mallory` or `/tmp/mallory` MUST ALWAYS BE REJECTED.
        for (dev, ino) in [(10, 999), (30, 888)] {
            for (mode, sticky) in [
                (0o555, false),
                (0o755, false),
                (0o755, true),
                (0o700, true),
                (0o1777, true),
            ] {
                assert_eq!(
                    check_ancestor_dir_policy(
                        dir(DEFAULT_OVERFLOW_UID, mode, dev, ino),
                        euid,
                        sticky,
                        Some(&trust),
                    ),
                    Err(AncestorDirError::UntrustedOwner),
                    "unattested overflowuid dir ({dev},{ino}) mode={mode:#o} must be rejected"
                );
            }
        }
    }

    #[test]
    fn ancestor_policy_exact_sticky_tmp_and_normal_host_invariants() {
        let euid = 1000;
        let trust = sample_trust();
        let (tmp_dev, tmp_ino) = (30, 1);

        // Exact attested `/tmp` with overflowuid + 01777 ACCEPTED ONLY when allow_sticky_root=true.
        assert_eq!(
            check_ancestor_dir_policy(
                dir(DEFAULT_OVERFLOW_UID, 0o1777, tmp_dev, tmp_ino),
                euid,
                true,
                Some(&trust),
            ),
            Ok(())
        );
        for (mode, allow_sticky) in [
            (0o1777, false),
            (0o1755, false),
            (0o777, true),
            (0o755, true),
        ] {
            assert_eq!(
                check_ancestor_dir_policy(
                    dir(DEFAULT_OVERFLOW_UID, mode, tmp_dev, tmp_ino),
                    euid,
                    allow_sticky,
                    Some(&trust),
                ),
                Err(AncestorDirError::UntrustedOwner)
            );
        }

        // Under systemd PrivateTmp=yes, exact `/tmp` reports `uid == euid, mode == 01777`.
        assert_eq!(
            check_ancestor_dir_policy(
                dir(euid, 0o1777, tmp_dev, tmp_ino),
                euid,
                true,
                Some(&trust)
            ),
            Ok(())
        );
        assert_eq!(
            check_ancestor_dir_policy(
                dir(euid, 0o1777, tmp_dev, tmp_ino),
                euid,
                false,
                Some(&trust)
            ),
            Err(AncestorDirError::WritableByOthers)
        );
        // Non-/tmp euid directory with 01777 MUST still be rejected.
        assert_eq!(
            check_ancestor_dir_policy(dir(euid, 0o1777, 30, 888), euid, true, Some(&trust)),
            Err(AncestorDirError::WritableByOthers)
        );

        // Normal mapped-root host rules stay identical.
        assert_eq!(
            check_ancestor_dir_policy(dir(0, 0o755, 10, 1), euid, false, None),
            Ok(())
        );
        assert_eq!(
            check_ancestor_dir_policy(dir(0, 0o1777, tmp_dev, tmp_ino), euid, true, None),
            Ok(())
        );
        assert_eq!(
            check_ancestor_dir_policy(dir(0, 0o1777, tmp_dev, tmp_ino), euid, false, None),
            Err(AncestorDirError::WritableByOthers)
        );
        assert_eq!(
            check_ancestor_dir_policy(dir(1001, 0o755, 10, 2), euid, true, Some(&trust)),
            Err(AncestorDirError::UntrustedOwner)
        );
    }
}
