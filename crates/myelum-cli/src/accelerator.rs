//! Optional same-user computation over a private Unix socket. No file queries,
//! commands or project operations in the service. Fall back to the local path.
//!
//! Security audit of `compute.rs` requests:
//! - `Request::Index` and `Request::TestNames` are pure functions of `(path, text)` with zero
//!   CWD, env, repo-root, or filesystem dependence (`detect_secret` screens inputs before IPC and
//!   cache hits require full SHA-256 content equality).
//! - `Request::Count` runs directly in-process in `compute.rs`.
//!
//! Therefore keying the socket by `(uid, bin_dev, bin_ino, bin_mtime_ns)` safely shares one
//! accelerator daemon across CWDs without leaking cross-repo state.

use crate::compute::{Reply, Request};
use std::process::ExitCode;

pub(crate) fn requested() -> bool {
    if !cfg!(unix) {
        return false;
    }
    if let Some(v) = std::env::var_os("MYELUM_ACCELERATE") {
        return v == "1";
    }
    std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .is_some_and(|p| p.join(".config/myelum/accelerate-v1").is_file())
}

pub(crate) fn request(req: &Request<'_>) -> Option<Reply> {
    #[cfg(unix)]
    {
        unix::send(req).ok()
    }
    #[cfg(not(unix))]
    {
        match req {
            Request::Count { codec, text } => {
                let _ = (codec, text);
            }
            Request::Index { path, text } | Request::TestNames { path, text } => {
                let _ = (path, text);
            }
        }
        None
    }
}

pub(crate) fn serve() -> ExitCode {
    #[cfg(unix)]
    if unix::listen().is_ok() {
        return ExitCode::SUCCESS;
    }
    ExitCode::FAILURE
}

#[cfg(unix)]
mod unix {
    use super::*;
    use myelum_core::private_fs::{
        current_euid, ensure_private_subdir_nofollow, open_private_lock_nofollow,
        verify_private_dir_nofollow,
    };
    use myelum_core::sha256_hex;
    use std::{
        fs,
        io::{self, ErrorKind, Read, Write},
        os::unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
        path::{Path, PathBuf},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    const MAX: usize = 4 * 1024 * 1024;
    const MAX_SOCK_PATH_BYTES: usize = 96;
    const IDLE_TIMEOUT: Duration = Duration::from_secs(180);
    const LIVENESS_POLL: Duration = Duration::from_millis(200);
    const MIN_IDLE_MS: u64 = 50;
    const MAX_IDLE_MS: u64 = 180_000;

    fn invalid() -> io::Error {
        ErrorKind::InvalidData.into()
    }

    fn default_tmp_root() -> &'static Path {
        if cfg!(target_os = "macos") {
            Path::new("/private/tmp")
        } else {
            Path::new("/tmp")
        }
    }

    fn socket_filename(uid: u32) -> io::Result<String> {
        let bin = fs::metadata(std::env::current_exe()?)?;
        let id = sha256_hex(
            format!(
                "{uid}:{}:{}:{}:{}",
                bin.dev(),
                bin.ino(),
                bin.mtime(),
                bin.mtime_nsec(),
            )
            .as_bytes(),
        );
        Ok(format!("a-{}.sock", &id[..16]))
    }

    pub(super) fn resolve_socket_with(
        xdg_runtime_dir: Option<&Path>,
        tmp_root: &Path,
        uid: u32,
        sock_name: &str,
    ) -> io::Result<PathBuf> {
        if let Some(base) = xdg_runtime_dir
            && base.is_absolute()
        {
            let candidate = base.join("myelum").join(sock_name);
            if candidate.as_os_str().as_encoded_bytes().len() <= MAX_SOCK_PATH_BYTES
                && verify_private_dir_nofollow(base).is_ok()
                && let Ok(dir) = ensure_private_subdir_nofollow(base, "myelum", false)
            {
                return Ok(dir.join(sock_name));
            }
        }
        let fallback_name = format!("myelum-{uid}");
        let fallback_dir = ensure_private_subdir_nofollow(tmp_root, &fallback_name, true)?;
        let addr = fallback_dir.join(sock_name);
        if addr.as_os_str().as_encoded_bytes().len() > MAX_SOCK_PATH_BYTES {
            return Err(invalid());
        }
        Ok(addr)
    }

    fn socket() -> io::Result<PathBuf> {
        let uid = current_euid();
        let sock_name = socket_filename(uid)?;
        let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        resolve_socket_with(xdg.as_deref(), default_tmp_root(), uid, &sock_name)
    }

    fn connect(addr: &Path) -> io::Result<UnixStream> {
        if let Ok(stream) = UnixStream::connect(addr) {
            return Ok(stream);
        }
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.env_clear();
        for name in ["HOME", "XDG_RUNTIME_DIR", "MYELUM_ACCELERATE_IDLE_MS"] {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        // The idle worker has its own lifetime, independent of a single terminal job.
        let mut child = cmd
            .process_group(0)
            .env("DECIDE_OFFLINE", "1")
            .args(["--offline", "compute-worker"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(120) {
            if let Ok(stream) = UnixStream::connect(addr) {
                return Ok(stream);
            }
            if child.try_wait()?.is_some() && start.elapsed() > Duration::from_millis(25) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Err(invalid())
    }

    fn bounds(s: &UnixStream) -> io::Result<()> {
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        s.set_write_timeout(Some(Duration::from_secs(2)))
    }

    fn put(s: &mut UnixStream, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX {
            return Err(invalid());
        }
        s.write_all(&(data.len() as u32).to_le_bytes())?;
        s.write_all(data)
    }

    fn get(s: &mut UnixStream) -> io::Result<Vec<u8>> {
        let mut h = [0; 4];
        s.read_exact(&mut h)?;
        let n = u32::from_le_bytes(h) as usize;
        if n > MAX {
            return Err(invalid());
        }
        let mut data = vec![0; n];
        s.read_exact(&mut data)?;
        Ok(data)
    }

    pub(super) fn send_to(addr: &Path, req: &Request<'_>, spawn: bool) -> io::Result<Reply> {
        let (op, attr, text) = match *req {
            Request::Count { codec, text } => (0, codec, text),
            Request::Index { path, text } => (1, path, text),
            Request::TestNames { path, text } => (2, path, text),
        };
        if text.len() > MAX || attr.len() > 1024 {
            return Err(invalid());
        }
        let attempt = || -> io::Result<Reply> {
            let mut stream = if spawn {
                connect(addr)?
            } else {
                UnixStream::connect(addr)?
            };
            bounds(&stream)?;
            stream.write_all(&[op])?;
            put(&mut stream, attr.as_bytes())?;
            put(&mut stream, text.as_bytes())?;
            Ok(serde_json::from_slice(&get(&mut stream)?)?)
        };
        match attempt() {
            Ok(reply) => Ok(reply),
            Err(err)
                if spawn
                    && matches!(
                        err.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionReset
                            | ErrorKind::BrokenPipe
                            | ErrorKind::ConnectionRefused
                    ) =>
            {
                attempt()
            }
            Err(err) => Err(err),
        }
    }

    pub(super) fn send(req: &Request<'_>) -> io::Result<Reply> {
        send_to(&socket()?, req, true)
    }

    fn handle(mut s: UnixStream, index: &mut crate::compute::Index) -> io::Result<()> {
        bounds(&s)?;
        let mut op = [0];
        s.read_exact(&mut op)?;
        let attr = String::from_utf8(get(&mut s)?).map_err(|_| invalid())?;
        if attr.len() > 1024 {
            return Err(invalid());
        }
        let mut body = get(&mut s)?;
        let text = std::str::from_utf8(&body).map_err(|_| invalid())?;
        let req = match op[0] {
            0 => Request::Count { codec: &attr, text },
            1 => Request::Index { path: &attr, text },
            2 => Request::TestNames { path: &attr, text },
            _ => return Err(invalid()),
        };
        let res = index.compute(req);
        body.fill(0);
        put(&mut s, &serde_json::to_vec(&res)?)
    }

    fn effective_idle_timeout(default: Duration) -> Duration {
        std::env::var("MYELUM_ACCELERATE_IDLE_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map(|ms| Duration::from_millis(ms.clamp(MIN_IDLE_MS, MAX_IDLE_MS)))
            .unwrap_or(default)
    }

    fn sock_alive(addr: &Path, dev: u64, ino: u64) -> bool {
        fs::symlink_metadata(addr)
            .is_ok_and(|m| m.file_type().is_socket() && m.dev() == dev && m.ino() == ino)
    }

    fn exe_alive(exe_path: &Path, dev: u64, ino: u64) -> bool {
        fs::metadata(exe_path).is_ok_and(|m| m.dev() == dev && m.ino() == ino && m.nlink() > 0)
    }

    fn acquire_stable_lock(addr: &Path) -> io::Result<Option<fs::File>> {
        let parent = addr.parent().ok_or_else(invalid)?;
        let lock_path = addr.with_extension("lock");
        let lock_name = lock_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(invalid)?;
        let lock = open_private_lock_nofollow(parent, lock_name)?;
        if lock.try_lock().is_ok() {
            return Ok(Some(lock));
        }
        // Handle startup/exit handoff race: wait briefly in case an exiting daemon is unlinking
        // its stale socket before releasing the stable lock inode.
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(40) {
            if lock.try_lock().is_ok() {
                return Ok(Some(lock));
            }
            if UnixStream::connect(addr).is_ok() {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(None)
    }

    fn poll_sleep_step(idle: Duration) -> Duration {
        if idle < Duration::from_millis(100) {
            Duration::from_millis(1)
        } else if idle < Duration::from_secs(2) {
            Duration::from_millis(5)
        } else {
            Duration::from_millis(25)
        }
    }

    struct WorkerLiveness<'a> {
        addr: &'a Path,
        sock_id: (u64, u64),
        exe_path: &'a Path,
        exe_id: (u64, u64),
        idle_timeout: Duration,
        liveness_every: Duration,
        last_active: Instant,
        last_check: Instant,
    }

    impl WorkerLiveness<'_> {
        fn alive(&self) -> bool {
            sock_alive(self.addr, self.sock_id.0, self.sock_id.1)
                && exe_alive(self.exe_path, self.exe_id.0, self.exe_id.1)
        }

        fn wait_on_error(&mut self, kind: ErrorKind) -> bool {
            let idle = self.last_active.elapsed();
            if idle >= self.idle_timeout {
                return false;
            }
            if kind != ErrorKind::WouldBlock && !self.alive() {
                return false;
            }
            if kind != ErrorKind::WouldBlock {
                std::thread::sleep(Duration::from_millis(5));
                return true;
            }
            let check_due = self.last_check.elapsed() >= self.liveness_every;
            if check_due && !self.alive() {
                return false;
            }
            if check_due {
                self.last_check = Instant::now();
            }
            let rem = self.idle_timeout.saturating_sub(idle);
            std::thread::sleep(poll_sleep_step(idle).min(rem).min(self.liveness_every));
            true
        }
    }

    fn serve_loop(listener: &UnixListener, guard: &mut WorkerLiveness<'_>) {
        let mut index = crate::compute::Index::default();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = handle(stream, &mut index);
                    let now = Instant::now();
                    guard.last_active = now;
                    guard.last_check = now;
                }
                Err(err) if guard.wait_on_error(err.kind()) => {}
                Err(_) => break,
            }
        }
    }

    pub(super) fn listen_with(addr: &Path, idle_timeout: Duration) -> io::Result<()> {
        let Some(lock) = acquire_stable_lock(addr)? else {
            return Ok(());
        };
        // Hold exclusive `lock` across stale socket cleanup, bind, serve, and idle `.sock` unlink.
        // NEVER unlink the `.lock` file so its inode remains stable across daemon lifetimes.
        match fs::symlink_metadata(addr) {
            Ok(meta) if meta.file_type().is_socket() => {
                fs::remove_file(addr)?;
            }
            Ok(_) => return Err(invalid()),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let listener = UnixListener::bind(addr)?;
        let _ = fs::set_permissions(addr, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;
        let sock_meta = fs::symlink_metadata(addr)?;
        let exe_path = std::env::current_exe()?;
        let exe_meta = fs::metadata(&exe_path)?;
        let now = Instant::now();
        let mut guard = WorkerLiveness {
            addr,
            sock_id: (sock_meta.dev(), sock_meta.ino()),
            exe_path: &exe_path,
            exe_id: (exe_meta.dev(), exe_meta.ino()),
            idle_timeout,
            liveness_every: idle_timeout.min(LIVENESS_POLL),
            last_active: now,
            last_check: now,
        };
        serve_loop(&listener, &mut guard);
        if sock_alive(addr, guard.sock_id.0, guard.sock_id.1) {
            let _ = fs::remove_file(addr);
        }
        drop(lock);
        Ok(())
    }

    pub(super) fn listen() -> io::Result<()> {
        listen_with(&socket()?, effective_idle_timeout(IDLE_TIMEOUT))
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::unix::{listen_with, resolve_socket_with, send_to};
    use crate::compute::{Reply, Request};
    use myelum_core::private_fs::current_euid;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::{Arc, Barrier};
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    fn long_xdg_runtime_dir_and_public_dir_fall_back_to_short_verified_tmp_path() {
        let tmp_base = TempDir::new().expect("tmp base");
        fs::set_permissions(tmp_base.path(), fs::Permissions::from_mode(0o700)).expect("chmod 700");

        // 100+ char XDG_RUNTIME_DIR exceeds 96-byte cap -> falls back to private tmp subdir.
        let long_xdg = tmp_base.path().join("x".repeat(100));
        fs::create_dir(&long_xdg).expect("mkdir long");
        fs::set_permissions(&long_xdg, fs::Permissions::from_mode(0o700)).expect("chmod");
        let uid = current_euid();
        let resolved = resolve_socket_with(
            Some(&long_xdg),
            tmp_base.path(),
            uid,
            "a-0123456789abcdef.sock",
        )
        .expect("fallback socket");
        assert!(resolved.starts_with(tmp_base.path().join(format!("myelum-{uid}"))));
        assert!(resolved.as_os_str().as_encoded_bytes().len() <= 96);
        assert!(!long_xdg.join("myelum").exists());

        // Public 0755 XDG_RUNTIME_DIR is rejected -> falls back without touching it.
        let pub_xdg = tmp_base.path().join("pub");
        fs::create_dir(&pub_xdg).expect("mkdir pub");
        fs::set_permissions(&pub_xdg, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        let resolved2 = resolve_socket_with(
            Some(&pub_xdg),
            tmp_base.path(),
            uid,
            "a-0123456789abcdef.sock",
        )
        .expect("fallback socket 2");
        assert!(!pub_xdg.join("myelum").exists());
        assert_eq!(resolved, resolved2);

        // Tampered (0755 or symlink) fallback dir fails closed.
        let bad_tmp = TempDir::new().expect("bad tmp");
        fs::set_permissions(bad_tmp.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        let poisoned = bad_tmp.path().join(format!("myelum-{uid}"));
        fs::create_dir(&poisoned).expect("poisoned");
        fs::set_permissions(&poisoned, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert!(resolve_socket_with(None, bad_tmp.path(), uid, "a-0123456789abcdef.sock").is_err());
        fs::remove_dir(&poisoned).expect("rm");
        let decoy = bad_tmp.path().join("decoy");
        fs::create_dir(&decoy).expect("decoy");
        symlink(&decoy, &poisoned).expect("symlink poisoned");
        assert!(resolve_socket_with(None, bad_tmp.path(), uid, "a-0123456789abcdef.sock").is_err());
    }

    #[test]
    fn stable_lock_inode_survives_idle_exit_and_concurrent_startup_exit_race() {
        let dir = TempDir::new().expect("dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 700");
        let sock: PathBuf = dir.path().join("a-0123456789abcdef.sock");
        let lock = sock.with_extension("lock");

        // Cycle 1: start daemon with short idle timeout, serve request, wait for graceful idle exit.
        let sock1 = sock.clone();
        let t1 = std::thread::spawn(move || listen_with(&sock1, Duration::from_millis(60)));
        let mut served = false;
        for _ in 0..40 {
            if let Ok(Reply::Index { decls, .. }) = send_to(
                &sock,
                &Request::Index {
                    path: "a.rs",
                    text: "pub fn alpha() {}",
                },
                false,
            ) {
                assert_eq!(decls.len(), 1);
                served = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(served, "daemon must serve request");
        let ino1 = fs::symlink_metadata(&lock).expect("lock meta 1").ino();
        t1.join().expect("join 1").expect("listen 1");

        // After graceful idle exit: .sock is removed, .lock is STILL present with same inode!
        assert!(!sock.exists(), ".sock must be unlinked on idle exit");
        assert!(lock.is_file(), ".lock must NEVER be unlinked");
        let ino_after_exit = fs::symlink_metadata(&lock).expect("lock meta exit").ino();
        assert_eq!(ino1, ino_after_exit);

        // Concurrent startup/exit race: 6 threads race to start daemons while previous exits.
        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let s = sock.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                listen_with(&s, Duration::from_millis(40))
            }));
        }
        for h in handles {
            h.join().expect("race join").expect("race ok");
        }
        assert!(!sock.exists(), ".sock must be cleaned up after race exit");
        let ino_after_race = fs::symlink_metadata(&lock).expect("lock meta race").ino();
        assert_eq!(
            ino1, ino_after_race,
            "lock inode must stay stable across races"
        );
    }
}
