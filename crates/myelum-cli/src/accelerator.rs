//! Optional same-user computation over a private Unix socket. No file queries,
//! commands or project operations in the service. Fall back to the local path.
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
    use engram::store::{ensure_private_dir, verify_private_path};
    use myelum_core::sha256_hex;
    use std::{
        fs,
        io::{self, Read, Write},
        os::unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::mpsc,
        time::{Duration, Instant},
    };
    const MAX: usize = 4 * 1024 * 1024;
    fn invalid() -> io::Error {
        io::ErrorKind::InvalidData.into()
    }
    fn socket() -> io::Result<PathBuf> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|p| p.join(".cache"))
            })
            .ok_or_else(invalid)?;
        if !base.is_absolute() || base.canonicalize()? != base {
            return Err(invalid());
        }
        verify_private_path(&base, true).map_err(|_| invalid())?;
        let dir = base.join("myelum-v1");
        ensure_private_dir(&dir).map_err(|_| invalid())?;
        let bin = fs::metadata(std::env::current_exe()?)?;
        let root = fs::metadata(".")?;
        let id = sha256_hex(
            format!(
                "{}:{}:{}:{}:{}:{}:{}",
                bin.dev(),
                bin.ino(),
                bin.mtime(),
                bin.mtime_nsec(),
                root.dev(),
                root.ino(),
                std::env::current_dir()?.display()
            )
            .as_bytes(),
        );
        let addr = dir.join(format!("{}.sock", &id[..28]));
        if addr.as_os_str().len() > 102 {
            return Err(invalid());
        }
        Ok(addr)
    }
    fn connect(addr: &Path) -> io::Result<UnixStream> {
        if let Ok(stream) = UnixStream::connect(addr) {
            return Ok(stream);
        }
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.env_clear();
        for name in ["HOME", "XDG_RUNTIME_DIR"] {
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
    pub(super) fn send(req: &Request<'_>) -> io::Result<Reply> {
        let (op, attr, text) = match *req {
            Request::Count { codec, text } => (0, codec, text),
            Request::Index { path, text } => (1, path, text),
            Request::TestNames { path, text } => (2, path, text),
        };
        if text.len() > MAX || attr.len() > 1024 {
            return Err(invalid());
        }
        let mut stream = connect(&socket()?)?;
        bounds(&stream)?;
        stream.write_all(&[op])?;
        put(&mut stream, attr.as_bytes())?;
        put(&mut stream, text.as_bytes())?;
        Ok(serde_json::from_slice(&get(&mut stream)?)?)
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
    fn accept(listener: UnixListener, tx: mpsc::SyncSender<UnixStream>) {
        for stream in listener.incoming().map_while(Result::ok) {
            if tx.send(stream).is_err() {
                break;
            }
        }
    }

    pub(super) fn listen() -> io::Result<()> {
        let addr = socket()?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(addr.with_extension("lock"))?;
        if lock.try_lock().is_err() {
            return Ok(());
        }
        if fs::symlink_metadata(&addr).is_ok_and(|v| v.file_type().is_socket()) {
            fs::remove_file(&addr)?;
        }
        let listener = UnixListener::bind(&addr)?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || accept(listener, tx));
        let mut index = crate::compute::Index::default();
        while let Ok(s) = rx.recv_timeout(Duration::from_secs(180)) {
            let _ = handle(s, &mut index);
        }
        fs::remove_file(addr)
    }
}
