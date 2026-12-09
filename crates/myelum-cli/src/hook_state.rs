//! Private file creation, locking, and environment helpers for `myelum hook`.

use std::fs::{File, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use engram::store::verify_private_path;

const LOCK_POLL: Duration = Duration::from_millis(15);

pub(super) fn create_private_file(path: &Path) -> Option<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).ok()
}

pub(super) fn acquire_file_lock(lock_path: &Path, timeout: Duration) -> Option<File> {
    if lock_path.exists() && verify_private_path(lock_path, false).is_err() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path).ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        if file.try_lock().is_ok() {
            return Some(file);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(LOCK_POLL);
    }
}

pub(super) fn env_non_empty(key: &str) -> Option<String> {
    let val = std::env::var(key).ok()?;
    (!val.is_empty()).then_some(val)
}
