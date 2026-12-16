//! Optional local counts of completed CLI operations. No arguments or content.
use std::ffi::OsString;

pub(super) fn operation<'a>(binary: &str, args: &'a [OsString]) -> Option<&'a str> {
    if args.iter().any(|a| {
        matches!(
            a.to_str(),
            Some("--read-only" | "--no-cache" | "--help" | "-h" | "--version" | "--dry-run")
        )
    }) {
        return None;
    }
    let mut words = args.iter().map(|a| a.to_str());
    let mut word = words.next()??;
    while word == "--offline" || word == "--tokenizer" {
        if word == "--tokenizer" {
            words.next()??;
        }
        word = words.next()??;
    }
    if word == "memory" {
        word = words.next()??;
    }
    if word == "admin" {
        word = words.next()??;
    }
    match (binary, word) {
        ("myelum" | "engram", "handoff") if words.next() == Some(Some("save")) => {
            Some("handoff-save")
        }
        (
            "myelum" | "engram",
            "boot" | "handoff" | "remember" | "outline" | "impact" | "memory-search",
        ) => Some(word),
        ("myelum", "resume" | "gather" | "brief" | "focus" | "verify" | "context" | "pack") => {
            Some(word)
        }
        ("engram-lens", "pack" | "ci-slice") => Some(word),
        _ => None,
    }
}

#[cfg(unix)]
pub(super) fn record(name: &str) -> Option<()> {
    use engram::store::{ensure_private_dir, open_private_file_create, verify_private_path};
    use std::{collections::BTreeMap, fs, io::Write, path::PathBuf};

    let thread = std::env::var("CODEX_THREAD_ID").ok()?;
    if thread.len() != 36 || !thread.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return None;
    }
    let home = PathBuf::from(std::env::var_os("HOME")?);
    if !home.is_absolute() {
        return None;
    }
    let flag = home.join(".config/myelum/codex-activity-v1");
    verify_private_path(&flag, false).ok()?;
    if fs::metadata(&flag).ok()?.len() > 8 || fs::read(&flag).ok()? != b"on\n" {
        return None;
    }
    let dir = home.join(".local/state/myelum/codex-activity-v1");
    ensure_private_dir(&dir).ok()?;
    let lock = fs::File::open(&dir).ok()?;
    lock.try_lock().ok()?;
    let path = dir.join(myelum_core::sha256_hex(thread.as_bytes()));
    let mut counts: BTreeMap<String, u64> = if path.exists() {
        verify_private_path(&path, false).ok()?;
        if fs::metadata(&path).ok()?.len() > 2048 {
            return None;
        }
        serde_json::from_slice(&fs::read(&path).ok()?).ok()?
    } else {
        BTreeMap::new()
    };
    let n = counts.entry(name.to_owned()).or_default();
    *n = n.saturating_add(1);
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = open_private_file_create(&temp, true).ok()?;
    let bytes = serde_json::to_vec(&counts).ok()?;
    if file
        .write_all(&bytes)
        .and_then(|_| fs::rename(&temp, &path))
        .is_err()
    {
        let _ = fs::remove_file(temp);
    }
    Some(())
}

#[cfg(not(unix))]
pub(super) fn record(_: &str) -> Option<()> {
    None
}
