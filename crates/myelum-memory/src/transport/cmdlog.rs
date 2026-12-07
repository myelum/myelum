//! OP4: opt-in content-free command log (`ENGRAM_CMDLOG=on`) in `<data_dir>/logs/commands.jsonl`.
//! Every failure is ignored: logging never changes stdout, stderr or the exit code.

use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use clap::CommandFactory;
use serde::Serialize;
use serde_json::Value;

use crate::app::{Clock, SystemClock};
use crate::contract::{detect_secret, format_utc_timestamp};
use crate::store::{ensure_private_dir, resolve_data_dir};
use crate::transport::cli_args::Cli;

const LOG_FILE: &str = "commands.jsonl";
const ROTATED_FILE: &str = "commands.jsonl.1";
/// A log at or above this size is rotated before the next append.
const ROTATE_BYTES: u64 = 1024 * 1024;
const MAX_IDS: usize = 64;
/// Longest `ENGRAM_HARNESS` / `ENGRAM_SESSION` label kept (the hook log's rule).
const MAX_LABEL_BYTES: usize = 128;
/// `data` arrays counted as `results`; the first one present wins.
const RESULT_ARRAYS: [&str; 8] = [
    "hot", "items", "hits", "symbols", "memories", "stories", "claims", "handoffs",
];

/// Clap's command tree, kept so a logged `op` is one of its own `'static` names, never user text.
static CLI_SHAPE: LazyLock<clap::Command> = LazyLock::new(Cli::command);
/// The started run; `None` while logging is off.
static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

/// The run being logged.
struct Pending {
    op: &'static str,
    root: Option<PathBuf>,
    started: Instant,
    bytes: usize,
    response: Response,
}

/// Content-free facts read from the response envelope.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ids: Option<Vec<String>>,
}

/// One JSON line of `commands.jsonl`.
#[derive(Serialize)]
struct Line {
    t: String,
    v: &'static str,
    op: &'static str,
    #[serde(flatten)]
    response: Response,
    ms: u64,
    bytes: usize,
    /// `null` when unresolved; absent when the path is withheld by secret screening.
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    harness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
}

/// Starts the line for a successfully parsed command line. `mcp` is never logged.
pub(super) fn start_parsed(argv: &[OsString], root: Option<&Path>) {
    if !is_enabled() {
        return;
    }
    match command_name(argv) {
        Some("mcp") | None => {}
        Some(op) => begin(op, root),
    }
}

/// Starts the line for a run with no parsed command (`cli_parse`, the `admin` listing).
pub(super) fn start(command: &'static str, argv: &[OsString]) {
    if is_enabled() {
        begin(command, rejected_root(argv).as_deref());
    }
}

/// Records the size and envelope facts of text written to stdout; the text itself is not kept.
pub(super) fn note_output(text: &str) {
    if let Ok(mut slot) = PENDING.lock()
        && let Some(pending) = slot.as_mut()
    {
        pending.bytes = pending.bytes.saturating_add(text.len());
        pending.response = read_response(text, pending.op == "boot");
    }
}

/// Takes the envelope facts for a run that printed a rendering of `envelope` (`brief --format
/// md`). Bytes stay those that `note_output` counted.
pub(super) fn note_response(envelope: &str) {
    if let Ok(mut slot) = PENDING.lock()
        && let Some(pending) = slot.as_mut()
    {
        pending.response = read_response(envelope, pending.op == "boot");
    }
}

/// Discards any pending command log entry (used by strict zero-write commands such as
/// `impact --blast` received via `engram request`).
pub(super) fn discard() {
    if let Ok(mut slot) = PENDING.lock() {
        *slot = None;
    }
}

/// Appends the line of the started run, if any.
pub(super) fn finish() {
    let pending = PENDING.lock().ok().and_then(|mut slot| slot.take());
    if let Some(pending) = pending
        && let Ok(data_dir) = resolve_data_dir()
        && let Some(line) = pending.into_line()
    {
        // Dropped on purpose: a logging failure never changes output or exit code.
        let _ = append(&data_dir.join("logs"), &line);
    }
}

fn is_enabled() -> bool {
    std::env::var_os("ENGRAM_CMDLOG").is_some_and(|value| value == "on")
}

fn begin(op: &'static str, root: Option<&Path>) {
    if let Ok(mut slot) = PENDING.lock() {
        *slot = Some(Pending {
            op,
            root: root.map(Path::to_path_buf),
            started: Instant::now(),
            bytes: 0,
            // Stays not-ok when nothing reaches stdout.
            response: Response::default(),
        });
    }
}

/// Canonical subcommand name of `argv`, with aliases resolved.
fn command_name(argv: &[OsString]) -> Option<&'static str> {
    let matches = Cli::command().try_get_matches_from(argv).ok()?;
    CLI_SHAPE
        .find_subcommand(matches.subcommand_name()?)
        .map(clap::Command::get_name)
}

/// `--root` of a command line clap rejected, so its line is filed under the root it named.
fn rejected_root(argv: &[OsString]) -> Option<PathBuf> {
    let lenient = Cli::command().ignore_errors(true);
    let matches = lenient.try_get_matches_from(argv).ok()?;
    matches.try_get_one::<PathBuf>("root").ok()?.cloned()
}

/// Reads envelope metadata only. Plain text (the `admin` listing) counts as success.
fn read_response(text: &str, is_boot: bool) -> Response {
    let Ok(envelope) = serde_json::from_str::<Value>(text) else {
        return Response {
            ok: true,
            ..Response::default()
        };
    };
    let data = &envelope["data"];
    let hot_ids = |hot: &Vec<Value>| {
        hot.iter()
            .filter_map(|item| item["id"].as_str())
            .take(MAX_IDS)
            .map(str::to_owned)
            .collect()
    };
    Response {
        ok: envelope["ok"].as_bool().unwrap_or(false),
        code: envelope["error"]["code"].as_str().map(str::to_owned),
        truncated: envelope["truncated"].as_bool().unwrap_or(false),
        results: RESULT_ARRAYS
            .iter()
            .find_map(|key| data[*key].as_array())
            .map(Vec::len),
        ids: data["hot"].as_array().filter(|_| is_boot).map(hot_ids),
    }
}

impl Pending {
    /// Serializes the finished run as one LF-terminated JSON line.
    fn into_line(self) -> Option<Vec<u8>> {
        let line = Line {
            t: format_utc_timestamp(SystemClock.now_utc_secs()),
            v: env!("CARGO_PKG_VERSION"),
            op: self.op,
            response: self.response,
            ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            bytes: self.bytes,
            root: root_field(canonical_root(self.root)),
            harness: env_label("ENGRAM_HARNESS"),
            session: env_label("ENGRAM_SESSION"),
        };
        let mut bytes = serde_json::to_vec(&line).ok()?;
        bytes.push(b'\n');
        Some(bytes)
    }
}

/// `--root` or the working directory, canonical. An unresolved value is only an argument string,
/// so it is not stored.
fn canonical_root(explicit: Option<PathBuf>) -> Option<String> {
    let target = explicit.or_else(|| std::env::current_dir().ok())?;
    let canonical = fs::canonicalize(target).ok()?;
    Some(canonical.to_string_lossy().into_owned())
}

/// The `root` field of a line. A path that looks like it holds a credential is withheld, because
/// `init` refuses such a root and the log must not keep what the ledger rejected.
fn root_field(root: Option<String>) -> Option<Value> {
    match root {
        Some(path) if detect_secret(&path).is_some() => None,
        other => Some(other.map_or(Value::Null, Value::String)),
    }
}

/// A caller label from the environment: a short plain token with no credential shape.
fn env_label(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| is_label(value))
}

fn is_label(value: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        && detect_secret(value).is_none()
}

/// Appends one line with a single `O_APPEND` write inside the private `logs` directory.
fn append(logs: &Path, line: &[u8]) -> Option<()> {
    ensure_private_dir(logs).ok()?;
    let path = logs.join(LOG_FILE);
    rotate_if_full(&path)?;
    open_log(&path)?.write_all(line).ok()
}

/// Renames a full log to `.1`. The lock on the full file admits one rotator, and the size
/// re-check under it stops a late one from replacing `.1` with the new log. `None` means the
/// log cannot be bounded, so the caller drops the line.
fn rotate_if_full(path: &Path) -> Option<()> {
    if !is_full(path) {
        return Some(());
    }
    let full = open_log(path)?;
    match full.try_lock() {
        Ok(()) => {}
        // Another process is rotating; never wait for it.
        Err(TryLockError::WouldBlock) => return Some(()),
        Err(TryLockError::Error(_)) => return None,
    }
    if is_full(path) {
        fs::rename(path, path.with_file_name(ROTATED_FILE)).ok()?;
    }
    Some(())
}

fn is_full(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.len() >= ROTATE_BYTES)
}

/// Opens the log for appending. The checks run on the open handle, so a swapped path cannot
/// slip between check and write; symlinks, special files and shared modes are refused.
fn open_log(path: &Path) -> Option<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        // NONBLOCK: a FIFO planted at the path fails at once instead of hanging the command.
        let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits();
        options.mode(0o600).custom_flags(flags.cast_signed());
    }
    #[cfg(not(unix))]
    if fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file()) {
        return None;
    }
    let file = options.open(path).ok()?;
    is_private_file(&file.metadata().ok()?).then_some(file)
}

/// A regular file that only the current user can read or write.
fn is_private_file(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return false;
        }
    }
    meta.is_file()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::store::set_private_file_mode;

    const LINE: &[u8] = b"{\"new\":true}\n";

    /// A private logs directory (created by `append`) inside a temp dir.
    fn logs() -> (TempDir, PathBuf) {
        let tmp = TempDir::new().expect("temp dir");
        let logs = tmp.path().join("logs");
        ensure_private_dir(&logs).expect("logs dir");
        (tmp, logs)
    }

    fn seed(path: &Path, fill: u8, len: u64) {
        let len = usize::try_from(len).expect("small size");
        fs::write(path, vec![fill; len]).expect("seed log");
        set_private_file_mode(path).expect("private mode");
    }

    fn size(path: &Path) -> u64 {
        fs::metadata(path).map_or(0, |meta| meta.len())
    }

    #[test]
    fn rotation_starts_exactly_at_the_limit() {
        for (len, rotates) in [
            (ROTATE_BYTES - 1, false),
            (ROTATE_BYTES, true),
            (ROTATE_BYTES + 1, true),
        ] {
            let (_tmp, logs) = logs();
            seed(&logs.join(LOG_FILE), b'a', len);
            seed(&logs.join(ROTATED_FILE), b'z', 7);
            assert_eq!(append(&logs, LINE), Some(()), "{len}");
            let (current, rotated) = (size(&logs.join(LOG_FILE)), size(&logs.join(ROTATED_FILE)));
            if rotates {
                assert_eq!((current, rotated), (LINE.len() as u64, len), "{len}");
            } else {
                assert_eq!((current, rotated), (len + LINE.len() as u64, 7), "{len}");
            }
        }
    }

    #[test]
    fn a_failed_rotation_drops_the_line() {
        let (_tmp, logs) = logs();
        seed(&logs.join(LOG_FILE), b'a', ROTATE_BYTES);
        fs::create_dir(logs.join(ROTATED_FILE)).expect("blocker");
        assert_eq!(append(&logs, LINE), None);
        assert_eq!(size(&logs.join(LOG_FILE)), ROTATE_BYTES);
    }

    #[test]
    fn a_locked_log_is_appended_to_without_waiting() {
        let (_tmp, logs) = logs();
        seed(&logs.join(LOG_FILE), b'a', ROTATE_BYTES);
        let holder = open_log(&logs.join(LOG_FILE)).expect("holder");
        holder.try_lock().expect("lock");
        // Windows locks are mandatory, so only Unix can append while another holds the lock.
        if cfg!(unix) {
            assert_eq!(append(&logs, LINE), Some(()));
            assert_eq!(size(&logs.join(LOG_FILE)), ROTATE_BYTES + LINE.len() as u64);
        }
        assert!(!logs.join(ROTATED_FILE).exists());
    }

    #[test]
    fn concurrent_appends_keep_the_rotated_log() {
        let (_tmp, logs) = logs();
        seed(&logs.join(LOG_FILE), b'a', ROTATE_BYTES);
        let logs = Arc::new(logs);
        let writers: Vec<_> = (0..16)
            .map(|_| {
                let logs = Arc::clone(&logs);
                thread::spawn(move || append(&logs, LINE))
            })
            .collect();
        for writer in writers {
            assert_eq!(writer.join().expect("writer"), Some(()));
        }
        let old = fs::read_to_string(logs.join(ROTATED_FILE)).expect("rotated");
        let new = fs::read_to_string(logs.join(LOG_FILE)).unwrap_or_default();
        assert!(old.starts_with("aaaa"), "the full log must survive in .1");
        let count = |text: &str| text.matches("{\"new\":true}").count();
        assert_eq!(count(&old) + count(&new), 16);
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_targets_are_refused_and_left_alone() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let (tmp, logs) = logs();
        let victim = tmp.path().join("victim");
        seed(&victim, b'v', 5);
        symlink(&victim, logs.join(LOG_FILE)).expect("file symlink");
        assert_eq!(append(&logs, LINE), None);
        assert_eq!(size(&victim), 5);

        fs::remove_file(logs.join(LOG_FILE)).expect("drop symlink");
        seed(&logs.join(LOG_FILE), b'a', 3);
        let shared = fs::Permissions::from_mode(0o644);
        fs::set_permissions(logs.join(LOG_FILE), shared).expect("chmod");
        assert_eq!(append(&logs, LINE), None);
        assert_eq!(size(&logs.join(LOG_FILE)), 3);

        fs::remove_file(logs.join(LOG_FILE)).expect("drop shared log");
        let fifo = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(logs.join(LOG_FILE))
            .status()
            .expect("mkfifo");
        assert!(fifo.success());
        assert_eq!(append(&logs, LINE), None, "a FIFO never blocks the command");

        let linked = tmp.path().join("linked-logs");
        let elsewhere = tmp.path().join("elsewhere");
        ensure_private_dir(&elsewhere).expect("other dir");
        symlink(&elsewhere, &linked).expect("dir symlink");
        assert_eq!(append(&linked, LINE), None);
        assert!(!elsewhere.join(LOG_FILE).exists());

        let canonical = fs::canonicalize(&elsewhere).expect("canonical");
        assert_eq!(
            canonical_root(Some(linked)),
            Some(canonical.to_string_lossy().into_owned()),
            "a linked root logs its target"
        );
    }

    #[test]
    fn nothing_noted_means_not_ok() {
        let pending = Pending {
            op: "boot",
            root: None,
            started: Instant::now(),
            bytes: 0,
            response: Response::default(),
        };
        let line: Value =
            serde_json::from_slice(&pending.into_line().expect("line")).expect("json");
        assert_eq!(line["ok"], false);
        assert_eq!(line["bytes"], 0);
    }

    #[test]
    fn results_take_the_first_array_and_ids_are_boot_only_and_capped() {
        let text = json!({"ok": true, "truncated": true, "data": {
            "claims": [1, 2, 3], "items": [1, 2], "stories": "not an array"
        }})
        .to_string();
        let read = read_response(&text, true);
        assert_eq!(
            (read.results, read.truncated, read.ids),
            (Some(2), true, None)
        );

        for (count, kept) in [(63, 63), (64, 64), (65, 64)] {
            let hot: Vec<Value> = (0..count)
                .map(|i| json!({"id": format!("M-{i}"), "text": "body"}))
                .collect();
            let text = json!({"ok": true, "data": {"hot": hot}}).to_string();
            let read = read_response(&text, true);
            assert_eq!(read.results, Some(count));
            assert_eq!(read.ids.map(|ids| ids.len()), Some(kept));
            assert_eq!(read_response(&text, false).ids, None);
        }
    }

    #[test]
    fn labels_are_short_plain_and_not_secrets() {
        for (len, kept) in [(127, true), (128, true), (129, false)] {
            assert_eq!(is_label(&"s".repeat(len)), kept, "{len}");
        }
        for value in ["", "two words", "a/b", "line\n", "é"] {
            assert!(!is_label(value), "{value:?}");
        }
        assert!(!is_label("ghp_0123456789abcdefghijklmnopqrstuvwx"));
        assert!(is_label("claude-code"));
    }

    fn argv(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_rejected_command_line_still_names_its_root() {
        for words in [
            &["engram", "--root", "/r", "nope"][..],
            &["engram", "--root=/r", "nope"],
            &["engram", "--root", "/r"],
            &["engram", "status", "--root", "/r", "--nope"],
        ] {
            assert_eq!(
                rejected_root(&argv(words)),
                Some(PathBuf::from("/r")),
                "{words:?}"
            );
        }
        assert_eq!(rejected_root(&argv(&["engram", "nope"])), None);
        assert_eq!(
            rejected_root(&argv(&["engram", "--", "--root", "/r"])),
            None
        );
    }

    #[test]
    fn every_subcommand_and_alias_has_a_static_name() {
        for words in [
            &["engram", "status"][..],
            &["engram", "--root", "status", "status"],
        ] {
            assert_eq!(command_name(&argv(words)), Some("status"));
        }
        assert_eq!(command_name(&argv(&["engram", "stories"])), Some("ready"));
        assert_eq!(
            command_name(&argv(&["engram", "handoff_save", "--summary", "s"])),
            Some("handoff-save")
        );
        assert_eq!(command_name(&argv(&["engram", "nope"])), None);
    }
}
