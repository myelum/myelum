//! In-process file-match injection, machine quirks, seen-state dedup, and control-tag defusing
//! for `myelum hook match` and `myelum hook post-tool-use`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use engram::contract::{MatchArgs, OperationV1, RequestBudget};
use engram::store::{ensure_private_dir, verify_private_path};
use engram::transport::cli_ops::resolve_bound_paths;
use serde_json::Value;

use crate::context::{dispatch_on, open_gated_ro_dispatcher};
use crate::hook::HookInput;
use crate::hook_lease::{acquire_file_lock, create_private_file, env_non_empty};

const LOCK_WAIT: Duration = Duration::from_secs(2);
const SENT_REVS_LIMIT: usize = 64;
const KEPT_SEEN_LINES: usize = 512;
const MAX_MATCH_ITEMS: usize = 8;
const MAX_BLOCK_BYTES: usize = 2000;
const MAX_HEADER_PATH_BYTES: usize = 512;

const CONTROL_TAGS: &[&str] = &[
    "system-reminder",
    "system",
    "assistant",
    "user",
    "human",
    "task-notification",
    "agent-message",
    "antml",
    "function_calls",
    "invoke",
    "parameter",
    "tool_use",
    "command-name",
    "pasted_content",
];

/// Run in-process match + quirks lookup with per-session seen-state deduplication.
/// Returns the bounded plain-text block to inject as `additionalContext`, or `None`.
pub(super) fn run_match_hook(input: &HookInput) -> Option<String> {
    if env_non_empty("ENGRAM_MATCH").as_deref() == Some("off") {
        return None;
    }
    if input.file_path.is_empty() || !is_valid_session_id(&input.session_id) {
        return None;
    }
    let cwd_raw = if !input.cwd.is_empty() {
        PathBuf::from(&input.cwd)
    } else {
        std::env::current_dir().ok()?
    };
    let cwd = cwd_raw.canonicalize().ok()?;
    let paths = resolve_bound_paths(Some(&cwd)).ok()?;
    let root = paths.root_path.canonicalize().ok()?;

    let rel_path = resolve_confined_rel_path(&cwd, &root, &input.file_path)?;
    let state_dir = open_match_state_dir()?;
    let seen_path = state_dir.join(format!("{}.seen", input.session_id));
    let lock_path = state_dir.join(format!("{}.lock", input.session_id));
    if seen_path.exists() && verify_private_path(&seen_path, false).is_err() {
        return None;
    }
    let _lock = acquire_file_lock(&lock_path, LOCK_WAIT)?;

    let old_lines = load_seen_lines(&seen_path);
    let exclude = extract_exclude_revs(&old_lines);
    let mut dispatcher = open_gated_ro_dispatcher(Some(&root)).ok()?;
    let resp = dispatch_on(
        &mut dispatcher,
        OperationV1::Match(MatchArgs {
            path: rel_path.clone(),
            exclude,
        }),
        RequestBudget::default(),
    );
    if resp.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }

    let seen_revs: BTreeSet<&str> = old_lines
        .iter()
        .filter_map(|line| line.split_once(' ').map(|(_, rev)| rev))
        .collect();
    let (block, newly_shown) = render_match_block(&rel_path, &resp, &seen_revs)?;
    // Record BEFORE showing: a block that cannot be remembered would repeat on every tool call.
    save_seen_lines(&seen_path, &old_lines, &newly_shown)?;
    Some(block)
}

fn resolve_confined_rel_path(cwd: &Path, root: &Path, raw_file: &str) -> Option<String> {
    let candidate = if Path::new(raw_file).is_absolute() {
        PathBuf::from(raw_file)
    } else {
        cwd.join(raw_file)
    };
    let parent = candidate.parent()?.canonicalize().ok()?;
    let name = candidate.file_name()?;
    let physical = parent.join(name);
    let rel = physical.strip_prefix(root).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    (!rel_str.is_empty()).then_some(rel_str)
}

fn open_match_state_dir() -> Option<PathBuf> {
    let base = resolve_match_state_base_with(env_non_empty, cfg!(windows))?;
    let dir = base.join("engram").join("match");
    ensure_private_dir(&dir).ok()?;
    verify_private_path(&dir, true).ok()?;
    Some(dir)
}

fn resolve_match_state_base_with<F>(env_lookup: F, is_windows: bool) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(val) = env_lookup("XDG_STATE_HOME") {
        let is_abs = if is_windows {
            is_windows_abs_path(&val)
        } else {
            Path::new(&val).is_absolute()
        };
        if is_abs {
            return Some(PathBuf::from(val));
        }
    }
    if let Some(home) = env_lookup("HOME") {
        return Some(PathBuf::from(home).join(".local").join("state"));
    }
    if is_windows {
        if let Some(local) = env_lookup("LOCALAPPDATA") {
            return Some(PathBuf::from(local));
        }
        if let Some(profile) = env_lookup("USERPROFILE") {
            return Some(PathBuf::from(profile).join(".local").join("state"));
        }
    }
    None
}

/// Accepts Windows drive-rooted (`C:\...`, `C:/...`) and UNC/verbatim (`\\...`) paths portably.
fn is_windows_abs_path(raw: &str) -> bool {
    let b = raw.as_bytes();
    let drive_abs =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    drive_abs || raw.starts_with("\\\\") || (cfg!(windows) && Path::new(raw).is_absolute())
}

fn load_seen_lines(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut valid: Vec<String> = raw
        .lines()
        .filter(|line| is_valid_seen_line(line))
        .map(str::to_owned)
        .collect();
    if valid.len() > KEPT_SEEN_LINES {
        valid.drain(0..valid.len() - KEPT_SEEN_LINES);
    }
    valid
}

fn extract_exclude_revs(lines: &[String]) -> Vec<String> {
    let mut revs: Vec<String> = lines
        .iter()
        .filter(|line| !is_quirk_seen_line(line))
        .filter_map(|line| line.split_once(' ').map(|(_, rev)| rev.to_owned()))
        .collect();
    if revs.len() > SENT_REVS_LIMIT {
        revs.drain(0..revs.len() - SENT_REVS_LIMIT);
    }
    revs
}

fn save_seen_lines(path: &Path, old: &[String], added: &[String]) -> Option<()> {
    let mut combined: Vec<&str> = old
        .iter()
        .chain(added.iter())
        .map(String::as_str)
        .filter(|line| is_valid_seen_line(line))
        .collect();
    if combined.len() > KEPT_SEEN_LINES {
        combined.drain(0..combined.len() - KEPT_SEEN_LINES);
    }
    let tmp = path.with_extension(format!("seen.tmp.{}", std::process::id()));
    let mut file = create_private_file(&tmp)?;
    for line in combined {
        writeln!(file, "{line}").ok()?;
    }
    file.flush().ok()?;
    drop(file);
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return None;
    }
    Some(())
}

fn render_match_block(
    rel_path: &str,
    resp: &Value,
    seen_revs: &BTreeSet<&str>,
) -> Option<(String, Vec<String>)> {
    let mut candidates: Vec<(String, String, String)> = Vec::new();
    let items = resp
        .pointer("/data/items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    for item in items {
        if candidates.len() >= MAX_MATCH_ITEMS {
            break;
        }
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(rev) = item.get("rev").and_then(Value::as_str) else {
            continue;
        };
        if !is_usable_id(id) || !is_hex64(rev) || seen_revs.contains(rev) {
            continue;
        }
        let reason = item
            .get("reason")
            .and_then(Value::as_str)
            .map(first_clean_line)
            .unwrap_or_default();
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .map(first_clean_line)
            .unwrap_or_default();
        let label = if !title.is_empty() {
            title
        } else {
            item.get("text")
                .and_then(Value::as_str)
                .map(first_clean_line)
                .unwrap_or_default()
        };
        let line = format!("  [{reason}] {id}: {label}");
        candidates.push((id.to_owned(), rev.to_owned(), line));
    }

    let quirks = resp
        .pointer("/data/quirks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    for quirk in quirks {
        let Some(id) = quirk.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !is_quirk_id(id) {
            continue;
        }
        let rev = format!("{}{}", "f".repeat(56), &id[2..]);
        if seen_revs.contains(rev.as_str()) {
            continue;
        }
        let text = quirk
            .get("text")
            .and_then(Value::as_str)
            .map(first_clean_line)
            .unwrap_or_default();
        let line = format!("  [quirk] {id}: {text}");
        candidates.push((id.to_owned(), rev, line));
    }

    let cleaned_path = clean_text(rel_path).replace('\n', " ");
    let clean_path = cap_utf8_bytes(&cleaned_path, MAX_HEADER_PATH_BYTES);
    let header = format!("engram memories for {clean_path}:");
    let mut out = header;
    let mut shown = Vec::new();
    for (id, rev, line) in candidates {
        let next_len = out.len().saturating_add(1).saturating_add(line.len());
        if next_len > MAX_BLOCK_BYTES {
            break;
        }
        out.push('\n');
        out.push_str(&line);
        shown.push(format!("{id} {rev}"));
    }
    (!shown.is_empty()).then_some((out, shown))
}

/// Sanitize control characters and defuse harness control tags (`<system-reminder>` -> `‹system-reminder>`).
pub(super) fn clean_text(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut cleaned = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        let is_bad = (ch <= '\x1f' && ch != '\n')
            || ('\u{007f}'..='\u{009f}').contains(&ch)
            || ch == '\u{2028}'
            || ch == '\u{2029}';
        cleaned.push(if is_bad { ' ' } else { ch });
    }
    defuse_control_tags(&cleaned)
}

fn first_clean_line(raw: &str) -> String {
    clean_text(raw)
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .to_owned()
}

fn defuse_control_tags(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' && matches_control_tag(&input[i..]) {
            out.push('\u{2039}');
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn matches_control_tag(tail: &str) -> bool {
    let rest = tail.strip_prefix('<').unwrap_or("");
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    CONTROL_TAGS.iter().any(|tag| {
        rest.len() >= tag.len()
            && rest.is_char_boundary(tag.len())
            && rest[..tag.len()].eq_ignore_ascii_case(tag)
            && rest[tag.len()..]
                .bytes()
                .next()
                .is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'_' && b != b'-')
    })
}

fn cap_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) fn is_valid_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_usable_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_quirk_id(s: &str) -> bool {
    s.len() == 10
        && s.starts_with("Q-")
        && s[2..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_seen_line(line: &str) -> bool {
    let Some((id, rev)) = line.split_once(' ') else {
        return false;
    };
    is_usable_id(id) && is_hex64(rev)
}

fn is_quirk_seen_line(line: &str) -> bool {
    let Some((id, rev)) = line.split_once(' ') else {
        return false;
    };
    is_quirk_id(id)
        && rev.len() == 64
        && rev[..56].bytes().all(|b| b == b'f')
        && rev[56..] == id[2..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned())
                .filter(|v| !v.is_empty())
        }
    }

    #[test]
    fn match_state_base_accepts_windows_absolute_paths_and_fallbacks() {
        // Unix absolute XDG_STATE_HOME and HOME fallback.
        assert_eq!(
            resolve_match_state_base_with(lookup(&[("XDG_STATE_HOME", "/tmp/st")]), false),
            Some(PathBuf::from("/tmp/st"))
        );
        assert_eq!(
            resolve_match_state_base_with(
                lookup(&[("XDG_STATE_HOME", "relative"), ("HOME", "/home/u")]),
                false
            ),
            Some(PathBuf::from("/home/u").join(".local").join("state"))
        );

        // Windows drive-letter & verbatim XDG_STATE_HOME accepted; drive-relative rejected.
        assert_eq!(
            resolve_match_state_base_with(
                lookup(&[("XDG_STATE_HOME", r"C:\Users\admin\state")]),
                true
            ),
            Some(PathBuf::from(r"C:\Users\admin\state"))
        );
        assert_eq!(
            resolve_match_state_base_with(lookup(&[("XDG_STATE_HOME", "D:/state")]), true),
            Some(PathBuf::from("D:/state"))
        );
        assert_eq!(
            resolve_match_state_base_with(
                lookup(&[
                    ("XDG_STATE_HOME", "C:relative"),
                    ("LOCALAPPDATA", r"C:\Users\admin\AppData\Local"),
                ]),
                true
            ),
            Some(PathBuf::from(r"C:\Users\admin\AppData\Local"))
        );
        // Windows USERPROFILE fallback when HOME and LOCALAPPDATA are unset.
        assert_eq!(
            resolve_match_state_base_with(lookup(&[("USERPROFILE", r"C:\Users\admin")]), true),
            Some(
                PathBuf::from(r"C:\Users\admin")
                    .join(".local")
                    .join("state")
            )
        );
    }
}
