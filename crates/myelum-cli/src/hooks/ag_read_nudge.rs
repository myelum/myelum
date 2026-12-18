//! Non-blocking once-per-session Antigravity read nudge tracking consecutive raw reads.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hooks::common::{atomic_write_private, autopilot_state_dir, env_is_off, sanitize_id};
use crate::hooks::edit_git::read_regular_bounded;
use crate::hooks::shell_guard::is_shell_tool;
use crate::hooks::shell_parse::ParsedShell;

const MAX_STATE_BYTES: usize = 256;
const NUDGE_THRESHOLD: u32 = 3;
pub(crate) const NUDGE_MESSAGE: &str = "Read tip: use MCP `engram_gather`/`engram_brief` (if no MCP `call_mcp_tool`, e.g. subagents/workers, run `myelum --offline gather --batch PATH:sym :a-b` <=~180 lines/call; parallel calls, never `&&`-chain gather) instead of repeated `read_file` calls.";

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ReadNudgeState {
    raw_reads: u32,
    nudged: bool,
}

pub(crate) fn record_ag_post_tool(tool_name: &str, payload: &Value, parsed: Option<&ParsedShell>) {
    if !env_is_off("ENGRAM_READ_NUDGE")
        && let Some(safe_id) = conv_id(payload)
    {
        record_post_tool_in_dir(&autopilot_state_dir(), &safe_id, tool_name, parsed);
    }
}

pub(crate) fn take_nudge_message(payload: &Value) -> Option<String> {
    if env_is_off("ENGRAM_READ_NUDGE") {
        return None;
    }
    take_nudge_in_dir(&autopilot_state_dir(), &conv_id(payload)?, false)
}

fn conv_id(payload: &Value) -> Option<String> {
    let safe = sanitize_id(payload.get("conversationId")?.as_str()?.trim());
    (!safe.is_empty()).then_some(safe)
}

fn record_post_tool_in_dir(
    dir: &Path,
    safe_id: &str,
    tool_name: &str,
    parsed: Option<&ParsedShell>,
) {
    let is_raw = matches!(tool_name, "read_file" | "view_file");
    let is_reset = is_engram_read_mcp_tool(tool_name)
        || (is_shell_tool(tool_name) && parsed.is_some_and(is_myelum_read_cmd));
    if !is_raw && !is_reset {
        return;
    }
    let fname = format!("{safe_id}.read_nudge.json");
    let mut state = load_state(&dir.join(&fname));
    let next = if is_reset {
        0
    } else {
        state.raw_reads.saturating_add(1)
    };
    if !state.nudged && next != state.raw_reads {
        state.raw_reads = next;
        save_state(dir, &fname, &state);
    }
}

fn take_nudge_in_dir(dir: &Path, safe_id: &str, disabled: bool) -> Option<String> {
    let fname = format!("{safe_id}.read_nudge.json");
    let mut state = (!disabled).then(|| load_state(&dir.join(&fname)))?;
    if state.nudged || state.raw_reads < NUDGE_THRESHOLD {
        return None;
    }
    state.nudged = true;
    save_state(dir, &fname, &state);
    Some(NUDGE_MESSAGE.to_owned())
}

fn is_engram_read_mcp_tool(tool_name: &str) -> bool {
    ["engram_gather", "engram_brief", "engram_outline"]
        .into_iter()
        .any(|name| {
            tool_name == name
                || tool_name
                    .strip_suffix(name)
                    .is_some_and(|pfx| pfx.ends_with("__") || pfx.ends_with(':'))
        })
}

fn is_myelum_read_cmd(parsed: &ParsedShell) -> bool {
    parsed.commands.iter().any(|cmd| {
        let mut iter = cmd.argv.iter().map(String::as_str);
        let Some(bin) = iter.next() else { return false };
        let base = Path::new(bin)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(bin);
        if !matches!(base, "myelum" | "myelum-offline") {
            return false;
        }
        while let Some(arg) = iter.next() {
            if matches!(arg, "--tokenizer" | "--config" | "--reflex") {
                let _ = iter.next();
            } else if !arg.starts_with('-') {
                return matches!(arg, "gather" | "brief" | "outline");
            }
        }
        false
    })
}

fn load_state(path: &Path) -> ReadNudgeState {
    read_regular_bounded(path, MAX_STATE_BYTES)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_state(dir: &Path, fname: &str, state: &ReadNudgeState) {
    if let Ok(bytes) = serde_json::to_vec(state) {
        let _ = atomic_write_private(dir, fname, &bytes);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::hooks::shell_parse::parse_shell_command;

    #[test]
    fn nudge_fires_once_after_three_raw_reads_and_stays_silent_afterward() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        let id = "conv1";

        record_post_tool_in_dir(dir, id, "read_file", None);
        assert!(take_nudge_in_dir(dir, id, false).is_none());
        record_post_tool_in_dir(dir, id, "view_file", None);
        assert!(take_nudge_in_dir(dir, id, false).is_none());
        record_post_tool_in_dir(dir, id, "read_file", None);

        let first = take_nudge_in_dir(dir, id, false).expect("nudge on 3rd raw read");
        assert!(first.contains("myelum --offline gather --batch"));
        assert!(first.contains("call_mcp_tool"));
        assert!(first.contains("subagents/workers"));
        assert!(first.contains("parallel calls, never `&&`-chain gather"));
        assert_eq!(first, NUDGE_MESSAGE);
        let prior = NUDGE_MESSAGE.replace("; parallel calls, never `&&`-chain gather", "");
        let added_tok = myelum_core::tokens::Tokenizer::Reference.count(NUDGE_MESSAGE)
            - myelum_core::tokens::Tokenizer::Reference.count(&prior);
        assert!(
            added_tok <= 15,
            "nudge anti-&& addition must be <=15 tokens, added={added_tok}"
        );

        // 4th raw read and subsequent PreInvocation stay silent.
        record_post_tool_in_dir(dir, id, "read_file", None);
        assert!(take_nudge_in_dir(dir, id, false).is_none());
    }

    #[test]
    fn gather_brief_outline_and_mcp_outline_reset_counter_before_threshold() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        for (idx, (tool, cmd)) in [
            (
                "run_command",
                Some("myelum --offline gather --batch src/a.rs:f"),
            ),
            ("run_command", Some("myelum --tokenizer gemma4 brief task")),
            ("run_command", Some("myelum outline src/a.rs")),
            ("engram_outline", None),
            ("engram_gather", None),
            ("engram_brief", None),
            ("mcp_myelum__engram_gather", None),
            ("myelum:engram_brief", None),
            ("mcp_srv__engram_outline", None),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("reset{idx}");
            let parsed = cmd.map(parse_shell_command);
            record_post_tool_in_dir(dir, &id, "read_file", None);
            record_post_tool_in_dir(dir, &id, "read_file", None);
            record_post_tool_in_dir(dir, &id, tool, parsed.as_ref());
            record_post_tool_in_dir(dir, &id, "read_file", None);
            assert!(
                take_nudge_in_dir(dir, &id, false).is_none(),
                "reset failed for {tool} / {cmd:?}"
            );
        }
    }

    #[test]
    fn disable_flag_suppresses_nudge() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        let id = "disabled1";
        for _ in 0..3 {
            record_post_tool_in_dir(dir, id, "read_file", None);
        }
        assert!(take_nudge_in_dir(dir, id, true).is_none());
        // Echoing myelum gather does not count as invoking myelum.
        let fake = parse_shell_command("echo myelum gather --batch a.rs");
        assert!(!is_myelum_read_cmd(&fake));
    }
}
