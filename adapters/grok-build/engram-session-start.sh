#!/usr/bin/env bash
# One Agents Window sessionStart command. The boot block and the whole handoff share a single
# additional_context. Two hooks that each set additional_context are not documented as concatenated,
# so a second hook can replace the first. The Terminal UI ignores stdout for this passive event.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=payload.sh
source "$script_dir/payload.sh" 2>/dev/null || { printf '{}\n' && exit 0; }
context_lib="$script_dir/../lib/engram-context.sh"
handoff_lib="$script_dir/../lib/engram-handoff-start.sh"

command -v jq >/dev/null 2>&1 || { printf '{}\n' && exit 0; }
engram_grok_read_payload
engram_grok_parse
[[ "$ENGRAM_GROK_SURFACE" != "tui" ]] || { printf '{}\n' && exit 0; }
# Point the boot block at the handoff text appended below, unless the operator turned that off.
[[ "${ENGRAM_HANDOFF_START:-}" == "off" ]] || export ENGRAM_HANDOFF_START=on

normalized="$(jq -nc --arg cwd "$ENGRAM_GROK_CWD" --arg session "$ENGRAM_GROK_SESSION" \
  '{cwd:$cwd, session_id:$session, hook_event_name:"SessionStart"}')"

block_of() {
  local lib="$1" out text
  [[ -r "$lib" ]] || { printf '' && return 0; }
  out="$(bash "$lib" --harness grok-build <<<"$normalized" 2>/dev/null || true)"
  text="$(jq -r '.hookSpecificOutput.additionalContext // ""' <<<"${out:-{\}}" 2>/dev/null || true)"
  printf '%s' "$text"
}

context_text="$(block_of "$context_lib")"
handoff_text="$(block_of "$handoff_lib")"
combined="$context_text"
if [[ -n "$context_text" && -n "$handoff_text" ]]; then
  combined="${context_text}"$'\n\n'"${handoff_text}"
elif [[ -n "$handoff_text" ]]; then
  combined="$handoff_text"
fi
engram_grok_agents_output "$combined"
printf '\n'
