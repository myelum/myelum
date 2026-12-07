#!/usr/bin/env bash
# Opt-in Grok Build session-start context. Thin wrapper around adapters/lib/engram-context.sh.
# Agents Window sessionStart reads additional_context and env (ENGRAM_HARNESS=grok-build).
# The Terminal UI ignores stdout for this passive event, so a TUI payload prints {} and does not boot.
# https://docs.grok.com/build/features/hooks
# https://docs.grok.com/build/agents-window/hooks
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=payload.sh
source "$script_dir/payload.sh" 2>/dev/null || { printf '{}\n' && exit 0; }
lib="$script_dir/../lib/engram-context.sh"

command -v jq >/dev/null 2>&1 || { printf '{}\n' && exit 0; }
engram_grok_read_payload
engram_grok_parse
# Passive TUI events drop stdout. Skip the boot instead of stalling session start.
[[ "$ENGRAM_GROK_SURFACE" != "tui" ]] || { printf '{}\n' && exit 0; }
# The Agents Window config also runs the handoff hook. Point this block at it unless opted out.
[[ "${ENGRAM_HANDOFF_START:-}" == "off" ]] || export ENGRAM_HANDOFF_START=on

normalized="$(jq -nc --arg cwd "$ENGRAM_GROK_CWD" --arg session "$ENGRAM_GROK_SESSION" \
  '{cwd:$cwd, session_id:$session, hook_event_name:"SessionStart"}')"
out="{}"
if [[ -r "$lib" ]]; then
  out="$(bash "$lib" --harness grok-build <<<"$normalized" 2>/dev/null || true)"
fi
text="$(jq -r '.hookSpecificOutput.additionalContext // ""' <<<"${out:-{\}}" 2>/dev/null || true)"
engram_grok_agents_output "$text"
printf '\n'
