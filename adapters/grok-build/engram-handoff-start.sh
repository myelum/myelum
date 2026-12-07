#!/usr/bin/env bash
# Opt-in Grok Build session-start handoff block. Thin wrapper around
# adapters/lib/engram-handoff-start.sh. Agents Window sessionStart receives it as
# additional_context. The Terminal UI ignores stdout for this passive event.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=payload.sh
source "$script_dir/payload.sh" 2>/dev/null || { printf '{}\n' && exit 0; }
lib="$script_dir/../lib/engram-handoff-start.sh"

command -v jq >/dev/null 2>&1 || { printf '{}\n' && exit 0; }
engram_grok_read_payload
engram_grok_parse
[[ "$ENGRAM_GROK_SURFACE" != "tui" ]] || { printf '{}\n' && exit 0; }

normalized="$(jq -nc --arg cwd "$ENGRAM_GROK_CWD" --arg session "$ENGRAM_GROK_SESSION" \
  '{cwd:$cwd, session_id:$session, hook_event_name:"SessionStart"}')"
out="{}"
if [[ -r "$lib" ]]; then
  out="$(bash "$lib" --harness grok-build <<<"$normalized" 2>/dev/null || true)"
fi
text="$(jq -r '.hookSpecificOutput.additionalContext // ""' <<<"${out:-{\}}" 2>/dev/null || true)"
engram_grok_agents_output "$text"
printf '\n'
