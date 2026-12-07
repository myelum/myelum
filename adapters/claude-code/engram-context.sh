#!/usr/bin/env bash
# Opt-in Claude Code SessionStart context hook: injects a bounded engram boot packet and exports
# the session id. Thin wrapper; rendering, failure handling and opt-in auto-init (a ledger write)
# live in `adapters/lib/engram-context.sh`.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
lib="$script_dir/../lib/engram-context.sh"
payload="$(head -c 65536 || true)"

# Exports the session id and harness to later tool commands through Claude Code's env file (F9), even
# with the context block off. The file is sourced by a shell, so only a strict id is ever written.
# Never fails the hook.
export_session_env() {
  local file="${CLAUDE_ENV_FILE:-}" session
  [[ -n "$file" ]] && [[ ! -e "$file" || (-f "$file" && -w "$file") ]] || return 0
  command -v jq >/dev/null 2>&1 || return 0
  session="$(jq -r '.session_id // "" | strings' <<<"$payload" 2>/dev/null)" || return 0
  [[ "$session" =~ ^[A-Za-z0-9_-]{1,128}$ ]] || return 0
  # The leading newline keeps an unterminated last line of the file separate.
  { printf '\nexport ENGRAM_SESSION=%s\nexport ENGRAM_HARNESS=claude-code\n' "$session" >>"$file"; } \
    2>/dev/null || true
}

export_session_env
if [[ ! -r "$lib" ]]; then
  printf '{}\n'
  exit 0
fi
exec bash "$lib" --harness claude-code <<<"$payload"
