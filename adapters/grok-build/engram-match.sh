#!/usr/bin/env bash
# Opt-in Grok Build file notes. Agents Window postToolUse (Read|Write) returns additional_context.
# The Terminal UI ignores stdout for PostToolUse, so a TUI payload prints {} and does not query.
# Lookup and dedup live in adapters/lib/engram-match.sh. Opt out: ENGRAM_MATCH=off.
set -euo pipefail

readonly STATUS_TIMEOUT_SECS=3
readonly KILL_AFTER_SECS=0.5

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=payload.sh
source "$script_dir/payload.sh" 2>/dev/null || { printf '{}\n' && exit 0; }
# shellcheck source-path=SCRIPTDIR source=../lib/engram-match.sh
source "$script_dir/../lib/engram-match.sh" 2>/dev/null || { printf '{}\n' && exit 0; }

export ENGRAM_HARNESS=grok-build
registered_root=""

# Sets registered_root to the root engram binds for physical directory `$1`.
find_registered_root() {
  local env
  if [[ -e "$1/.git" || -L "$1/.git" ]]; then
    registered_root="$1"
    return 0
  fi
  env="$(timeout -k "$KILL_AFTER_SECS" "$STATUS_TIMEOUT_SECS" "${MYELUM_MEMORY_CMD[@]}" --root "$1" \
    --read-only status 2>/dev/null </dev/null)" || true
  registered_root="$(jq -r 'select(.ok == true) | .data.roots[.data.rootId] // "" | strings' \
    <<<"$env" 2>/dev/null)" || registered_root=""
  [[ -n "$registered_root" ]]
}

# Prints the path of file `$2` (absolute, or relative to `$1`) with its directory resolved.
physical_path() {
  local file="$2" parent
  [[ "$file" == /* ]] || file="$1/$file"
  parent="$(cd -P -- "$(dirname -- "$file")" 2>/dev/null && pwd -P)" || return 1
  printf '%s/%s' "${parent%/}" "$(basename -- "$file")"
}

emit_empty() {
  printf '{}\n'
  exit 0
}

main() {
  local cwd="" path prefix
  command -v jq >/dev/null 2>&1 || emit_empty
  engram_grok_read_payload
  engram_grok_parse
  # Passive TUI PostToolUse drops stdout, so the lookup would never reach the model.
  [[ "$ENGRAM_GROK_SURFACE" != "tui" ]] || emit_empty
  [[ "${ENGRAM_MATCH:-}" != "off" ]] || emit_empty
  case "$ENGRAM_GROK_TOOL" in
    "" | Read | Write | Edit | MultiEdit) ;;
    *) emit_empty ;;
  esac
  [[ -n "$ENGRAM_GROK_FILE" && -n "$ENGRAM_GROK_CWD" ]] || emit_empty
  cwd="$(cd -P -- "$ENGRAM_GROK_CWD" 2>/dev/null && pwd -P)" || emit_empty
  { command -v timeout >/dev/null 2>&1 && declare -F myelum_resolve_memory_cmd >/dev/null 2>&1 \
    && myelum_resolve_memory_cmd; } || emit_empty

  find_registered_root "$cwd" || emit_empty
  path="$(physical_path "$cwd" "$ENGRAM_GROK_FILE")" || emit_empty
  prefix="${registered_root%/}/"
  [[ "$path" == "$prefix"* ]] || emit_empty

  engram_match "$registered_root" "$ENGRAM_GROK_SESSION" "${path#"$prefix"}"
  [[ -n "$engram_match_text" ]] || emit_empty
  jq -nc --arg text "$engram_match_text" '{additional_context:$text}'
  printf '\n'
}

main "$@"
