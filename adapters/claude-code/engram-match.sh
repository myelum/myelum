#!/usr/bin/env bash
# Opt-in Claude Code PostToolUse hook (Read|Edit|Write|MultiEdit): injects what engram knows about
# the file just used. Prints `{}` on any failure and always exits 0. Opt out: ENGRAM_MATCH=off.
# Lookup, dedup and rendering live in `adapters/lib/engram-match.sh`.
set -euo pipefail

# Tool payloads carry file contents, so the cap is far above any file Claude Code reads or writes.
readonly MAX_STDIN_BYTES=16777216
readonly STATUS_TIMEOUT_SECS=3
# A child that ignores TERM is killed this much later.
readonly KILL_AFTER_SECS=0.5

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
export ENGRAM_HARNESS=claude-code
session=""
subagent=""
registered_root=""
root_reason=""

log_hook_run() {
  declare -F engram_log_hook >/dev/null 2>&1 \
    && ENGRAM_LOG_SESSION="$session" ENGRAM_LOG_SUBAGENT="$subagent" \
      engram_log_hook claude-code PostToolUse:match "$@" || true
}

# Logs reason `$1`, prints the empty hook result and exits. Unread input is drained first, so the
# harness never gets a broken pipe on a large payload.
emit_empty() {
  cat >/dev/null 2>&1 || true
  log_hook_run 0 "$1" none ""
  printf '{}\n'
  exit 0
}

# Sets `registered_root` to the root engram binds for physical directory `$1`, else `root_reason`.
find_registered_root() {
  local env
  # A directory with its own `.git` is the only root engram could bind for it.
  if [[ -e "$1/.git" || -L "$1/.git" ]]; then
    registered_root="$1"
    return 0
  fi
  env="$(timeout -k "$KILL_AFTER_SECS" "$STATUS_TIMEOUT_SECS" "${MYELUM_MEMORY_CMD[@]}" --root "$1" \
    --read-only status 2>/dev/null </dev/null)" || true
  registered_root="$(jq -r 'select(.ok == true) | .data.roots[.data.rootId] // "" | strings' \
    <<<"$env" 2>/dev/null)" || registered_root=""
  [[ -n "$registered_root" ]] && return 0
  root_reason="$(declare -F engram_log_classify_error >/dev/null 2>&1 \
    && engram_log_classify_error "$env" || printf 'error:unknown')"
  return 1
}

# Prints the path of file `$2` (absolute, or relative to `$1`) with its directory resolved.
physical_path() {
  local file="$2" parent
  [[ "$file" == /* ]] || file="$1/$file"
  parent="$(cd -P -- "$(dirname -- "$file")" 2>/dev/null && pwd -P)" || return 1
  printf '%s/%s' "${parent%/}" "$(basename -- "$file")"
}

main() {
  local fields cwd="" file="" path prefix
  # shellcheck source-path=SCRIPTDIR source=../lib/engram-match.sh
  source "$script_dir/../lib/engram-match.sh" 2>/dev/null || { printf '{}\n' && exit 0; }
  [[ "${ENGRAM_MATCH:-}" != "off" ]] || emit_empty off
  command -v jq >/dev/null 2>&1 || emit_empty no_jq
  { command -v timeout >/dev/null 2>&1 && declare -F myelum_resolve_memory_cmd >/dev/null 2>&1 \
    && myelum_resolve_memory_cmd; } || emit_empty no_binary

  # One field per line; a value holding a control character is treated as absent.
  fields="$(head -c "$MAX_STDIN_BYTES" | jq -r '
    def plain: if type == "string" and (test("[\\x00-\\x1f]") | not) then . else "" end;
    (.session_id // "" | plain), (.cwd // "" | plain),
    ((.tool_input | objects | .file_path) // "" | plain),
    ((.agent_id // .agent_type // "") != "")' 2>/dev/null)" || emit_empty error:bad_stdin
  { IFS= read -r session && IFS= read -r cwd && IFS= read -r file && IFS= read -r subagent; } \
    <<<"$fields" || emit_empty error:bad_stdin
  [[ -n "$file" ]] || emit_empty no_data
  { [[ -n "$cwd" ]] && cwd="$(cd -P -- "$cwd" 2>/dev/null && pwd -P)"; } \
    || emit_empty error:bad_cwd

  find_registered_root "$cwd" || emit_empty "$root_reason"
  path="$(physical_path "$cwd" "$file")" || emit_empty no_data
  prefix="${registered_root%/}/"
  [[ "$path" == "$prefix"* ]] || emit_empty no_data

  engram_match "$registered_root" "$session" "${path#"$prefix"}"
  [[ -n "$engram_match_text" ]] || emit_empty "$engram_match_empty_reason"
  log_hook_run "$(LC_ALL=C && printf '%s' "${#engram_match_text}")" "" \
    "$engram_match_truncation" "$engram_match_ids"
  # Stored text goes in on stdin, so it never reaches a process list.
  printf '%s' "$engram_match_text" \
    | jq -Rsc '{hookSpecificOutput: {hookEventName: "PostToolUse", additionalContext: .}}'
}

main "$@"
