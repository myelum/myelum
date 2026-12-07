#!/usr/bin/env bash
# Antigravity PostToolUse hook: queues the file a tool just used for `pre_invocation.sh`, because
# PostToolUse cannot inject text. Prints `{}` and exits 0 on every path. Opt out: ENGRAM_MATCH=off.
set -euo pipefail

# Tool arguments carry file contents, so the cap is far above any file a tool reads or writes.
readonly MAX_STDIN_BYTES=16777216
readonly MAX_QUEUE_BYTES=65536
readonly MAX_PATH_BYTES=4096
readonly LOCK_WAIT_SECS=1

script_dir="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# Optional hook logger (OP5); a missing logger must never change hook behaviour.
# shellcheck source-path=SCRIPTDIR source=../../lib/engram-log.sh
source "$script_dir/../../lib/engram-log.sh" 2>/dev/null || true
session=""

# Logs this run once (reason `$1` when nothing was queued), prints the hook result and exits 0.
# Unread input is drained first, so Antigravity never gets a broken pipe.
finish() {
  cat >/dev/null 2>&1 || true
  declare -F engram_log_hook >/dev/null 2>&1 \
    && ENGRAM_LOG_SESSION="$session" ENGRAM_LOG_SUBAGENT=null \
      engram_log_hook antigravity PostToolUse:queue 0 "${1-}" none "" || true
  printf '{}\n'
  exit 0
}

# Appends line `$2` to queue file `$1` unless that would pass the bound, counted in bytes. A lock
# makes writers take turns from the size check to the append; fails when it stays busy. Without
# `flock` the lock is a directory, which only SIGKILL can leave behind; that conversation then
# queues nothing more. The body is a subshell, so the lock never outlives the call.
append_bounded() (
  local file="$1" line="$2" size=0 tries=$((LOCK_WAIT_SECS * 10))
  umask 077
  if command -v flock >/dev/null 2>&1; then
    { exec 9>>"$file" && flock -w "$LOCK_WAIT_SECS" 9; } || exit 1
  else
    until mkdir -- "$file.lock.d" 2>/dev/null; do
      ((tries-- > 0)) || exit 1
      sleep 0.1
    done
    trap 'rmdir -- "$file.lock.d" 2>/dev/null || true' EXIT
  fi
  LC_ALL=C
  [[ ! -e "$file" ]] || size="$(wc -c <"$file")" || exit 1
  ((size + ${#line} + 1 <= MAX_QUEUE_BYTES)) || exit 0
  printf '%s\n' "$line" >>"$file"
)

# Appends path `$1` to the conversation's queue under PLUGIN_DATA. Only a private queue of ours is
# used (looser modes are tightened first), never one behind a symlink.
enqueue() {
  local dir="$PLUGIN_DATA/queue" file
  file="$dir/$session"
  (umask 077 && mkdir -p -- "$dir") 2>/dev/null || return 1
  [[ -d "$dir" && ! -L "$dir" && -O "$dir" ]] && chmod 0700 -- "$dir" 2>/dev/null || return 1
  [[ ! -L "$file" ]] || return 1
  if [[ -e "$file" ]]; then
    [[ -f "$file" && -O "$file" ]] && chmod 0600 -- "$file" 2>/dev/null || return 1
  fi
  append_bounded "$file" "$1" 2>/dev/null
}

main() {
  local fields conversation path failed
  [[ "${ENGRAM_MATCH:-}" != "off" ]] || finish off
  command -v jq >/dev/null 2>&1 || finish no_jq

  # One field per line; a value holding a control character is treated as absent. The last field is
  # never empty, so the command substitution cannot drop a line.
  fields="$(head -c "$MAX_STDIN_BYTES" | jq -r '
    def plain: if type == "string" and (test("[\\x00-\\x1f]") | not) then . else "" end;
    (.conversationId // "" | plain),
    (first(.toolCall.args | objects | .AbsolutePath, .Path, .TargetFile, .Target
      | plain | select(. != "")) // ""),
    ((.error // "") != "")' 2>/dev/null)" || finish error:bad_stdin
  { IFS= read -r conversation && IFS= read -r path && IFS= read -r failed; } <<<"$fields" \
    || finish error:bad_stdin

  # The conversation id names the queue file, so nothing outside this alphabet is accepted.
  [[ "$conversation" =~ ^[A-Za-z0-9_-]{1,128}$ ]] || finish error:bad_session
  session="$conversation"
  [[ "$failed" == false && "$path" == /* ]] || finish no_data
  ((${#path} <= MAX_PATH_BYTES)) || finish no_data
  [[ "${PLUGIN_DATA:-}" == /* ]] || finish error:no_plugin_data
  enqueue "$path" || finish error:state
  finish
}

main "$@"
