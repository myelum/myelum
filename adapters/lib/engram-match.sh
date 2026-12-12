#!/usr/bin/env bash
# What engram knows about one file, as a bounded text block; each memory revision and machine quirk
# once per session.
# Run `engram-match.sh <root> <session> <rel_path>` (prints the block or nothing, exits 0), or
# source it and call `engram_match` with the same arguments to read the result variables.
set -euo pipefail

readonly ENGRAM_MATCH_TIMEOUT_SECS=3
# A child that ignores TERM is killed this much later.
readonly ENGRAM_MATCH_KILL_AFTER_SECS=0.5
readonly ENGRAM_MATCH_LOCK_WAIT_SECS=2
readonly ENGRAM_MATCH_SENT_REVS=64
readonly ENGRAM_MATCH_KEPT_LINES=512
readonly ENGRAM_MATCH_MAX_ITEMS=8
readonly ENGRAM_MATCH_MAX_BYTES=2000
readonly ENGRAM_MATCH_SEEN_LINE='^[A-Za-z0-9._:-]{1,128} [0-9a-f]{64}$'
# The seen line of a machine quirk, as `engram-match.jq` writes it: its key is not a revision.
readonly ENGRAM_MATCH_QUIRK_LINE='^Q-[0-9a-f]{8} f{56}[0-9a-f]{8}$'
readonly ENGRAM_MATCH_USAGE='usage: engram-match.sh <root> <session> <rel_path>'

engram_match_lib_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Optional hook logger (OP5), also used by callers; a missing logger never changes a result.
# shellcheck source-path=SCRIPTDIR source=engram-log.sh
source "$engram_match_lib_dir/engram-log.sh" 2>/dev/null || true
# Shared myelum-first binary launcher (falls back to legacy engram).
# shellcheck source-path=SCRIPTDIR source=myelum.sh
source "$engram_match_lib_dir/myelum.sh" 2>/dev/null || true

# Results of the last `engram_match`. The reason is empty exactly when there is text.
engram_match_text=""
engram_match_ids=""
engram_match_empty_reason=""
engram_match_truncation="none"

# Prints the private seen-state directory, creating it 0700. Fails on a symlink or foreign owner.
_engram_match_state_dir() {
  local base="${XDG_STATE_HOME:-}" dir
  if [[ "$base" != /* ]]; then
    [[ -n "${HOME:-}" ]] || return 1
    base="$HOME/.local/state"
  fi
  dir="$base/engram/match"
  (umask 077 && mkdir -p -- "$dir") 2>/dev/null || return 1
  [[ -d "$dir" && ! -L "$dir" && -O "$dir" ]] || return 1
  chmod 0700 -- "$dir" 2>/dev/null || return 1
  printf '%s' "$dir"
}

# True when `$1` is absent or a regular file of ours; a symlink or other node is never used.
_engram_match_safe_file() {
  [[ ! -L "$1" ]] && [[ ! -e "$1" || (-f "$1" && -O "$1") ]]
}

# Runs the read-only match for root `$1`, path `$2` and session `$3`, leaving out the newest
# revisions of the seen lines `$4`. Prints the envelope.
_engram_match_query() {
  local args line
  args=(--root "$1" --read-only match "--path=$2")
  while IFS= read -r line; do
    [[ -z "$line" ]] || args+=(--exclude "${line##* }")
  done < <(grep -Ev "$ENGRAM_MATCH_QUIRK_LINE" <<<"$4" | tail -n "$ENGRAM_MATCH_SENT_REVS")
  ENGRAM_SESSION="$3" timeout -k "$ENGRAM_MATCH_KILL_AFTER_SECS" "$ENGRAM_MATCH_TIMEOUT_SECS" \
    "${MYELUM_MEMORY_CMD[@]}" "${args[@]}" 2>/dev/null </dev/null
}

# Replaces seen file `$1` atomically with its old lines `$2` plus new lines `$3`, newest 512 kept.
# The file only avoids repeats, so it is not synced: losing it shows a memory again.
_engram_match_record() {
  local tmp
  tmp="$(mktemp "$1.XXXXXX" 2>/dev/null)" || return 1
  if printf '%s\n%s' "$2" "$3" | grep -E "$ENGRAM_MATCH_SEEN_LINE" \
    | tail -n "$ENGRAM_MATCH_KEPT_LINES" >"$tmp" && mv -f -- "$tmp" "$1" 2>/dev/null; then
    return 0
  fi
  rm -f -- "$tmp"
  return 1
}

# Names why envelope `$1`, from a call that exited with `$2`, is unusable.
_engram_match_failure() {
  if (($2 == 124 || $2 == 137)); then
    printf 'timeout'
  elif declare -F engram_log_classify_error >/dev/null 2>&1; then
    engram_log_classify_error "$1"
  else
    printf 'error:unknown'
  fi
}

# Query, render and record for seen file `$4`; the caller holds the session lock.
_engram_match_locked() {
  local root="$1" session="$2" rel="$3" seen="$4"
  local old="" env rc=0 rendered line text="" shown="" ids="" truncation="none" nl=$'\n'
  if [[ -f "$seen" ]]; then
    old="$(grep -E "$ENGRAM_MATCH_SEEN_LINE" -- "$seen" | tail -n "$ENGRAM_MATCH_KEPT_LINES" || true)"
  fi
  env="$(_engram_match_query "$root" "$rel" "$session" "$old")" || rc=$?
  if ! jq -e '.ok == true and (.data | type) == "object"' <<<"$env" >/dev/null 2>&1; then
    engram_match_empty_reason="$(_engram_match_failure "$env" "$rc")"
    return 0
  fi
  rendered="$(jq -r --arg path "$rel" --arg seen "$old" \
    --argjson max_items "$ENGRAM_MATCH_MAX_ITEMS" --argjson max_bytes "$ENGRAM_MATCH_MAX_BYTES" \
    -f "$engram_match_lib_dir/engram-match.jq" <<<"$env" 2>/dev/null)" \
    || { engram_match_empty_reason="error:render" && return 0; }
  while IFS= read -r line; do
    case "$line" in
      'T '*) text+="${text:+$nl}${line#T }" ;;
      'S '*) shown+="${line#S }$nl" && line="${line#S }" && ids+="${ids:+ }${line%% *}" ;;
      C) truncation="block_cap" ;;
    esac
  done <<<"$rendered"
  [[ -n "$text" ]] || { engram_match_empty_reason="no_data" && return 0; }
  # Record before showing: a block that cannot be remembered would repeat on every file call.
  _engram_match_record "$seen" "$old" "$shown" \
    || { engram_match_empty_reason="error:state" && return 0; }
  engram_match_text="$text"
  engram_match_ids="$ids"
  engram_match_truncation="$truncation"
}

# Runs `_engram_match_locked` on `$@` under a `mkdir` lock at `$1`, for hosts without `flock`.
# The EXIT trap also runs when the hook is terminated; only SIGKILL can leave the lock behind, and
# then that session injects nothing. A sourcing caller must not rely on its own EXIT trap here.
_engram_match_mkdir_locked() {
  local tries=$((ENGRAM_MATCH_LOCK_WAIT_SECS * 10))
  engram_match_lock_dir="$1"
  shift
  until (umask 077 && mkdir -- "$engram_match_lock_dir") 2>/dev/null; do
    ((tries-- > 0)) || { engram_match_empty_reason="timeout" && return 0; }
    sleep 0.1
  done
  trap 'rmdir -- "$engram_match_lock_dir" 2>/dev/null || true' EXIT
  _engram_match_locked "$@"
  rmdir -- "$engram_match_lock_dir" 2>/dev/null || true
  trap - EXIT
}

# Runs `_engram_match_locked` on `$@` while holding the session lock `$1`: parallel tool calls of one
# session take turns, so one revision is shown once. Without the lock nothing is shown.
_engram_match_serialized() {
  local lock="$1"
  shift
  if ! command -v flock >/dev/null 2>&1; then
    _engram_match_mkdir_locked "$lock.d" "$@"
    return 0
  fi
  if ! { (umask 077 && : >>"$lock") && chmod 0600 -- "$lock" && exec 8>>"$lock"; } 2>/dev/null; then
    # shellcheck disable=SC2034 # result variables, read by the sourcing hook
    engram_match_empty_reason="error:state"
    return 0
  fi
  # shellcheck disable=SC2034 # result variables, read by the sourcing hook
  flock -w "$ENGRAM_MATCH_LOCK_WAIT_SECS" 8 \
    || { exec 8>&- && engram_match_empty_reason="timeout" && return 0; }
  _engram_match_locked "$@"
  exec 8>&-
}

# Looks up root `$1`, session `$2`, root-relative path `$3`. Always succeeds; any failure leaves
# the text empty and names the cause in `engram_match_empty_reason` (hooks fail open, D10).
engram_match() {
  local root="$1" session="$2" rel="$3" dir
  # shellcheck disable=SC2034 # result variables, read by the sourcing hook
  engram_match_text="" engram_match_ids="" engram_match_empty_reason="" engram_match_truncation="none"
  [[ "${ENGRAM_MATCH:-}" != "off" ]] || { engram_match_empty_reason="off" && return 0; }
  command -v jq >/dev/null 2>&1 || { engram_match_empty_reason="no_jq" && return 0; }
  { command -v timeout >/dev/null 2>&1 && declare -F myelum_resolve_memory_cmd >/dev/null 2>&1 \
    && myelum_resolve_memory_cmd; } \
    || { engram_match_empty_reason="no_binary" && return 0; }
  # The session id names the state files, so nothing outside this alphabet is accepted.
  [[ "$session" =~ ^[A-Za-z0-9_-]{1,128}$ ]] \
    || { engram_match_empty_reason="error:bad_session" && return 0; }
  if ! { dir="$(_engram_match_state_dir)" && _engram_match_safe_file "$dir/$session.seen" \
    && _engram_match_safe_file "$dir/$session.lock"; }; then
    # shellcheck disable=SC2034 # result variables, read by the sourcing hook
    engram_match_empty_reason="error:state"
    return 0
  fi
  _engram_match_serialized "$dir/$session.lock" "$root" "$session" "$rel" "$dir/$session.seen"
}

engram_match_main() {
  case "${1:-}" in
    -h | --help) printf '%s\n' "$ENGRAM_MATCH_USAGE" && return 0 ;;
  esac
  (($# == 3)) || { printf '%s\n' "$ENGRAM_MATCH_USAGE" >&2 && return 2; }
  engram_match "$@"
  [[ -z "$engram_match_text" ]] || printf '%s\n' "$engram_match_text"
}

[[ "${BASH_SOURCE[0]}" != "$0" ]] || engram_match_main "$@"
