#!/usr/bin/env bash
# Antigravity Stop hook: once the conversation is fully idle, saves a tier-auto checkpoint of the
# dirty workspace. Stop fires every turn and there is no session end, so no lease is claimed or
# released here. Prints `{}` and exits 0 on every path. Opt out: ENGRAM_AUTO_CHECKPOINT=off.
set -euo pipefail

readonly MAX_STDIN_BYTES=16777216
readonly CHECKPOINT_TIMEOUT_SECS=5
# A child that ignores TERM is killed this much later, still inside the hook's 10 s timeout.
readonly KILL_AFTER_SECS=0.5

script_dir="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# Optional hook logger (OP5); a missing logger must never change hook behaviour.
# shellcheck source-path=SCRIPTDIR source=../../lib/engram-log.sh
source "$script_dir/../../lib/engram-log.sh" 2>/dev/null || true
# Shared myelum-first binary launcher (falls back to legacy engram).
# shellcheck source-path=SCRIPTDIR source=../../lib/myelum.sh
source "$script_dir/../../lib/myelum.sh" 2>/dev/null || true
session=""

# Logs this run once (reason `$1` when no save succeeded), prints the hook result and exits 0.
finish() {
  cat >/dev/null 2>&1 || true
  declare -F engram_log_hook >/dev/null 2>&1 \
    && ENGRAM_LOG_SESSION="$session" ENGRAM_LOG_SUBAGENT=null \
      engram_log_hook antigravity Stop:checkpoint 0 "${1-}" none "" || true
  printf '{}\n'
  exit 0
}

main() {
  local fields conversation root idle out rc=0
  [[ "${ENGRAM_AUTO_CHECKPOINT:-}" != "off" ]] || finish off
  command -v jq >/dev/null 2>&1 || finish no_jq
  { command -v timeout >/dev/null 2>&1 && declare -F myelum_resolve_memory_cmd >/dev/null 2>&1 \
    && myelum_resolve_memory_cmd; } || finish no_binary

  fields="$(head -c "$MAX_STDIN_BYTES" | jq -r '
    def plain: if type == "string" and (test("[\\x00-\\x1f]") | not) then . else "" end;
    (.conversationId // "" | plain),
    ((.workspacePaths | arrays | .[0]) // "" | plain),
    (.fullyIdle == true)' 2>/dev/null)" || finish error:bad_stdin
  { IFS= read -r conversation && IFS= read -r root && IFS= read -r idle; } <<<"$fields" \
    || finish error:bad_stdin

  [[ "$conversation" =~ ^[A-Za-z0-9_-]{1,128}$ ]] || finish error:bad_session
  session="$conversation"
  [[ "$idle" == true ]] || finish no_data
  # Absolute only: a relative root would name a ledger under the plugin folder, where hooks run.
  root="${ENGRAM_ROOT:-$root}"
  [[ "$root" == /* ]] || finish no_data

  out="$(ENGRAM_SESSION="$session" ENGRAM_HARNESS=antigravity \
    timeout -k "$KILL_AFTER_SECS" "$CHECKPOINT_TIMEOUT_SECS" "${MYELUM_MEMORY_CMD[@]}" --root "$root" \
    handoff save --auto "--session=$session" 2>/dev/null </dev/null)" || rc=$?
  ((rc != 124 && rc != 137)) || finish timeout
  jq -e '.ok == true' <<<"$out" >/dev/null 2>&1 \
    || finish "$(declare -F engram_log_classify_error >/dev/null 2>&1 \
      && engram_log_classify_error "$out" || printf 'error:unknown')"
  finish
}

main "$@"
