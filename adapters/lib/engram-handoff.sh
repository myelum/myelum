#!/usr/bin/env bash
# Saves a handoff markdown file as an engram checkpoint, so the SessionStart context adapter shows
# it to the next session. Prints one result line (saved, skipped or error), never file content.
set -euo pipefail

readonly CALL_TIMEOUT_SECS=8
readonly GIT_TIMEOUT_SECS=2
readonly TOTAL_DEADLINE_SECS=25
readonly MAX_FILE_BYTES=262144
readonly MAX_LIST_PAGES=3
# Server maximum budgets, so a large stored checkpoint never fails a list read.
readonly LIST_ARGS=(--read-only handoff --budget 32768 --budget-bytes 262144)
readonly USAGE='usage: engram-handoff.sh <handoff.md> [--cwd DIR] [--session ID]
  [--previous-session ID] [--token-count N] [--harness NAME]'

lib_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
deadline=$((SECONDS + TOTAL_DEADLINE_SECS))
# `cwd` is the session directory; `root` is the directory whose ledger is written.
file="" cwd="$PWD" root="" session="" previous_session="" token_count="" harness="unknown"

skip() {
  printf 'skipped: %s\n' "$1"
  exit 0
}

die() {
  printf 'error: %s\n' "$1" >&2
  exit "${2:-1}"
}

# step_limit and main_worktree_of.
# shellcheck source-path=SCRIPTDIR source=engram-git.sh
source "$lib_dir/engram-git.sh" 2>/dev/null || die "cannot load engram-git.sh"
# Shared myelum-first binary launcher (falls back to legacy engram).
# shellcheck source-path=SCRIPTDIR source=myelum.sh
source "$lib_dir/myelum.sh" 2>/dev/null || die "cannot load myelum.sh"

parse_args() {
  while (($# > 0)); do
    case "$1" in
      -h | --help) printf '%s\n' "$USAGE" && exit 0 ;;
      --cwd | --session | --previous-session | --token-count | --harness)
        (($# > 1)) || die "$USAGE" 2
        case "$1" in
          --cwd) cwd="$2" ;;
          --session) session="$2" ;;
          --previous-session) previous_session="$2" ;;
          --token-count) token_count="$2" ;;
          --harness) harness="$2" ;;
        esac
        shift 2
        ;;
      -*) die "$USAGE" 2 ;;
      *)
        [[ -z "$file" ]] || die "$USAGE" 2
        file="$1"
        shift
        ;;
    esac
  done
  [[ -n "$file" ]] || die "$USAGE" 2
  [[ "$harness" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "$USAGE" 2
  [[ "$token_count" =~ ^[0-9]{0,15}$ ]] || die "$USAGE" 2
  local id
  for id in "$session" "$previous_session"; do
    ((${#id} <= 128)) && [[ "$id" != *[[:cntrl:]]* ]] || die "$USAGE" 2
  done
}

# Runs engram on the ledger root within the overall deadline and prints its envelope; prints
# nothing on timeout.
call_engram() {
  local limit
  limit="$(step_limit "$CALL_TIMEOUT_SECS")" || return 0
  timeout "$limit" "${MYELUM_MEMORY_CMD[@]}" --root "$root" "$@" 2>/dev/null || true
}

# Prints "ok", the envelope's error code, or "no_response".
status_of() {
  local code
  code="$(jq -r 'if .ok == true then "ok" else .error.code // "no_response" end' <<<"$1" \
    2>/dev/null)" || code=""
  printf '%s' "${code:-no_response}"
}

# Prints the status of a one-item list read on the ledger root.
probe_root() {
  status_of "$(call_engram "${LIST_ARGS[@]}" --limit 1 </dev/null)"
}

# Binds `root` to the session directory, or to its main worktree when the session directory is an
# unregistered linked worktree. Skips when neither is registered; never runs `engram init`.
bind_root() {
  local code pair
  root="$cwd"
  code="$(probe_root)"
  if [[ "$code" == unregistered_root ]] && command -v git >/dev/null 2>&1 \
    && pair="$(main_worktree_of "$cwd")"; then
    root="${pair%%$'\n'*}"
    code="$(probe_root)"
  fi
  [[ "$code" != unregistered_root ]] || skip "not a registered engram root"
  [[ "$code" == ok ]] || die "$code"
}

# Prints the newest open checkpoint this save replaces: on branch `$1`, notes starting with marker
# `$2`, the same story link (or both none), and saved by this session or the one it continued
# from. Hand-saved checkpoints and other sessions' checkpoints are never returned.
superseded_id() {
  local env id cursor="" page args
  for ((page = 0; page < MAX_LIST_PAGES; page++)); do
    args=("${LIST_ARGS[@]}" --limit 100)
    [[ -z "$cursor" ]] || args+=(--cursor "$cursor")
    env="$(call_engram "${args[@]}" </dev/null)"
    [[ "$(status_of "$env")" == ok ]] || return 0
    id="$(jq -r --arg branch "$1" --arg marker "$2" --arg session "$session" \
      --arg previous "$previous_session" --arg story "${ENGRAM_STORY:-}" 'first(.data.items[]
      | select(.branch == $branch and ((.notes // "") | startswith($marker))
        and (.session == $session or ($previous != "" and .session == $previous))
        and (.story // "") == $story)
      | .handoffId) // empty' <<<"$env")"
    if [[ -n "$id" ]]; then
      printf '%s' "$id"
      return 0
    fi
    cursor="$(jq -r '.data.nextCursor // ""' <<<"$env")"
    [[ -n "$cursor" ]] || return 0
  done
}

new_uuid() {
  if [[ -r /proc/sys/kernel/random/uuid ]]; then
    cat /proc/sys/kernel/random/uuid
  else
    uuidgen | tr 'A-F' 'a-f'
  fi
}

# Sends payload `$1` (stdin, so content never reaches a process list) with a fresh request ID.
save() {
  local request_id
  request_id="$(new_uuid)"
  jq -c --arg id "$request_id" '. + {requestId: $id}' <<<"$1" | call_engram handoff-save --stdin
}

# Saves payload `$1`. When engram rejects it, retries once with summary, next steps and marker
# only; a rejected story or superseded ID is dropped too.
save_with_retry() {
  local payload="$1" env code note=""
  env="$(save "$payload")"
  code="$(status_of "$env")"
  case "$code" in
    secret_blocked | invalid_input | budget_too_small | not_found)
      note=", summary and next steps only after $code"
      payload="$(jq -c --arg code "$code" 'del(.completed, .openQuestions)
        | .notes |= split("\n")[0]
        | if $code == "not_found" or $code == "invalid_input" then del(.story, .supersedesId)
          else . end' <<<"$payload")"
      env="$(save "$payload")"
      code="$(status_of "$env")"
      ;;
  esac
  [[ "$code" == ok ]] || die "$code"
  jq -r --arg note "$note" '"saved: handoff \(.data.handoffId)"
    + (if .data.supersededId then ", superseded \(.data.supersededId)" else "" end) + $note' \
    <<<"$env"
}

# Prints the checkpoint metadata object for branch `$1`.
metadata() {
  jq -nc --arg harness "$harness" --arg session "$session" --arg tokens "$token_count" \
    --arg branch "$1" --arg story "${ENGRAM_STORY:-}" '{harness: $harness}
    + (if $session != "" then {session: $session} else {} end)
    + (if $tokens != "" then {tokenCount: ($tokens | tonumber)} else {} end)
    + (if $branch != "" and ($branch | utf8bytelength) <= 128 then {branch: $branch} else {} end)
    + (if $story != "" then {story: $story} else {} end)'
}

main() {
  local path marker branch content meta superseded=""
  parse_args "$@"
  command -v jq >/dev/null 2>&1 || skip "jq not found"
  command -v timeout >/dev/null 2>&1 || skip "timeout not found"
  myelum_resolve_memory_cmd || skip "engram not found"
  [[ -f "$file" && -r "$file" ]] || die "cannot read the handoff file"
  [[ -d "$cwd" ]] || skip "session directory does not exist"
  cwd="$(cd -- "$cwd" && pwd)"
  bind_root

  path="$(cd -- "$(dirname -- "$file")" && pwd)/$(basename -- "$file")"
  marker="engram-handoff v1 harness=$harness path="
  content="$(head -c "$MAX_FILE_BYTES" -- "$file" \
    | jq -Rsc --arg marker "$marker$path" --arg path "$path" \
      -f "$lib_dir/engram-handoff.jq" 2>/dev/null)" \
    || die "cannot parse the handoff file"
  jq -e '.summary != ""' <<<"$content" >/dev/null || skip "no 'Goal and current state' section"

  branch="$(timeout "$GIT_TIMEOUT_SECS" git -C "$cwd" symbolic-ref --quiet --short HEAD \
    2>/dev/null </dev/null)" || branch=""
  meta="$(metadata "$branch")"
  [[ -z "$branch" || -z "$session$previous_session" ]] \
    || superseded="$(superseded_id "$branch" "$marker")"
  [[ -z "$superseded" ]] \
    || meta="$(jq -c --arg id "$superseded" '. + {supersedesId: $id}' <<<"$meta")"

  save_with_retry "$(jq -c --argjson meta "$meta" '. + $meta' <<<"$content")"
}

main "$@"
