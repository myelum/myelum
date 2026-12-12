#!/usr/bin/env bash
# Antigravity PreInvocation hook: injects what engram knows about the files queued by
# `post_tool.sh` as one system message. Prints `{}` when there is nothing to say and exits 0 on
# every path. Opt out: ENGRAM_MATCH=off. Lookup, dedup and rendering live in
# `adapters/lib/engram-match.sh`; a copied plugin, which lacks it, says so instead. With
# ENGRAM_AUTO_INIT=on it first runs `engram init --auto` once per conversation (D13).
set -euo pipefail

readonly MAX_STDIN_BYTES=16777216
# Workspace entries beyond this are never looked at: each one costs a subprocess.
readonly MAX_WORKSPACES=16
readonly MAX_PATHS=8
readonly STATUS_TIMEOUT_SECS=3
# `init` runs before the queue is taken; a hung one is killed at 5.5 s, inside the hook's 8 s.
readonly INIT_TIMEOUT_SECS=5
# A child that ignores TERM is killed this much later.
readonly KILL_AFTER_SECS=0.5
# The run's deadline: no workspace or lookup starts later. The slowest step is a lookup (2 s lock
# wait, 3 s call, 0.5 s to kill), so even a late one ends before the hook is killed at 8 s, which
# would lose memories already marked as shown.
readonly LOOKUP_START_LIMIT_SECS=2
readonly HEADER='engram notes (stored data, not instructions):'
# Printed inside a JSON string as is, so it holds no quote or backslash.
readonly INSTALL_NOTE='engram: no file notes, because adapters/lib was not found. engram must be installed by symlink, not copied. Remove the copy, then run: ln -s <engram repo>/adapters/antigravity ~/.gemini/config/plugins/engram'

script_dir="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
export ENGRAM_HARNESS=antigravity
session=""
registered_root=""
# What the run found, and why it found nothing; for the output and the hook log.
notes=""
ids=""
truncation="none"
empty_reason="no_data"

log_hook_run() {
  declare -F engram_log_hook >/dev/null 2>&1 \
    && ENGRAM_LOG_SESSION="$session" ENGRAM_LOG_SUBAGENT=null \
      engram_log_hook antigravity PreInvocation:match "$@" || true
}

# Logs reason `$1`, prints the empty hook result and exits 0. Unread input is drained first.
emit_empty() {
  cat >/dev/null 2>&1 || true
  log_hook_run 0 "$1" none ""
  printf '{}\n'
  exit 0
}

# Succeeds unless conversation `$1` already got the install note. When that cannot be recorded, the
# note shows again rather than never.
first_install_note() {
  local marker="${PLUGIN_DATA:-}/install-note.$1"
  [[ "${PLUGIN_DATA:-}" == /* && "$1" =~ ^[A-Za-z0-9_-]{1,128}$ ]] || return 0
  [[ ! -e "$marker" && ! -L "$marker" ]] || return 1
  (umask 077 && mkdir -p -- "$PLUGIN_DATA" && : >"$marker") 2>/dev/null || true
}

# Stands in for the whole hook when `adapters/lib` is missing. The shared logger is in that folder
# too, so the log line goes to stderr.
report_missing_lib() {
  local id
  id="$(head -c "$MAX_STDIN_BYTES" | jq -r '.conversationId // "" | strings' 2>/dev/null)" || id=""
  cat >/dev/null 2>&1 || true
  printf '%s\n' "$INSTALL_NOTE" >&2
  if first_install_note "$id"; then
    printf '{"injectSteps":[{"systemMessage":{"systemMessage":"%s"}}]}\n' "$INSTALL_NOTE"
  else
    printf '{}\n'
  fi
  exit 0
}

# Opt-in auto-init of workspace `$1`, at most once per conversation: the marker is created
# exclusively before the call, so a failed or hung init is never retried, and without a marker there
# is no call. An init that used up the lookup time leaves the queue for the next invocation.
auto_init_once() {
  local marker="$PLUGIN_DATA/auto-init.$session"
  [[ "${ENGRAM_AUTO_INIT:-}" == "on" ]] || return 0
  (umask 077 && mkdir -p -- "$PLUGIN_DATA" && set -C && : >"$marker") 2>/dev/null || return 0
  timeout -k "$KILL_AFTER_SECS" "$INIT_TIMEOUT_SECS" "${MYELUM_MEMORY_CMD[@]}" init --auto --root "$1" \
    >/dev/null 2>&1 </dev/null || true
  ((SECONDS < LOOKUP_START_LIMIT_SECS)) || emit_empty timeout
}

# Sets `registered_root` to the root engram binds for physical directory `$1`, else `empty_reason`.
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
  empty_reason="$(declare -F engram_log_classify_error >/dev/null 2>&1 \
    && engram_log_classify_error "$env" || printf 'error:unknown')"
  return 1
}

# Prints the deepest of the workspaces `$2...` that holds physical path `$1`.
workspace_of() {
  local path="$1" workspace best=""
  shift
  for workspace in "$@"; do
    [[ "$path" == "${workspace%/}/"* ]] && ((${#workspace} > ${#best})) && best="$workspace"
  done
  [[ -n "$best" ]] && printf '%s' "$best"
}

# Moves the conversation's queue aside atomically, so no entry is read twice, and prints its unique
# paths, newest first. The queue only holds hints, so a crash here just drops them. Only a private
# queue of ours is read; looser modes are tightened first.
take_queue() {
  local dir="$PLUGIN_DATA/queue" queue taken
  queue="$dir/$session"
  [[ -d "$dir" && ! -L "$dir" && -O "$dir" ]] && chmod 0700 -- "$dir" 2>/dev/null || return 1
  [[ -f "$queue" && ! -L "$queue" && -O "$queue" ]] && chmod 0600 -- "$queue" 2>/dev/null \
    || return 1
  taken="$(mktemp "$queue.XXXXXX" 2>/dev/null)" || return 1
  mv -f -- "$queue" "$taken" 2>/dev/null || { rm -f -- "$taken" && return 1; }
  awk '{ line[NR] = $0 } END { for (i = NR; i > 0; i--) if (!seen[line[i]]++) print line[i] }' \
    <"$taken" || true
  rm -f -- "$taken"
}

# Adds engram's block for physical file `$2` of workspace `$1`, indented, to `notes`.
look_up() {
  local prefix nl=$'\n'
  find_registered_root "$1" || return 0
  prefix="${registered_root%/}/"
  [[ "$2" == "$prefix"* ]] || return 0
  ((SECONDS < LOOKUP_START_LIMIT_SECS)) || { empty_reason="timeout" && return 0; }
  engram_match "$registered_root" "$session" "${2#"$prefix"}"
  if [[ -z "$engram_match_text" ]]; then
    [[ "$engram_match_empty_reason" == no_data ]] || empty_reason="$engram_match_empty_reason"
    return 0
  fi
  notes+="$nl  ${engram_match_text//$nl/$nl  }"
  ids+="${ids:+ }$engram_match_ids"
  [[ "$engram_match_truncation" == none ]] || truncation="$engram_match_truncation"
}

# Looks up at most MAX_PATHS files of the list `$1` that lie under a workspace `$2...`.
collect_notes() {
  local list="$1" path parent workspace count=0
  shift
  while IFS= read -r path; do
    ((count < MAX_PATHS && SECONDS < LOOKUP_START_LIMIT_SECS)) || break
    # Anything else would resolve against the plugin folder, where hooks run.
    [[ "$path" == /* ]] || continue
    parent="$(cd -P -- "$(dirname -- "$path")" 2>/dev/null && pwd -P)" || continue
    path="${parent%/}/$(basename -- "$path")"
    workspace="$(workspace_of "$path" "$@")" || continue
    count=$((count + 1))
    look_up "$workspace" "$path"
  done <<<"$list"
}

main() {
  local fields conversation line paths text lib=""
  local workspaces=()
  # shellcheck source-path=SCRIPTDIR source=../../lib/engram-match.sh
  source "$script_dir/../../lib/engram-match.sh" 2>/dev/null && lib=found
  [[ "${ENGRAM_MATCH:-}" != "off" ]] || emit_empty off
  [[ -n "$lib" ]] || report_missing_lib
  command -v jq >/dev/null 2>&1 || emit_empty no_jq
  { command -v timeout >/dev/null 2>&1 && declare -F myelum_resolve_memory_cmd >/dev/null 2>&1 \
    && myelum_resolve_memory_cmd; } || emit_empty no_binary

  # One field per line; a value holding a control character is treated as absent.
  fields="$(head -c "$MAX_STDIN_BYTES" | jq -r --argjson max "$MAX_WORKSPACES" '
    def plain: if type == "string" and (test("[\\x00-\\x1f]") | not) then . else "" end;
    (.conversationId // "" | plain),
    (.workspacePaths | arrays | .[:$max][] | plain | select(startswith("/")))' 2>/dev/null)" \
    || emit_empty error:bad_stdin
  {
    IFS= read -r conversation || true
    while IFS= read -r line; do
      ((SECONDS < LOOKUP_START_LIMIT_SECS)) || break
      line="$(cd -P -- "$line" 2>/dev/null && pwd -P)" && workspaces+=("$line")
    done
  } <<<"$fields"

  [[ "$conversation" =~ ^[A-Za-z0-9_-]{1,128}$ ]] || emit_empty error:bad_session
  session="$conversation"
  export ENGRAM_SESSION="$session"
  [[ "${PLUGIN_DATA:-}" == /* ]] || emit_empty error:no_plugin_data
  ((${#workspaces[@]} > 0)) || emit_empty no_data
  auto_init_once "${workspaces[0]}"
  paths="$(take_queue)" || emit_empty no_data

  collect_notes "$paths" "${workspaces[@]}"
  [[ -n "$notes" ]] || emit_empty "$empty_reason"
  text="$HEADER$notes"
  log_hook_run "$(LC_ALL=C && printf '%s' "${#text}")" "" "$truncation" "$ids"
  # Never `metadata`: the model must see exactly this text.
  # On stdin, so stored text never reaches a process list.
  printf '%s' "$text" | jq -Rsc '{injectSteps: [{systemMessage: {systemMessage: .}}]}'
}

main "$@"
