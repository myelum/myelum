# shellcheck shell=bash
# Opt-in content-free hook log for Engram adapters (`ENGRAM_CMDLOG=on`). Source it, do not run it.
# Usage: `engram_log_hook <harness> <hook> <bytes> <empty_reason> <truncation> <ids>`.
# Callers may set `engram_log_payload`, `ENGRAM_LOG_SESSION`, or `ENGRAM_LOG_SUBAGENT` beforehand.
# Set `engram_log_payload` as a plain assignment: a `var=x engram_log_hook` prefix would export it.
# Every failure is ignored so logging never changes hook output or exit codes.
# Sessions/ids are validated, lines are capped at 2 KiB, and writes are flock-serialized.

readonly ENGRAM_LOG_ROTATE_BYTES=1048576
readonly ENGRAM_LOG_MAX_LINE_BYTES=2048

# Resolves `<data_dir>` matching `src/store/mod.rs::resolve_data_dir`.
_engram_log_data_dir() {
  local raw="${ENGRAM_DATA_DIR:-}" trimmed
  trimmed="${raw#"${raw%%[![:space:]]*}"}"
  trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
  if [[ -n "$trimmed" ]]; then printf '%s' "$raw"; return 0; fi
  if [[ "$(uname -s 2>/dev/null || true)" == "Darwin" ]]; then
    [[ -n "${HOME:-}" ]] && printf '%s/Library/Application Support/engram' "$HOME"
    return
  fi
  if [[ -n "${XDG_DATA_HOME:-}" && "${XDG_DATA_HOME}" == /* ]]; then
    printf '%s/engram' "$XDG_DATA_HOME"
    return 0
  fi
  [[ -n "${HOME:-}" ]] && printf '%s/.local/share/engram' "$HOME"
}

# Classifies a failed or non-ok engram envelope into an OP5 emptyReason value.
engram_log_classify_error() {
  local code
  code="$(jq -r 'if .ok == false then .error.code // "" else "" end' <<<"${1:-}" 2>/dev/null || true)"
  if [[ "$code" == "unregistered_root" ]]; then printf 'unregistered'
  elif [[ "$code" =~ ^[A-Za-z0-9_.-]{1,64}$ ]]; then printf 'error:%s' "$code"
  else printf 'error:invalid_json'
  fi
}

# Builds the JSON log line with jq using scoped locals from `engram_log_hook`. The raw event goes to
# jq on stdin only, so prompt and tool content never reach a process list.
_engram_log_build_jq() {
  printf '%s' "$payload" | jq -Rsc --arg t "$ts" --arg harness "$harness" --arg hook "$hook" \
    --arg session_arg "$session_arg" --arg env_session "$env_session" --arg subagent_arg "$subagent_arg" \
    --argjson bytes "$bytes" --arg empty_reason "$empty_reason" --arg truncation "$truncation" \
    --arg ids_raw "$ids_raw" '
    ((try fromjson catch null) | if type == "object" then . else null end) as $p
    | (if $session_arg != "" then $session_arg
       elif ($p != null and ($p.session_id | type == "string" and length > 0)) then $p.session_id
       elif ($p != null and ($p.conversationId | type == "string" and length > 0)) then $p.conversationId
       elif $env_session != "" then $env_session else null end) as $session
    | (if ($session | type == "string" and test("\\A[A-Za-z0-9_.:-]{1,128}\\z")) then $session else null end) as $session
    | (if $subagent_arg == "true" then true
       elif $subagent_arg == "false" then false
       elif $subagent_arg == "null" then null
       elif $p == null then null
       elif (($p.agent_id | type == "string" and length > 0) or ($p.agent_type | type == "string" and length > 0)) then true
       elif ($harness == "claude-code" or $harness == "claude" or ($p | has("agent_id")) or ($p | has("agent_type"))) then false
       else null end) as $subagent
    | (if $ids_raw == "" then []
       elif ($ids_raw | startswith("[")) then
         ((try ($ids_raw | fromjson) catch []) | if type == "array" then [.[] | select(type == "string" and test("\\A[A-Z]{1,4}-[0-9a-f]{8}\\z"))] else [] end)[:64]
       else ([$ids_raw | splits("[, \\t\\r\\n]+") | select(test("\\A[A-Z]{1,4}-[0-9a-f]{8}\\z"))])[:64] end) as $ids
    | {t: $t, harness: $harness, hook: $hook, session: $session, subagent: $subagent,
       bytes: $bytes, emptyReason: (if $empty_reason == "" then null else $empty_reason end),
       truncation: $truncation, ids: $ids}'
}

# Builds a sanitized JSON log line when `jq` is unavailable (fields pre-validated by engram_log_hook).
_engram_log_build_fallback() {
  local raw_s="${session_arg:-$env_session}" sess_json="null" empty_json="null" sub_json="null"
  if [[ "$raw_s" =~ ^[A-Za-z0-9_.:-]{1,128}$ ]]; then sess_json="\"$raw_s\""; fi
  [[ -z "$empty_reason" ]] || empty_json="\"$empty_reason\""
  if [[ "$subagent_arg" == "true" || "$subagent_arg" == "false" ]]; then sub_json="$subagent_arg"; fi
  printf '{"t":"%s","harness":"%s","hook":"%s","session":%s,"subagent":%s,"bytes":%s,"emptyReason":%s,"truncation":"%s","ids":[]}' \
    "$ts" "$harness" "$hook" "$sess_json" "$sub_json" "$bytes" "$empty_json" "$truncation"
}

# True when `$1` exists and its mode grants no group/other permission bits.
_engram_log_private_mode() {
  local mode
  mode="$(stat -c '%a' -- "$1" 2>/dev/null || stat -f '%Lp' -- "$1" 2>/dev/null)" || return 1
  [[ "$mode" =~ ^[0-7]+$ ]] || return 1
  (( (8#$mode & 077) == 0 ))
}

# Dir/file safety (symlink, owner, mode); re-run after the lock wait to close the swap window.
_engram_log_target_safe() {
  [[ -d "$log_dir" && ! -L "$log_dir" && -O "$log_dir" ]] || return 1
  _engram_log_private_mode "$log_dir" || return 1
  [[ ! -L "$log_file" ]] || return 1
  [[ ! -e "$log_file" || ( -f "$log_file" && -O "$log_file" ) ]] || return 1
  [[ ! -e "$log_file" ]] || _engram_log_private_mode "$log_file" || return 1
}

# Creates `<data_dir>/logs` (0700), rotates `hooks.jsonl` at 1 MiB to `.1`, and appends one line (0600).
# Skips unsafe targets (symlink, foreign owner, any group/other bits); never changes existing modes.
# Appends and rotation run under flock (1 s wait, skip on timeout); without flock, one printf per line.
_engram_log_write_line() {
  local data_dir="$1" line="$2"
  local log_dir="$data_dir/logs" log_file="$data_dir/logs/hooks.jsonl" lock_file="$data_dir/logs/.hooks.lock"
  local size file_existed=0
  ((${#line} <= ENGRAM_LOG_MAX_LINE_BYTES)) || return 0
  umask 077
  if [[ -e "$log_dir" || -L "$log_dir" ]]; then
    _engram_log_target_safe || return 0
  else
    mkdir -p -- "$log_dir" || return 0
    chmod 0700 -- "$log_dir" 2>/dev/null || true
  fi
  if command -v flock >/dev/null 2>&1; then
    [[ ! -L "$lock_file" ]] || return 0
    if [[ -e "$lock_file" ]]; then
      [[ -f "$lock_file" && -O "$lock_file" ]] || return 0
      _engram_log_private_mode "$lock_file" || return 0
    fi
    exec 9>>"$lock_file" || return 0
    flock -w 1 9 || return 0
    _engram_log_target_safe || return 0
  fi
  [[ ! -f "$log_file" ]] || file_existed=1
  if [[ -f "$log_file" ]]; then
    size="$(stat -c '%s' "$log_file" 2>/dev/null || stat -f '%z' "$log_file" 2>/dev/null || wc -c <"$log_file" 2>/dev/null || printf '0')"
    size="${size//[^0-9]/}"
    if [[ -n "$size" ]] && ((size >= ENGRAM_LOG_ROTATE_BYTES)); then
      [[ ! -L "${log_file}.1" && ! -d "${log_file}.1" ]] || return 0
      mv -f -- "$log_file" "${log_file}.1" 2>/dev/null || [[ ! -e "$log_file" ]] || return 0
      file_existed=0
    fi
  fi
  printf '%s\n' "$line" >>"$log_file" || return 0
  ((file_existed == 1)) || chmod 0600 -- "$log_file" 2>/dev/null || true
}

# Appends one content-free JSON line to `<data_dir>/logs/hooks.jsonl` when `ENGRAM_CMDLOG=on`.
engram_log_hook() {
  [[ "${ENGRAM_CMDLOG:-}" == "on" ]] || return 0
  (
    local harness="${1:-unknown}" hook="${2:-unknown}" bytes="${3:-0}"
    local empty_reason="${4:-}" truncation="${5:-none}" ids_raw="${6:-}"
    local session_arg="${7:-${ENGRAM_LOG_SESSION:-}}" subagent_arg="${8:-${ENGRAM_LOG_SUBAGENT:-}}"
    local env_session="${ENGRAM_SESSION:-${CLAUDE_SESSION_ID:-}}" payload="${engram_log_payload:-}"
    local ts data_dir line builder
    ((${#payload} <= 65536)) || payload=""
    case "$harness" in claude-code|claude|codex|pi|antigravity|unknown) ;; *) harness="unknown" ;; esac
    case "$hook" in
      SessionStart:context|SessionStart:handoff-start|PostToolUse:match) ;;
      PostToolUse:queue|PreInvocation:match|Stop:checkpoint) ;;
      SessionStart:lifecycle|UserPromptSubmit:lifecycle|PreToolUse:lifecycle|PostToolUse:lifecycle) ;;
      Stop:lifecycle|StopFailure:lifecycle|SessionEnd:lifecycle|unknown:lifecycle) ;;
      *) hook="unknown" ;;
    esac
    case "$truncation" in none|boot_budget|block_cap|handoff_cut) ;; *) truncation="none" ;; esac
    if [[ -n "$empty_reason" && ! "$empty_reason" =~ ^(off|no_jq|no_binary|unregistered|timeout|no_data|error:[A-Za-z0-9_.-]{1,64})$ ]]; then
      empty_reason=""
    fi
    if [[ "$bytes" =~ ^[0-9]+$ ]]; then bytes=$((10#$bytes)); else bytes=0; fi
    ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')" || exit 0
    data_dir="$(_engram_log_data_dir)" || exit 0
    builder=_engram_log_build_fallback
    command -v jq >/dev/null 2>&1 && builder=_engram_log_build_jq
    line="$("$builder")" || exit 0
    # Validated fields are ASCII, so character count equals byte count; drop ids to fit the cap.
    if ((${#line} > ENGRAM_LOG_MAX_LINE_BYTES)); then
      ids_raw=""
      line="$("$builder")" || exit 0
    fi
    [[ -n "$line" ]] && _engram_log_write_line "$data_dir" "$line"
  ) >/dev/null 2>&1 || true
  return 0
}
