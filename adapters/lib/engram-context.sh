#!/usr/bin/env bash
# Shared SessionStart context hook for Claude Code and Codex (`docs/ARCHITECTURE.md` v1.5).
# Prints a bounded engram boot packet as hook `additionalContext`; prints `{}` on any failure or
# empty ledger and always exits 0. Opt out with ENGRAM_CONTEXT=off. Booting is read-only; only with
# ENGRAM_AUTO_INIT=on is an unregistered worktree first registered by `engram init --auto` (D13),
# and that run says so even when the ledger is empty.
set -euo pipefail

readonly BUDGET_TOKENS=1500
readonly MAX_RETRY_TOKENS=2500
readonly BOOT_TIMEOUT_SECS=5
readonly INIT_TIMEOUT_SECS=5
# A boot or `init` that ignores TERM is killed this much later.
readonly KILL_AFTER_SECS=0.5
readonly GIT_TIMEOUT_SECS=2
readonly TOTAL_DEADLINE_SECS=8
readonly MAX_BLOCK_BYTES=9600
readonly MAX_STDIN_BYTES=65536

lib_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
deadline=$((SECONDS + TOTAL_DEADLINE_SECS))
engram_log_payload=""
log_harness="${ENGRAM_HARNESS:-unknown}"
boot_env=""
boot_reason=""

# Optional hook logger (OP5); missing logger must never alter hook output.
# shellcheck source-path=SCRIPTDIR source=engram-log.sh
source "$lib_dir/engram-log.sh" 2>/dev/null || true

log_hook_run() {
  declare -F engram_log_hook >/dev/null 2>&1 \
    && engram_log_hook "$log_harness" "SessionStart:context" "$1" "$2" "$3" "$4" || true
}

emit_empty() {
  log_hook_run 0 "${1:-error:unknown}" "none" ""
  printf '{}\n'
  exit 0
}

# step_limit and main_worktree_of.
# shellcheck source-path=SCRIPTDIR source=engram-git.sh
source "$lib_dir/engram-git.sh" 2>/dev/null || emit_empty "error:missing_helper"
# Shared myelum-first binary launcher (falls back to legacy engram).
# shellcheck source-path=SCRIPTDIR source=myelum.sh
source "$lib_dir/myelum.sh" 2>/dev/null || emit_empty "error:missing_helper"

# Runs one read-only boot at `$1` with token budget `$2`; populates `boot_env` and `boot_reason`.
run_boot() {
  local limit args rc=0
  boot_env=""
  boot_reason=""
  if ! limit="$(step_limit "$BOOT_TIMEOUT_SECS")"; then boot_reason="timeout"; return 1; fi
  args=(--root "$1" --read-only boot --budget "$2")
  boot_env="$(timeout -k "$KILL_AFTER_SECS" "$limit" "${MYELUM_MEMORY_CMD[@]}" "${args[@]}" \
    2>/dev/null </dev/null)" || rc=$?
  if ((rc == 124 || rc == 137)); then boot_env=""; boot_reason="timeout"; return 1; fi
  if [[ -z "$boot_env" ]]; then boot_reason="error:exit_${rc}"; return 1; fi
}

# Boots `$1`, retrying once with neededTokens (<= MAX_RETRY_TOKENS) when pins do not fit.
boot_with_retry() {
  local root="$1" code needed
  run_boot "$root" "$BUDGET_TOKENS" || return 1
  code="$(jq -r 'if .ok == false then .error.code // "" else "" end' <<<"$boot_env" 2>/dev/null)" \
    || { boot_reason="error:invalid_json"; return 1; }
  if [[ "$code" == "pins_over_budget" || "$code" == "budget_too_small" ]]; then
    needed="$(jq -r '.error.details.neededTokens // 0' <<<"$boot_env" 2>/dev/null)" \
      || { boot_reason="error:$code"; return 1; }
    if [[ ! "$needed" =~ ^[0-9]{1,9}$ ]] || ((needed <= BUDGET_TOKENS)); then
      boot_reason="error:$code"
      return 1
    fi
    if ((needed > MAX_RETRY_TOKENS)); then needed="$MAX_RETRY_TOKENS"; fi
    run_boot "$root" "$needed" || return 1
  fi
}

# Opt-in auto-init of the worktree holding `$1`. True only when engram registered it just now; a
# skip, a failure or a timeout leaves the caller on its fallback.
auto_init() {
  local limit out
  [[ "${ENGRAM_AUTO_INIT:-}" == "on" ]] || return 1
  limit="$(step_limit "$INIT_TIMEOUT_SECS")" || return 1
  out="$(timeout -k "$KILL_AFTER_SECS" "$limit" "${MYELUM_MEMORY_CMD[@]}" init --auto --root "$1" \
    2>/dev/null </dev/null)" || return 1
  jq -e '.ok == true and (.data | type == "object" and (has("skipped") | not))' <<<"$out" \
    >/dev/null 2>&1
}

# Logs a non-empty rendered context packet (only invoked when `ENGRAM_CMDLOG=on`).
log_rendered_context() {
  local meta bytes truncation ids
  meta="$(printf '%s\n%s\n' "$1" "$2" | jq -sr '
    .[0] as $env | .[1] as $out | ($out.hookSpecificOutput.additionalContext // "") as $ctx
    | (if ($ctx | test("(^|\n)\\[context adapter cut this block at [0-9]+ bytes\\](\n|$)")) then "block_cap"
       elif $env.truncated == true then "boot_budget" else "none" end) as $trunc
    | ([$env.data.hot // [] | .[] | .id | select(type == "string" and length > 0)
        | select($trunc != "block_cap" or ($ctx | contains("- " + (gsub("[\r\n]+"; " ")) + " [")))][:64]
       | join(",")) as $ids
    | [($ctx | utf8bytelength | tostring), $trunc, $ids] | join("\n")' 2>/dev/null || true)"
  { IFS= read -r bytes || true; IFS= read -r truncation || true; IFS= read -r ids || true; } <<<"$meta"
  log_hook_run "${bytes:-0}" "" "${truncation:-none}" "${ids:-}"
}

main() {
  local payload cwd code note="" initialised="" pair main_root top harness="" handoff_start="" out reason
  while (($# > 0)); do
    case "$1" in
      --harness) (($# > 1)) || break; harness="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  log_harness="${harness:-${ENGRAM_HARNESS:-unknown}}"
  payload="$(head -c "$MAX_STDIN_BYTES" || true)"
  engram_log_payload="$payload"
  [[ "${ENGRAM_CONTEXT:-}" != "off" ]] || emit_empty "off"
  command -v jq >/dev/null 2>&1 || emit_empty "no_jq"
  command -v timeout >/dev/null 2>&1 || emit_empty "no_binary"
  myelum_resolve_memory_cmd || emit_empty "no_binary"

  cwd="$(jq -r '.cwd // "" | strings' <<<"$payload" 2>/dev/null)" || emit_empty "error:bad_stdin"
  [[ -n "$cwd" ]] || cwd="$PWD"
  [[ -d "$cwd" ]] || emit_empty "error:bad_cwd"
  # Claude Code and Grok Build register a second hook for the whole handoff. Other callers
  # keep the summary in this block even when ENGRAM_HANDOFF_START=on (the Pi tests require that).
  if [[ "$harness" == "claude-code" || "$harness" == "grok-build" ]] \
    && [[ "${ENGRAM_HANDOFF_START:-}" == "on" ]]; then
    handoff_start="on"
  fi

  boot_with_retry "$cwd" || emit_empty "$boot_reason"
  code="$(jq -r '.error.code // ""' <<<"$boot_env" 2>/dev/null)" || emit_empty "error:invalid_json"
  if [[ "$code" == "unregistered_root" ]] && auto_init "$cwd"; then
    boot_with_retry "$cwd" || emit_empty "$boot_reason"
    note="engram: initialised $cwd"
    initialised="on"
  elif [[ "$code" == "unregistered_root" ]]; then
    command -v git >/dev/null 2>&1 || emit_empty "unregistered"
    pair="$(main_worktree_of "$cwd")" || { ((SECONDS >= deadline)) && emit_empty "timeout"; emit_empty "unregistered"; }
    main_root="${pair%%$'\n'*}"
    top="${pair#*$'\n'}"
    boot_with_retry "$main_root" || emit_empty "$boot_reason"
    note="This worktree is not registered; run \`engram init --root $top\` before using recall/outline/remember here. Notes below come from the shared ledger of $main_root."
  fi

  if ! jq -ce 'select(.ok == true and (.data | type) == "object")' <<<"$boot_env" >/dev/null 2>&1; then
    reason="$(declare -F engram_log_classify_error >/dev/null 2>&1 && engram_log_classify_error "$boot_env" || printf 'error:unknown')"
    emit_empty "$reason"
  fi
  out="$(jq -c --arg note "$note" --arg initialised "$initialised" \
    --arg handoff_start "$handoff_start" --argjson max_bytes "$MAX_BLOCK_BYTES" \
    -f "$lib_dir/engram-context.jq" <<<"$boot_env" 2>/dev/null)" || emit_empty "error:render"
  [[ "$out" != "{}" ]] || emit_empty "no_data"
  [[ "${ENGRAM_CMDLOG:-}" != "on" ]] || log_rendered_context "$boot_env" "$out"
  printf '%s\n' "$out"
}

main "$@"
