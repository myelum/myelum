#!/usr/bin/env bash
# Opt-in Claude Code SessionEnd auto-checkpoint hook adapter for Engram.
# Saves a tier-auto checkpoint of the dirty worktree on SessionEnd unless
# ENGRAM_AUTO_CHECKPOINT=off. Never injects model context and always exits 0.
set -euo pipefail

readonly CHECKPOINT_TIMEOUT_SECS=5
# A checkpoint that ignores TERM is killed this much later.
readonly CHECKPOINT_KILL_AFTER_SECS=0.5

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Optional hook logger (OP5); a missing logger must never change hook behaviour.
# shellcheck source-path=SCRIPTDIR source=../lib/engram-log.sh
source "$script_dir/../lib/engram-log.sh" 2>/dev/null || true
# Shared myelum-first binary launcher (falls back to legacy engram).
# shellcheck source-path=SCRIPTDIR source=../lib/myelum.sh
source "$script_dir/../lib/myelum.sh" 2>/dev/null || true

EVENT_NAME=""
SESSION_ID=""
# Why this run did less than asked, for the hook log; empty for a normal run.
LOG_REASON=""

# Logs this run once (reason `$1` when given), prints the empty hook result and exits 0.
finish() {
  [ -z "${1-}" ] || LOG_REASON="$1"
  if declare -F engram_log_hook >/dev/null 2>&1; then
    # Not a command prefix: that would put the raw event in every child's environment.
    engram_log_payload="$RAW_PAYLOAD"
    ENGRAM_LOG_SESSION="$SESSION_ID" \
      engram_log_hook claude-code "${EVENT_NAME:-unknown}:lifecycle" 0 "$LOG_REASON" none "" || true
  fi
  printf '{}\n'
  exit 0
}

# Drain stdin bounded to 64 KiB cleanly even on no-op exit.
RAW_PAYLOAD="$(head -c 65536 || true)"
if [ "${ENGRAM_AUTO_CHECKPOINT-}" = "off" ]; then
  finish off
fi

{ declare -F myelum_resolve_memory_cmd >/dev/null 2>&1 && myelum_resolve_memory_cmd; } || finish no_binary
command -v jq >/dev/null 2>&1 || finish no_jq

# Extract ONLY minimal lifecycle fields; drop prompts, tool inputs, and unrelated vendor fields.
EVENT_NAME="$(printf '%s' "$RAW_PAYLOAD" | jq -r '.hook_event_name // .event // ""' 2>/dev/null || true)"
SESSION_ID="$(printf '%s' "$RAW_PAYLOAD" | jq -r '.session_id // ""' 2>/dev/null || true)"
SESSION_ID="${SESSION_ID:-${CLAUDE_SESSION_ID:-}}"
[ "$EVENT_NAME" = "SessionEnd" ] || finish off
CWD_VAL="$(printf '%s' "$RAW_PAYLOAD" | jq -r '.cwd // ""' 2>/dev/null || true)"

# SessionEnd: saves a tier-auto checkpoint of the dirty worktree (H7). The worktree must be named by
# ENGRAM_ROOT or the payload, so a stray PWD never writes another project's ledger. Never fails.
auto_checkpoint() {
  local root="${ENGRAM_ROOT:-$CWD_VAL}" out="" rc=0 args
  if [ -z "$root" ] || [[ ! "$SESSION_ID" =~ ^[A-Za-z0-9_-]{1,128}$ ]]; then
    LOG_REASON="no_data"
    return 0
  fi
  command -v timeout >/dev/null 2>&1 || { LOG_REASON="no_binary" && return 0; }
  args=(--root "$root" handoff save --auto "--session=$SESSION_ID")
  [ -z "${ENGRAM_STORY-}" ] || args+=("--story=$ENGRAM_STORY")
  # Grok Build sets ENGRAM_HARNESS=grok-build before reusing this hook. Claude Code leaves it unset.
  out="$(ENGRAM_SESSION="$SESSION_ID" ENGRAM_HARNESS="${ENGRAM_HARNESS:-claude-code}" \
    timeout -k "$CHECKPOINT_KILL_AFTER_SECS" "$CHECKPOINT_TIMEOUT_SECS" "${MYELUM_MEMORY_CMD[@]}" "${args[@]}" \
    2>/dev/null </dev/null)" || rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    LOG_REASON="timeout"
  elif ! jq -e '.ok == true' <<<"$out" >/dev/null 2>&1; then
    LOG_REASON="$(declare -F engram_log_classify_error >/dev/null 2>&1 \
      && engram_log_classify_error "$out" || printf 'error:unknown')"
  fi
}

auto_checkpoint
finish
