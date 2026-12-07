#!/usr/bin/env bash
# Opt-in Claude Code lifecycle hook adapter for Engram (`docs/ARCHITECTURE.md:119-129`).
# Leases are a strict no-op unless ENGRAM_STORY is set; SessionEnd also saves a tier-auto checkpoint
# unless ENGRAM_AUTO_CHECKPOINT=off. Never injects model context, never guesses story IDs.
set -euo pipefail

# Deadline of one claim or heartbeat; one that ignores TERM is killed after the grace.
readonly REQUEST_TIMEOUT_SECS=5
readonly REQUEST_KILL_AFTER_SECS=0.5
readonly CHECKPOINT_TIMEOUT_SECS=5
# A checkpoint that ignores TERM is killed this much later.
readonly CHECKPOINT_KILL_AFTER_SECS=0.5
# TERM then KILL for the release attempts; with the 1 s lock wait, release takes at most 3 s.
readonly RELEASE_TIMEOUT_SECS=1.5
readonly RELEASE_KILL_AFTER_SECS=0.5

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Optional hook logger (OP5); a missing logger must never change hook behaviour.
# shellcheck source-path=SCRIPTDIR source=../lib/engram-log.sh
source "$script_dir/../lib/engram-log.sh" 2>/dev/null || true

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
if [ -z "${ENGRAM_STORY-}" ] && [ "${ENGRAM_AUTO_CHECKPOINT-}" = "off" ]; then
  finish off
fi

ENGRAM_BIN="${ENGRAM_BIN:-engram}"
command -v "$ENGRAM_BIN" >/dev/null 2>&1 || finish no_binary
command -v jq >/dev/null 2>&1 || finish no_jq

# Extract ONLY minimal lifecycle fields; drop prompts, tool inputs, and unrelated vendor fields.
EVENT_NAME="$(printf '%s' "$RAW_PAYLOAD" | jq -r '.hook_event_name // .event // ""' 2>/dev/null || true)"
SESSION_ID="$(printf '%s' "$RAW_PAYLOAD" | jq -r '.session_id // ""' 2>/dev/null || true)"
SESSION_ID="${SESSION_ID:-${CLAUDE_SESSION_ID:-}}"
# Without the lease opt-in only SessionEnd (the checkpoint) has anything to do.
[ -n "${ENGRAM_STORY-}" ] || [ "$EVENT_NAME" = "SessionEnd" ] || finish off
CWD_VAL="$(printf '%s' "$RAW_PAYLOAD" | jq -r '.cwd // ""' 2>/dev/null || true)"
MODEL_VAL="$(printf '%s' "$RAW_PAYLOAD" | jq -r '.model // ""' 2>/dev/null || true)"
TURN_VAL="$(printf '%s' "$RAW_PAYLOAD" | jq -r '.turn_id // ""' 2>/dev/null || true)"

# SessionEnd: saves a tier-auto checkpoint of the dirty worktree (H7). The worktree must be named by
# ENGRAM_ROOT or the payload, so a stray PWD never writes another project's ledger. Never fails.
auto_checkpoint() {
  local root="${ENGRAM_ROOT:-$CWD_VAL}" out="" rc=0 args
  [ "${ENGRAM_AUTO_CHECKPOINT-}" != "off" ] || return 0
  if [ -z "$root" ] || [[ ! "$SESSION_ID" =~ ^[A-Za-z0-9_-]{1,128}$ ]]; then
    LOG_REASON="no_data"
    return 0
  fi
  command -v timeout >/dev/null 2>&1 || { LOG_REASON="no_binary" && return 0; }
  args=(--root "$root" handoff save --auto "--session=$SESSION_ID")
  [ -z "${ENGRAM_STORY-}" ] || args+=("--story=$ENGRAM_STORY")
  # Grok Build sets ENGRAM_HARNESS=grok-build before reusing this hook. Claude Code leaves it unset.
  out="$(ENGRAM_SESSION="$SESSION_ID" ENGRAM_HARNESS="${ENGRAM_HARNESS:-claude-code}" \
    timeout -k "$CHECKPOINT_KILL_AFTER_SECS" "$CHECKPOINT_TIMEOUT_SECS" "$ENGRAM_BIN" "${args[@]}" \
    2>/dev/null </dev/null)" || rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    LOG_REASON="timeout"
  elif ! jq -e '.ok == true' <<<"$out" >/dev/null 2>&1; then
    LOG_REASON="$(declare -F engram_log_classify_error >/dev/null 2>&1 \
      && engram_log_classify_error "$out" || printf 'error:unknown')"
  fi
}

if [ -z "${ENGRAM_STORY-}" ]; then
  auto_checkpoint
  finish
fi

STORY="$ENGRAM_STORY"
ROOT_DIR="${ENGRAM_ROOT:-${CWD_VAL:-$PWD}}"
MODEL_VAL="${MODEL_VAL:-${ENGRAM_MODEL:-unknown}}"
[ -n "$MODEL_VAL" ] || MODEL_VAL="unknown"
[ -n "$SESSION_ID" ] || finish no_data
# A lease request without a deadline could hang the session, so none is sent without `timeout`; a
# held lease expires by TTL. The SessionEnd checkpoint needs `timeout` too.
command -v timeout >/dev/null 2>&1 || finish no_binary

STATE_ROOT="${ENGRAM_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/engram}/adapter-state"
(umask 077 && mkdir -p "$STATE_ROOT") 2>/dev/null || finish error:state
if [ ! -d "$STATE_ROOT" ] || [ -L "$STATE_ROOT" ] || [ ! -O "$STATE_ROOT" ]; then
  finish error:state
fi
chmod 0700 "$STATE_ROOT" 2>/dev/null || true

sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | cut -c1-32
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | cut -c1-32
  else
    openssl dgst -sha256 | awk '{print substr($NF, 1, 32)}'
  fi
}

# Default `claude` keeps existing state files. Grok Build sets ENGRAM_CLAIM_HARNESS=grok-build.
CLAIM_HARNESS="${ENGRAM_CLAIM_HARNESS:-claude}"
STATE_KEY="$(printf '%s:%s:%s' "$CLAIM_HARNESS" "$SESSION_ID" "$STORY" | sha256_hex)"
STATE_FILE="$STATE_ROOT/${STATE_KEY}.json"
LOCK_FILE="$STATE_ROOT/${STATE_KEY}.lock"

gen_uuid() {
  if [ -r /proc/sys/kernel/random/uuid ]; then
    cat /proc/sys/kernel/random/uuid
  else
    python3 -c 'import uuid; print(uuid.uuid4())'
  fi
}

deterministic_uuid() {
  local seed="$1"
  local hex
  hex="$(printf '%s' "$seed" | sha256_hex)"
  printf '%s-%s-4%s-8%s-%s' \
    "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "${hex:17:3}" "${hex:20:12}"
}

save_state() {
  local tmp="${STATE_FILE}.tmp.$$"
  umask 077
  printf '%s\n' "$1" > "$tmp"
  mv -f "$tmp" "$STATE_FILE"
}

# shellcheck disable=SC2329 # called in release_fence's child shell
run_engram_req() {
  local req_json="$1"
  printf '%s' "$req_json" | "$ENGRAM_BIN" --root "$ROOT_DIR" request 2>/dev/null || true
}

# `run_engram_req` under its own deadline, for claim and heartbeat.
# Release must not use it: a nested `timeout` would leave release_fence's process group.
run_bounded_req() {
  printf '%s' "$1" | timeout -k "$REQUEST_KILL_AFTER_SECS" "$REQUEST_TIMEOUT_SECS" \
    "$ENGRAM_BIN" --root "$ROOT_DIR" request 2>/dev/null || true
}

do_heartbeat() {
  local state="$1"
  local now="$2"
  local force="$3"
  local claim_id run_id last_at beat_seq pending_seq pending_model stored_root
  claim_id="$(printf '%s' "$state" | jq -r '.claimId // ""')"
  [ -n "$claim_id" ] || return 0
  stored_root="$(printf '%s' "$state" | jq -r '.root // ""')"
  [ -z "${ENGRAM_ROOT-}" ] && [ -n "$stored_root" ] && ROOT_DIR="$stored_root"
  run_id="$(printf '%s' "$state" | jq -r '.run')"
  last_at="$(printf '%s' "$state" | jq -r '.lastBeatAt // 0')"
  beat_seq="$(printf '%s' "$state" | jq -r '.beatSeq // 0')"
  pending_seq="$(printf '%s' "$state" | jq -r '.pendingBeatSeq // 0')"
  pending_model="$(printf '%s' "$state" | jq -r '.pendingBeatModel // ""')"

  local send_seq send_model
  if [ "$pending_seq" -gt 0 ]; then
    send_seq="$pending_seq"
    send_model="${pending_model:-$MODEL_VAL}"
  else
    if [ "$force" != "1" ] && [ $((now - last_at)) -lt 20 ]; then
      return 0
    fi
    send_seq=$((beat_seq + 1))
    send_model="$MODEL_VAL"
    state="$(printf '%s' "$state" | jq -c --argjson s "$send_seq" --arg m "$send_model" \
      '.pendingBeatSeq=$s | .pendingBeatModel=$m')"
    save_state "$state"
  fi

  local req resp ok err_code
  req="$(jq -cn --arg st "$STORY" --arg cid "$claim_id" --arg r "$run_id" \
    --argjson seq "$send_seq" --arg m "$send_model" \
    '{v:1,op:"heartbeat",args:{story:$st,claimId:$cid,run:$r,beatSeq:$seq,model:$m}}')"
  resp="$(run_bounded_req "$req")"
  ok="$(printf '%s' "$resp" | jq -r '.ok // false' 2>/dev/null || echo false)"
  if [ "$ok" = "true" ]; then
    state="$(printf '%s' "$state" | jq -c --argjson seq "$send_seq" --argjson t "$now" --arg m "$send_model" \
      '.beatSeq=$seq | .lastBeatAt=$t | .model=$m | .pendingBeatSeq=0 | .pendingBeatModel=""')"
    save_state "$state"
  else
    err_code="$(printf '%s' "$resp" | jq -r '.error.code // ""' 2>/dev/null || true)"
    if [ "$err_code" = "lease_lost" ]; then
      state="$(printf '%s' "$state" | jq -c \
        '.claimId="" | .claimAttempt=((.claimAttempt // 0) + 1) | .beatSeq=0 | .pendingBeatSeq=0 | .pendingBeatModel=""')"
      save_state "$state"
    fi
  fi
}

# Sends release request `$1`, retrying a retryable failure twice. Always succeeds: the lease expires
# by TTL, and SessionEnd must go on to the checkpoint.
# shellcheck disable=SC2329 # called in release_fence's child shell
release_attempts() {
  local resp retryable attempt
  for attempt in 1 2 3; do
    resp="$(run_engram_req "$1")"
    retryable="$(printf '%s' "$resp" | jq -r '.error.retryable // false' 2>/dev/null || echo false)"
    [ "$retryable" = "true" ] || return 0
    [ "$attempt" -lt 3 ] && sleep 0.1
  done
  return 0
}

release_fence() {
  local claim_id="$1" run_id="$2" req_id req
  req_id="$(deterministic_uuid "${CLAIM_HARNESS}:release:${run_id}:${claim_id}")"
  req="$(jq -cn --arg st "$STORY" --arg cid "$claim_id" --arg r "$run_id" --arg rid "$req_id" \
    '{v:1,op:"release",args:{story:$st,claimId:$cid,run:$r,requestId:$rid}}')"
  # One deadline for every attempt: timeout signals its whole process group, engram included.
  export -f release_attempts run_engram_req
  # shellcheck disable=SC2016 # the child shell expands its own argument
  ENGRAM_BIN="$ENGRAM_BIN" ROOT_DIR="$ROOT_DIR" \
    timeout -k "$RELEASE_KILL_AFTER_SECS" "$RELEASE_TIMEOUT_SECS" \
    "$BASH" -c 'release_attempts "$1"' release "$req" >/dev/null 2>&1 || true
}

handle_event() {
  local now state run_id claim_id claim_attempt stored_model stored_root turn_id req_id req resp new_cid
  now="$(date +%s)"
  if [ -f "$STATE_FILE" ]; then
    state="$(cat "$STATE_FILE")"
  else
    run_id="$(gen_uuid)"
    state="$(jq -cn --arg r "$run_id" --arg s "$SESSION_ID" --arg st "$STORY" \
      --arg root "$ROOT_DIR" --arg m "$MODEL_VAL" \
      '{run:$r,session:$s,story:$st,root:$root,model:$m,claimId:"",claimAttempt:0,beatSeq:0,lastBeatAt:0,pendingBeatSeq:0,pendingBeatModel:""}')"
  fi

  case "$EVENT_NAME" in
    SessionStart)
      state="$(printf '%s' "$state" | jq -c --arg root "$ROOT_DIR" --arg m "$MODEL_VAL" \
        '.root=$root | (if $m != "unknown" then .model=$m else . end)')"
      save_state "$state"
      ;;
    UserPromptSubmit)
      claim_id="$(printf '%s' "$state" | jq -r '.claimId // ""')"
      stored_model="$(printf '%s' "$state" | jq -r '.model // "unknown"')"
      [ "$MODEL_VAL" = "unknown" ] && MODEL_VAL="$stored_model"
      if [ -n "$claim_id" ]; then
        # Probe fence liveness on resume; if lease expired or was revoked, reacquire immediately below.
        do_heartbeat "$state" "$now" "1"
        [ -f "$STATE_FILE" ] && state="$(cat "$STATE_FILE")"
        claim_id="$(printf '%s' "$state" | jq -r '.claimId // ""')"
      fi
      if [ -z "$claim_id" ]; then
        run_id="$(printf '%s' "$state" | jq -r '.run')"
        claim_attempt="$(printf '%s' "$state" | jq -r '.claimAttempt // 0')"
        stored_root="$(printf '%s' "$state" | jq -r '.root // ""')"
        ROOT_DIR="${ENGRAM_ROOT:-${CWD_VAL:-${stored_root:-$PWD}}}"
        turn_id="${TURN_VAL:-prompt-${now}-${claim_attempt}}"
        req_id="$(deterministic_uuid "${CLAIM_HARNESS}:claim:${run_id}:${SESSION_ID}:${STORY}:${turn_id}:${claim_attempt}")"
        req="$(jq -cn --arg st "$STORY" --arg rid "$req_id" --arg r "$run_id" \
          --arg t "$turn_id" --arg s "$SESSION_ID" --arg m "$MODEL_VAL" --arg h "$CLAIM_HARNESS" \
          '{v:1,op:"claim",args:{story:$st,requestId:$rid,run:$r,turn:$t,session:$s,harness:$h,model:$m,leaseMode:"event"}}')"
        resp="$(run_bounded_req "$req")"
        if [ "$(printf '%s' "$resp" | jq -r '.ok // false' 2>/dev/null || echo false)" = "true" ]; then
          new_cid="$(printf '%s' "$resp" | jq -r '.data.claimId')"
          state="$(printf '%s' "$state" | jq -c --arg cid "$new_cid" --argjson t "$now" \
            --arg m "$MODEL_VAL" --arg root "$ROOT_DIR" \
            '.claimId=$cid | .root=$root | .beatSeq=0 | .lastBeatAt=$t | .model=$m | .pendingBeatSeq=0 | .pendingBeatModel=""')"
          save_state "$state"
        fi
      fi
      ;;
    PreToolUse|PostToolUse|Stop|StopFailure)
      # Stop/StopFailure end a turn, NEVER release the claim (`ARCHITECTURE.md:123`).
      stored_model="$(printf '%s' "$state" | jq -r '.model // "unknown"')"
      [ "$MODEL_VAL" = "unknown" ] && MODEL_VAL="$stored_model"
      do_heartbeat "$state" "$now" "0"
      ;;
    SessionEnd)
      # Release ONLY the exact recorded fence for this (run, session, story); never release by story alone.
      claim_id="$(printf '%s' "$state" | jq -r '.claimId // ""')"
      run_id="$(printf '%s' "$state" | jq -r '.run // ""')"
      stored_root="$(printf '%s' "$state" | jq -r '.root // ""')"
      [ -z "${ENGRAM_ROOT-}" ] && [ -n "$stored_root" ] && ROOT_DIR="$stored_root"
      if [ -n "$claim_id" ] && [ -n "$run_id" ]; then
        release_fence "$claim_id" "$run_id"
      fi
      rm -f "$STATE_FILE"
      ;;
    *)
      ;;
  esac
}

# Serialize callbacks per (harness, session, story) fence via flock (or mkdir lock on macOS).
# SessionEnd's wait is part of its release budget, so it is shorter.
LOCK_WAIT_SECS=4
[ "$EVENT_NAME" != "SessionEnd" ] || LOCK_WAIT_SECS=1
if command -v flock >/dev/null 2>&1; then
  (
    flock -w "$LOCK_WAIT_SECS" 9 || exit 0
    handle_event
  ) 9>"$LOCK_FILE"
else
  LOCK_DIR="${LOCK_FILE}.d"
  TRIES=0
  while ! mkdir "$LOCK_DIR" 2>/dev/null; do
    TRIES=$((TRIES + 1))
    if [ "$TRIES" -ge $((LOCK_WAIT_SECS * 10)) ]; then
      [ "$EVENT_NAME" != "SessionEnd" ] || auto_checkpoint
      finish timeout
    fi
    sleep 0.1
  done
  trap 'rmdir "$LOCK_DIR" 2>/dev/null || true' EXIT
  handle_event
  rmdir "$LOCK_DIR" 2>/dev/null || true
  trap - EXIT
fi

# After the fenced release, outside the fence lock.
[ "$EVENT_NAME" != "SessionEnd" ] || auto_checkpoint
finish
