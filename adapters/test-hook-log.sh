#!/usr/bin/env bash
# End-to-end tests for the opt-in hook log (`adapters/lib/engram-log.sh`) wired into
# `adapters/lib/engram-context.sh` and `adapters/lib/engram-handoff-start.sh` (OP5).
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly CONTEXT_HOOK="$script_dir/claude-code/engram-context.sh"
readonly HANDOFF_HOOK="$script_dir/claude-code/engram-handoff-start.sh"
readonly DIRECT_CONTEXT="$script_dir/lib/engram-context.sh"
readonly LOG_LIB="$script_dir/lib/engram-log.sh"
ENGRAM_BIN="${ENGRAM_BIN:-engram}"
export ENGRAM_BIN

tmp="$(mktemp -d)"
cleanup() {
  chmod -R u+rwX -- "$tmp" 2>/dev/null || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT

export ENGRAM_DATA_DIR="$tmp/data"
unset ENGRAM_CMDLOG ENGRAM_CONTEXT ENGRAM_HANDOFF_START ENGRAM_STORY ENGRAM_ROOT \
  ENGRAM_HARNESS ENGRAM_SESSION CLAUDE_SESSION_ID || true

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

hook_with_payload() {
  local script="$1" payload="$2"
  printf '%s' "$payload" | "$script"
}

hook() {
  local script="$1" cwd="$2" session="${3:-sess-main}"
  jq -cn --arg cwd "$cwd" --arg sess "$session" \
    '{hook_event_name:"SessionStart",session_id:$sess,cwd:$cwd,source:"startup"}' \
    | "$script"
}

mode_of() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

last_log() {
  local log_file="${1:-$ENGRAM_DATA_DIR/logs/hooks.jsonl}"
  [[ -f "$log_file" ]] || fail "missing hook log file: $log_file"
  tail -n 1 "$log_file"
}

line_count() {
  local log_file="${1:-$ENGRAM_DATA_DIR/logs/hooks.jsonl}"
  [[ -f "$log_file" ]] || { printf '0'; return; }
  wc -l <"$log_file" | tr -d ' '
}

seed_repo() {
  local repo="$1"
  mkdir -p "$repo"
  "$ENGRAM_BIN" --root "$repo" init >/dev/null
  "$ENGRAM_BIN" --root "$repo" remember --kind invariant --pin --id INV-0a1b2c3d \
    --title "Never ATTACH" --text "SECRET_BODY_DO_NOT_LOG_1" >/dev/null
  "$ENGRAM_BIN" --root "$repo" remember --kind finding --id F-0a1b2c3e \
    --title "Finding One" --text "SECRET_BODY_DO_NOT_LOG_2" >/dev/null
  "$ENGRAM_BIN" --root "$repo" handoff-save --summary "HANDOFF_SECRET_SUMMARY" \
    --next-step "HANDOFF_SECRET_STEP" >/dev/null
}

ensure_repo() {
  [[ -d "$tmp/repo" ]] || seed_repo "$tmp/repo"
}

# Symlinks resolved tools into `$1` so tests can run with a restricted PATH.
tool_bin() {
  local dir="$1" cmd path
  shift
  mkdir -p "$dir"
  for cmd in "$@"; do
    path="$(command -v "$cmd" 2>/dev/null || true)"
    [[ -n "$path" ]] && ln -sf "$path" "$dir/$cmd"
  done
}

# Calls engram_log_hook directly in a subshell (caller presets env/args).
log_direct() {
  # shellcheck source-path=SCRIPTDIR source=lib/engram-log.sh
  ( source "$LOG_LIB"; engram_log_hook "$@" )
}

test_off_by_default_no_file() {
  local repo="$tmp/repo" out
  seed_repo "$repo"

  out="$(hook "$CONTEXT_HOOK" "$repo")"
  jq -e '.hookSpecificOutput.additionalContext | length > 0' <<<"$out" >/dev/null \
    || fail "context hook failed when ENGRAM_CMDLOG unset"
  out="$(hook "$HANDOFF_HOOK" "$repo")"
  jq -e '.hookSpecificOutput.additionalContext | length > 0' <<<"$out" >/dev/null \
    || fail "handoff-start hook failed when ENGRAM_CMDLOG unset"
  [[ ! -e "$ENGRAM_DATA_DIR/logs" ]] || fail "logs dir created while ENGRAM_CMDLOG unset"

  ENGRAM_CMDLOG=off hook "$CONTEXT_HOOK" "$repo" >/dev/null
  ENGRAM_CMDLOG=0 hook "$HANDOFF_HOOK" "$repo" >/dev/null
  [[ ! -e "$ENGRAM_DATA_DIR/logs" ]] || fail "logs dir created while ENGRAM_CMDLOG=off/0"
}

test_on_logs_context_and_handoff_start() {
  local repo="$tmp/repo" out ctx_bytes line dir_mode file_mode
  local log_file="$ENGRAM_DATA_DIR/logs/hooks.jsonl"

  out="$(ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$repo" "sess-main")"
  ctx_bytes="$(jq -r '.hookSpecificOutput.additionalContext | utf8bytelength' <<<"$out")"
  [[ -f "$log_file" ]] || fail "hooks.jsonl not created when ENGRAM_CMDLOG=on"
  dir_mode="$(mode_of "$ENGRAM_DATA_DIR/logs")"
  file_mode="$(mode_of "$log_file")"
  [[ "$dir_mode" == "700" ]] || fail "expected logs dir mode 700, got $dir_mode"
  [[ "$file_mode" == "600" ]] || fail "expected hooks.jsonl mode 600, got $file_mode"
  [[ "$(line_count "$log_file")" == "1" ]] || fail "expected 1 line, got $(line_count "$log_file")"

  line="$(last_log "$log_file")"
  jq -e --argjson bytes "$ctx_bytes" '
    (.t | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))
    and .harness == "claude-code"
    and .hook == "SessionStart:context"
    and .session == "sess-main"
    and .subagent == false
    and .bytes == $bytes
    and .emptyReason == null
    and .truncation == "none"
    and (.ids | index("INV-0a1b2c3d") != null and index("F-0a1b2c3e") != null)
  ' <<<"$line" >/dev/null || fail "context log line mismatch: $line"
  [[ "$line" != *"SECRET_BODY_DO_NOT_LOG"* && "$line" != *"HANDOFF_SECRET"* ]] \
    || fail "stored content leaked into hook log: $line"

  out="$(ENGRAM_CMDLOG=on hook "$HANDOFF_HOOK" "$repo" "sess-main")"
  ctx_bytes="$(jq -r '.hookSpecificOutput.additionalContext | utf8bytelength' <<<"$out")"
  [[ "$(line_count "$log_file")" == "2" ]] || fail "expected 2 lines, got $(line_count "$log_file")"
  line="$(last_log "$log_file")"
  jq -e --argjson bytes "$ctx_bytes" '
    .harness == "claude-code"
    and .hook == "SessionStart:handoff-start"
    and .session == "sess-main"
    and .subagent == false
    and .bytes == $bytes
    and .emptyReason == null
    and .truncation == "none"
    and .ids == []
  ' <<<"$line" >/dev/null || fail "handoff-start log line mismatch: $line"
  [[ "$line" != *"HANDOFF_SECRET"* ]] || fail "handoff content leaked into hook log: $line"
}

test_subagent_detection() {
  local repo="$tmp/repo" line payload
  local log_file="$ENGRAM_DATA_DIR/logs/hooks.jsonl"

  payload="$(jq -cn --arg cwd "$repo" '{hook_event_name:"SessionStart",session_id:"s-sub1",cwd:$cwd,agent_id:"agent-42"}')"
  ENGRAM_CMDLOG=on hook_with_payload "$CONTEXT_HOOK" "$payload" >/dev/null
  line="$(last_log "$log_file")"
  jq -e '.subagent == true and .session == "s-sub1"' <<<"$line" >/dev/null \
    || fail "agent_id did not set subagent=true: $line"
  [[ "$line" != *"agent-42"* ]] || fail "agent_id value leaked into log: $line"

  payload="$(jq -cn --arg cwd "$repo" '{hook_event_name:"SessionStart",session_id:"s-sub2",cwd:$cwd,agent_type:"Explore"}')"
  ENGRAM_CMDLOG=on hook_with_payload "$HANDOFF_HOOK" "$payload" >/dev/null
  line="$(last_log "$log_file")"
  jq -e '.subagent == true and .session == "s-sub2"' <<<"$line" >/dev/null \
    || fail "agent_type did not set subagent=true: $line"
  [[ "$line" != *"Explore"* ]] || fail "agent_type value leaked into log: $line"

  payload="$(jq -cn --arg cwd "$repo" '{hook_event_name:"SessionStart",session_id:"s-empty",cwd:$cwd,agent_id:"",agent_type:""}')"
  ENGRAM_CMDLOG=on hook_with_payload "$CONTEXT_HOOK" "$payload" >/dev/null
  line="$(last_log "$log_file")"
  jq -e '.subagent == false' <<<"$line" >/dev/null \
    || fail "empty agent_id/agent_type should yield subagent=false: $line"

  payload="$(jq -cn --arg cwd "$repo" '{hook_event_name:"SessionStart",cwd:$cwd}')"
  ENGRAM_CMDLOG=on ENGRAM_HARNESS=pi hook_with_payload "$DIRECT_CONTEXT" "$payload" >/dev/null
  line="$(last_log "$log_file")"
  jq -e '.harness == "pi" and .subagent == null' <<<"$line" >/dev/null \
    || fail "non-CC harness without agent fields should yield subagent=null: $line"
}

test_empty_reasons() {
  local repo="$tmp/repo" unreg="$tmp/unreg" empty="$tmp/empty" line out
  local log_file="$ENGRAM_DATA_DIR/logs/hooks.jsonl"
  mkdir -p "$unreg" "$empty"
  "$ENGRAM_BIN" --root "$empty" init >/dev/null

  # off
  out="$(ENGRAM_CMDLOG=on ENGRAM_CONTEXT=off hook "$CONTEXT_HOOK" "$repo" "s-off")"
  [[ "$out" == "{}" ]] || fail "ENGRAM_CONTEXT=off did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "off" and .truncation == "none" and .ids == [] and .session == "s-off"' \
    <<<"$line" >/dev/null || fail "off reason mismatch (context): $line"

  out="$(ENGRAM_CMDLOG=on ENGRAM_HANDOFF_START=off hook "$HANDOFF_HOOK" "$repo" "s-hoff")"
  [[ "$out" == "{}" ]] || fail "ENGRAM_HANDOFF_START=off did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "off" and .hook == "SessionStart:handoff-start"' \
    <<<"$line" >/dev/null || fail "off reason mismatch (handoff-start): $line"

  # no_binary
  out="$(ENGRAM_CMDLOG=on ENGRAM_BIN="$tmp/missing-bin" hook "$CONTEXT_HOOK" "$repo" "s-nobin")"
  [[ "$out" == "{}" ]] || fail "no_binary did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "no_binary"' <<<"$line" >/dev/null \
    || fail "no_binary reason mismatch: $line"

  # no_jq (restricted PATH containing standard tools except jq)
  local nojq_bin="$tmp/nojq-bin"
  tool_bin "$nojq_bin" bash head date mkdir chmod stat wc tr mv cat rm dirname uname
  out="$(PATH="$nojq_bin" ENGRAM_CMDLOG=on ENGRAM_SESSION="s-nojq" \
    hook_with_payload "$CONTEXT_HOOK" '{"hook_event_name":"SessionStart","cwd":"/tmp"}')"
  [[ "$out" == "{}" ]] || fail "no_jq did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "no_jq" and .harness == "claude-code" and .session == "s-nojq"' \
    <<<"$line" >/dev/null || fail "no_jq reason mismatch: $line"

  # unregistered
  out="$(ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$unreg" "s-unreg")"
  [[ "$out" == "{}" ]] || fail "unregistered context did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "unregistered"' <<<"$line" >/dev/null \
    || fail "unregistered reason mismatch (context): $line"

  out="$(ENGRAM_CMDLOG=on hook "$HANDOFF_HOOK" "$unreg" "s-unreg-h")"
  [[ "$out" == "{}" ]] || fail "unregistered handoff-start did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "unregistered"' <<<"$line" >/dev/null \
    || fail "unregistered reason mismatch (handoff-start): $line"

  # no_data
  out="$(ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$empty" "s-nodata")"
  [[ "$out" == "{}" ]] || fail "no_data context did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "no_data"' <<<"$line" >/dev/null \
    || fail "no_data reason mismatch (context): $line"

  out="$(ENGRAM_CMDLOG=on hook "$HANDOFF_HOOK" "$empty" "s-nodata-h")"
  [[ "$out" == "{}" ]] || fail "no_data handoff-start did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "no_data"' <<<"$line" >/dev/null \
    || fail "no_data reason mismatch (handoff-start): $line"

  # error:<code>
  local fake_err="$tmp/fake-err"
  cat >"$fake_err" <<'EOF'
#!/usr/bin/env bash
printf '{"v":1,"ok":false,"error":{"code":"corrupt_db","message":"bad"}}\n'
exit 2
EOF
  chmod +x "$fake_err"
  out="$(ENGRAM_CMDLOG=on ENGRAM_BIN="$fake_err" hook "$CONTEXT_HOOK" "$repo" "s-err")"
  [[ "$out" == "{}" ]] || fail "error:corrupt_db did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "error:corrupt_db"' <<<"$line" >/dev/null \
    || fail "error:<code> reason mismatch: $line"

  # timeout (handoff-start has a 3s boot timeout)
  local fake_slow="$tmp/fake-slow"
  cat >"$fake_slow" <<'EOF'
#!/usr/bin/env bash
sleep 6
EOF
  chmod +x "$fake_slow"
  out="$(ENGRAM_CMDLOG=on ENGRAM_BIN="$fake_slow" hook "$HANDOFF_HOOK" "$repo" "s-to")"
  [[ "$out" == "{}" ]] || fail "timeout did not emit {}"
  line="$(last_log "$log_file")"
  jq -e '.bytes == 0 and .emptyReason == "timeout"' <<<"$line" >/dev/null \
    || fail "timeout reason mismatch: $line"
}

test_truncation_and_ids_cap() {
  local repo="$tmp/repo" fake="$tmp/fake-trunc" line out
  local log_file="$ENGRAM_DATA_DIR/logs/hooks.jsonl"

  # boot_budget + 70 memory IDs -> capped at 64
  cat >"$fake" <<'EOF'
#!/usr/bin/env bash
jq -nc '{
  v: 1, ok: true, truncated: true,
  data: {
    hot: [range(1; 71) | {id: ("MEM-" + ("00000000" + tostring)[-8:]), kind: "finding", text: "short"}],
    ready: []
  }
}'
EOF
  chmod +x "$fake"
  out="$(ENGRAM_CMDLOG=on ENGRAM_BIN="$fake" hook "$CONTEXT_HOOK" "$repo" "s-bb")"
  jq -e '.hookSpecificOutput.additionalContext | length > 0' <<<"$out" >/dev/null || fail "boot_budget output empty"
  line="$(last_log "$log_file")"
  jq -e '.truncation == "boot_budget" and .emptyReason == null and (.ids | length) == 64 and .ids[0] == "MEM-00000001" and .ids[63] == "MEM-00000064"' \
    <<<"$line" >/dev/null || fail "boot_budget / 64-id cap mismatch: $line"

  # block_cap (> 9600 bytes rendered in engram-context.jq)
  cat >"$fake" <<'EOF'
#!/usr/bin/env bash
jq -nc '
  def rep($s; $n): [range(0; $n) | $s] | join("");
  {
    v: 1, ok: true, truncated: false,
    data: {
      hot: [range(1; 15) | {id: ("BIG-" + ("00000000" + tostring)[-8:]), kind: "finding", text: rep("word "; 220)}],
      ready: []
    }
  }'
EOF
  chmod +x "$fake"
  out="$(ENGRAM_CMDLOG=on ENGRAM_BIN="$fake" hook "$CONTEXT_HOOK" "$repo" "s-cap")"
  jq -e '.hookSpecificOutput.additionalContext | length > 0' <<<"$out" >/dev/null || fail "block_cap output empty"
  line="$(last_log "$log_file")"
  jq -e '.truncation == "block_cap" and .emptyReason == null and .bytes > 0' <<<"$line" >/dev/null \
    || fail "block_cap mismatch: $line"

  # handoff_cut (> 9600 bytes rendered in engram-handoff-start.jq)
  cat >"$fake" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *" boot"* ]]; then
  printf '{"v":1,"ok":true,"data":{"hot":[],"ready":[],"latestHandoff":{"id":"42","at":"2026-11-30T20:00:00Z","summary":"x"}}}\n'
else
  jq -nc '
    def rep($s; $n): [range(0; $n) | $s] | join("");
    {
      v: 1, ok: true,
      data: {
        head: "h", epoch: "1",
        items: [{
          handoffId: "42", createdAt: "2026-11-30T20:00:00Z", snapshot: "h",
          snapshotDrifted: false, epoch: "1",
          summary: "Big handoff.",
          notes: ([range(1; 140) | "- note line \(.): " + rep("padding "; 12)] | join("\n"))
        }]
      }
    }'
fi
EOF
  chmod +x "$fake"
  out="$(ENGRAM_CMDLOG=on ENGRAM_BIN="$fake" hook "$HANDOFF_HOOK" "$repo" "s-hcut")"
  jq -e '.hookSpecificOutput.additionalContext | length > 0' <<<"$out" >/dev/null || fail "handoff_cut output empty"
  line="$(last_log "$log_file")"
  jq -e '.truncation == "handoff_cut" and .emptyReason == null and .bytes > 0 and .ids == []' \
    <<<"$line" >/dev/null || fail "handoff_cut mismatch: $line"
}

test_rotation_at_1_mib() {
  local repo="$tmp/repo" rot_dir="$tmp/rot-data" log_file
  log_file="$rot_dir/logs/hooks.jsonl"
  mkdir -p "$rot_dir/logs"
  chmod 0700 "$rot_dir/logs"

  # limit - 1 (1048575 bytes): must NOT rotate.
  head -c 1048575 /dev/zero | tr '\0' 'a' >"$log_file"
  chmod 0600 "$log_file"
  ENGRAM_DATA_DIR="$rot_dir" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$repo" "s-rot0" >/dev/null
  [[ ! -e "${log_file}.1" ]] || fail "rotated prematurely below 1 MiB"

  # Now file is > 1 MiB (and test exact 1048576 bytes too): must rotate to hooks.jsonl.1.
  head -c 1048576 /dev/zero | tr '\0' 'b' >"$log_file"
  ENGRAM_DATA_DIR="$rot_dir" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$repo" "s-rot1" >/dev/null
  [[ -f "${log_file}.1" ]] || fail "missing rotated hooks.jsonl.1 at exact 1 MiB"
  [[ "$(stat -c '%s' "${log_file}.1" 2>/dev/null || stat -f '%z' "${log_file}.1")" == "1048576" ]] \
    || fail "rotated .1 size mismatch"
  [[ "$(line_count "$log_file")" == "1" ]] || fail "new hooks.jsonl should have 1 line after rotation"
  [[ "$(mode_of "$log_file")" == "600" ]] || fail "new hooks.jsonl mode should be 600 after rotation"

  # Second rotation replaces hooks.jsonl.1 (no .2 file).
  head -c 1048576 /dev/zero | tr '\0' 'c' >"$log_file"
  ENGRAM_DATA_DIR="$rot_dir" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$repo" "s-rot2" >/dev/null
  [[ -f "${log_file}.1" && ! -e "${log_file}.2" ]] || fail "second rotation did not cap at .1"
  [[ "$(head -c 1 "${log_file}.1")" == "c" ]] || fail "second rotation did not replace .1"
  jq -e '.session == "s-rot2"' <<<"$(last_log "$log_file")" >/dev/null \
    || fail "post-rotation line missing expected session"
}

test_failure_tolerance_keeps_output_identical() {
  local repo="$tmp/ft-repo" ft_data="$tmp/ft-data" expected actual err_file="$tmp/stderr.log"
  ENGRAM_DATA_DIR="$ft_data" seed_repo "$repo"

  expected="$(ENGRAM_DATA_DIR="$ft_data" hook "$CONTEXT_HOOK" "$repo" "s-ft")"
  jq -e '.hookSpecificOutput.additionalContext | length > 0' <<<"$expected" >/dev/null \
    || fail "ft baseline context output empty"

  # 1. Read-only logs directory.
  mkdir -p "$ft_data/logs"
  chmod 0500 "$ft_data/logs"
  actual="$(ENGRAM_DATA_DIR="$ft_data" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$repo" "s-ft" 2>"$err_file")"
  [[ "$actual" == "$expected" ]] || fail "read-only logs dir changed hook stdout"
  [[ ! -s "$err_file" ]] || fail "read-only logs dir wrote stderr: $(cat "$err_file")"
  [[ ! -e "$ft_data/logs/hooks.jsonl" ]] || fail "wrote hooks.jsonl inside read-only logs dir"
  [[ "$(mode_of "$ft_data/logs")" == "500" ]] || fail "mutated mode of read-only logs dir"
  chmod 0700 "$ft_data/logs"
  rm -rf -- "$ft_data/logs"

  # 2. `logs` path is a regular file (collision).
  printf 'not a dir\n' >"$ft_data/logs"
  actual="$(ENGRAM_DATA_DIR="$ft_data" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$repo" "s-ft" 2>"$err_file")"
  [[ "$actual" == "$expected" ]] || fail "logs-as-file changed hook stdout"
  [[ ! -s "$err_file" ]] || fail "logs-as-file wrote stderr: $(cat "$err_file")"
  rm -f -- "$ft_data/logs"

  # 3. `hooks.jsonl` is a symlink (must not follow symlink; output unchanged).
  local target="$tmp/sym-target"
  mkdir -p "$ft_data/logs"
  chmod 0700 "$ft_data/logs"
  printf 'untouched\n' >"$target"
  ln -s "$target" "$ft_data/logs/hooks.jsonl"
  actual="$(ENGRAM_DATA_DIR="$ft_data" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$repo" "s-ft" 2>"$err_file")"
  [[ "$actual" == "$expected" ]] || fail "symlink hooks.jsonl changed hook stdout"
  [[ "$(cat "$target")" == "untouched" ]] || fail "hook log wrote through symlink!"
}

test_session_and_id_validation() {
  local repo="$tmp/repo" vdata="$tmp/val-data" line payload long128
  ensure_repo
  mkdir -p "$vdata"

  payload="$(jq -cn --arg cwd "$repo" --arg sess $'/private/x/SECRET_TOKEN\nHANDOFF_BODY' \
    '{hook_event_name:"SessionStart",session_id:$sess,cwd:$cwd}')"
  ENGRAM_DATA_DIR="$vdata" ENGRAM_CMDLOG=on hook_with_payload "$CONTEXT_HOOK" "$payload" >/dev/null
  line="$(last_log "$vdata/logs/hooks.jsonl")"
  jq -e '.session == null' <<<"$line" >/dev/null || fail "invalid session logged: $line"
  [[ "$line" != *"SECRET_TOKEN"* && "$line" != *"HANDOFF_BODY"* ]] || fail "session content leaked: $line"

  long128="$(printf 'a%.0s' {1..128})"
  ENGRAM_DATA_DIR="$vdata" ENGRAM_CMDLOG=on ENGRAM_SESSION="$long128" \
    log_direct claude-code SessionStart:context 0 "" none ""
  jq -e --arg s "$long128" '.session == $s' <<<"$(last_log "$vdata/logs/hooks.jsonl")" >/dev/null \
    || fail "128-char session dropped"
  ENGRAM_DATA_DIR="$vdata" ENGRAM_CMDLOG=on ENGRAM_SESSION="${long128}a" \
    log_direct claude-code SessionStart:context 0 "" none ""
  jq -e '.session == null' <<<"$(last_log "$vdata/logs/hooks.jsonl")" >/dev/null || fail "129-char session kept"
  ENGRAM_DATA_DIR="$vdata" ENGRAM_CMDLOG=on ENGRAM_SESSION=$'s-bad\nSECRET_NL' \
    log_direct claude-code SessionStart:context 0 "" none ""
  line="$(last_log "$vdata/logs/hooks.jsonl")"
  jq -e '.session == null' <<<"$line" >/dev/null || fail "newline session logged: $line"
  [[ "$line" != *"SECRET_NL"* ]] || fail "newline session leaked: $line"

  ENGRAM_DATA_DIR="$vdata" ENGRAM_CMDLOG=on \
    log_direct claude-code SessionStart:context 0 "" none "INV-0a1b2c3d,../secret,FND-0a1b2c3e,INV-XYZ,F-0a1b2c3e,DEC-0a1b2c3f"
  jq -e '.ids == ["INV-0a1b2c3d","FND-0a1b2c3e","F-0a1b2c3e","DEC-0a1b2c3f"]' <<<"$(last_log "$vdata/logs/hooks.jsonl")" >/dev/null \
    || fail "invalid ids not dropped: $(last_log "$vdata/logs/hooks.jsonl")"
  ENGRAM_DATA_DIR="$vdata" ENGRAM_CMDLOG=on \
    log_direct claude-code SessionStart:context 0 "" none '["INV-0a1b2c3d","bad id",42,"FND-0a1b2c3e"]'
  jq -e '.ids == ["INV-0a1b2c3d","FND-0a1b2c3e"]' <<<"$(last_log "$vdata/logs/hooks.jsonl")" >/dev/null \
    || fail "JSON-array ids not filtered"

  ENGRAM_DATA_DIR="$vdata" ENGRAM_CMDLOG=on \
    log_direct "evil harness" "Evil:hook" 0 "bad reason" "weird" ""
  jq -e '.harness == "unknown" and .hook == "unknown" and .emptyReason == null and .truncation == "none"' \
    <<<"$(last_log "$vdata/logs/hooks.jsonl")" >/dev/null || fail "non-fixed-set values logged"

  # no-jq fallback applies the same session rule and never logs ids
  local nojq_bin="$tmp/nojq-val-bin"
  tool_bin "$nojq_bin" bash head date mkdir chmod stat wc tr mv cat rm dirname uname
  ENGRAM_DATA_DIR="$vdata" PATH="$nojq_bin" ENGRAM_CMDLOG=on ENGRAM_SESSION=$'/private/x/SECRET_FB\nBODY_FB' \
    log_direct claude-code SessionStart:context 0 "" none "INV-0a1b2c3d"
  line="$(last_log "$vdata/logs/hooks.jsonl")"
  jq -e '.session == null and .ids == []' <<<"$line" >/dev/null || fail "fallback session/ids rule broken: $line"
  [[ "$line" != *"SECRET_FB"* && "$line" != *"BODY_FB"* ]] || fail "fallback leaked session: $line"
  ENGRAM_DATA_DIR="$vdata" PATH="$nojq_bin" ENGRAM_CMDLOG=on ENGRAM_SESSION="s-fb-ok" \
    log_direct claude-code SessionStart:context 0 "" none ""
  jq -e '.session == "s-fb-ok"' <<<"$(last_log "$vdata/logs/hooks.jsonl")" >/dev/null \
    || fail "fallback dropped valid session"
}

test_concurrent_appends_bounded() {
  local cdata="$tmp/conc-data" long line
  mkdir -p "$cdata"
  long="$(printf 'SECRET%.0s' {1..8000})"
  for _ in {1..20}; do
    (
      ENGRAM_CMDLOG=on ENGRAM_DATA_DIR="$cdata" ENGRAM_SESSION="$long" \
        bash -c 'source "$1"; engram_log_hook claude-code SessionStart:context 100 "" none "INV-0a1b2c3d"' \
        _ "$LOG_LIB"
    ) &
  done
  wait
  [[ "$(line_count "$cdata/logs/hooks.jsonl")" == "20" ]] || fail "concurrent appends lost/corrupted lines"
  while IFS= read -r line; do
    ((${#line} <= 2048)) || fail "concurrent line exceeds 2048 bytes"
    jq -e '.session == null and .ids == ["INV-0a1b2c3d"]' <<<"$line" >/dev/null || fail "corrupt concurrent line: $line"
  done <"$cdata/logs/hooks.jsonl"
  [[ "$(cat "$cdata/logs/hooks.jsonl")" != *"SECRET"* ]] || fail "long session leaked into concurrent log"
}

test_lock_timeout_skips_record() {
  local ldata="$tmp/lock-data" lock="$tmp/lock-data/logs/.hooks.lock" out payload holder lrepo="$tmp/lock-repo"
  mkdir -p "$ldata/logs"
  chmod 0700 "$ldata" "$ldata/logs"
  ENGRAM_DATA_DIR="$ldata" seed_repo "$lrepo"
  ( umask 077; exec 9>"$lock"; flock 9; sleep 2 ) &
  holder=$!
  sleep 0.3
  payload="$(jq -cn --arg cwd "$lrepo" '{hook_event_name:"SessionStart",session_id:"s-lock",cwd:$cwd,source:"startup"}')"
  out="$(printf '%s' "$payload" | ENGRAM_DATA_DIR="$ldata" ENGRAM_CMDLOG=on timeout 5 "$CONTEXT_HOOK")"
  jq -e '.hookSpecificOutput.additionalContext | length > 0' <<<"$out" >/dev/null || fail "lock wait changed hook output"
  [[ ! -e "$ldata/logs/hooks.jsonl" ]] || fail "record written while lock held (must skip after 1s)"
  wait "$holder"
  printf '%s' "$payload" | ENGRAM_DATA_DIR="$ldata" ENGRAM_CMDLOG=on "$CONTEXT_HOOK" >/dev/null
  [[ "$(line_count "$ldata/logs/hooks.jsonl")" == "1" ]] || fail "logging did not recover after lock release"
}

test_no_flock_single_printf() {
  local nfbin="$tmp/noflock-bin" nfdata="$tmp/noflock-data" out nfrepo="$tmp/nf-repo"
  ENGRAM_DATA_DIR="$nfdata" seed_repo "$nfrepo"
  tool_bin "$nfbin" bash head date mkdir chmod stat wc tr mv cat rm dirname uname jq timeout git engram
  out="$(PATH="$nfbin" ENGRAM_DATA_DIR="$nfdata" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$nfrepo" "s-nflock")"
  jq -e '.hookSpecificOutput.additionalContext | length > 0' <<<"$out" >/dev/null || fail "no-flock hook output empty"
  [[ "$(line_count "$nfdata/logs/hooks.jsonl")" == "1" ]] || fail "no-flock path did not write one line"
  jq -e '.session == "s-nflock"' <<<"$(last_log "$nfdata/logs/hooks.jsonl")" >/dev/null || fail "no-flock line mismatch"
}

test_unsafe_permissions_skip() {
  local pdata="$tmp/perm-data" symdata="$tmp/sym-data" target="$tmp/sym-target-dir"
  ensure_repo
  mkdir -p "$pdata/logs"
  chmod 0755 "$pdata/logs"
  ENGRAM_DATA_DIR="$pdata" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$tmp/repo" "s-perm" >/dev/null
  [[ ! -e "$pdata/logs/hooks.jsonl" ]] || fail "logged into group/other-readable dir"
  [[ "$(mode_of "$pdata/logs")" == "755" ]] || fail "changed existing logs dir mode"

  chmod 0700 "$pdata/logs"
  printf '{"old":true}\n' >"$pdata/logs/hooks.jsonl"
  chmod 0644 "$pdata/logs/hooks.jsonl"
  ENGRAM_DATA_DIR="$pdata" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$tmp/repo" "s-perm2" >/dev/null
  [[ "$(cat "$pdata/logs/hooks.jsonl")" == '{"old":true}' ]] || fail "appended to group/other-readable log file"
  [[ "$(mode_of "$pdata/logs/hooks.jsonl")" == "644" ]] || fail "changed existing log file mode"

  mkdir -p "$symdata" "$target"
  chmod 0700 "$target"
  ln -s "$target" "$symdata/logs"
  ENGRAM_DATA_DIR="$symdata" ENGRAM_CMDLOG=on hook "$CONTEXT_HOOK" "$tmp/repo" "s-symdir" >/dev/null
  [[ ! -e "$target/hooks.jsonl" ]] || fail "wrote through symlinked logs dir"
}

test_oversized_line_skipped() {
  local odata="$tmp/over-data" big
  mkdir -p "$odata"
  big="$(printf 'x%.0s' {1..3000})"
  # shellcheck source-path=SCRIPTDIR source=lib/engram-log.sh
  ( source "$LOG_LIB"; _engram_log_write_line "$odata" "$big" )
  [[ ! -e "$odata/logs/hooks.jsonl" ]] || fail "wrote oversized line"
}

test_lock_swap_symlink_skipped() {
  local sdata="$tmp/swap-data" lock="$tmp/swap-data/logs/.hooks.lock" target="$tmp/swap-target" holder writer
  mkdir -p "$sdata/logs"
  chmod 0700 "$sdata" "$sdata/logs"
  printf 'original\n' >"$sdata/logs/hooks.jsonl"
  chmod 0600 "$sdata/logs/hooks.jsonl"
  printf 'untouched\n' >"$target"
  ( umask 077; exec 9>"$lock"; flock 9; sleep 0.6 ) &
  holder=$!
  sleep 0.1
  ( ENGRAM_DATA_DIR="$sdata" ENGRAM_CMDLOG=on log_direct claude-code SessionStart:context 0 "" none "" ) &
  writer=$!
  sleep 0.3
  rm -f -- "$sdata/logs/hooks.jsonl"
  ln -s "$target" "$sdata/logs/hooks.jsonl"
  wait "$holder" "$writer"
  [[ "$(cat "$target")" == "untouched" ]] || fail "append followed symlink swapped in during lock wait"
}

# The raw event reaches jq on stdin only: never as an argument, never in a child's environment.
test_event_stays_out_of_argv_and_env() {
  local spy="$tmp/spy" real payload script
  ensure_repo
  real="$(command -v jq)"
  mkdir -p "$spy"
  printf '%s\n' '#!/usr/bin/env bash' "printf '%s\\n' \"\$@\" >>'$spy/argv'" "env >>'$spy/env'" \
    "exec '$real' \"\$@\"" >"$spy/jq"
  chmod +x "$spy/jq"
  payload="$(jq -cn --arg cwd "$tmp/repo" '{hook_event_name:"Stop",session_id:"s-spy",cwd:$cwd,
    prompt:"EVENT_MARKER_PROMPT",tool_input:{content:"EVENT_MARKER_TOOL"},agent_id:"a1"}')"
  for script in "$script_dir/claude-code/engram-hook.sh" "$CONTEXT_HOOK" "$HANDOFF_HOOK"; do
    printf '%s' "$payload" | PATH="$spy:$PATH" ENGRAM_CMDLOG=on "$script" >/dev/null
    jq -e '.session == "s-spy" and .subagent == true' <<<"$(last_log)" >/dev/null \
      || fail "metadata lost for $script: $(last_log)"
  done
  [[ -s "$spy/argv" && -s "$spy/env" ]] || fail "jq spy was not used"
  ! grep -q EVENT_MARKER "$spy/argv" || fail "event content reached jq arguments"
  ! grep -q EVENT_MARKER "$spy/env" || fail "event content reached a child environment"
}

main() {
  command -v jq >/dev/null || fail "jq missing"
  local tests=(
    test_off_by_default_no_file
    test_on_logs_context_and_handoff_start
    test_subagent_detection
    test_empty_reasons
    test_truncation_and_ids_cap
    test_rotation_at_1_mib
    test_failure_tolerance_keeps_output_identical
    test_session_and_id_validation
    test_concurrent_appends_bounded
    test_lock_timeout_skips_record
    test_no_flock_single_printf
    test_unsafe_permissions_skip
    test_oversized_line_skipped
    test_lock_swap_symlink_skipped
    test_event_stays_out_of_argv_and_env
  ) t
  (($# == 0)) || tests=("$@")
  for t in "${tests[@]}"; do
    declare -F "$t" >/dev/null || fail "unknown test: $t"
    "$t"
  done
  printf 'PASS: hook log adapter checks passed\n'
}

main "$@"
