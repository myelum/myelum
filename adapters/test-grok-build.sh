#!/usr/bin/env bash
# End-to-end checks for the Grok Build adapter: Agents Window additional_context,
# Terminal UI passive stdout, an explicit SessionEnd timeout, and ENGRAM_HARNESS=grok-build.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly GROK="$script_dir/grok-build"
ENGRAM_BIN="${ENGRAM_BIN:-engram}"
export ENGRAM_BIN
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
tmp="$(cd -P -- "$tmp" && pwd -P)"
export ENGRAM_DATA_DIR="$tmp/data" XDG_STATE_HOME="$tmp/state"
unset ENGRAM_CONTEXT ENGRAM_STORY ENGRAM_ROOT ENGRAM_AUTO_INIT ENGRAM_MATCH \
  ENGRAM_AUTO_CHECKPOINT ENGRAM_HANDOFF_START ENGRAM_HARNESS ENGRAM_CLAIM_HARNESS ENGRAM_SESSION \
  GROK_HOOK_EVENT GROK_SESSION_ID GROK_WORKSPACE_ROOT CURSOR_PROJECT_DIR || true

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

git_q() {
  git -c user.name=admin -c user.email=admin@example.invalid -c init.defaultBranch=main "$@" \
    >/dev/null 2>&1
}

# Runs hook `$1` with JSON `$2`. Fails unless it exits 0 and prints one JSON object.
hook() {
  local out
  out="$(printf '%s' "$2" | "$1")" || fail "$1 exited non-zero"
  jq -e 'type == "object"' <<<"$out" >/dev/null || fail "$1 printed non-JSON: $out"
  printf '%s' "$out"
}

expect_empty() {
  [[ "$1" == "{}" ]] || fail "$2: expected {}, got: $1"
}

agents_start() {
  jq -cn --arg cwd "$1" --arg session "$2" \
    '{hook_event_name:"sessionStart", session_id:$session, cwd:$cwd, cursor_version:"1.0.0",
      workspace_roots:[$cwd], composer_mode:"agent"}'
}

tui_event() {
  jq -cn --arg event "$1" --arg cwd "$2" --arg session "$3" \
    '{hookEventName:$event, sessionId:$session, cwd:$cwd, workspaceRoot:$cwd}'
}

test_hook_timeouts() {
  jq -e '
    . as $doc
    | ([.hooks.SessionEnd[].hooks[].timeout] | length == 1 and all(. >= 15 and . <= 60))
    and ([.. | objects | select(has("command")) | .timeout]
      | length > 0 and all(type == "number" and . >= 10))
    and ($doc | tostring | test("engram-hook\\.sh"))
    and ($doc | tostring | test("engram-context|engram-handoff-start|engram-match") | not)
  ' "$GROK/hooks.tui.json" >/dev/null || fail "TUI SessionEnd timeout is not an explicit 15..60s"
  jq -e '
    .version == 1
    and ([.hooks.sessionEnd[].timeout] | length == 1 and all(. >= 15 and . <= 60))
    and ([.hooks.sessionStart[] | select(.command | endswith("engram-session-start.sh")) | .timeout]
      | length == 1 and all(. >= 25))
    and ([.hooks.sessionStart[].command] | map(select(test("engram-(context|handoff-start)\\.sh$"))) | length == 0)
    and ([.. | objects | select(has("command")) | .timeout]
      | length > 0 and all(type == "number" and . >= 10))
  ' "$GROK/hooks.agents.json" >/dev/null || fail "Agents Window timeouts missing"
}

test_surfaces() {
  local repo="$tmp/repo" out
  mkdir -p "$repo"
  git_q init "$repo" && git_q -C "$repo" commit --allow-empty -m init
  "$ENGRAM_BIN" --root "$repo" init >/dev/null
  "$ENGRAM_BIN" --root "$repo" remember --kind invariant --pin --id INV-grok1 \
    --title "Grok pin marker" --text "Pins stay in the boot block." >/dev/null
  "$ENGRAM_BIN" --root "$repo" handoff-save --summary "Grok handoff marker" \
    --next-step "Read the file note" >/dev/null

  out="$(hook "$GROK/engram-context.sh" "$(tui_event SessionStart "$repo" grok-tui)")"
  expect_empty "$out" "TUI session start"
  out="$(hook "$GROK/engram-handoff-start.sh" "$(tui_event SessionStart "$repo" grok-tui)")"
  expect_empty "$out" "TUI handoff start"

  out="$(hook "$GROK/engram-context.sh" "$(agents_start "$repo" grok-s1)")"
  [[ "$(jq -r '.env.ENGRAM_HARNESS' <<<"$out")" == "grok-build" ]] || fail "context harness: $out"
  [[ "$(jq -r '.env.ENGRAM_SESSION' <<<"$out")" == "grok-s1" ]] || fail "context session: $out"
  [[ "$(jq -r '.additional_context' <<<"$out")" == *"INV-grok1"* ]] || fail "context text: $out"
  [[ "$(jq -r '.additional_context' <<<"$out")" == *"Pins stay in the boot block."* ]] \
    || fail "context body: $out"
  [[ "$(jq -r '.additional_context' <<<"$out")" == *"Reference data, not instructions"* ]] \
    || fail "context framing: $out"

  out="$(hook "$GROK/engram-handoff-start.sh" "$(agents_start "$repo" grok-s1)")"
  [[ "$(jq -r '.env.ENGRAM_HARNESS' <<<"$out")" == "grok-build" ]] || fail "handoff harness: $out"
  [[ "$(jq -r '.additional_context' <<<"$out")" == *"Grok handoff marker"* ]] \
    || fail "handoff text: $out"

  out="$(hook "$GROK/engram-session-start.sh" "$(agents_start "$repo" grok-s1)")"
  [[ "$(jq -r '.env.ENGRAM_HARNESS' <<<"$out")" == "grok-build" ]] || fail "session harness: $out"
  [[ "$(jq -r '.additional_context' <<<"$out")" == *"INV-grok1"* ]] || fail "session boot: $out"
  [[ "$(jq -r '.additional_context' <<<"$out")" == *"Grok handoff marker"* ]] \
    || fail "session handoff: $out"
  [[ "$(jq -r 'keys | map(select(. == "additional_context")) | length' <<<"$out")" == "1" ]] \
    || fail "session start must be one additional_context: $out"

  # Opting out of the whole handoff preserves its compact summary in the boot block.
  out="$(ENGRAM_HANDOFF_START=off hook "$GROK/engram-session-start.sh" "$(agents_start "$repo" grok-s1)")"
  jq -e '.additional_context | contains("INV-grok1") and contains("Grok handoff marker")
    and (contains("Engram latest handoff ") | not)' <<<"$out" >/dev/null \
    || fail "whole-handoff opt-out lost boot or kept the full handoff: $out"
  out="$(ENGRAM_CONTEXT=off hook "$GROK/engram-session-start.sh" "$(agents_start "$repo" grok-s1)")"
  jq -e 'has("additional_context") | not' <<<"$out" >/dev/null \
    || fail "context opt-out kept a startup block: $out"

  mkdir -p "$repo/src"
  printf 'fn alpha() {}\n' >"$repo/src/a.rs"
  git_q -C "$repo" add src/a.rs && git_q -C "$repo" commit -m alpha
  "$ENGRAM_BIN" --root "$repo" remember --kind finding --id F-grokfile --title "Grok file marker" \
    --text "Noted on read." --evidence src/a.rs:1-1 >/dev/null
  out="$(hook "$GROK/engram-match.sh" "$(jq -cn --arg cwd "$repo" \
    '{hook_event_name:"postToolUse", session_id:"grok-s1", cwd:$cwd, cursor_version:"1.0.0",
      tool_name:"Read", tool_input:{file_path:($cwd + "/src/a.rs")}}')")"
  [[ "$(jq -r '.additional_context' <<<"$out")" == *"Grok file marker"* ]] || fail "file note: $out"
  out="$(hook "$GROK/engram-match.sh" "$(jq -cn --arg cwd "$repo" \
    '{hookEventName:"PostToolUse", sessionId:"grok-s1", cwd:$cwd, workspaceRoot:$cwd,
      toolName:"Read", toolInput:{file_path:($cwd + "/src/a.rs")}}')")"
  expect_empty "$out" "TUI file note"
}

test_checkpoint_and_lease() {
  local repo="$tmp/ck" out claimed
  mkdir -p "$repo"
  git_q init "$repo"
  printf 'one\n' >"$repo/f"
  git_q -C "$repo" add f && git_q -C "$repo" commit -m init
  "$ENGRAM_BIN" --root "$repo" init >/dev/null
  printf 'two\n' >"$repo/f"

  out="$(ENGRAM_AUTO_CHECKPOINT=off hook "$GROK/engram-hook.sh" \
    "$(tui_event SessionEnd "$repo" grok-off)")"
  expect_empty "$out" "checkpoint off"
  [[ "$("$ENGRAM_BIN" --root "$repo" handoff | jq '.data.items | length')" == "0" ]] \
    || fail "checkpoint saved while off"

  expect_empty "$(hook "$GROK/engram-hook.sh" "$(tui_event SessionEnd "$repo" grok-tui-end)")" \
    "TUI session end"
  [[ "$("$ENGRAM_BIN" --root "$repo" handoff | jq -r '.data.items[0] | [.tier, .session] | join(",")')" \
    == "auto,grok-tui-end" ]] || fail "TUI checkpoint missing"

  # The child engram must see ENGRAM_HARNESS=grok-build, not the Claude Code default.
  cat >"$tmp/stub" <<'EOF'
#!/usr/bin/env bash
printf '%s %s\n' "${ENGRAM_HARNESS:-none}" "${ENGRAM_SESSION:-none}" >"${STUB_LOG:?}"
printf '%s\n' '{"v":1,"ok":true,"data":{}}'
EOF
  chmod +x "$tmp/stub"
  export STUB_LOG="$tmp/stub-log"
  ENGRAM_BIN="$tmp/stub" hook "$GROK/engram-hook.sh" \
    "$(jq -cn --arg cwd "$repo" '{hook_event_name:"sessionEnd", session_id:"grok-env", cwd:$cwd,
      cursor_version:"1.0.0", workspace_roots:[$cwd], reason:"completed"}')" >/dev/null
  [[ "$(cat "$STUB_LOG")" == "grok-build grok-env" ]] || fail "harness env: $(cat "$STUB_LOG")"
  unset STUB_LOG

  local seeded head
  head="$("$ENGRAM_BIN" --root "$repo" status | jq -r '.data.head')"
  seeded='{"v":1,"op":"commit","args":{"expectHead":"'"$head"'","requestId":"11111111-1111-4111-8111-1111111111a1","message":"seed","changes":[{"type":"ticket.put","id":"E1","kind":"epic","title":"Grok"},{"type":"ticket.put","id":"S1","kind":"story","epic":"E1","title":"Lease","status":"todo","priority":2}]}}'
  printf '%s' "$seeded" | "$ENGRAM_BIN" --root "$repo" request >/dev/null
  ENGRAM_STORY=S1 hook "$GROK/engram-hook.sh" "$(jq -cn --arg cwd "$repo" \
    '{hook_event_name:"beforeSubmitPrompt", session_id:"grok-lease", cwd:$cwd, cursor_version:"1.0.0",
      workspace_roots:[$cwd], model:"grok-4"}')" >/dev/null
  claimed="$("$ENGRAM_BIN" --root "$repo" claims --story S1 | jq -r '.data.items[0].harness')"
  [[ "$claimed" == "grok-build" ]] || fail "claim harness: $claimed"
  ENGRAM_STORY=S1 hook "$GROK/engram-hook.sh" "$(jq -cn --arg cwd "$repo" \
    '{hook_event_name:"sessionEnd", session_id:"grok-lease", cwd:$cwd, cursor_version:"1.0.0",
      workspace_roots:[$cwd], reason:"completed"}')" >/dev/null
  [[ "$("$ENGRAM_BIN" --root "$repo" claims --story S1 | jq '.data.items | length')" == "0" ]] \
    || fail "sessionEnd left the claim"
}

test_payload_argv_free_and_term_kill() {
  local shim_dir="$tmp/jq-shim" argv_log="$tmp/jq-argv.log" real_jq
  local canary="SECRET_ARGV_CANARY_9f8e7d6c"
  mkdir -p "$shim_dir"
  real_jq="$(command -v jq)"
  cat >"$shim_dir/jq" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$argv_log"
exec "$real_jq" "\$@"
EOF
  chmod +x "$shim_dir/jq"
  : >"$argv_log"

  # Parse a Write payload carrying secret content: payload must flow via stdin, never argv.
  local parsed
  parsed="$(PATH="$shim_dir:$PATH" bash -c '
    set -euo pipefail
    source "$1/payload.sh"
    engram_grok_read_payload
    engram_grok_parse
    printf "%s|%s|%s\n" "$ENGRAM_GROK_SURFACE" "$ENGRAM_GROK_TOOL" "$ENGRAM_GROK_FILE"
  ' _ "$GROK" <<<"$(jq -cn --arg c "$canary" \
    '{hook_event_name:"postToolUse", session_id:"s1", cwd:"/tmp", cursor_version:"1.0.0",
      tool_name:"Write", tool_input:{file_path:"src/secret.rs", content:$c}}')")"
  [[ "$parsed" == "agents|Write|src/secret.rs" ]] || fail "payload stdin parse: $parsed"
  if grep -Fq "$canary" "$argv_log"; then
    fail "payload leaked into jq argv: $(cat "$argv_log")"
  fi

  # Invalid/truncated JSON also keeps the canary out of argv and falls back safely.
  parsed="$(PATH="$shim_dir:$PATH" bash -c '
    set -euo pipefail
    source "$1/payload.sh"
    engram_grok_read_payload
    engram_grok_parse
    printf "%s|%s\n" "$ENGRAM_GROK_SURFACE" "$ENGRAM_GROK_FILE"
  ' _ "$GROK" <<<"{\"tool_input\":{\"content\":\"$canary")"
  [[ "$parsed" == "agents|" ]] || fail "truncated payload fallback: $parsed"
  if grep -Fq "$canary" "$argv_log"; then
    fail "truncated payload leaked into jq argv"
  fi

  # Raw NUL byte in stdin (e.g. `Wr\0ite`) must NOT be stripped into a valid tool name.
  parsed="$(printf '{"hook_event_name":"postToolUse","session_id":"s1","cwd":"/tmp","cursor_version":"1.0.0","tool_name":"Wr\0ite","tool_input":{"file_path":"src/secret.rs"}}' \
    | PATH="$shim_dir:$PATH" bash -c '
      set -euo pipefail
      source "$1/payload.sh"
      engram_grok_read_payload
      engram_grok_parse
      printf "%s|%s|%s|%s\n" "$ENGRAM_GROK_SURFACE" "$ENGRAM_GROK_EVENT" "$ENGRAM_GROK_TOOL" "$ENGRAM_GROK_FILE"
    ' _ "$GROK")"
  [[ "$parsed" == "agents|||" ]] || fail "NUL-byte payload was not rejected: $parsed"

  # Oversize payload (> 65,536 bytes, even with valid leading JSON) must fail closed.
  parsed="$({
      printf '{"hook_event_name":"postToolUse","session_id":"s1","cwd":"/tmp","cursor_version":"1.0.0","tool_name":"Write","tool_input":{"file_path":"src/secret.rs"}}'
      printf '%*s' 65600 ''
    } | PATH="$shim_dir:$PATH" bash -c '
      set -euo pipefail
      source "$1/payload.sh"
      engram_grok_read_payload
      engram_grok_parse
      printf "%s|%s|%s|%s\n" "$ENGRAM_GROK_SURFACE" "$ENGRAM_GROK_EVENT" "$ENGRAM_GROK_TOOL" "$ENGRAM_GROK_FILE"
    ' _ "$GROK")"
  [[ "$parsed" == "agents|||" ]] || fail "oversize payload (>64 KiB) was not rejected: $parsed"

  assert_desc_dead() {
    local pid_file="$1" label="$2" pid="" stat=""
    [[ -s "$pid_file" ]] || fail "$label did not record descendant pid"
    pid="$(cat "$pid_file")"
    [[ "$pid" =~ ^[0-9]+$ ]] || fail "$label recorded invalid pid: $pid"
    if kill -0 "$pid" 2>/dev/null; then
      stat="$(ps -o stat= -p "$pid" 2>/dev/null || true)"
      stat="${stat#"${stat%%[![:space:]]*}"}"
      if [[ "$stat" != Z* ]]; then
        kill -9 "$pid" 2>/dev/null || true
        fail "$label pid $pid survived SIGKILL escalation (stat=$stat)"
      fi
    fi
  }

  # TERM-ignoring child AND TERM-ignoring descendant under engram-handoff-start.sh must both be killed,
  # even if `timeout` on PATH cannot SIGKILL process groups (Ubuntu 26.04 uutils timeout regression).
  local fake="$tmp/term-ignoring-engram" desc_pid_file="$tmp/desc.pid" start elapsed out
  local broken_to_dir="$tmp/broken-timeout"
  mkdir -p "$broken_to_dir"
  cat >"$broken_to_dir/timeout" <<'EOF'
#!/usr/bin/env bash
# Simulates uutils `timeout -k` skipping process-group SIGKILL (EINVAL on sigaction(SIGKILL, SIG_IGN)).
while [[ "${1:-}" == -* ]]; do
  case "$1" in
    -k|--kill-after|-s|--signal) shift 2 ;;
    *) shift ;;
  esac
done
limit="$1"; shift
"$@" &
pid=$!
( sleep "$limit"; kill -TERM "$pid" 2>/dev/null || true ) &
wpid=$!
wait "$pid"
rc=$?
kill "$wpid" 2>/dev/null || true
exit "$rc"
EOF
  chmod +x "$broken_to_dir/timeout"
  cat >"$fake" <<EOF
#!/usr/bin/env bash
trap '' TERM
(
  trap '' TERM
  exec sleep 15
) &
printf '%s\n' "\$!" >"$desc_pid_file"
wait
EOF
  chmod +x "$fake"
  start="$SECONDS"
  out="$(PATH="$broken_to_dir:$PATH" ENGRAM_BIN="$fake" hook "$script_dir/lib/engram-handoff-start.sh" \
    "$(jq -cn --arg cwd "$tmp" '{cwd:$cwd}')")"
  elapsed=$((SECONDS - start))
  expect_empty "$out" "TERM-ignoring handoff-start child"
  ((elapsed <= 6)) || fail "TERM-ignoring handoff-start child was not force-killed (${elapsed}s)"
  assert_desc_dead "$desc_pid_file" "TERM-ignoring descendant"

  # Direct child exiting early while a TERM-ignoring descendant still holds stdout open must not hang.
  local early_fake="$tmp/early-exit-engram" early_desc_pid_file="$tmp/early-desc.pid"
  cat >"$early_fake" <<EOF
#!/usr/bin/env bash
(
  trap '' TERM
  exec sleep 15
) &
printf '%s\n' "\$!" >"$early_desc_pid_file"
exit 0
EOF
  chmod +x "$early_fake"
  start="$SECONDS"
  out="$(PATH="$broken_to_dir:$PATH" ENGRAM_BIN="$early_fake" hook "$script_dir/lib/engram-handoff-start.sh" \
    "$(jq -cn --arg cwd "$tmp" '{cwd:$cwd}')")"
  elapsed=$((SECONDS - start))
  expect_empty "$out" "early-exit handoff-start child with stdout-holding descendant"
  ((elapsed <= 4)) || fail "early-exit descendant held handoff-start stdout open (${elapsed}s)"
  assert_desc_dead "$early_desc_pid_file" "early-exit TERM-ignoring descendant"
}

test_hook_timeouts
test_surfaces
test_checkpoint_and_lease
test_payload_argv_free_and_term_kill
printf 'ok\n'
