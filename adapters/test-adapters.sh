#!/usr/bin/env bash
# End-to-end conformance test for Engram's Claude Code SessionEnd auto-checkpoint adapter
# against a real `engram` binary on an isolated temp repo.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENGRAM_BIN="${ENGRAM_BIN:-engram}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

export ENGRAM_DATA_DIR="$TMP_DIR/data"
export ENGRAM_BIN
unset ENGRAM_ROOT ENGRAM_AUTO_CHECKPOINT ENGRAM_CMDLOG ENGRAM_STORY || true

CK="$TMP_DIR/ck"
git_ck() { git -C "$CK" -c user.name=admin -c user.email=admin@example.invalid "$@" >/dev/null 2>&1; }
mkdir -p "$CK"
git -c init.defaultBranch=main init -q "$CK"
printf 'one\n' >"$CK/f.txt"
git_ck add f.txt && git_ck commit -m init
"$ENGRAM_BIN" --root "$CK" init >/dev/null

# Sends lifecycle event `$1` of session `$2` for the checkpoint repo; expects `{}` and exit 0.
ck_event() {
  local out
  out="$(printf '{"hook_event_name":"%s","session_id":"%s","cwd":"%s","turn_id":"t1"}\n' "$1" "$2" "$CK" \
    | "$SCRIPT_DIR/claude-code/engram-hook.sh")" || { echo "FAIL: $1 exited non-zero" >&2; exit 1; }
  [ "$out" = "{}" ] || { echo "FAIL: $1 expected {}, got: $out" >&2; exit 1; }
}
# Applies jq filter `$1` to every handoff of the checkpoint repo, newest first.
ck_handoffs() {
  "$ENGRAM_BIN" --root "$CK" --read-only handoff --include-resolved --limit 100 | jq -r ".data.items | $1"
}
ck_expect() {
  [ "$(ck_handoffs length)" = "$1" ] || { echo "FAIL: $2: $(ck_handoffs 'tojson')" >&2; exit 1; }
}

export ENGRAM_STORY="S1"
ck_event SessionEnd ck-clean
ck_expect 0 "clean tree must not be checkpointed"
ck_event SessionStart ck-s1
ck_event UserPromptSubmit ck-s1
printf 'two\n' >>"$CK/f.txt"
ck_event Stop ck-s1
ck_expect 0 "Stop must not checkpoint"
ck_event SessionEnd ck-s1
ck_expect 1 "SessionEnd did not save an auto checkpoint"
[ "$(ck_handoffs '.[0] | [.tier, .session, .story] | join(",")')" = "auto,ck-s1,S1" ] \
  || { echo "FAIL: auto checkpoint metadata: $(ck_handoffs 'tojson')" >&2; exit 1; }

printf 'three\n' >"$CK/g.txt"
ENGRAM_AUTO_CHECKPOINT=off ck_event SessionEnd ck-off
ck_expect 1 "ENGRAM_AUTO_CHECKPOINT=off still saved"
ck_event SessionEnd '../bad id'
ck_expect 1 "a bad session id was saved"
(cd "$CK" && printf '{"hook_event_name":"SessionEnd","session_id":"ck-nocwd"}\n' \
  | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null)
ck_expect 1 "checkpoint without cwd or ENGRAM_ROOT wrote the PWD ledger"

unset ENGRAM_STORY
ck_event UserPromptSubmit ck-nostory
ck_event Stop ck-nostory
ck_expect 1 "non-SessionEnd events wrote the ledger"
ck_event SessionEnd ck-nostory
ck_expect 2 "SessionEnd without a story did not checkpoint"
[ "$(ck_handoffs '.[0] | [.tier, .session, (.story // "none")] | join(",")')" = "auto,ck-nostory,none" ] \
  || { echo "FAIL: storyless checkpoint metadata: $(ck_handoffs 'tojson')" >&2; exit 1; }

# Deep ledger integrity check passes!
INTEGRITY="$("$ENGRAM_BIN" --root "$CK" check | jq -r '.data.integrity')"
[ "$INTEGRITY" = "ok" ] || { echo "FAIL: ledger check failed!" >&2; exit 1; }

# A failing or hung engram never breaks SessionEnd; the checkpoint call is cut after 5 s.
printf '%s\n' '#!/usr/bin/env bash' 'exit 2' >"$TMP_DIR/broken-engram"
printf '%s\n' '#!/usr/bin/env bash' 'exec sleep 30' >"$TMP_DIR/hung-engram"
chmod +x "$TMP_DIR/broken-engram" "$TMP_DIR/hung-engram"
ENGRAM_BIN="$TMP_DIR/broken-engram" ck_event SessionEnd ck-broken
STARTED="$SECONDS"
ENGRAM_BIN="$TMP_DIR/hung-engram" ck_event SessionEnd ck-hung
[ $((SECONDS - STARTED)) -le 7 ] || { echo "FAIL: hung checkpoint held SessionEnd" >&2; exit 1; }
ENGRAM_BIN="$TMP_DIR/missing-engram" ck_event SessionEnd ck-missing

# Opt-in hook log: one content-free line per run.
printf 'four\n' >"$CK/h.txt"
ENGRAM_CMDLOG=on ck_event SessionEnd ck-logged
ENGRAM_CMDLOG=on ck_event Stop ck-logged
HOOK_LOG="$ENGRAM_DATA_DIR/logs/hooks.jsonl"
[ "$(wc -l <"$HOOK_LOG")" = "2" ] || { echo "FAIL: expected one hook log line per run" >&2; exit 1; }
jq -se 'all(.[]; .harness == "claude-code" and .session == "ck-logged" and .bytes == 0)
  and .[0].emptyReason == null and .[1].emptyReason == "off"
  and [.[].hook] == ["SessionEnd:lifecycle", "Stop:lifecycle"]' "$HOOK_LOG" >/dev/null \
  || { echo "FAIL: hook log lines: $(cat "$HOOK_LOG")" >&2; exit 1; }

# A checkpoint that ignores TERM is killed after a short grace, so it cannot hold SessionEnd.
unset ENGRAM_STORY ENGRAM_CMDLOG
printf '%s\n' '#!/usr/bin/env bash' "trap '' TERM" 'exec sleep 20' >"$TMP_DIR/stubborn-engram"
chmod +x "$TMP_DIR/stubborn-engram"
STARTED="$SECONDS"
ENGRAM_BIN="$TMP_DIR/stubborn-engram" ck_event SessionEnd ck-stubborn
[ $((SECONDS - STARTED)) -le 10 ] \
  || { echo "FAIL: TERM-ignoring checkpoint held SessionEnd $((SECONDS - STARTED))s" >&2; exit 1; }

# Without `timeout` no deadline can be enforced, so no checkpoint is sent.
NO_TIMEOUT="$TMP_DIR/no-timeout"
mkdir -p "$NO_TIMEOUT"
for tool in bash head jq dirname mkdir chmod cat date stat mv rm grep sleep; do
  ! command -v "$tool" >/dev/null 2>&1 || ln -s "$(command -v "$tool")" "$NO_TIMEOUT/$tool"
done
# shellcheck disable=SC2016 # the stub expands $CALLS at run time, not here
printf '%s\n' '#!/usr/bin/env bash' 'printf "called\n" >>"$CALLS"' 'exec sleep 20' >"$TMP_DIR/stubborn-ck"
chmod +x "$TMP_DIR/stubborn-ck"
started="$SECONDS"
printf '{"hook_event_name":"SessionEnd","session_id":"ck-no-timeout","cwd":"%s"}\n' "$CK" \
  | CALLS="$TMP_DIR/no-timeout.calls" ENGRAM_BIN="$TMP_DIR/stubborn-ck" ENGRAM_CMDLOG=on \
    timeout -k 1 8 env PATH="$NO_TIMEOUT" "$SCRIPT_DIR/claude-code/engram-hook.sh" \
    >"$TMP_DIR/no-timeout.out" \
  || { echo "FAIL: SessionEnd without timeout hung or failed after $((SECONDS - started))s" >&2; exit 1; }
[ "$(cat "$TMP_DIR/no-timeout.out")" = "{}" ] \
  || { echo "FAIL: SessionEnd without timeout expected {}" >&2; exit 1; }
[ ! -e "$TMP_DIR/no-timeout.calls" ] \
  || { echo "FAIL: SessionEnd without timeout sent: $(cat "$TMP_DIR/no-timeout.calls")" >&2; exit 1; }
[ "$(tail -n 1 "$HOOK_LOG" | jq -r '.emptyReason')" = "no_binary" ] \
  || { echo "FAIL: SessionEnd without timeout logged: $(tail -n 1 "$HOOK_LOG")" >&2; exit 1; }

echo "PASS: all Claude Code adapter lifecycle checks passed"
