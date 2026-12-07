#!/usr/bin/env bash
# End-to-end conformance test for Engram's Claude Code and Pi lifecycle hook adapters
# against a real `engram` binary on an isolated temp repo (`docs/ARCHITECTURE.md:119-129`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENGRAM_BIN="${ENGRAM_BIN:-engram}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

export ENGRAM_DATA_DIR="$TMP_DIR/data"
REPO="$TMP_DIR/repo"
mkdir -p "$REPO"

# 1. Initialize repo and seed epic E1 + story S1.
HEAD="$("$ENGRAM_BIN" --root "$REPO" init | jq -r '.data.head')"
REQ_SEED='{"v":1,"op":"commit","args":{"expectHead":"'"$HEAD"'","requestId":"11111111-1111-4111-8111-111111111101","message":"seed","changes":[{"type":"ticket.put","id":"E1","kind":"epic","title":"Adapter Test"},{"type":"ticket.put","id":"S1","kind":"story","epic":"E1","title":"Verify hooks","status":"todo","priority":2}]}}'
printf '%s' "$REQ_SEED" | "$ENGRAM_BIN" --root "$REPO" request >/dev/null

# 2. Verify strict no-op when ENGRAM_STORY is unset.
unset ENGRAM_STORY || true
OUT="$(printf '{"hook_event_name":"UserPromptSubmit","session_id":"s0","cwd":"%s"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh")"
[ "$OUT" = "{}" ] || { echo "FAIL: expected {} when ENGRAM_STORY unset, got: $OUT" >&2; exit 1; }
CL_CNT="$("$ENGRAM_BIN" --root "$REPO" claims | jq '.data.items | length')"
[ "$CL_CNT" = "0" ] || { echo "FAIL: unset ENGRAM_STORY created a claim!" >&2; exit 1; }

# 3. Verify full Claude Code lifecycle: SessionStart -> UserPromptSubmit -> PreToolUse -> Stop (keeps claim!) -> SessionEnd (releases!).
export ENGRAM_STORY="S1"
export ENGRAM_BIN

printf '{"hook_event_name":"SessionStart","session_id":"claude-s1","cwd":"%s","model":"opus-5.5"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null
printf '{"hook_event_name":"UserPromptSubmit","session_id":"claude-s1","cwd":"%s","turn_id":"t1"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null

CLAIMED_BY="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq -r '.data.items[0].harness')"
FENCE_1="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq -r '.data.items[0].claimId')"
[ "$CLAIMED_BY" = "claude" ] || { echo "FAIL: expected claude claim, got $CLAIMED_BY" >&2; exit 1; }

printf '{"hook_event_name":"PreToolUse","session_id":"claude-s1","cwd":"%s"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null
printf '{"hook_event_name":"Stop","session_id":"claude-s1","cwd":"%s"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null
printf '{"hook_event_name":"StopFailure","session_id":"claude-s1","cwd":"%s"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null

STILL_HELD="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq -r '.data.items[0].claimId')"
[ "$STILL_HELD" = "$FENCE_1" ] || { echo "FAIL: Stop/StopFailure must NOT release claim!" >&2; exit 1; }

# Unrelated SessionEnd (never claimed) MUST NOT release claude-s1's fence!
printf '{"hook_event_name":"SessionEnd","session_id":"other-sess","cwd":"%s"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null
STILL_HELD2="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq -r '.data.items[0].claimId')"
[ "$STILL_HELD2" = "$FENCE_1" ] || { echo "FAIL: unrelated SessionEnd released another session's fence!" >&2; exit 1; }

# Owning SessionEnd WITHOUT cwd and from an unrelated PWD must still release using stored root!
(cd "$TMP_DIR" && printf '{"hook_event_name":"SessionEnd","session_id":"claude-s1"}\n' | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null)
AFTER_CL="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq '.data.items | length')"
[ "$AFTER_CL" = "0" ] || { echo "FAIL: owning SessionEnd without cwd leaked claim!" >&2; exit 1; }

# 3b. Claude Code UserPromptSubmit after external revoke (lease_lost) reacquires immediately!
printf '{"hook_event_name":"SessionStart","session_id":"claude-s2","cwd":"%s","model":"opus-5.5"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null
printf '{"hook_event_name":"UserPromptSubmit","session_id":"claude-s2","cwd":"%s","turn_id":"t1"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null
FENCE_2="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq -r '.data.items[0].claimId')"
"$ENGRAM_BIN" --root "$REPO" revoke --story S1 --expect-claim "$FENCE_2" --confirm >/dev/null
printf '{"hook_event_name":"UserPromptSubmit","session_id":"claude-s2","cwd":"%s","turn_id":"t2"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null
FENCE_3="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq -r '.data.items[0].claimId // ""')"
[ -n "$FENCE_3" ] && [ "$FENCE_3" != "$FENCE_2" ] || { echo "FAIL: UserPromptSubmit did not reacquire after lease_lost!" >&2; exit 1; }
printf '{"hook_event_name":"SessionEnd","session_id":"claude-s2","cwd":"%s"}\n' "$REPO" | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null

# 4. Verify Pi extension lifecycle, shutdown-vs-inflight-claim race, and abrupt process.exit cleanup!
if command -v bun >/dev/null 2>&1; then
  PI_HARNESS="$TMP_DIR/test-pi-lease.ts"
  cat <<'EOF' > "$PI_HARNESS"
type Handler = (...args: unknown[]) => unknown;

function makeMockPi() {
	const handlers = new Map<string, Handler[]>();
	return {
		on(event: string, fn: Handler) {
			const list = handlers.get(event) ?? [];
			list.push(fn);
			handlers.set(event, list);
		},
		async emit(event: string, payload: unknown = {}, ctx: unknown = {}) {
			for (const fn of handlers.get(event) ?? []) {
				await fn(payload, ctx);
			}
		},
		emitSync(event: string, payload: unknown = {}, ctx: unknown = {}) {
			for (const fn of handlers.get(event) ?? []) {
				fn(payload, ctx);
			}
		},
	};
}

const mode = process.argv[2];
const repo = process.argv[3];
const modPath = process.argv[4];
const { default: piLease } = await import(modPath);
const pi = makeMockPi();
piLease(pi as never);

const ctx = {
	cwd: repo,
	model: { id: "qwen4-max" },
	sessionManager: { getSessionId: () => `pi-test-${mode}` },
};

if (mode === "lifecycle") {
	await pi.emit("session_start", {}, ctx);
	await pi.emit("agent_start", {}, ctx);
	await pi.emit("turn_end", {}, ctx);
	await pi.emit("session_shutdown", {}, ctx);
} else if (mode === "inflight-race") {
	await pi.emit("session_start", {}, ctx);
	const claiming = pi.emit("agent_start", {}, ctx);
	pi.emitSync("session_shutdown", {}, ctx);
	await claiming;
} else if (mode === "abrupt-exit") {
	await pi.emit("session_start", {}, ctx);
	await pi.emit("agent_start", {}, ctx);
	process.exit(0);
}
EOF
  PI_MOD="$SCRIPT_DIR/pi/engram-lease.ts"
  ENGRAM_ROOT="$REPO" bun run "$PI_HARNESS" lifecycle "$REPO" "$PI_MOD"
  AFTER_PI_1="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq '.data.items | length')"
  [ "$AFTER_PI_1" = "0" ] || { echo "FAIL: Pi lifecycle left leaked claim!" >&2; exit 1; }

  ENGRAM_ROOT="$REPO" bun run "$PI_HARNESS" inflight-race "$REPO" "$PI_MOD"
  AFTER_PI_2="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq '.data.items | length')"
  [ "$AFTER_PI_2" = "0" ] || { echo "FAIL: Pi inflight claim + shutdown race leaked claim!" >&2; exit 1; }

  ENGRAM_ROOT="$REPO" bun run "$PI_HARNESS" abrupt-exit "$REPO" "$PI_MOD"
  AFTER_PI_3="$("$ENGRAM_BIN" --root "$REPO" claims --story S1 | jq '.data.items | length')"
  [ "$AFTER_PI_3" = "0" ] || { echo "FAIL: Pi abrupt exit without session_shutdown leaked claim!" >&2; exit 1; }

  PI_CLAIMS="$("$ENGRAM_BIN" --root "$REPO" status | jq '.data.health.claims.claimed')"
  [ "$PI_CLAIMS" -ge 6 ] || { echo "FAIL: expected >=6 total claims across Claude/Pi, got $PI_CLAIMS" >&2; exit 1; }
fi

EXPIRED_CNT="$("$ENGRAM_BIN" --root "$REPO" status | jq '.data.health.claims.expired')"
[ "$EXPIRED_CNT" = "0" ] || { echo "FAIL: expected 0 expired claims across adapter suite, got $EXPIRED_CNT" >&2; exit 1; }

# 5. Deep ledger integrity check passes!
INTEGRITY="$("$ENGRAM_BIN" --root "$REPO" check | jq -r '.data.integrity')"
[ "$INTEGRITY" = "ok" ] || { echo "FAIL: ledger check failed!" >&2; exit 1; }

# 6. Claude Code SessionEnd: releases the fence AND saves a tier-auto checkpoint (H7).
unset ENGRAM_ROOT ENGRAM_AUTO_CHECKPOINT ENGRAM_CMDLOG || true
export ENGRAM_STORY="S1"
CK="$TMP_DIR/ck"
git_ck() { git -C "$CK" -c user.name=admin -c user.email=admin@example.invalid "$@" >/dev/null 2>&1; }
mkdir -p "$CK"
git -c init.defaultBranch=main init -q "$CK"
printf 'one\n' >"$CK/f.txt"
git_ck add f.txt && git_ck commit -m init
CK_HEAD="$("$ENGRAM_BIN" --root "$CK" init | jq -r '.data.head')"
printf '%s' "${REQ_SEED/"$HEAD"/"$CK_HEAD"}" | "$ENGRAM_BIN" --root "$CK" request >/dev/null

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
ck_claims() { "$ENGRAM_BIN" --root "$CK" claims --story S1 | jq '.data.items | length'; }
ck_expect() {
  [ "$(ck_handoffs length)" = "$1" ] || { echo "FAIL: $2: $(ck_handoffs 'tojson')" >&2; exit 1; }
}

ck_event SessionEnd ck-clean
ck_expect 0 "clean tree must not be checkpointed"
ck_event SessionStart ck-s1
ck_event UserPromptSubmit ck-s1
printf 'two\n' >>"$CK/f.txt"
ck_event Stop ck-s1
[ "$(ck_claims)" = "1" ] || { echo "FAIL: Stop released the claim" >&2; exit 1; }
ck_expect 0 "Stop must not checkpoint"
ck_event SessionEnd ck-s1
[ "$(ck_claims)" = "0" ] || { echo "FAIL: SessionEnd did not release the fence" >&2; exit 1; }
ck_expect 1 "SessionEnd did not save an auto checkpoint"
[ "$(ck_handoffs '.[0] | [.tier, .session, .story] | join(",")')" = "auto,ck-s1,S1" ] \
  || { echo "FAIL: auto checkpoint metadata: $(ck_handoffs 'tojson')" >&2; exit 1; }

printf 'three\n' >"$CK/g.txt"
ck_event UserPromptSubmit ck-off
ENGRAM_AUTO_CHECKPOINT=off ck_event SessionEnd ck-off
[ "$(ck_claims)" = "0" ] || { echo "FAIL: off must still release the fence" >&2; exit 1; }
ck_expect 1 "ENGRAM_AUTO_CHECKPOINT=off still saved"
ck_event SessionEnd '../bad id'
ck_expect 1 "a bad session id was saved"
(cd "$CK" && printf '{"hook_event_name":"SessionEnd","session_id":"ck-nocwd"}\n' \
  | "$SCRIPT_DIR/claude-code/engram-hook.sh" >/dev/null)
ck_expect 1 "checkpoint without cwd or ENGRAM_ROOT wrote the PWD ledger"

unset ENGRAM_STORY
ck_event UserPromptSubmit ck-nostory
ck_event Stop ck-nostory
[ "$(ck_claims)" = "0" ] || { echo "FAIL: no story must never claim" >&2; exit 1; }
ck_expect 1 "non-SessionEnd events without a story wrote the ledger"
ck_event SessionEnd ck-nostory
ck_expect 2 "SessionEnd without a story did not checkpoint"
[ "$(ck_handoffs '.[0] | [.tier, .session, (.story // "none")] | join(",")')" = "auto,ck-nostory,none" ] \
  || { echo "FAIL: storyless checkpoint metadata: $(ck_handoffs 'tojson')" >&2; exit 1; }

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

# A release that stays busy through every retry must not abort SessionEnd or skip the checkpoint.
cat >"$TMP_DIR/busy-engram" <<'EOF'
#!/usr/bin/env bash
# Grants claims, answers every release as busy-retryable, records checkpoint calls in $CALLS.
if [[ " $* " == *" handoff save "* ]]; then
  printf 'save\n' >>"$CALLS"
  printf '{"ok":true,"data":{}}\n'
elif grep -q '"op":"claim"'; then
  printf '{"ok":true,"data":{"claimId":"c1"}}\n'
else
  printf '{"ok":false,"error":{"code":"busy","retryable":true}}\n'
fi
EOF
chmod +x "$TMP_DIR/busy-engram"
export ENGRAM_STORY="S1" CALLS="$TMP_DIR/busy.calls"
ENGRAM_BIN="$TMP_DIR/busy-engram" ck_event UserPromptSubmit ck-busy
ENGRAM_BIN="$TMP_DIR/busy-engram" ck_event SessionEnd ck-busy
[ "$(cat "$CALLS" 2>/dev/null)" = "save" ] \
  || { echo "FAIL: busy release skipped the checkpoint" >&2; exit 1; }

# The whole release phase (lock wait and retries) is bounded to 3 s, then the checkpoint still runs.
cat >"$TMP_DIR/slow-engram" <<'EOF'
#!/usr/bin/env bash
# Like busy-engram, but every release hangs and ignores TERM.
if [[ " $* " == *" handoff save "* ]]; then
  printf 'save\n' >>"$CALLS"
  printf '{"ok":true,"data":{}}\n'
elif grep -q '"op":"claim"'; then
  printf '{"ok":true,"data":{"claimId":"c1"}}\n'
else
  trap '' TERM
  sleep 4
  printf '{"ok":false,"error":{"code":"busy","retryable":true}}\n'
fi
EOF
chmod +x "$TMP_DIR/slow-engram"
export CALLS="$TMP_DIR/slow.calls"
ENGRAM_BIN="$TMP_DIR/slow-engram" ck_event UserPromptSubmit ck-slow
STARTED="$SECONDS"
ENGRAM_BIN="$TMP_DIR/slow-engram" ck_event SessionEnd ck-slow
[ $((SECONDS - STARTED)) -le 4 ] || { echo "FAIL: hung release held SessionEnd" >&2; exit 1; }
[ "$(cat "$CALLS" 2>/dev/null)" = "save" ] \
  || { echo "FAIL: hung release skipped the checkpoint" >&2; exit 1; }

# Another hook holding the fence lock must not stretch SessionEnd either.
if command -v flock >/dev/null 2>&1; then
  export CALLS="$TMP_DIR/held.calls"
  ENGRAM_BIN="$TMP_DIR/busy-engram" ck_event UserPromptSubmit ck-held
  HELD_LOCK="$ENGRAM_DATA_DIR/adapter-state/$(printf 'claude:ck-held:S1' | sha256sum | cut -c1-32).lock"
  [ -f "$HELD_LOCK" ] || { echo "FAIL: fence lock not found" >&2; exit 1; }
  flock -o "$HELD_LOCK" sleep 6 >/dev/null 2>&1 &
  HOLDER=$!
  sleep 0.2
  STARTED="$SECONDS"
  ENGRAM_BIN="$TMP_DIR/busy-engram" ck_event SessionEnd ck-held
  [ $((SECONDS - STARTED)) -le 2 ] || { echo "FAIL: SessionEnd waited on a held lock" >&2; exit 1; }
  [ "$(cat "$CALLS" 2>/dev/null)" = "save" ] \
    || { echo "FAIL: held lock skipped the checkpoint" >&2; exit 1; }
  kill "$HOLDER" 2>/dev/null || true
fi

# A checkpoint that ignores TERM is killed after a short grace, so it cannot hold SessionEnd.
unset ENGRAM_STORY ENGRAM_CMDLOG
printf '%s\n' '#!/usr/bin/env bash' "trap '' TERM" 'exec sleep 20' >"$TMP_DIR/stubborn-engram"
chmod +x "$TMP_DIR/stubborn-engram"
STARTED="$SECONDS"
ENGRAM_BIN="$TMP_DIR/stubborn-engram" ck_event SessionEnd ck-stubborn
[ $((SECONDS - STARTED)) -le 10 ] \
  || { echo "FAIL: TERM-ignoring checkpoint held SessionEnd $((SECONDS - STARTED))s" >&2; exit 1; }

# Claim and heartbeat are bounded the same way.
cat >"$TMP_DIR/stubborn-req" <<'EOF'
#!/usr/bin/env bash
# Records the request op in $CALLS, then hangs and ignores TERM.
trap '' TERM
jq -r '.op' >>"$CALLS"
exec sleep 20
EOF
chmod +x "$TMP_DIR/stubborn-req"
export ENGRAM_STORY="S1"
# Prompt of session `$1` against that engram; the one call it makes must be op `$2`, cut in 10 s.
ck_stubborn_prompt() {
  local started="$SECONDS" calls="$TMP_DIR/$1.calls"
  CALLS="$calls" ENGRAM_BIN="$TMP_DIR/stubborn-req" ck_event UserPromptSubmit "$1"
  [ $((SECONDS - started)) -le 10 ] \
    || { echo "FAIL: TERM-ignoring $2 held the prompt $((SECONDS - started))s" >&2; exit 1; }
  [ "$(cat "$calls")" = "$2" ] || { echo "FAIL: expected one $2, got: $(cat "$calls")" >&2; exit 1; }
}
ck_stubborn_prompt ck-hung-claim claim
ENGRAM_BIN="$TMP_DIR/busy-engram" ck_event UserPromptSubmit ck-hung-beat
ck_stubborn_prompt ck-hung-beat heartbeat

# Without `timeout` no deadline can be enforced, so no claim, heartbeat or release is sent.
NO_TIMEOUT="$TMP_DIR/no-timeout"
mkdir -p "$NO_TIMEOUT"
for tool in bash head jq dirname mkdir chmod sha256sum cut cat date stat flock mv rm grep sleep python3; do
  ! command -v "$tool" >/dev/null 2>&1 || ln -s "$(command -v "$tool")" "$NO_TIMEOUT/$tool"
done
ENGRAM_BIN="$TMP_DIR/busy-engram" ck_event UserPromptSubmit ck-no-timeout
NO_TIMEOUT_STATE="$ENGRAM_DATA_DIR/adapter-state/$(printf 'claude:ck-no-timeout:S1' \
  | sha256sum | cut -c1-32).json"
cp "$NO_TIMEOUT_STATE" "$TMP_DIR/no-timeout.before"
# Sends event `$1` of session `$2` without `timeout` on the hook's PATH, against an engram that hangs.
nt_event() {
  local started="$SECONDS"
  printf '{"hook_event_name":"%s","session_id":"%s","cwd":"%s","turn_id":"t2"}\n' "$1" "$2" "$CK" \
    | CALLS="$TMP_DIR/no-timeout.calls" ENGRAM_BIN="$TMP_DIR/stubborn-req" ENGRAM_CMDLOG=on \
      timeout -k 1 8 env PATH="$NO_TIMEOUT" "$SCRIPT_DIR/claude-code/engram-hook.sh" \
      >"$TMP_DIR/no-timeout.out" \
    || { echo "FAIL: $1 without timeout hung or failed after $((SECONDS - started))s" >&2; exit 1; }
  [ "$(cat "$TMP_DIR/no-timeout.out")" = "{}" ] \
    || { echo "FAIL: $1 without timeout expected {}" >&2; exit 1; }
  [ ! -e "$TMP_DIR/no-timeout.calls" ] \
    || { echo "FAIL: $1 without timeout sent: $(cat "$TMP_DIR/no-timeout.calls")" >&2; exit 1; }
  [ "$(tail -n 1 "$HOOK_LOG" | jq -r '.emptyReason')" = "no_binary" ] \
    || { echo "FAIL: $1 without timeout logged: $(tail -n 1 "$HOOK_LOG")" >&2; exit 1; }
}
nt_event UserPromptSubmit ck-no-timeout-new
nt_event UserPromptSubmit ck-no-timeout
nt_event PreToolUse ck-no-timeout
nt_event SessionEnd ck-no-timeout
cmp -s "$NO_TIMEOUT_STATE" "$TMP_DIR/no-timeout.before" \
  || { echo "FAIL: a skipped lease operation changed the fence state" >&2; exit 1; }

echo "PASS: all Claude Code and Pi adapter lifecycle checks passed"
