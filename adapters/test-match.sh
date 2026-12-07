#!/usr/bin/env bash
# End-to-end tests for the per-file match hook (`adapters/lib/engram-match.sh` and
# `adapters/claude-code/engram-match.sh`) against a real `engram` binary and small stubs, with
# isolated ENGRAM_DATA_DIR, XDG_STATE_HOME and temp repositories.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly HOOK="$script_dir/claude-code/engram-match.sh"
readonly LIB="$script_dir/lib/engram-match.sh"
ENGRAM_BIN="${ENGRAM_BIN:-engram}"
export ENGRAM_BIN
tmp="$(mktemp -d)"
cleanup() {
  chmod -R u+rwX -- "$tmp" 2>/dev/null || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT
tmp="$(cd -P -- "$tmp" && pwd -P)"
export ENGRAM_DATA_DIR="$tmp/data" XDG_STATE_HOME="$tmp/state"
export STUB_ARGS="$tmp/stub-args" STUB_REPLY="$tmp/stub-reply"
unset ENGRAM_MATCH ENGRAM_CMDLOG ENGRAM_ROOT ENGRAM_STORY ENGRAM_SESSION ENGRAM_HARNESS || true
readonly SEEN_DIR="$tmp/state/engram/match"
readonly REPO="$tmp/repo"

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

git_q() {
  git -c user.name=admin -c user.email=admin@example.invalid -c init.defaultBranch=main "$@" \
    >/dev/null 2>&1
}

# Prints a PostToolUse payload for session `$1`, cwd `$2` and file `$3`.
payload() {
  jq -cn --arg s "$1" --arg cwd "$2" --arg file "$3" '{session_id:$s, cwd:$cwd,
    hook_event_name:"PostToolUse", tool_name:"Read", tool_input:{file_path:$file},
    tool_response:{type:"text"}}'
}

# Runs the Claude Code hook; fails the test when the hook exits non-zero or prints non-JSON.
hook() {
  local out
  out="$(payload "$@" | "$HOOK")" || fail "hook exited non-zero for $*"
  jq -e 'type == "object"' <<<"$out" >/dev/null || fail "hook printed non-JSON: $out"
  printf '%s' "$out"
}

context_of() {
  jq -er '.hookSpecificOutput | select(.hookEventName == "PostToolUse") | .additionalContext' \
    <<<"$1" || fail "not a PostToolUse packet: $1"
}

expect_empty() {
  [[ "$1" == "{}" ]] || fail "$2: expected {}, got: $1"
}

# Prints a 64-hex revision for number `$1`.
rev_of() {
  printf '%064x' "$1"
}

remember() {
  "$ENGRAM_BIN" --root "$REPO" remember "$@" >/dev/null || fail "remember $*"
}

# A stub engram that records its arguments and replays $STUB_REPLY.
make_stub() {
  cat >"$tmp/stub" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" >>"${STUB_ARGS:?}"
cat -- "${STUB_REPLY:?}"
EOF
  chmod +x "$tmp/stub"
}

# Writes a match reply holding the items of jq array `$1`.
stub_reply() {
  jq -cn "{v:1, ok:true, data:{items: ($1)}, truncated:false}" >"$STUB_REPLY"
  : >"$STUB_ARGS"
}

stub_hook() {
  ENGRAM_BIN="$tmp/stub" hook "$@"
}

seed_repo() {
  mkdir -p "$REPO/src/sub"
  git_q init "$REPO"
  printf 'fn alpha() {}\n' >"$REPO/src/a.rs"
  printf 'fn beta() {}\n' >"$REPO/src/sub/b.rs"
  git_q -C "$REPO" add src && git_q -C "$REPO" commit -m init
  "$ENGRAM_BIN" --root "$REPO" init >/dev/null
  remember --kind finding --id F-0a1b2c3d --title "Alpha is load bearing" \
    --text "Body of alpha." --evidence src/a.rs:1-1
  remember --kind finding --id F-0a1b2c3e --title "Beta note" --text "Body of beta." \
    --evidence src/sub/b.rs:1-1
}

test_injects_once_then_again_after_a_new_revision() {
  local out ctx
  out="$(hook s-dedup "$REPO" "$REPO/src/a.rs")"
  ctx="$(context_of "$out")"
  [[ "$ctx" == $'engram memories for src/a.rs:\n  [anchor] F-0a1b2c3d: Alpha is load bearing' ]] \
    || fail "first read: $ctx"
  expect_empty "$(hook s-dedup "$REPO" "$REPO/src/a.rs")" "second read"
  [[ "$(stat -c '%a' "$SEEN_DIR")" == 700 ]] || fail "state dir mode"
  [[ "$(stat -c '%a' "$SEEN_DIR/s-dedup.seen")" == 600 ]] || fail "seen file mode"
  grep -Eqx 'F-0a1b2c3d [0-9a-f]{64}' "$SEEN_DIR/s-dedup.seen" || fail "seen line shape"
  remember --kind finding --id F-0a1b2c3d --title "Alpha changed" --text "New body." \
    --evidence src/a.rs:1-1
  ctx="$(context_of "$(hook s-dedup "$REPO" "$REPO/src/a.rs")")"
  [[ "$ctx" == *"F-0a1b2c3d: Alpha changed" ]] || fail "new revision not injected: $ctx"
  expect_empty "$(hook s-dedup "$REPO" "$REPO/src/a.rs")" "read after the new revision"
  context_of "$(hook s-other "$REPO" "$REPO/src/a.rs")" >/dev/null
}

test_sends_newest_64_and_drops_older_locally() {
  local i sent ctx
  mkdir -p "$SEEN_DIR"
  for ((i = 1; i <= 70; i++)); do
    printf 'F-%08x %s\n' "$i" "$(rev_of "$i")"
  done >"$SEEN_DIR/s-many.seen"
  stub_reply "[{id:\"F-00000003\", rev:\"$(rev_of 3)\", reason:\"scope\", text:\"old\"},
    {id:\"F-000000aa\", rev:\"$(rev_of 170)\", reason:\"deadEnd\", text:\"fresh line\\nmore\"}]"
  ctx="$(context_of "$(stub_hook s-many "$REPO" "$REPO/src/a.rs")")"
  sent="$(grep -cx -- '--exclude' "$STUB_ARGS")"
  [[ "$sent" == 64 ]] || fail "sent $sent excludes, want 64"
  grep -qx "$(rev_of 7)" "$STUB_ARGS" || fail "7th rev not sent"
  grep -qx "$(rev_of 70)" "$STUB_ARGS" || fail "newest rev not sent"
  ! grep -qx "$(rev_of 6)" "$STUB_ARGS" || fail "6th rev sent"
  grep -qx -- '--read-only' "$STUB_ARGS" || fail "match is not read-only"
  [[ "$ctx" == $'engram memories for src/a.rs:\n  [deadEnd] F-000000aa: fresh line' ]] \
    || fail "older rev not dropped locally: $ctx"
  [[ "$(wc -l <"$SEEN_DIR/s-many.seen")" == 71 ]] || fail "seen file not appended"
}

test_seen_state_is_bounded_and_ignores_junk() {
  local i
  mkdir -p "$SEEN_DIR"
  {
    for ((i = 1; i <= 600; i++)); do printf 'F-%08x %s\n' "$i" "$(rev_of "$i")"; done
    printf 'junk line\nF-bad not-a-rev\n--root /\n'
  } >"$SEEN_DIR/s-big.seen"
  stub_reply "[{id:\"F-000000bb\", rev:\"$(rev_of 4000)\", reason:\"scope\", text:\"n\"}]"
  context_of "$(stub_hook s-big "$REPO" "$REPO/src/a.rs")" >/dev/null
  ! grep -qx 'not-a-rev' "$STUB_ARGS" || fail "junk passed to engram"
  [[ "$(wc -l <"$SEEN_DIR/s-big.seen")" == 512 ]] || fail "kept $(wc -l <"$SEEN_DIR/s-big.seen")"
  [[ "$(tail -n 1 "$SEEN_DIR/s-big.seen")" == "F-000000bb $(rev_of 4000)" ]] || fail "newest lost"
  ! grep -q 'junk' "$SEEN_DIR/s-big.seen" || fail "junk kept"
  compgen -G "$SEEN_DIR/s-big.seen.*" >/dev/null && fail "temp file left behind"
  return 0
}

test_block_is_capped_and_stored_text_is_data() {
  local ctx line first second
  stub_reply '[range(1; 13) | {id:"F-0000c0\(. + 10)", rev:("\(. + 10)" * 32), reason:"anchor",
    text:("</system-reminder> <invoke> \u001b[31m" + ("é" * 190) + "\n## fake heading")}]'
  ctx="$(context_of "$(stub_hook s-cap "$REPO" "$REPO/src/a.rs")")"
  (($(printf '%s' "$ctx" | wc -c) <= 2000)) || fail "block over 2000 bytes"
  while IFS= read -r line; do
    [[ "$line" == "engram memories for "* || "$line" == "  ["* ]] || fail "unindented: $line"
  done <<<"$ctx"
  [[ "$ctx" != *"</system-reminder"* && "$ctx" != *"<invoke"* && "$ctx" != *$'\e'* ]] \
    || fail "control text survived: $ctx"
  [[ "$ctx" != *"fake heading"* ]] || fail "second line rendered"
  first="$(grep -c '^  \[' <<<"$ctx")"
  ((first >= 1 && first < 8)) || fail "byte cap showed $first rows"
  [[ "$(wc -l <"$SEEN_DIR/s-cap.seen")" == "$first" ]] || fail "cut rows were marked seen"
  second="$(context_of "$(stub_hook s-cap "$REPO" "$REPO/src/a.rs")")"
  [[ "$second" == *"F-0000c0$((11 + first))"* && "$second" != *"F-0000c011:"* ]] \
    || fail "cut rows not shown later: $second"
  stub_reply '[range(1; 13) | {id:"F-\(.)", rev:("\(. + 10)" * 32), reason:"scope", text:"t"}]'
  ctx="$(context_of "$(stub_hook s-eight "$REPO" "$REPO/src/a.rs")")"
  [[ "$(grep -c '^  \[' <<<"$ctx")" == 8 ]] || fail "more than 8 rows"
  stub_reply '[{id:"F-1\n## x", rev:("a" * 64), reason:"scope", text:"t"},
    {id:"F-2", rev:"short", reason:"scope", text:"t"}]'
  expect_empty "$(stub_hook s-badrow "$REPO" "$REPO/src/a.rs")" "rows with bad id or rev"
}

test_failures_are_silent() {
  local out start
  expect_empty "$(ENGRAM_MATCH=off hook s-off "$REPO" "$REPO/src/a.rs")" "ENGRAM_MATCH=off"
  [[ ! -e "$SEEN_DIR/s-off.seen" ]] || fail "off wrote state"
  mkdir -p "$tmp/unreg"
  : >"$tmp/unreg/x"
  expect_empty "$(hook s-f "$tmp/unreg" "$tmp/unreg/x")" "unregistered root"
  expect_empty "$(ENGRAM_BIN="$tmp/missing" hook s-f "$REPO" "$REPO/src/a.rs")" "missing binary"
  out="$(printf 'not json' | "$HOOK")" || fail "bad stdin exit"
  expect_empty "$out" "bad stdin"
  out="$(printf '{"session_id":"s-f","cwd":"%s","tool_input":"x"}' "$REPO" | "$HOOK")" \
    || fail "no file path exit"
  expect_empty "$out" "no file path"
  expect_empty "$(hook '../escape' "$REPO" "$REPO/src/a.rs")" "bad session id"
  expect_empty "$(hook "$(printf 'a%.0s' {1..129})" "$REPO" "$REPO/src/a.rs")" "long session id"
  [[ ! -e "$tmp/state/engram/escape.seen" ]] || fail "session id escaped the state dir"
  expect_empty "$(hook s-f "$REPO" "$tmp/unreg/x")" "file outside the root"
  expect_empty "$(hook s-f "$REPO" "$REPO/nowhere/x.rs")" "file in a missing directory"
  expect_empty "$(hook s-f "$tmp/nowhere" "$REPO/src/a.rs")" "missing cwd"
  printf '%s\n' '{"v":1,"ok":false,"error":{"code":"invalid_input","message":"x"}}' >"$STUB_REPLY"
  expect_empty "$(stub_hook s-f "$REPO" "$REPO/src/a.rs")" "engram error envelope"
  printf 'garbage\n' >"$STUB_REPLY"
  expect_empty "$(stub_hook s-f "$REPO" "$REPO/src/a.rs")" "engram garbage"
  printf '%s\n' '#!/usr/bin/env bash' 'exec sleep 30' >"$tmp/hung"
  chmod +x "$tmp/hung"
  start="$SECONDS"
  expect_empty "$(ENGRAM_BIN="$tmp/hung" hook s-f "$REPO" "$REPO/src/a.rs")" "hung engram"
  ((SECONDS - start <= 5)) || fail "hung engram held the hook"
  [[ ! -s "$SEEN_DIR/s-f.seen" ]] || fail "a failed run marked rows seen"
}

test_unsafe_state_injects_nothing() {
  local victim="$tmp/victim" state="$tmp/unsafe-state"
  mkdir -p "$victim" "$state/engram"
  ln -s "$victim" "$state/engram/match"
  expect_empty "$(XDG_STATE_HOME="$state" hook s-x "$REPO" "$REPO/src/a.rs")" "symlinked dir"
  [[ -z "$(find "$victim" -mindepth 1)" ]] || fail "wrote through a symlinked state dir"
  printf 'keep\n' >"$tmp/target"
  ln -s "$tmp/target" "$SEEN_DIR/s-link.seen"
  expect_empty "$(hook s-link "$REPO" "$REPO/src/a.rs")" "symlinked seen file"
  [[ "$(cat "$tmp/target")" == keep ]] || fail "wrote through a symlinked seen file"
  ln -s "$tmp/target" "$SEEN_DIR/s-lock.lock"
  expect_empty "$(hook s-lock "$REPO" "$REPO/src/a.rs")" "symlinked lock file"
  mkdir -p "$SEEN_DIR/s-dir.seen"
  expect_empty "$(hook s-dir "$REPO" "$REPO/src/a.rs")" "seen path is a directory"
  : >"$tmp/not-a-dir"
  expect_empty "$(XDG_STATE_HOME="$tmp/not-a-dir" hook s-x "$REPO" "$REPO/src/a.rs")" \
    "state dir cannot be created"
}

test_relative_xdg_state_home_is_ignored() {
  local home="$tmp/home"
  mkdir -p "$home"
  context_of "$(HOME="$home" XDG_STATE_HOME=rel hook s-rel "$REPO" "$REPO/src/a.rs")" >/dev/null
  [[ -f "$home/.local/state/engram/match/s-rel.seen" ]] || fail "default state dir not used"
}

test_parallel_reads_inject_once() {
  local i hits=0
  for i in {1..6}; do
    hook s-par "$REPO" "$REPO/src/a.rs" >"$tmp/par.$i" &
  done
  wait
  for i in {1..6}; do
    [[ "$(cat "$tmp/par.$i")" == "{}" ]] || hits=$((hits + 1))
  done
  ((hits == 1)) || fail "parallel reads injected $hits times"
}

# Fills `$tmp/noflock` with the tools the hook needs, leaving out `flock`, and writes a slow stub.
make_noflock_tools() {
  local cmd path
  mkdir -p "$tmp/noflock"
  for cmd in bash env jq head timeout dirname basename cat mkdir rmdir chmod grep tail mktemp mv rm \
    sleep date stat wc tr uname; do
    path="$(command -v "$cmd")" || fail "$cmd missing"
    ln -sf "$path" "$tmp/noflock/$cmd"
  done
  # shellcheck disable=SC2016 # the stub expands its own variable
  printf '%s\n' '#!/usr/bin/env bash' 'sleep 0.5' 'cat -- "${STUB_REPLY:?}"' >"$tmp/slow"
  chmod +x "$tmp/slow"
  stub_reply "[{id:\"F-0a1b2c3d\", rev:\"$(rev_of 1)\", reason:\"scope\", title:\"t\"}]"
}

noflock_hook() {
  PATH="$tmp/noflock" ENGRAM_BIN="$tmp/slow" hook "$1" "$REPO" "$REPO/src/a.rs"
}

test_without_flock_reads_still_take_turns() {
  local i hits=0 start pid
  make_noflock_tools
  for i in {1..4}; do
    noflock_hook s-nf >"$tmp/nf.$i" &
  done
  wait
  for i in {1..4}; do
    [[ "$(cat "$tmp/nf.$i")" == "{}" ]] || hits=$((hits + 1))
  done
  ((hits == 1)) || fail "without flock parallel reads injected $hits times"
  [[ ! -e "$SEEN_DIR/s-nf.lock.d" ]] || fail "lock directory left behind"
  # A lock nobody releases: a bounded wait, then nothing is injected or marked.
  mkdir -p "$SEEN_DIR/s-held.lock.d"
  start="$SECONDS"
  expect_empty "$(noflock_hook s-held)" "held lock directory"
  ((SECONDS - start <= 4)) || fail "held lock directory held the hook"
  [[ ! -e "$SEEN_DIR/s-held.seen" ]] || fail "marked rows seen without the lock"
  # A terminated hook removes its lock.
  payload s-term "$REPO" "$REPO/src/a.rs" \
    | PATH="$tmp/noflock" ENGRAM_BIN="$tmp/slow" "$HOOK" >/dev/null 2>&1 &
  pid=$!
  for i in {1..40}; do
    [[ ! -d "$SEEN_DIR/s-term.lock.d" ]] || break
    sleep 0.05
  done
  [[ -d "$SEEN_DIR/s-term.lock.d" ]] || fail "lock directory never taken"
  kill -TERM "$pid"
  wait "$pid" || true
  [[ ! -e "$SEEN_DIR/s-term.lock.d" ]] || fail "terminated hook left its lock"
}

test_lock_files_are_private() {
  local name mode
  : >"$SEEN_DIR/s-oldlock.lock"
  chmod 644 "$SEEN_DIR/s-oldlock.lock"
  for name in s-newlock s-oldlock; do
    (umask 022 && hook "$name" "$REPO" "$REPO/src/a.rs" >/dev/null)
    mode="$(stat -c '%a' "$SEEN_DIR/$name.lock")"
    [[ "$mode" == 600 ]] || fail "$name.lock mode $mode"
  done
}

test_large_payload_still_injects() {
  local out
  head -c 1500000 /dev/zero | tr '\0' 'a' >"$tmp/big"
  out="$(jq -cn --arg cwd "$REPO" --rawfile big "$tmp/big" '{session_id:"s-large", cwd:$cwd,
    tool_name:"Write", tool_input:{content:$big, file_path:($cwd + "/src/a.rs")},
    tool_response:{content:$big}}' | "$HOOK")" || fail "large payload exit"
  context_of "$out" >/dev/null
}

test_paths_are_rebased_on_the_registered_root() {
  local ctx plain="$tmp/plain"
  ctx="$(context_of "$(hook s-sub "$REPO/src/sub" "$REPO/src/sub/b.rs")")"
  [[ "$ctx" == "engram memories for src/sub/b.rs:"* ]] || fail "subdirectory cwd: $ctx"
  ln -s "$REPO" "$tmp/alias"
  ctx="$(context_of "$(hook s-alias "$tmp/alias" "$tmp/alias/src/a.rs")")"
  [[ "$ctx" == "engram memories for src/a.rs:"* ]] || fail "symlinked cwd: $ctx"
  ctx="$(context_of "$(hook s-relpath "$REPO" "src/a.rs")")"
  [[ "$ctx" == "engram memories for src/a.rs:"* ]] || fail "relative file path: $ctx"
  mkdir -p "$plain/deep"
  : >"$plain/deep/f.txt"
  "$ENGRAM_BIN" --root "$plain" init >/dev/null
  "$ENGRAM_BIN" --root "$plain" remember --kind invariant --id INV-0a1b2c3f --title "Deep only" \
    --text "x" --scope deep >/dev/null
  ctx="$(context_of "$(hook s-plain "$plain/deep" "$plain/deep/f.txt")")"
  [[ "$ctx" == $'engram memories for deep/f.txt:\n  [scope] INV-0a1b2c3f: Deep only' ]] \
    || fail "non-git subdirectory: $ctx"
}

test_lib_runs_as_a_command() {
  local out code=0
  out="$("$LIB" "$REPO" s-cli src/a.rs)" || fail "lib exit"
  [[ "$out" == "engram memories for src/a.rs:"$'\n'* ]] || fail "lib output: $out"
  out="$("$LIB" "$REPO" s-cli src/a.rs)" || fail "lib second exit"
  [[ -z "$out" ]] || fail "lib did not dedup: $out"
  "$LIB" only two >/dev/null 2>&1 || code=$?
  [[ "$code" == 2 ]] || fail "usage exit $code"
}

test_logs_one_line_per_run() {
  local data="$tmp/log-data" log line
  log="$data/logs/hooks.jsonl"
  mkdir -p "$data"
  cp -a "$ENGRAM_DATA_DIR/." "$data/"
  rm -rf -- "${data:?}/logs"
  ENGRAM_DATA_DIR="$data" ENGRAM_CMDLOG=on hook s-log "$REPO" "$REPO/src/a.rs" >/dev/null
  [[ "$(wc -l <"$log")" == 1 ]] || fail "expected one log line"
  line="$(tail -n 1 "$log")"
  jq -e '.harness == "claude-code" and .hook == "PostToolUse:match" and .session == "s-log"
    and .subagent == false and .bytes > 0
    and .emptyReason == null and .truncation == "none" and .ids == ["F-0a1b2c3d"]' <<<"$line" \
    >/dev/null || fail "log line: $line"
  [[ "$line" != *"Alpha"* ]] || fail "stored text in the log"
  ENGRAM_DATA_DIR="$data" ENGRAM_CMDLOG=on hook s-log "$REPO" "$REPO/src/a.rs" >/dev/null
  [[ "$(wc -l <"$log")" == 2 ]] || fail "expected two log lines"
  jq -e '.bytes == 0 and .emptyReason == "no_data" and .ids == []' <<<"$(tail -n 1 "$log")" \
    >/dev/null || fail "empty log line: $(tail -n 1 "$log")"
}

# An engram that ignores TERM is killed, so it cannot hold the hook. The cwd has no `.git`, so the
# hook first asks `engram status` for the root.
test_term_ignoring_engram_cannot_outlast_the_hook() {
  local start out
  printf '%s\n' '#!/usr/bin/env bash' "trap '' TERM" 'exec sleep 20' >"$tmp/stubborn"
  chmod +x "$tmp/stubborn"
  start="$SECONDS"
  out="$(ENGRAM_BIN="$tmp/stubborn" hook s-stubborn "$REPO/src" "$REPO/src/a.rs")"
  expect_empty "$out" "stubborn status"
  ((SECONDS - start <= 10)) || fail "TERM-ignoring status held the hook $((SECONDS - start))s"
}

# Memory text reaches jq on stdin only, never as an argument another user could list.
test_memory_text_stays_out_of_argv() {
  local spy="$tmp/spy" real ctx
  real="$(command -v jq)"
  mkdir -p "$spy"
  printf '%s\n' '#!/usr/bin/env bash' "printf '%s\\n' \"\$@\" >>'$spy/argv'" \
    "exec '$real' \"\$@\"" >"$spy/jq"
  chmod +x "$spy/jq"
  printf 'fn gamma() {}\n' >"$REPO/src/argv.rs"
  remember --kind finding --id F-0a1b2c4f --title "ARGV_MARKER note" --text "Body of gamma." \
    --evidence src/argv.rs:1-1
  ctx="$(context_of "$(PATH="$spy:$PATH" hook s-argv "$REPO" "$REPO/src/argv.rs")")"
  [[ "$ctx" == *ARGV_MARKER* ]] || fail "spied read: $ctx"
  [[ -s "$spy/argv" ]] || fail "jq spy was not used"
  ! grep -q ARGV_MARKER "$spy/argv" || fail "memory text reached jq arguments"
}

main() {
  command -v jq >/dev/null || fail "jq missing"
  make_stub
  seed_repo
  test_injects_once_then_again_after_a_new_revision
  test_sends_newest_64_and_drops_older_locally
  test_seen_state_is_bounded_and_ignores_junk
  test_block_is_capped_and_stored_text_is_data
  test_failures_are_silent
  test_unsafe_state_injects_nothing
  test_relative_xdg_state_home_is_ignored
  test_parallel_reads_inject_once
  test_without_flock_reads_still_take_turns
  test_lock_files_are_private
  test_large_payload_still_injects
  test_paths_are_rebased_on_the_registered_root
  test_lib_runs_as_a_command
  test_logs_one_line_per_run
  test_term_ignoring_engram_cannot_outlast_the_hook
  test_memory_text_stays_out_of_argv
  printf 'PASS: match hook checks passed\n'
}

main "$@"
