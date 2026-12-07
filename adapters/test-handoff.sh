#!/usr/bin/env bash
# End-to-end tests for the handoff checkpoint saver (`adapters/lib/engram-handoff.sh`) against a
# real `engram` binary, with an isolated ENGRAM_DATA_DIR and temp repositories.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SAVE="$script_dir/lib/engram-handoff.sh"
readonly CLAUDE_HOOK="$script_dir/claude-code/engram-context.sh"
readonly MARKER='engram-handoff v1 harness=claude-code path='
ENGRAM_BIN="${ENGRAM_BIN:-engram}"
export ENGRAM_BIN
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
export ENGRAM_DATA_DIR="$tmp/data"
unset ENGRAM_CONTEXT ENGRAM_STORY ENGRAM_ROOT || true

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

git_q() {
  git -c user.name=admin -c user.email=admin@example.invalid -c init.defaultBranch=main "$@" \
    >/dev/null 2>&1
}

# Creates a registered Git repository at `$1`.
new_repo() {
  mkdir -p "$1"
  git_q init "$1" && git_q -C "$1" commit --allow-empty -m init
  "$ENGRAM_BIN" --root "$1" init >/dev/null
}

# Runs the saver on file `$1` for repository `$2` as harness claude-code, with extra flags.
save_flags() {
  "$SAVE" "$1" --cwd "$2" --harness claude-code "${@:3}" 2>&1
}

# Like save_flags, as session sess-1.
save() {
  save_flags "$1" "$2" --session sess-1 --token-count 250000
}

# Creates epic E1 with story S1 in repository `$1`.
add_story() {
  "$ENGRAM_BIN" --root "$1" commit --message story \
    --expect-head "$("$ENGRAM_BIN" --root "$1" boot | jq -r .data.snapshot)" >/dev/null <<'EOF'
[{"type":"ticket.put","id":"E1","kind":"epic","title":"Work"},
 {"type":"ticket.put","id":"S1","kind":"story","epic":"E1","title":"One","status":"todo","priority":1}]
EOF
}

# Applies jq filter `$2` to all handoffs of repository `$1`, resolved ones included, newest first.
handoffs() {
  "$ENGRAM_BIN" --root "$1" --read-only handoff --include-resolved --limit 100 \
    --budget 32768 --budget-bytes 262144 | jq -r ".data.items | $2"
}

# Writes handoff file `$1` with goal `$2`, next-step lines `$3` and gotcha `$4`.
write_handoff() {
  cat >"$1" <<EOF
# Handoff · 2026-01-01 1200

Context at 40% · working directory /x

## Goal and current state
$2

## Done this session (with file paths and what was verified)
- Am scris adaptorul în \`adapters/lib\`.
  A trecut testul.
- Second done bullet

## In progress (include subagents and background tasks still running)
- Background job j1, output /x/j1.log

## Next steps (numbered, most important first)
$3

## Decisions and standing user preferences
- Răspunde în română.

## Open questions for the user
- Ștergem worktree-ul vechi?

## Key files, services and commands
- saved-key-file

## Gotchas and traps found
${4:-- none}
EOF
}

test_skips() {
  local out dir
  mkdir -p "$tmp/unreg"
  write_handoff "$tmp/basic.md" "Goal." "1. Do it [safe]"
  out="$(save "$tmp/basic.md" "$tmp/unreg")" || fail "unregistered dir: exit $?"
  [[ "$out" == "skipped: not a registered engram root" ]] || fail "unregistered dir: $out"
  git_q init "$tmp/unreg-git" && git_q -C "$tmp/unreg-git" commit --allow-empty -m init
  git_q -C "$tmp/unreg-git" worktree add -b side "$tmp/unreg-wt" || fail "worktree add"
  for dir in "$tmp/unreg-git" "$tmp/unreg-wt"; do
    out="$(save "$tmp/basic.md" "$dir")" || fail "$dir: exit $?"
    [[ "$out" == "skipped: not a registered engram root" ]] || fail "$dir: $out"
  done
  out="$(ENGRAM_BIN="$tmp/missing-engram" save "$tmp/basic.md" "$tmp/unreg")" \
    || fail "missing engram: exit $?"
  [[ "$out" == "skipped: engram not found" ]] || fail "missing engram: $out"
  [[ "$(save "$tmp/basic.md" "$tmp/nowhere")" == "skipped: "* ]] || fail "missing directory"
  new_repo "$tmp/nogoal"
  printf '# Notes\n\nJust text.\n' >"$tmp/nogoal.md"
  [[ "$(save "$tmp/nogoal.md" "$tmp/nogoal")" == "skipped: no 'Goal"* ]] || fail "no goal section"
  [[ "$(handoffs "$tmp/nogoal" length)" == 0 ]] || fail "skip wrote a handoff"
}

test_usage() {
  local code=0
  "$SAVE" >/dev/null 2>&1 || code=$?
  [[ "$code" == 2 ]] || fail "no file: exit $code"
  code=0
  "$SAVE" x.md --bogus >/dev/null 2>&1 || code=$?
  [[ "$code" == 2 ]] || fail "unknown flag: exit $code"
  code=0
  "$SAVE" "$tmp/absent.md" --cwd "$tmp" >/dev/null 2>&1 || code=$?
  [[ "$code" == 1 ]] || fail "unreadable file: exit $code"
}

test_mapping() {
  local repo="$tmp/map" out item
  new_repo "$repo"
  mkdir -p "$repo/sub"
  write_handoff "$tmp/map.md" $'Adaptorul e pe jumătate.\n\nSecond paragraph.' \
    $'1. Rulează testele [safe]\n2. Publică site-ul [owner]\n   - după backup'
  out="$(save "$tmp/map.md" "$repo/sub")" || fail "save: $out"
  [[ "$out" == "saved: handoff 1" ]] || fail "save line: $out"
  item="$(handoffs "$repo" '.[0] | tojson')"
  jq -e --arg marker "$MARKER$tmp/map.md" --arg path "$tmp/map.md" '
    .summary == "Adaptorul e pe jumătate.\n\nSecond paragraph.\n\nFull handoff: " + $path
    and .completed == ["Am scris adaptorul în `adapters/lib`. A trecut testul.", "Second done bullet"]
    and .nextSteps == ["Rulează testele [safe]", "Publică site-ul [owner] - după backup"]
    and .openQuestions == ["Ștergem worktree-ul vechi?"]
    and .branch == "main" and .harness == "claude-code" and .session == "sess-1"
    and .tokenCount == 250000 and (has("story") | not)
    and (.notes | split("\n")[0]) == $marker
    and (.notes | contains("## In progress (include subagents and background tasks still running)\n- Background job j1"))
    and (.notes | contains("## Decisions and standing user preferences\n- Răspunde în română."))
    and (.notes | contains("## Key files, services and commands\n- saved-key-file"))
    and (.notes | contains("Gotchas") | not)' <<<"$item" >/dev/null \
    || fail "mapping: $item"
}

# Prints the handoff part of the injected SessionStart context for repository `$1`.
injected_handoff() {
  jq -cn --arg cwd "$1" '{hook_event_name:"SessionStart",cwd:$cwd,source:"clear"}' \
    | "$CLAUDE_HOOK" | jq -r '.hookSpecificOutput.additionalContext' \
    | sed -n '/^Latest handoff /,/^Engram CLI:/{/^Engram CLI:/!p}'
}

test_caps_keep_tags_and_utf8() {
  local repo="$tmp/caps" long hostile steps injected i
  new_repo "$repo"
  long="$(printf 'șțăîâ cuvânt %.0s' {1..200})"
  hostile="$(printf '<user> %.0s' {1..120})"
  steps="1. ${long}[owner] apoi ${long}[safe]"$'\n'"2. $hostile [safe]"$'\n'"3. ${long}\`[safe]\`"
  for ((i = 4; i <= 26; i++)); do steps+=$'\n'"$i. pas $i [safe]"; done
  write_handoff "$tmp/caps.md" "$long$long" "$steps"
  save "$tmp/caps.md" "$repo" >/dev/null || fail "capped save"
  handoffs "$repo" '.[0] | tojson' | jq -e --arg tail $'\n\nFull handoff: '"$tmp/caps.md" '
    (.summary | utf8bytelength) <= 4096 and (.summary | endswith(" [...]" + $tail))
    and (.nextSteps | length) == 24
    and all(.nextSteps[]; utf8bytelength <= 512 and (contains("�") | not))
    and (.nextSteps[0] | endswith("[...] [owner]") and (contains("[safe]") | not))
    and (.nextSteps[1] | endswith("[safe]")) and (.nextSteps[2] | endswith("[...] [safe]"))
    and .nextSteps[23] == "(+3 more in the handoff file)"' \
    >/dev/null || fail "caps"
  # Exercise the SessionStart context renderer cuts (1500-byte summary, 400-byte next steps) on a
  # handoff that fits the 1500-token boot budget: every cut step keeps its tag and the cut summary
  # keeps its Full handoff path.
  write_handoff "$tmp/render.md" "$(printf 'summary word %.0s' {1..160})" "$steps"
  save "$tmp/render.md" "$repo" >/dev/null || fail "render save"
  injected="$(injected_handoff "$repo")"
  [[ "$injected" == *"[...cut] [owner]"*$'\n'"    - "*"[...cut] [safe]"*$'\n'"    - "*"[...cut] [safe]"* ]] \
    || fail "injected steps lost a tag: $injected"
  [[ "$injected" == *"    Full handoff: $tmp/render.md"$'\n'* ]] \
    || fail "injected summary lost the path"
  (($(printf '%s' "$injected" | wc -c) <= 3200)) || fail "injected handoff too large"
}

# The path survives both the 4096-byte stored cap and the renderer's 1500-byte cut after defusing
# control-like tags; an absurdly long path is left out.
test_summary_keeps_path() {
  local repo="$tmp/path" injected deep
  new_repo "$repo"
  write_handoff "$tmp/angles-max.md" "$(printf '<user> %.0s' {1..700})" "1. a [safe]"
  save "$tmp/angles-max.md" "$repo" >/dev/null || fail "angled max save"
  handoffs "$repo" '.[0] | tojson' | jq -e --arg tail $'\n\nFull handoff: '"$tmp/angles-max.md" '
    (.summary | utf8bytelength) <= 4096 and (.summary | endswith(" [...]" + $tail))' \
    >/dev/null || fail "stored summary lost the handoff path"
  write_handoff "$tmp/angles.md" "$(printf '<user> %.0s' {1..300})" "1. a [safe]"
  save "$tmp/angles.md" "$repo" >/dev/null || fail "angled save"
  injected="$(injected_handoff "$repo")"
  [[ "$injected" == *"    Full handoff: $tmp/angles.md"$'\n'* && "$injected" == *"[...cut]"* ]] \
    || fail "renderer lost the handoff path on cut summary"
  deep="$tmp/$(printf 'd%.0s' {1..200})/$(printf 'e%.0s' {1..200})/$(printf 'f%.0s' {1..200})"
  mkdir -p "$deep"
  write_handoff "$deep/long.md" "Goal." "1. a [safe]"
  save "$deep/long.md" "$repo" >/dev/null || fail "long path save"
  [[ "$(handoffs "$repo" '.[0].summary')" == "Goal." ]] || fail "long path in summary"
}

# A secret that straddles a cap must not be stored as a piece too short to be recognised.
test_cut_never_splits_a_word() {
  local repo="$tmp/split" pad fake out
  new_repo "$repo"
  fake="gh""p_$(printf 'A%.0s' {1..36})"
  pad="$(printf 'x%.0s' {1..490})"
  write_handoff "$tmp/split.md" "Goal." "1. ok [safe]" ""
  sed -i "s/^- Second done bullet\$/- $pad $fake/" "$tmp/split.md"
  out="$(save "$tmp/split.md" "$repo")" || fail "straddling save: $out"
  [[ "$out" == "saved: handoff 1" ]] || fail "straddling save retried unexpectedly: $out"
  [[ "$(handoffs "$repo" '.[0] | tojson')" != *"gh""p_"* ]] || fail "partial secret stored"
}

test_supersedes_only_marked_same_branch() {
  # Hand saves and the pi save share the session ID, so only the marker tells them apart.
  local repo="$tmp/sup" out
  new_repo "$repo"
  write_handoff "$tmp/sup.md" "Goal." "1. a [safe]"
  "$ENGRAM_BIN" --root "$repo" handoff-save --summary "by hand" --branch main --session sess-1 \
    >/dev/null
  [[ "$(save "$tmp/sup.md" "$repo")" == "saved: handoff 2" ]] || fail "superseded a hand save"
  "$SAVE" "$tmp/sup.md" --cwd "$repo" --harness pi --session sess-1 >/dev/null || fail "pi save"
  git_q -C "$repo" switch -c side
  [[ "$(save "$tmp/sup.md" "$repo")" == "saved: handoff 4" ]] || fail "superseded across branches"
  git_q -C "$repo" switch main
  "$ENGRAM_BIN" --root "$repo" handoff-save --summary "newer by hand" --branch main \
    --session sess-1 >/dev/null
  out="$(save "$tmp/sup.md" "$repo")"
  [[ "$out" == "saved: handoff 6, superseded 2" ]] || fail "supersede: $out"
  [[ "$(handoffs "$repo" '[.[] | select(.resolvedAt) | .handoffId] | join(",")')" == 2 ]] \
    || fail "wrong handoffs resolved"
  git_q -C "$repo" switch --detach
  [[ "$(save "$tmp/sup.md" "$repo")" == "saved: handoff 7" ]] || fail "detached save"
  [[ "$(save "$tmp/sup.md" "$repo")" == "saved: handoff 8" ]] || fail "detached superseded"
}

# Parallel sessions on one branch keep their own checkpoints. Only this session's, or the one it
# continued from, with the same story link, is superseded.
test_supersedes_only_own_session() {
  local repo="$tmp/own" file="$tmp/own.md" out
  new_repo "$repo"
  add_story "$repo"
  write_handoff "$file" "Goal." "1. a [safe]"
  save_flags "$file" "$repo" --session A >/dev/null || fail "first save"
  out="$(save_flags "$file" "$repo" --session B)"
  [[ "$out" == "saved: handoff 2" ]] || fail "superseded a parallel session: $out"
  out="$(save_flags "$file" "$repo" --session A)"
  [[ "$out" == "saved: handoff 3, superseded 1" ]] || fail "own session: $out"
  out="$(save_flags "$file" "$repo" --session C --previous-session A)"
  [[ "$out" == "saved: handoff 4, superseded 3" ]] || fail "previous session: $out"
  out="$(save_flags "$file" "$repo")"
  [[ "$out" == "saved: handoff 5" ]] || fail "no session: $out"
  out="$(ENGRAM_STORY=S1 save_flags "$file" "$repo" --session B)"
  [[ "$out" == "saved: handoff 6" ]] || fail "superseded across story links: $out"
  out="$(ENGRAM_STORY=S1 save_flags "$file" "$repo" --session B)"
  [[ "$out" == "saved: handoff 7, superseded 6" ]] || fail "same story: $out"
  out="$(save_flags "$file" "$repo" --session B)"
  [[ "$out" == "saved: handoff 8, superseded 2" ]] || fail "no story link: $out"
}

# An unregistered linked worktree saves into the main worktree's ledger under its own branch.
test_linked_worktree_uses_main_ledger() {
  local repo="$tmp/main-wt" wt="$tmp/side-wt" out
  new_repo "$repo"
  git_q -C "$repo" worktree add -b topic "$wt" || fail "worktree add"
  write_handoff "$tmp/wt.md" "Goal." "1. a [safe]"
  out="$(save "$tmp/wt.md" "$wt")" || fail "linked worktree: exit $?: $out"
  [[ "$out" == "saved: handoff 1" ]] || fail "linked worktree: $out"
  [[ "$(handoffs "$repo" '.[0].branch')" == topic ]] || fail "linked worktree branch"
  out="$(save "$tmp/wt.md" "$wt")"
  [[ "$out" == "saved: handoff 2, superseded 1" ]] || fail "linked worktree supersede: $out"
  out="$("$ENGRAM_BIN" --root "$wt" --read-only handoff || true)"
  [[ "$(jq -r .error.code <<<"$out")" == unregistered_root ]] || fail "worktree got registered"
}

# Large newer hand saves push the marked checkpoint past the first list page.
test_supersede_beyond_first_page() {
  local repo="$tmp/pages" big out i
  new_repo "$repo"
  write_handoff "$tmp/pages.md" "Goal." "1. a [safe]"
  save "$tmp/pages.md" "$repo" >/dev/null || fail "first paged save"
  big="$(printf 'lorem %.0s' {1..2600})"
  for i in {1..12}; do
    "$ENGRAM_BIN" --root "$repo" handoff-save --summary "big $i" --branch main --notes "$big" \
      >/dev/null || fail "seeding big handoff $i"
  done
  "$ENGRAM_BIN" --root "$repo" --read-only handoff --limit 100 --budget 32768 \
    --budget-bytes 262144 | jq -e '.data.nextCursor != null' >/dev/null || fail "only one page"
  out="$(save "$tmp/pages.md" "$repo")"
  [[ "$out" == "saved: handoff 14, superseded 1" ]] || fail "paged supersede: $out"
}

test_rejection_retries_reduced_then_fails() {
  local repo="$tmp/reject" fake out code=0
  new_repo "$repo"
  fake="gh""p_$(printf 'B%.0s' {1..36})"
  write_handoff "$tmp/soft.md" "Goal." "1. a [safe]" "- token $fake"
  out="$(save "$tmp/soft.md" "$repo")" || fail "reduced save: $out"
  [[ "$out" == "saved: handoff 1, summary and next steps only after secret_blocked" ]] \
    || fail "reduced line: $out"
  handoffs "$repo" '.[0] | tojson' | jq -e --arg marker "$MARKER$tmp/soft.md" \
    --arg path "$tmp/soft.md" '
    .summary == "Goal.\n\nFull handoff: " + $path and .nextSteps == ["a [safe]"] and .notes == $marker
    and (has("completed") or has("openQuestions") | not) and .branch == "main"' >/dev/null \
    || fail "reduced content"
  write_handoff "$tmp/hard.md" "Leaked $fake here." "1. a [safe]"
  out="$(save "$tmp/hard.md" "$repo")" || code=$?
  [[ "$code" == 1 && "$out" == "error: secret_blocked" ]] || fail "hard reject: $code $out"
  [[ "$(handoffs "$repo" length)" == 1 ]] || fail "rejected save wrote a handoff"
}

test_story() {
  local repo="$tmp/story" out
  new_repo "$repo"
  write_handoff "$tmp/story.md" "Goal." "1. a [safe]"
  out="$(ENGRAM_STORY=NOPE save "$tmp/story.md" "$repo")" || fail "unknown story: $out"
  [[ "$out" == *"only after not_found" ]] || fail "unknown story line: $out"
  add_story "$repo"
  ENGRAM_STORY=S1 save "$tmp/story.md" "$repo" >/dev/null || fail "story save"
  [[ "$(handoffs "$repo" '.[0].story')" == S1 ]] || fail "story not linked"
}

# A hung engram is cut off by the per-call timeout and reported, well inside a caller's 30 s.
test_hung_engram_times_out() {
  local fake="$tmp/hung-engram" out code=0 start
  printf '%s\n' '#!/usr/bin/env bash' 'exec sleep 40' >"$fake"
  chmod +x "$fake"
  write_handoff "$tmp/hung.md" "Goal." "1. a [safe]"
  start="$SECONDS"
  out="$(ENGRAM_BIN="$fake" save "$tmp/hung.md" "$tmp")" || code=$?
  [[ "$code" == 1 && "$out" == "error: no_response" ]] || fail "hung engram: $code $out"
  ((SECONDS - start <= 12)) || fail "hung engram held the saver"
}

# The file is data: shell syntax in it is stored as text, and a leading dash is not an option.
test_file_is_data() {
  local repo="$tmp/data-only"
  new_repo "$repo"
  write_handoff "$tmp/-dash name.md" "\$(touch $tmp/pwned) \`touch $tmp/pwned\`" "1. --root / [safe]"
  # shellcheck disable=SC2016 # the heredoc must receive literal shell syntax
  (cd "$tmp" && "$SAVE" "-dash name.md" --cwd "$repo" >/dev/null 2>&1) && fail "dash file parsed"
  (cd "$tmp" && "$SAVE" "./-dash name.md" --cwd "$repo" >/dev/null) || fail "data save"
  [[ ! -e "$tmp/pwned" ]] || fail "file content was executed"
  [[ "$(handoffs "$repo" '.[0].nextSteps[0]')" == "--root / [safe]" ]] || fail "dash next step"
}

main() {
  command -v jq >/dev/null || fail "jq missing"
  test_usage
  test_skips
  test_mapping
  test_caps_keep_tags_and_utf8
  test_summary_keeps_path
  test_cut_never_splits_a_word
  test_supersedes_only_marked_same_branch
  test_supersedes_only_own_session
  test_linked_worktree_uses_main_ledger
  test_supersede_beyond_first_page
  test_rejection_retries_reduced_then_fails
  test_story
  test_file_is_data
  test_hung_engram_times_out
  printf 'PASS: handoff checkpoint checks passed\n'
}

main "$@"
