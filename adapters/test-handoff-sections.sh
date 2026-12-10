#!/usr/bin/env bash
# End-to-end tests for storing all handoff sections and ledger-limit caps in
# `adapters/lib/engram-handoff.jq` via `adapters/lib/engram-handoff.sh` and `engram handoff --id`.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SAVE="$script_dir/lib/engram-handoff.sh"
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

new_repo() {
  mkdir -p "$1"
  git_q init "$1" && git_q -C "$1" commit --allow-empty -m init
  "$ENGRAM_BIN" --root "$1" init >/dev/null
}

save_file() {
  "$SAVE" "$1" --cwd "$2" --harness claude-code --session sess-1 "${@:3}" 2>&1
}

handoff_by_id() {
  local repo="$1" id="$2"
  shift 2
  "$ENGRAM_BIN" --root "$repo" --read-only handoff --id "$id" "$@" | jq -c '.data.items[0]'
}

# 9-section owner fixture (plus an unknown heading and a "- none" section) round-trips through
# `engram handoff --id` with every non-empty non-structured heading preserved in file order.
test_nine_section_roundtrip() {
  local repo="$tmp/nine" file="$tmp/nine.md" out id item
  new_repo "$repo"
  cat >"$file" <<'EOF'
# Handoff · 2026-11-30 2200

Context at 48% · working directory /x

## Goal and current state
Ship HF1 so every handoff section survives round-trip storage.

## Done this session (with file paths and what was verified)
- Audited `adapters/lib/engram-handoff.jq` caps.
- Verified ledger limits in `src/contract/validate_v11.rs`.

## In progress (include subagents and background tasks still running)
- Subagent s1 checking HF2 layout.

## Next steps (numbered, most important first)
1. Run adapter test suite [safe]
2. Ask owner to enable second hook [owner]

## Decisions and standing user preferences
- Keep wire version at v1.
- Never execute stored handoff text.

## Open questions for the user
- Enable auto-init in staging?

## Key files, services and commands
- `adapters/lib/engram-handoff.jq` — section extractor
- `bash adapters/test-handoff-sections.sh` — section checks

## Gotchas and traps found
- `engram` rejects control characters other than LF.

## Misses and lessons learned
- Earlier 1.5 caps dropped Key files and Misses silently.

## Follow-up benchmarks
- Measure SessionStart block size on 8 KiB handoffs.

## Empty notes section
- none
EOF
  out="$(save_file "$file" "$repo")" || fail "nine-section save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+)$ ]] || fail "unexpected save output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id")"
  jq -e --arg marker "$MARKER$file" --arg path "$file" '
    .summary == "Ship HF1 so every handoff section survives round-trip storage.\n\nFull handoff: " + $path
    and .completed == [
      "Audited `adapters/lib/engram-handoff.jq` caps.",
      "Verified ledger limits in `src/contract/validate_v11.rs`."
    ]
    and .nextSteps == [
      "Run adapter test suite [safe]",
      "Ask owner to enable second hook [owner]"
    ]
    and .openQuestions == ["Enable auto-init in staging?"]
    and (.notes | split("\n")[0]) == $marker
    and (.notes | contains("## In progress (include subagents and background tasks still running)\n- Subagent s1 checking HF2 layout."))
    and (.notes | contains("## Decisions and standing user preferences\n- Keep wire version at v1."))
    and (.notes | contains("## Key files, services and commands\n- `adapters/lib/engram-handoff.jq`"))
    and (.notes | contains("## Gotchas and traps found\n- `engram` rejects control characters"))
    and (.notes | contains("## Misses and lessons learned\n- Earlier 1.5 caps dropped Key files"))
    and (.notes | contains("## Follow-up benchmarks\n- Measure SessionStart block size"))
    and (.notes | contains("Empty notes section") | not)
    and ((.notes | index("## In progress")) < (.notes | index("## Decisions")))
    and ((.notes | index("## Decisions")) < (.notes | index("## Key files")))
    and ((.notes | index("## Key files")) < (.notes | index("## Gotchas")))
    and ((.notes | index("## Gotchas")) < (.notes | index("## Misses")))
    and ((.notes | index("## Misses")) < (.notes | index("## Follow-up benchmarks")))
  ' <<<"$item" >/dev/null || fail "nine-section roundtrip mismatch: $item"
}

write_numbered_section() {
  local count="$1" prefix="$2" suffix="${3:-}" i
  for ((i = 1; i <= count; i++)); do
    printf '%d. %s %d%s\n' "$i" "$prefix" "$i" "$suffix"
  done
}

# List caps: completed <= 24, nextSteps <= 24, openQuestions <= 12; overflowing lists end with
# "(+N more in the handoff file)" inside the cap (exact count of omitted items).
test_list_caps_and_overflow() {
  local repo="$tmp/lists" file item id out
  new_repo "$repo"

  # Limit - 1: 23 completed, 23 nextSteps, 11 openQuestions -> all kept, no overflow notices.
  file="$tmp/under.md"
  {
    printf '## Goal and current state\nLimit minus one check.\n\n'
    printf '## Done this session\n'
    write_numbered_section 23 "done"
    printf '\n## Next steps\n'
    write_numbered_section 23 "step" " [safe]"
    printf '\n## Open questions\n'
    write_numbered_section 11 "question"
  } >"$file"
  out="$(save_file "$file" "$repo" --session under)" || fail "under save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "under output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e '
    (.completed | length) == 23 and .completed[22] == "done 23"
    and (.nextSteps | length) == 23 and .nextSteps[22] == "step 23 [safe]"
    and (.openQuestions | length) == 11 and .openQuestions[10] == "question 11"
  ' <<<"$item" >/dev/null || fail "under cap mismatch: $item"

  # Exact boundary: 24 completed, 24 nextSteps, 12 openQuestions -> no overflow notices.
  file="$tmp/exact.md"
  {
    printf '## Goal and current state\nExact cap check.\n\n'
    printf '## Done this session\n'
    write_numbered_section 24 "done"
    printf '\n## Next steps\n'
    write_numbered_section 24 "step" " [safe]"
    printf '\n## Open questions\n'
    write_numbered_section 12 "question"
  } >"$file"
  out="$(save_file "$file" "$repo" --session exact)" || fail "exact save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "exact output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e '
    (.completed | length) == 24 and .completed[23] == "done 24"
    and (.nextSteps | length) == 24 and .nextSteps[23] == "step 24 [safe]"
    and (.openQuestions | length) == 12 and .openQuestions[11] == "question 12"
  ' <<<"$item" >/dev/null || fail "exact cap mismatch: $item"

  # Limit + 1: 25 completed, 25 nextSteps, 13 openQuestions -> (+2 more) on each.
  file="$tmp/plus1.md"
  {
    printf '## Goal and current state\nLimit plus one check.\n\n'
    printf '## Done this session\n'
    write_numbered_section 25 "done"
    printf '\n## Next steps\n'
    write_numbered_section 25 "step" " [safe]"
    printf '\n## Open questions\n'
    write_numbered_section 13 "question"
  } >"$file"
  out="$(save_file "$file" "$repo" --session plus1)" || fail "plus1 save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "plus1 output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e '
    (.completed | length) == 24
    and .completed[22] == "done 23"
    and .completed[23] == "(+2 more in the handoff file)"
    and (.nextSteps | length) == 24
    and .nextSteps[22] == "step 23 [safe]"
    and .nextSteps[23] == "(+2 more in the handoff file)"
    and (.openQuestions | length) == 12
    and .openQuestions[10] == "question 11"
    and .openQuestions[11] == "(+2 more in the handoff file)"
  ' <<<"$item" >/dev/null || fail "plus1 cap mismatch: $item"

  # 30-item nextSteps -> 23 items kept + "(+7 more in the handoff file)" inside the 24-item cap.
  file="$tmp/over.md"
  {
    printf '## Goal and current state\nThirty-step overflow check.\n\n'
    printf '## Next steps\n'
    write_numbered_section 30 "step" " [safe]"
  } >"$file"
  out="$(save_file "$file" "$repo" --session over)" || fail "over save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "over output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e '
    (.nextSteps | length) == 24
    and .nextSteps[22] == "step 23 [safe]"
    and .nextSteps[23] == "(+7 more in the handoff file)"
  ' <<<"$item" >/dev/null || fail "30-step overflow mismatch: $item"
}

# Ledger byte limits: summary <= 4096 (path kept), items <= 512 (clip_step keeps [owner]/[safe]).
test_summary_and_item_caps() {
  local repo="$tmp/bytes" file item id out medium_summary long_summary medium_item long_item
  new_repo "$repo"

  # ~2500-byte summary and ~450-byte items pass through whole (formerly cut at 1200 / 240 / 390).
  medium_summary="$(printf 'summary word %.0s' {1..190})"
  medium_item="$(printf 'item text %.0s' {1..44})"
  file="$tmp/medium.md"
  cat >"$file" <<EOF
## Goal and current state
$medium_summary

## Done this session
- $medium_item

## Next steps
1. $medium_item [safe]

## Open questions
- $medium_item?
EOF
  out="$(save_file "$file" "$repo" --session med)" || fail "medium save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "medium output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e --arg path "$file" '
    (.summary | utf8bytelength) > 2000 and (.summary | utf8bytelength) <= 4096
    and (.summary | contains("[...]") | not)
    and (.summary | endswith("\n\nFull handoff: " + $path))
    and (.completed[0] | utf8bytelength) > 400 and (.completed[0] | contains("[...]") | not)
    and (.nextSteps[0] | utf8bytelength) > 400 and (.nextSteps[0] | contains("[...]") | not)
    and (.openQuestions[0] | utf8bytelength) > 400 and (.openQuestions[0] | contains("[...]") | not)
  ' <<<"$item" >/dev/null || fail "medium ledger limits mismatch: $item"

  # Over-cap summary (> 4096) and items (> 512) with UTF-8 multi-byte chars and verdict tags.
  long_summary="$(printf 'șțăîâ paragraf %.0s' {1..260})"
  long_item="$(printf 'șțăîâ cuvânt %.0s' {1..40})"
  file="$tmp/long.md"
  cat >"$file" <<EOF
## Goal and current state
$long_summary

## Done this session
- $long_item

## Next steps
1. $long_item [owner] apoi $long_item [safe]
2. $long_item \`[safe]\`

## Open questions
- $long_item?
EOF
  out="$(save_file "$file" "$repo" --session lng)" || fail "long save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "long output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e --arg tail $'\n\nFull handoff: '"$file" '
    (.summary | utf8bytelength) <= 4096
    and (.summary | utf8bytelength) > 3500
    and (.summary | endswith(" [...]" + $tail))
    and (.summary | contains("\ufffd") | not)
    and (.completed[0] | utf8bytelength) <= 512 and (.completed[0] | endswith(" [...]"))
    and (.openQuestions[0] | utf8bytelength) <= 512 and (.openQuestions[0] | endswith(" [...]"))
    and (.nextSteps[0] | utf8bytelength) <= 512
    and (.nextSteps[0] | endswith(" [...] [owner]"))
    and (.nextSteps[0] | contains("[safe]") | not)
    and (.nextSteps[1] | utf8bytelength) <= 512
    and (.nextSteps[1] | endswith(" [...] [safe]"))
  ' <<<"$item" >/dev/null || fail "long cap mismatch: $item"
}

# Notes <= 16384 bytes; when over, the last fitting section is cut at a line boundary and ends with
# `[... cut: see <path>]`. A giant single line never splits mid-line or exceeds 16384 bytes.
test_notes_cap_and_line_cut() {
  local repo="$tmp/notes" file item id out i
  new_repo "$repo"

  # Multi-section notes > 16384 bytes.
  file="$tmp/bignotes.md"
  {
    printf '## Goal and current state\nNotes cut test.\n\n'
    printf '## Decisions and standing user preferences\n'
    for ((i = 1; i <= 40; i++)); do
      printf -- '- Decision %03d: păstrează formatul stabil în toate adaptoarele.\n' "$i"
    done
    printf '\n## Key files, services and commands\n'
    for ((i = 1; i <= 80; i++)); do
      # shellcheck disable=SC2016 # literal markdown backticks
      printf -- '- `src/module_%03d.rs` — key file entry number %03d with details.\n' "$i" "$i"
    done
    printf '\n## Misses and lessons learned\n'
    for ((i = 1; i <= 250; i++)); do
      printf -- '- Miss %03d: line-cut marker must land cleanly after a full bullet %03d END.\n' "$i" "$i"
    done
  } >"$file"
  out="$(save_file "$file" "$repo" --session bignotes)" || fail "bignotes save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "bignotes output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e --arg marker "$MARKER$file" --arg cut "[... cut: see $file]" '
    (.notes | utf8bytelength) <= 16384
    and (.notes | utf8bytelength) > 15500
    and (.notes | split("\n")[0]) == $marker
    and (.notes | contains("## Decisions and standing user preferences\n- Decision 001:"))
    and (.notes | contains("## Key files, services and commands\n- `src/module_001.rs`"))
    and (.notes | contains("## Misses and lessons learned\n- Miss 001:"))
    and (.notes | split("\n")[-1]) == $cut
    and (.notes | split("\n")[-2] | endswith(" END."))
    and (.notes | contains("\ufffd") | not)
  ' <<<"$item" >/dev/null || fail "bignotes cut mismatch: $item"

  # Single huge line > 18 KiB in notes drops cleanly at line boundary without splitting mid-line.
  file="$tmp/oneline.md"
  {
    printf '## Goal and current state\nGiant line check.\n\n'
    printf '## Gotchas and traps found\n'
    printf -- '- short first line\n'
    printf -- '- %s\n' "$(printf 'word_%.0s' {1..4000})"
  } >"$file"
  out="$(save_file "$file" "$repo" --session oneline)" || fail "oneline save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "oneline output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e --arg cut "[... cut: see $file]" '
    (.notes | utf8bytelength) <= 16384
    and (.notes | contains("- short first line"))
    and (.notes | contains("word_") | not)
    and (.notes | split("\n")[-1]) == $cut
  ' <<<"$item" >/dev/null || fail "giant line cut mismatch: $item"

  # A notes cut never leaves an orphan heading with no body before the cut notice, and a bare
  # `## ` line closes the previous section rather than merging into its body.
  file="$tmp/orphan.md"
  {
    printf '## Goal and current state\nOrphan heading and bare heading check.\n## \nDropped after bare heading.\n\n'
    printf '## First section\n- kept line\n\n'
    printf '## Second section whose body overflows\n- %s\n' "$(printf 'big_%.0s' {1..4500})"
  } >"$file"
  out="$(save_file "$file" "$repo" --session orphan)" || fail "orphan save: $out"
  [[ "$out" =~ ^saved:\ handoff\ ([0-9]+) ]] || fail "orphan output: $out"
  id="${BASH_REMATCH[1]}"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e --arg cut "[... cut: see $file]" '
    (.summary | contains("Dropped after bare heading") | not)
    and (.notes | utf8bytelength) <= 16384
    and (.notes | contains("## First section\n- kept line"))
    and (.notes | contains("## Second section whose body overflows") | not)
    and (.notes | split("\n")[-1]) == $cut
    and (.notes | split("\n")[-2]) == "- kept line"
  ' <<<"$item" >/dev/null || fail "orphan/bare heading mismatch: $item"
}

# Readability guard and fallback: under bytes/4 budgeting a max-size 51 KiB dense-emoji handoff
# fits cleanly under the 32,768-token server max (~13k tokens), and when engram rejects a full
# save with `invalid_input`, `engram-handoff.sh` still retries with summary + next steps + marker.
test_readability_guard_fallback() {
  local repo="$tmp/guard" file out id item dense_item dense_line i fake="$tmp/fake-guard"
  new_repo "$repo"
  dense_item="$(printf '"\xF0\x9F\xA7\xA9"%.0s' {1..84})"
  dense_line="$(printf '"\xF0\x9F\xA7\xA9"%.0s' {1..24})"
  file="$tmp/guard.md"
  {
    printf '## Goal and current state\n'
    for ((i = 1; i <= 25; i++)); do printf '%s\n' "$dense_line"; done
    printf '\n## Done this session\n'
    for ((i = 1; i <= 24; i++)); do printf '%d. %s\n' "$i" "$dense_item"; done
    printf '\n## Next steps\n'
    for ((i = 1; i <= 24; i++)); do printf '%d. %s\n' "$i" "$dense_item"; done
    printf '\n## Open questions\n'
    for ((i = 1; i <= 12; i++)); do printf '%d. %s\n' "$i" "$dense_item"; done
    printf '\n## Misses and lessons learned\n'
    for ((i = 1; i <= 110; i++)); do printf '%s\n' "$dense_line"; done
  } >"$file"
  out="$(save_file "$file" "$repo" --session guard)" || fail "guard save: $out"
  [[ "$out" == "saved: handoff 1" ]] || fail "expected full bytes/4 save, got: $out"
  item="$(handoff_by_id "$repo" 1 --budget 32768 --budget-bytes 262144)"
  jq -e '(.completed | length) == 24 and (.nextSteps | length) == 24 and (.openQuestions | length) == 12' \
    <<<"$item" >/dev/null || fail "bytes/4 full dense save mismatch: $item"

  # Wrapper rejects the first handoff-save as invalid_input and delegates the reduced retry to engram.
  # shellcheck disable=SC2016 # the wrapper body expands at run time, not here
  printf '%s\n' '#!/usr/bin/env bash' \
    'if [[ " $* " == *" handoff-save "* && ! -e "$FAKE_SEEN" ]]; then' \
    '  cat >/dev/null' \
    '  : >"$FAKE_SEEN"' \
    '  printf "{\"v\":1,\"ok\":false,\"error\":{\"code\":\"invalid_input\",\"message\":\"over guard\"}}\n"' \
    '  exit 2' \
    'fi' \
    'exec "$REAL_ENGRAM" "$@"' >"$fake"
  chmod +x "$fake"
  REAL_ENGRAM="$(command -v "$ENGRAM_BIN")"
  out="$(REAL_ENGRAM="$REAL_ENGRAM" FAKE_SEEN="$tmp/guard-seen" ENGRAM_BIN="$fake" \
    save_file "$file" "$repo" --session guard-fallback)" || fail "guard fallback save: $out"
  [[ "$out" == "saved: handoff 2, summary and next steps only after invalid_input" ]] \
    || fail "expected invalid_input fallback, got: $out"
  id="2"
  item="$(handoff_by_id "$repo" "$id" --budget 32768 --budget-bytes 262144)"
  jq -e --arg marker "$MARKER$file" '
    (.summary | length) > 0
    and (.nextSteps | length) == 24
    and (has("completed") | not)
    and (has("openQuestions") | not)
    and .notes == $marker
  ' <<<"$item" >/dev/null || fail "guard fallback content mismatch: $item"
}

main() {
  command -v jq >/dev/null || fail "jq missing"
  test_nine_section_roundtrip
  test_list_caps_and_overflow
  test_summary_and_item_caps
  test_notes_cap_and_line_cut
  test_readability_guard_fallback
  printf 'PASS: handoff section checks passed\n'
}

main "$@"
