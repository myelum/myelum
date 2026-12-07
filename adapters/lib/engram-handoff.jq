# Maps a handoff markdown file (read with `jq -Rs`) to `engram handoff-save` content fields.
# The file is data only. Caps match the ledger limits so every section of the handoff round-trips
# intact while staying within `handoff_save` validation bounds. Inputs: $marker (first notes line)
# and $path (the handoff file).

# CR becomes LF; other control characters (the ledger rejects them) become spaces.
def clean: gsub("\r\n?"; "\n") | gsub("[\\x00-\\x09\\x0b-\\x1f\u007f-\u009f]"; " ");

def strip: sub("^\\s+"; "") | sub("\\s+$"; "");

# Trims to at most `n` UTF-8 bytes on a codepoint boundary.
def cap_bytes(n):
  if n <= 0 then ""
  elif utf8bytelength <= n then .
  else .[0:((length * n / utf8bytelength) | floor)] | cap_bytes(n) end;

# Cuts at a word boundary and marks the cut. Never leaves half a word, because a cut secret
# could be too short for engram's screening to recognise.
def clip(n):
  if utf8bytelength <= n then .
  elif n <= 6 then cap_bytes(n)
  else (cap_bytes(n - 6) | sub("\\s+\\S*$"; "")) + " [...]" end;

# Like clip(512), but a cut item still ends with its verdict; any [owner] wins over [safe].
def clip_step:
  if utf8bytelength <= 512 then .
  else (if test("\\[owner\\b"; "i") then " [owner]"
        elif test("\\[safe\\b"; "i") then " [safe]" else "" end) as $tag
    | (gsub("`?\\[(safe|owner)\\b[^\\]]*\\]`?"; ""; "i") | strip) as $body
    | if $body == "" then ($tag | strip)
      else ($body | clip(512 - ($tag | length))) + $tag end
  end;

# Ends the summary with the handoff file path, both within the 4096-byte ledger cap.
# A very long path is left to the notes marker line.
def with_path($file):
  ("\n\nFull handoff: " + ($file | clean | gsub("\n"; " "))) as $tail
  | ($tail | utf8bytelength) as $size
  | if . == "" or $size > 600 then clip(4096)
    else clip(4096 - $size) + $tail
    end;

# [{heading: original level-2 text, key: lowercased heading, lines: [body lines]}];
# text before the first heading is dropped.
def sections:
  reduce split("\n")[] as $line ([];
    if $line | test("^##\\s") then
      ($line[2:] | strip) as $h
      | . + [{heading: $h, key: ($h | ascii_downcase), lines: []}]
    elif length > 0 then .[-1].lines += [$line]
    else . end);

def is_structured_key:
  startswith("goal and current state")
  or startswith("done this session")
  or startswith("next steps")
  or startswith("open questions");

# Body lines of every section whose lowercased heading starts with `$name`.
def section($name): [.[] | select(.key | startswith($name)) | .lines[]];

# List items of a section: bullets and numbers at the shallowest indent, with their deeper and
# continuation lines. A section without list markers yields its paragraphs. "none" is dropped.
def items:
  "^(?<indent> *)([-*+]|[0-9]{1,3}[.)]) +(?<text>.*)$" as $re
  | ([.[] | capture($re) | .indent | length] | min) as $base
  | reduce .[] as $line ({items: [], open: false, gap: false};
      ([$line | capture($re)][0]) as $m
      | if $line | test("^\\s*$") then .gap = true
        elif $m != null and ($m.indent | length) == $base then
          .items += [$m.text] | .open = true | .gap = false
        elif .open and ((.gap | not) or ($base != null and ($line | startswith(" ")))) then
          .items[-1] += " " + $line | .gap = false
        elif $base == null then .items += [$line] | .open = true | .gap = false
        else .open = false end)
  | .items
  | map(gsub("\\s+"; " ") | strip
      | select(. != "" and (test("^\\(?none\\)?[.!]?$"; "i") | not)));

# Caps a list at `$max` items, transforming kept items with `f`. Overflowing lists end with
# `"(+N more in the handoff file)"` inside the cap, where N is the count of omitted items.
def cap_list($max; f):
  if length <= $max then map(f)
  else (.[0:($max - 1)] | map(f)) + ["(+\(length - ($max - 1)) more in the handoff file)"]
  end;

# Non-structured sections formatted as `## <original heading>\n<body>` in file order; empty or
# "none" sections are dropped.
def note_blocks:
  .[]
  | select(.heading != "" and (.key | is_structured_key | not))
  | (.lines | join("\n") | gsub("\n{3,}"; "\n\n") | strip) as $body
  | select($body != "" and ($body | test("^[-*]? *\\(?none\\)?[.!]?$"; "i") | not))
  | "## \(.heading)\n\($body)";

# Drops trailing blank lines and orphan section headings after line 0 so a cut notice never
# follows a dangling blank line or a heading with no body.
def trim_cut_tail:
  if length > 1 and (.[-1] == "" or (.[-1] | test("^## "))) then
    .[:-1] | trim_cut_tail
  else . end;

# Caps notes at `$max` UTF-8 bytes on a line boundary, ending with `[... cut: see <path>]`.
def cap_notes($max; $file):
  if utf8bytelength <= $max then .
  else
    ("[... cut: see " + ($file | clean | gsub("\n"; " ")) + "]") as $full_suffix
    | split("\n") as $lines
    | ($lines[0] | utf8bytelength) as $m_len
    | (if ($m_len + 1 + ($full_suffix | utf8bytelength)) <= $max then $full_suffix
       else "[... cut]" end) as $suffix
    | ($max - 1 - ($suffix | utf8bytelength)) as $limit
    | if $m_len > $limit then cap_bytes($max)
      else
        (reduce $lines[] as $line ({lines: [], bytes: 0, done: false};
          if .done then .
          else
            ($line | utf8bytelength) as $lb
            | (if (.lines | length) == 0 then $lb else .bytes + 1 + $lb end) as $next
            | if $next <= $limit then .lines += [$line] | .bytes = $next
              else .done = true end
          end)
        | .lines | trim_cut_tail | join("\n")) + "\n" + $suffix
      end
  end;

(clean | sections) as $s
| {
    summary: ($s | section("goal and current state") | join("\n")
      | gsub("\n{3,}"; "\n\n") | strip | with_path($path)),
    completed: ($s | section("done this session") | items | cap_list(24; clip(512))),
    nextSteps: ($s | section("next steps") | items | cap_list(24; clip_step)),
    openQuestions: ($s | section("open questions") | items | cap_list(12; clip(512))),
    notes: ([($marker | clean | gsub("\n"; " ")), ($s | note_blocks)]
      | join("\n\n") | cap_notes(16384; $path))
  }
