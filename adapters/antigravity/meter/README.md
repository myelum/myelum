# Neon / Antigravity meter

This patch targets the Python hooks and Bun HUD in engram-autopilot 1.0.0.
It requires Myelum on PATH or in ~/.local/bin. Both commands run with
`--offline`. Boot sends only the packet text to the local tokenizer. Stop
sends model IDs, cumulative counters and optional packet lengths to meter.

## Apply to an unmodified plugin

Back up scripts and hud privately first. Use an absolute patch path and
an existing offline installation of the dependencies pinned in hud/bun.lock.
The check fails on incompatible sources or an already patched installation.

```sh
set -eu
export DECIDE_OFFLINE=1
patch_file="$PWD/adapters/antigravity/meter/neon.patch"
cd "$HOME/.gemini/config/plugins/engram-autopilot"
git apply --check "$patch_file"
backup=$(mktemp -d "$HOME/.local/state/neon-meter.XXXXXX")
cp -a scripts hud "$backup/"
git apply "$patch_file"
(cd scripts && python3 -B -m unittest test_myelum_meter test_stats \
  test_session_start.FreeHandMeterTest \
  test_session_start.SessionStartRerankTest.test_main_injects_verification_guard_and_saves_boot_state)
cd hud
bun node_modules/typescript/bin/tsc --noEmit
bun --no-install test
bun --no-install run build.ts
bun build server.ts --target=bun --outfile=dist/server.js
```

Running HUD processes can keep the previous bundle until their next launch.
The reverse check is `git apply -R --check "$patch_file"` from the plugin root.

## Interpretation

* Stop snapshots are cumulative. The CLI and HUD use the latest record per
  conversation. Antigravity input means uncached input. Meter receives the
  sum of input and cache reads, plus separate cache reads and output.
* Model changes split usage by the model on each planner response. Earlier
  incremental state without model attribution remains unpriced. Missing
  rates or a missing CLI leave the cost unknown. A total requires complete
  pricing. The estimated API-equivalent subtotal (pricedSubtotalUsd)
  includes only fully priced sessions. Its coverage is pricedSessions out
  of uniqueSessions. No priced sessions yields a null subtotal.
* Missing, negative or non-integer planner counters set usageComplete to
  false for the cumulative session. Available counters still contribute
  to observed token totals. All costs for that session remain unknown.
  Previously cached usage without a completeness flag is handled
  conservatively on the next incremental update.
* rerankPacketDelta is raw packet tokens minus reranked packet tokens, signed,
  using the same o200k_base tokenizer. When a boot packet is reranked, both
  lengths are measured in one `myelum --offline --tokenizer o200k_base tokens --worker`
  call, and reranks that fail to reduce measured tokens fall back to the raw
  packet. Only an actual rerank with both counts qualifies. The comparison
  excludes wrapper text, costs of reranking and subsequent reads. This gross
  difference measures packet size only. No session savings or dollar savings
  are inferred. Offline local reranking (`myelum --offline reflex rerank-engram --local`)
  keeps packet pruning fast without network egress.
* Rollover retains previous context size only. Historical estimates remain
  separate under legacyEstimates in the stats summary. No history is rewritten.

## Source selection at session start

For an already registered project, put its absolute, canonical root on a
line in `~/.config/myelum/brief-roots` to opt in. A single `@registered` line
opts in all registered roots on this host. The adapter passes `--policy auto`
and returns no source on a skip. Use a Myelum build supporting that option. The adapter uses the
installed `~/.local/bin/myelum`. When the hook provides both the initial
prompt and a conversation ID, the first packet may include up to 1800
tokens of local source plus framing. The prompt travels to the local
selector on stdin only. There is no model request to rank the files.
A missing prompt, unavailable command, timeout, no-egress sentinel or
`MYELUM_BRIEF_DISABLE=1` leaves source injection off. The hook passes a
hashed conversation ID to `brief` and supplies the same scope in its
`gather` instructions. After compaction, use `gather --fresh`.

Provider totals include any injected context delivered to the model.
The memory boot counter measures only the memory payload. Neither selected
lines nor omitted lines earn an assumed monetary credit.

## Repeated source text

The readDiagnostics summary and HUD report observed repeated source
tokens separately. They do not modify packet deltas, provider counts or
cost. Repeated content can be intentional or come from different files.

Myelum focus returns a single `FIRST:LAST` header by default. Existing
`--compact` calls continue to work. Use `--numbered` for line labels. The
adapter recognizes complete compact ranges starting at the beginning of a
packet or immediately following a complete range. A declared range that
extends past the end is skipped. Compact lines use their original numbers
for matching a previous `N|source` read. Only the repeated source body in
the current format is tokenized. The field name `repeatedNumberedTokens`
is retained for compatibility with existing ledgers.

On the next SessionStart the adapter suggests `myelum gather` for small
groups of known selectors and supplies a conversation-specific hash for
`--session`. Without a conversation ID it supplies `--no-cache`. Recheck with
`--fresh` after compaction. The meter recognizes compact source ranges across
`@ file`, `= FIRST:LAST` and `= FIRST:LAST <- OLD_FIRST:OLD_LAST` boundaries. Neither the file header nor the
acknowledgment is counted as a repeated source line. This feature requires
a Myelum build with `gather --batch`. The bridge does not add helper
excerpts automatically. Request them with `brief --policy auto --follow-up`. Group
independent lookups and retry only the numbered misses. Strict mode is
still the CLI default.

For each GENERIC model packet with complete string content, compare exact
windows of six consecutively numbered lines (colon or pipe, at least 150
characters including numbering and line endings) against earlier packets.
Count the union of matching spans once per occurrence using the offline
o200k_base tokenizer. Only the last 2,048 distinct window fingerprints
(FIFO, 128-bit BLAKE2b) are retained in private incremental state. A
CHECKPOINT clears that history. No fingerprints or excerpts are included
in the diagnostic output.

Counts are lower bounds within this limited matching scheme. The detector
skips missing, empty, truncated or oversized content (over 65,536 characters).
Each aggregation allows up to four tokenizer calls with a shared 800 ms
deadline. Timed-out, partially processed or failed packets increment the
skipped count once. Previously cached calls lacking fingerprints count as
skipped without rescanning. Partial coverage is indicated for skipped
packets and historical sessions without diagnostics.

With the updated startup patch, `MYELUM_ECONOMY=adaptive` enables adaptive
bundles for task-bearing events. Supply `MYELUM_CACHE_WINDOW` separately
on every invocation as cached/total input from the prior turn. Add fresh
and cached input for the denominator. Without telemetry the value is
`0/0`. For later turns use the CLI directly if only SessionStart fires.
