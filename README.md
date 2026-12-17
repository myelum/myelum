<p align="center">
  <img src="docs/assets/myelum-hero.jpg" alt="myelum optical myelin conduit carrying high-speed signals across insulated nodes of Ranvier" width="100%">
</p>

# myelum

**Local project memory, AST context packing, safety guards, and 3D architecture maps for AI coding agents. One Rust binary, zero cloud required.**

`myelum` stores project invariants, decisions, and session handoffs in local SQLite, packs symbol-aware code under a hard token budget, screens diffs and edit loops offline, and renders `< 60 KiB` self-contained 3D repository maps. Add a `.engram/no-egress` sentinel to a repository and `myelum` makes zero outbound network calls for it, failing closed whenever provenance is ambiguous.

[![CI](https://github.com/myelum/myelum/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/myelum/myelum/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/myelum/myelum)](https://github.com/myelum/myelum/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Rust](https://img.shields.io/badge/rust-1.99%2B%20%28edition%202024%29-orange)](Cargo.toml)
[![Air-gapped build](https://img.shields.io/badge/air--gapped%20build-0%20HTTP%2FTLS%20crates-brightgreen)](#zero-egress-and-air-gap-guarantee)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/myelum-overview-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/myelum-overview-light.svg">
  <img alt="Without myelum, full caller files, raw CI logs, unscreened diffs, and stale prose rules bloat the prompt. With myelum v2.0, Memory, Lens, Guard, Map, and optional Reflex fit invariants, packed code, CI slices, guard verdicts, and 3D maps inside one token budget. Verified results: 0.17 to 0.65 holdout J, 74.5% fault@5 root-cause recall, 36% to 46% fewer prompt tokens on v1.3.0 A/B, and 0 HTTP/TLS crates in air-gapped builds." src="docs/assets/myelum-overview-light.svg" width="100%">
</picture>

## Quick start

### Install

Prebuilt binaries for Linux x86_64, Linux ARM64, and Windows x86_64 ship on [GitHub Releases](https://github.com/myelum/myelum/releases/latest).

**Linux:**

```sh
VER=2.4.0
TARGET=x86_64-unknown-linux-gnu   # ARM64: aarch64-unknown-linux-gnu
BASE=https://github.com/myelum/myelum/releases/download/v$VER
curl -fsSLO "$BASE/myelum-$VER-$TARGET.tar.gz" &&
curl -fsSLO "$BASE/SHA256SUMS.txt" &&
sha256sum -c SHA256SUMS.txt --ignore-missing &&
tar -xzf "myelum-$VER-$TARGET.tar.gz" &&
install -Dm755 myelum ~/.local/bin/myelum
```

**Windows (PowerShell):**

```powershell
$ver = "2.4.0"
$asset = "myelum-$ver-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/myelum/myelum/releases/download/v$ver"
Invoke-WebRequest "$base/$asset" -OutFile $asset
Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile "SHA256SUMS.txt"
$expected = (Select-String -Path "SHA256SUMS.txt" -Pattern "\b$([regex]::Escape($asset))$").Line.Split()[0].ToLower()
$actual = (Get-FileHash $asset -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA-256 mismatch: expected $expected, got $actual" }
Expand-Archive $asset -DestinationPath "$env:LOCALAPPDATA\myelum\bin" -Force
# Add %LOCALAPPDATA%\myelum\bin to your PATH.
```

**From source** (Rust 1.99 or newer):

```sh
git clone https://github.com/myelum/myelum.git && cd myelum
cargo install --path crates/myelum-cli --locked

# Or the air-gapped build, with zero HTTP or TLS crates compiled in:
cargo install --path crates/myelum-cli --locked --no-default-features
```

**Multi-call compatibility symlinks** (`myelum` dispatches on `argv[0]` so existing `engram`, `engram-lens`, and `decide` scripts keep working under the same config and egress policy):

```sh
for name in engram engram-lens decide; do ln -sf ~/.local/bin/myelum ~/.local/bin/$name; done
```

<details>
<summary>Or let your coding agent install and verify it (copy this prompt)</summary>

```text
Install and verify myelum v2.4.0 on this machine and set it up for the current repository:
1. Detect OS and CPU architecture. Download the matching v2.4.0 archive and SHA256SUMS.txt from https://github.com/myelum/myelum/releases/tag/v2.4.0, or build with `cargo install --path crates/myelum-cli --locked` if none matches. Verify the SHA-256 checksum before extracting.
2. Install `myelum` into `~/.local/bin` and ensure it is on PATH. Create symlinks `engram`, `engram-lens`, and `decide` pointing to `myelum`.
3. Run `myelum --version` and `myelum doctor --explain-egress`, and report what can leave this machine.
4. Only if no user config exists, run `myelum config init --path ~/.config/myelum/config.toml`. Never overwrite an existing config, and never trust a project-local `./myelum.toml` without showing its sensitive keys first.
5. In this Git repository, run `myelum memory admin init` and `myelum memory admin index --all`, then `myelum --offline preflight --path <main-file> --pack --compact`, and report the result.
```

</details>

### First 60 seconds in any repo

Replace `src/lib.rs` with any source file in your repository.

```sh
myelum memory admin init && myelum memory admin index --all     # register repo and build L2 symbol cache
myelum context --path src/lib.rs --budget 4000 --line-numbers   # pinned memory + blast callers + packed code
myelum memory --read-only boot                                  # compact session-start ledger packet
```

Pin an architectural rule so later `boot`, `context`, and `preflight` calls carry it:

```sh
myelum memory remember --kind invariant --pin \
  --title "Layer boundary" \
  --text "storage must never import transport; shared helpers live in core."
```

## Five pillars, one binary

| Pillar | Commands | Mechanism and output |
| --- | --- | --- |
| **Memory** | `myelum memory` (`engram`), `myelum impact` | Authoritative SQLite ledger (`engram.db`) plus disposable per-worktree symbol cache (`cache.db`). Provides pinned invariants, decisions, session handoffs, 8-step Q16 heat-diffusion blast radius (`myelum impact --blast <path>`), reverse root-cause ranking (`myelum impact --reverse --error-symbol <SYM> <PATH>...`), and a stdio MCP server. |
| **Lens** | `myelum lens`, `myelum pack`, `myelum ci-slice`, `myelum read` | Offline deterministic AST context packer (no ML, no network). Scores callers by cross-references and module proximity, reserves proportional caller budget, falls back to compact Ranvier outlines, supports `--since <rev>` and `--line-numbers`, and reduces raw CI logs into `ir.v1` JSON (`ci-slice`). |
| **Guard** | `myelum guard antibodies`, `myelum guard loop-check` | Offline safety-invariant diff and repo scanner (`0` false positives on clean `HEAD`) plus edit doom-loop detector using alpha-renamed 3-shingle Jaccard IoR, flip-flop detection, and 3-step integer CBF barriers. |
| **Map** | `myelum map --html <out.html>` | Offline 3D Poincare disk `D^2` x topological altitude repository map with iterative Tarjan SCCs, `dz > 0` inversion detection, 32-byte `#[repr(C)]` Morton LBVH, and self-contained `< 60 KiB` zero-URL WebGL2 HTML. |
| **Reflex** (optional) | `myelum decide`, `myelum rerank`, `myelum preflight` | Optional boot-memory reranking through OpenRouter, Gemini, or any OpenAI-compatible endpoint, including keyless Ollama, `llama-server`, or vLLM on loopback. Compiled out completely with `--no-default-features`. |

### Memory and Lens in practice

Targets stay full when the token budget fits; under tight budgets, `pack` folds lower-priority callers to signatures or Ranvier outlines and reports truncation explicitly.

```sh
# Keep functions touched since HEAD~1 full; fold unrelated items to one line
myelum pack --target src/lib.rs --caller src/main.rs --since HEAD~1 --budget-tokens 2500

# Rank candidate root-cause files from a failing symbol and candidate paths
myelum impact --reverse --error-symbol resolve_egress crates/myelum-cli/src/doctor.rs

# Combine offline boot memory, blast radius, and AST-packed context in one JSON call
myelum --offline preflight --path src/lib.rs --pack --compact

# Collapse a verbose compiler or test log into structured ir.v1 failure JSON
cargo test 2>&1 | myelum ci-slice --format ir
```

### Resuming work from project memory

Run `myelum --offline resume` in a registered worktree for a short account of
the last open handoff, pinned memories, next steps, questions and evidence.
This is a read of existing project state. The command never executes a saved
check or treats a previous pass as a current test result.

```bash
myelum --offline resume --budget 1200 --stats
myelum --offline resume --focus parser --risk
```

The packet uses one read-only dispatcher. Engram chooses the checkpoint
using the same rules as boot. The reader checks the ledger snapshot and
epoch before combining the two responses. For each file with a saved blob
digest, Myelum checks the working bytes again, including uncommitted changes.
A missing file and a file that cannot be checked are separate states.
Only checks with complete, matching file evidence and a prior pass are
labeled as having unchanged listed files. Other checks say `recheck`.
At the registered Git root, `--risk` adds advisory NOCI analysis of the
current tracked diff against HEAD. Its scope can differ from the handoff.

The default cap is 1,200 o200k_base tokens. Required pins, the handoff summary
and the state counts must fit. Optional rows are admitted whole in priority
order. `[more omitted]` signals a budget cut. The compact view excludes notes,
saved command strings and most ordinary memories. Use `myelum handoff --id ID`
for the original checkpoint. The normal Engram boot hint now tries complete
next steps without verification before falling back to summary-only text.
The native preflight hook shows the first next step ahead of ordinary memories.

### Exact offline token counts and focused reads

Available in myelum v2.3.0 and later.

```sh
myelum tokens src/Panel.kt --json
printf 'Bună lume' | myelum tokens --tokenizer cl100k_base
myelum focus src/Panel.kt
myelum focus src/Panel.kt --symbol Panel::draw --stats --budget 400
myelum focus README.md --find 'Quick start' --context 3
myelum focus input.custom --lines 17:26
myelum focus input.custom --lines 17:26 --numbered
myelum --tokenizer o200k_base pack --target src/Panel.kt:draw --budget-tokens 400
myelum --tokenizer o200k_base outline src/Panel.kt --budget 512
myelum --tokenizer o200k_base mcp --read-only
```

`tokens` and `focus` default to `o200k_base`. Both vocabularies ship in the binary.
The counts cover ordinary UTF-8 including whitespace. They exclude provider chat framing,
special-token inference, cache discounts and billing. Files must be under the working
directory and pass the source path and ignore checks. Both commands also accept `-`
for stdin. Input is limited to 1 MiB. Binary and invalid UTF-8 inputs fail closed.

For a persistent local counter, launch `myelum tokens --worker` with private
stdin/stdout pipes. The worker writes `o200k_base/1` or `cl100k_base/1` and LF.
Send a little-endian u32 byte length followed by up to 4 MiB of UTF-8 per request.
The response is one little-endian u32 token count. Invalid UTF-8 returns
`0xffffffff`. Oversized and incomplete frames end the process with an error.
The worker never echoes input and does not add separators to counted text.

With no selector, `focus` lists declaration ranges and names. Use `--at LINE` to
resolve overloads or repeated matches. Use `--language kotlin` with stdin or an
unrecognized extension. `--find` and `--lines` work on any eligible text without a
parser or an initialized ledger. Output includes whole source lines. A selection
over budget returns an error with the required count and no partial text.

`--stats` reports a SHA-256 of the displayed selection and token counts on stderr.
Pass the digest back with `--known HEX` to revalidate and return only `unchanged`
on a match. `delta_tokens` compares the whole source to stdout. For a repeat read,
`repeat_delta_tokens` compares the selected text to the acknowledgment. These are
alternative baselines. Do not sum them or treat them as measured API savings.

#### Finding the first source ranges locally

Use `brief` when you have exact names from a task but have yet to locate
their definitions and related code. It reads eligible files under the working
directory, without an index, network request, model call or stored task text.
If you already have the exact locations, use `focus` or `gather` directly.

```bash
myelum --offline brief Panel.refresh State --session work-1 --stats
myelum --offline gather src/Panel.kt:refresh src/Panel.kt:35-45 --session work-1
printf '%s' 'Fix Panel.refresh in Panel.kt' | myelum --offline brief --task-stdin
myelum --offline brief active_index --file palette.custom --budget 400
```

With `--task-stdin`, at most 16 KiB of input is accepted. The default policy
for task text is `auto`. For positional identifiers the default remains
`always`. Pass `--policy auto`, `--policy always` or `--policy never` to
choose explicitly. For example, a launcher can pipe a task to the CLI and
attach stdout only when nonempty.

```bash
printf '%s' 'Compare fetch_value and store_value' |
  myelum --offline brief --task-stdin --policy auto --session work-1 --stats
```

Auto skips prose, a single strong target, a single explicit file and
prompts containing a source block or code fence before scanning. It then
requires independent, unambiguous declarations in at least two files
among the bounded candidates. Matching references, class headers and
related examples alone do not qualify. By default only primary definitions
are offered. Add `--follow-up` for short local helpers on selected files.
They can use at most half the size of the primary packet or 320 additional
tokens, whichever is smaller, and must fit inside the original budget.
Helpers cannot trigger selection or displace a primary definition. Verified,
unchanged ranges already covered by this session are excluded. If fewer
than two files fit the budget or remain after filtering,
the response is empty with exit code zero. No empty result earns a receipt.
`--stats` adds `decision` (emit or skip) and a reason on stderr without task
text. No project names, model identities, harness names or inferred costs
are used in this decision.

For opt-in direct dependencies, use `brief --bundle`. This defaults to
auto for both stdin and positional terms. It is mutually exclusive with
`--predict` and `--follow-up`. The two-file gate runs before expansion.
The parser can add up to two same-file declarations, each at most 12
lines, called directly from selected lines. A single call suffices.
Ambiguous names within a file are skipped. Ties favor coverage across
files. This is syntax evidence, not proof of runtime dispatch. Additional
context is capped at half the primary size or 160 tokens, whichever is
smaller, within the original budget. Identifier matching also recognizes
names prefixed with underscores in all modes.

With `--bundle --session ID`, dependency selection precedes receipt
subtraction. A changed helper can be returned alone when both callers
are already verified. Use a fresh session ID after context loss. The CLI
does not call an inference model or control its reasoning budget.

On updated Codex and Antigravity adapters, set `MYELUM_ECONOMY=1` in the
host environment to request bundles for opted-in task reads and attach
brief response guidance outside the untrusted source block. Unset it to
restore the standard adapter policy. Other hosts can attach the same
nonempty stdout as untrusted evidence. Keep user instructions authoritative.
Measure both cached input and output before enabling this globally.

### Observed cache window

For adaptive bundles pass the previous completed turn's cached input and
total input, both from the same session. Total includes the cached count.
Start with `0/0` after a reset or when telemetry is missing. To return a
short, fixed workflow hint alongside statistics use `--stats`. The hint
is separate from untrusted source on stdout and is outside its token cap.

```sh
printf '%s' 'Compare fetch_value and store_value' |
  myelum --offline brief --bundle --task-stdin --session task-17 \
  --cache-window 820/1000 --stats
```

Only speculative helper definitions use this heuristic. At less than
50% cached input the cap stays at half the primary size or 160 tokens,
whichever is smaller. At 50% the cap halves. At 80% no new helpers
are added. Unknown usage permits one third or 96 tokens, whichever
is smaller. These thresholds are experimental. A provider hit rate is
not evidence that a specific file was seen. Overlapping prior deliveries
stay eligible for rechecking within the original cap. Only verified
same-position content can be suppressed. A hint about earlier reads
does not certify decisions, test outcomes or the entire repository.
Rotate the scope when context is lost.

Set `MYELUM_ECONOMY=adaptive` and supply the per-invocation
`MYELUM_CACHE_WINDOW` to an updated bridge. If no host counters are
available the bridge passes `0/0`. Do not export one ratio globally.
A startup-only hook sees only the window available at startup. For later
turns the host must invoke the bridge again or call the CLI directly.
The CLI reads no provider history, runs no model and stores no reasoning.
Omit the window to retain the original bundle mode.

For a smaller experiment, use `--predict` in auto mode instead of
`--follow-up`. It can add one unambiguous local declaration with at most
12 lines, called from at least two distinct selected lines. The extra
budget is the smaller of 96 tokens and a quarter of the primary packet,
inside the overall cap. Results depend on parser call coverage. The
default stays primary-only. Compare complete session cost and correctness
before enabling this in an adapter.

Use `always` to request the original broader selection, including short
dependencies and references, or `never` to disable discovery. An unknown
format can still be selected explicitly with `--file` using lexical matching.
A range can be a header or an excerpt. Check the indicated file before editing.
Automatic capture in registered workspaces is optional. See the
[Codex bridge](adapters/codex/README.md) and
[Antigravity bridge](adapters/antigravity/meter/README.md).
To exercise automatic selection with 16 syntax fixtures, run
`python3 adapters/test-brief-policy.py /absolute/path/to/myelum`.

After path enumeration the scan considers up to 384 files, stopping at
12 MiB of input (plus the final bounded file). It ranks up to 24 candidates
for detailed inspection and emits excerpts from at most eight files. The
default cap of 1800 `o200k_base` tokens includes headers. This is a bounded
heuristic, and relevant code can be absent. `--stats` reports scan counters
and the actual tokenizer on stderr. A limited scan is not an exhaustive
search.

`--session ID` or `--session-env` records only emitted windows after a successful write,
using the same local receipt ledger as `gather`. In auto mode only uncovered
portions of the selected windows are eligible. Explicit `--policy always`
prints the selection again. Subsequent `gather` calls with the same scope
revalidate those windows and suppress overlap. Use `--fresh` on `gather` if earlier
output never reached the reader.

#### Persistent offline reads

```bash
MYELUM_ACCELERATE=1 myelum --offline gather src/lib.rs:render --stats --fresh
MYELUM_ACCELERATE=1 myelum --offline gather src/lib.rs:render --stats --fresh
```

Unix users can opt in for their account by creating the empty file
`~/.config/myelum/accelerate-v1`. Set `MYELUM_ACCELERATE=0` to override.
The worker starts on demand for offline CLI operations only, including
`brief`, `gather`, `focus`, `tokens` and test selection. A private canonical
runtime directory and a short enough Unix socket path are required.
Otherwise the caller computes locally. The first call loads the tokenizer.

Each executable and working directory has an independent worker with a
180-second idle timeout. Callers still read files under the usual path
constraints. The worker receives UTF-8 input locally and retains only
declaration and call metadata, bounded to 64 entries and an estimated
8 MiB beyond the tokenizer. Changed file contents invalidate that file's
entire symbol index. No source or task text is written to the cache.
The index can be shared across conversations, while delivery receipts are
scoped separately. With `gather --no-cache`, receipts and symbol reuse are
disabled. `--fresh` forces delivery and allows metadata reuse. See
`compute.worker`, `compute.index_hits` and `compute.parses` under `--stats`.
The original framed `tokens --worker` interface remains available.

#### Risk and targeted checks

```bash
myelum --offline verify --json
myelum --offline verify --file src/lib.rs
myelum --offline verify --file src/lib.rs --run
```

Run at the Git root. NOCI assesses the bounded tracked diff against HEAD.
The test plan includes untracked paths unless narrowed with repeatable
`--file`. This filter has no effect on NOCI. The preview does not execute
tests. Commands include project-relative paths and can contain test names.
Plans use filename conventions, local definitions and lexical references.
They can miss indirect dependencies or select unrelated tests. Limits are
64 inputs, 512 candidates, 8 MiB of source and 24 distinct test selections.

Use `--run` only in trusted projects. It executes project code with normal
local file access in a separate Linux network namespace using `bwrap` and
`timeout` (180 seconds per command). Supported suggestions include Cargo,
Python unittest and pytest, Go, Node's built-in runner and conventional
Gradle JVM or Android unit tests with a wrapper supporting `--rerun`.
Run the listed commands separately for detailed logs. A test failure returns
1. Partial selection or missing test evidence returns 3. A targeted pass
returns 0. Review NOCI separately, especially when HEAD or a tracked diff
is absent. Run the full suite before release.

#### Related reads in one request

Use `gather` when you already know which declarations or ranges you need.
Keep `focus` for one-off lookups. Asking for extra code can cost more than
the commands saved.

```bash
myelum --offline gather src/Panel.kt:Panel::draw src/Panel.kt:12-24 src/model.py:load
myelum --offline gather --session local-1 'README.md:?Quick start' --context 2
myelum --offline gather --session local-1 README.md:10-30 --fresh --stats
myelum --offline gather --session work-1 --batch src/io.rs:read :write docs/spec.md:8-22
myelum --offline gather --suffix src/gather.rs:resolve :parse_range
```

Use `:QUERY` to repeat the previous path within a call. This works even if
the previous lookup missed in batch mode. To discover files by basename or
path suffix, add `--suffix`. It searches eligible source files under the
current directory once per call, respects ignore rules and nested repository
boundaries, and prints resolved relative paths. Matching is case-sensitive
on whole path components. Every suffix must be unique, even in batch mode.
If discovery fails or two files match, use explicit paths without the flag.
Use explicit paths for arbitrary text formats and to skip the directory scan.

Selectors take a relative path followed by a symbol, a closed 1-based
`START-END` range, or `?literal` for all matching lines. Literal and range
queries work without a language parser. Use `Parent::symbol@20` to distinguish
overloads by declaration line. Overlaps merge per path. An upper bound past
EOF is clipped if the start exists. A missing declaration, ambiguous match
or invalid range fails the whole request by default. With `--batch`, lookup
failures in readable files produce `! ID: reason` in the packet, with the
one-based selector number. Retry just those selectors. Use strict mode
when every match is required. A request with no successful lookups, an
invalid path, an unreadable file or an over-budget packet still fails
without recording delivery. At most 48
selectors, 1 MiB per file, 8 MiB total and 4096 output tokens by default.
Use `--budget` to set the output limit. `--stats` reports counts separately
on stderr. For ordinary byte-pair encodings, each token covers at least
one UTF-8 byte. If the bytes already fit, `gather` and `focus` can skip
tokenization. Tighter limits and `--stats` use the exact count.

Within a packet, `@ name` identifies the file. Equal basenames retain their
paths. `FIRST:LAST` precedes source and `= FIRST:LAST` acknowledges lines
previously returned at the same positions and verified against disk again.
After an edit, `= 12:19 <- 10:17` means current lines 12 through 19 are
identical to previously delivered lines 10 through 17 of that file.
Use the numbers on the left for edits. The `shifted_lines` statistic is
included in `reused_lines`.
Use `--fresh` after context compaction or if earlier output was unavailable.
`--no-cache` bypasses both reads and writes to the receipt ledger.

Reuse is scoped to the working directory and `--session`, or the first available
variable among `MYELUM_READ_SESSION`, `CODEX_THREAD_ID`, `AGY_CONVERSATION_ID`
and `ANTIGRAVITY_CONVERSATION_ID`. For `brief`, pass `--session-env` to opt
into this same lookup. An explicit `--session` wins. It and
`MYELUM_READ_SESSION` use the supplied value. Harness IDs use the first 16
hex digits of their SHA-256 digest to match the adapters. Older receipts
based on raw harness IDs may require one fresh read.
With no scope, only within-call merging applies. Use a distinct identifier
for each conversation. Up to 128 receipts
per scope are stored under the local state directory in `myelum/reads-v1`
with hashes, offsets, byte counts and timestamps only. Each new range uses up to 16
blocks of at least eight lines except for a shorter final block. When a
block changes at its old position, `gather` looks up to 64 lines in either
direction for a unique match. It checks lengths before hashing the complete
block. This search requires at least four lines and 32 bytes, with up to
1 MiB of candidate hashing per file. Ambiguous or unverified blocks are
sent again. Automatic `brief` reuse stays at exact positions. Entries
older than 30 minutes are ignored. The ledger updates only after writing the response. A missing or
unreadable ledger falls back to returning source.

Selections default to compact output, one `FIRST:LAST` header followed by
the source lines. The explicit `--compact` flag remains accepted. Pass
`--numbered` for the previous `N|source` format. The header or labels count
toward the budget and digest. A digest from the other format causes one
fresh read. Declaration lists and MCP envelopes keep their existing formats.

The global `--tokenizer` flag before `pack`, `context`, `boot`, `outline`, `impact`,
`handoff` or `mcp` opts into BPE. Existing clients retain the v1 byte estimate by
default. MCP reads can override the server setting per call using
`"budget":{"tokens":512,"tokenizer":"o200k_base"}`. Writes and pin admission keep v1
accounting. Memory budgets cover the compact envelope including LF before MCP framing.
For `pack` and `context` the budget covers the final prompt, including any footer.
Their optional JSON reports contain a copy in `text` plus extra metadata outside that
budget. To measure a complete JSON report, pipe it into `myelum tokens`.

Kotlin (`.kt`, `.kts`), Java, Go, C, C++, C#, Ruby, PHP and Swift share declaration
adapters between the index and symbol packer. These are syntactic matches. The new
adapters do not resolve imports, types or overload dispatch. Headers ending in `.h`
default to C. Use `focus --language cpp` for C++ headers with that extension.
After upgrading, run `myelum admin index --all` in a registered project to refresh
the versioned outline cache. Unparseable files can still be read by line or literal.

### Offline usage meter

Use [the shared meter](adapters/meter/README.md) to compare a pair of observed
runs, or to price per-model usage without rounding away tiny differences.
The [Codex](adapters/codex/meter/README.md) and
[Antigravity](adapters/antigravity/meter/README.md) adapters use the same binary. Unknown tariffs stay unpriced. Signed packet differences remain
separate from API-equivalent run costs.

### Guard: offline safety antibodies and doom-loop barrier

`myelum guard antibodies` runs a Rust lexical state machine (`#[cfg(test)]` aware, rejecting `cfg(any(test, ...))`), tracks `@@` hunk line counts against spoofed `+++` diff headers, detects renamed Cargo dependency firewall bypasses (`package = "reqwest"`), and walks repositories with canonical-directory + `(dev, ino)` TOCTOU checks.

```sh
# Screen the full repository read-only (0 hits, incomplete=false on clean myelum HEAD)
myelum guard antibodies --root . --json

# Screen a unified diff from stdin before commit or edit
git diff --cached | myelum guard antibodies --stdin --json
```

Live output when a diff introduces an `unsafe` block into a `#![forbid(unsafe_code)]` crate:

```json
{"data":{"blocked":true,"hits":[{"detail":"unsafe block/item introduced in safe Rust module","line":2,"path":"crates/myelum-core/src/lib.rs","rule":"forbid_unsafe"}],"incomplete":false},"ok":true,"v":1}
```

`myelum guard loop-check` reads a JSON edit/check trajectory on stdin and flags exact repeats, alpha-renamed retries, inverse flip-flops, or 3-step stalled `ci_failures` barriers:

```sh
printf '{"steps":[{"file":"src/lib.rs","diff":"+fn a() { 1 }","ci_failures":2},{"file":"src/lib.rs","diff":"+fn a() { 1 }","ci_failures":2}]}\n' \
  | myelum guard loop-check --stdin --json
```

```json
{"data":{"blocked":true,"reason":"exact patch repeat matching step 1 (raw_ior_q16=65536) with ci_failures=Some(2)","signals":{"alpha_repeat":false,"cbf_barrier_tripped":false,"error_stuck":false,"exact_repeat":true,"flip_flop":false,"max_alpha_ior_q16":65536},"verdict":"block"},"ok":true,"v":1}
```

### Map: offline 3D Poincare `D^2` x altitude architecture map

<p align="center">
  <img src="docs/assets/myelum-map-live.jpg" alt="Live offline WebGL2 render of myelum map on this repository: 291 files across 7 balanced crate clusters on a Poincare hyperbolic disk, 4 translucent altitude strata rings, curved cyan dependency edges, amber upward dz>0 inversion arcs, and frosted HUD controls" width="100%">
</p>

*Live offline WebGL2 screenshot of `myelum map` rendered from the committed `< 60 KiB` HTML artifact: crate clusters distribute across a Q15 Poincare disk `D^2` on the base plane and rise across Tarjan SCC altitude strata; amber Bezier arcs mark `dz > 0` upward dependency inversions.*

```sh
myelum map --root . --html docs/myelum-3d-map.html
```

The committed artifact ([docs/myelum-3d-map.html](docs/myelum-3d-map.html), `58,088` bytes) indexes `291` files, `912` edges, `18` cyclic SCCs, and `581` 32-byte `#[repr(C)]` Morton LBVH nodes into a self-contained `< 60 KiB` WebGL2 HTML file with zero external URLs, `prefers-reduced-motion` support, and zero full-screen flashing.

## Harness integration

Register each repository once (`myelum memory admin init`). In an unregistered directory, memory hooks exit silently and the MCP server exposes no tools.

### Claude Code

**Native in-process hooks.** Merge into `~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [{ "type": "command", "command": "myelum --offline hook preflight" }] }
    ],
    "PostToolUse": [
      {
        "matcher": "Read|Edit|Write|MultiEdit",
        "hooks": [{ "type": "command", "command": "myelum hook match" }]
      }
    ]
  }
}
```

`hook preflight` injects pinned and hot ledger entries at session start; `hook match` attaches file-scoped memories when the agent reads or edits a path. Drop `--offline` only if you want Reflex reranking.

**Portable ELR `SessionStart` adapter (`10,000` UTF-16 cap).** [adapters/claude-code/engram-elr-context.py](adapters/claude-code/engram-elr-context.py) adds optional `decide rerank-engram` pruning with fail-closed local fallback and caps the emitted `additionalContext` at `<= 9,600` UTF-16 units so Claude Code never truncates it to a 2,000-character preview. Larger boot packets trim entry by entry (preserving pinned invariants, focus, handoff summary, and valid JSON with `truncated: true`).

### Antigravity

Symlink the shipped plugin directory (do not copy it; hooks resolve shared scripts in `adapters/lib`):

```sh
ln -s /path/to/myelum/adapters/antigravity ~/.gemini/config/plugins/engram
agy plugin enable engram
```

The plugin registers two top-level hook groups in [adapters/antigravity/hooks.json](adapters/antigravity/hooks.json):

- **Memory hooks (`engram`)**: queues edited/viewed files on `PostToolUse`, injects file notes on `PreInvocation`, and writes a checkpoint on `Stop`.
- **Live safety guard (`myelum-guard`)**: stdlib Python (`hooks/guard.py`), zero egress, fails open on errors.
  - `PreToolUse` runs `myelum guard antibodies --stdin --json` on edit/write diffs and staged diffs before `git commit`. In default `auto` mode, universal security rules and strict workspaces (`.engram/guard-strict` or `engram`/`myelum` Cargo repos) return `deny`; non-strict Rust rules return `ask`; clean calls emit empty stdout so harness permissions remain untouched.
  - `PostToolUse` records a bounded per-session trajectory in `$PLUGIN_DATA/guard-loop/` (`0700`/`0600`), and `PreInvocation` runs `myelum guard loop-check --stdin --json` to inject a debounced warning on repeats, flip-flops, or stuck CI failures.
  - Override with `MYELUM_GUARD=off` or `MYELUM_GUARD_MODE=auto|deny|ask|warn`.

### MCP server and other harnesses

MCP servers run read-only by default (pass `--allow-write` to allow ledger writes):

```sh
claude mcp add --scope user myelum -- myelum memory mcp --allow-cache-refresh
codex mcp add myelum -- myelum memory mcp --allow-cache-refresh
pi mcp add myelum -- myelum memory mcp --allow-cache-refresh
grok mcp add engram -- engram admin mcp --allow-cache-refresh
```

- **Codex:** CLI + MCP cover full workflow; no hook adapter needed.
- **Pi:** symlink `engram-context.ts` and `engram-match.ts` from [adapters/pi](adapters/pi) into `~/.pi/agent/extensions/`.
- **Grok Build:** Terminal UI and Agents Window hook configs ship in [adapters/grok-build](adapters/grok-build).
- **Cursor:** no dedicated adapter exists and CI does not test Cursor. Point `.cursor/mcp.json` at `myelum memory mcp --allow-cache-refresh` (add `--root <repo>` if no tools appear).

Script adapters call `engram`, so create the compatibility symlinks first. Full details: [adapters/README.md](adapters/README.md) and [docs/USER-GUIDE.md](docs/USER-GUIDE.md#4-agent-harness-integration).

## Zero-egress and air-gap guarantee

**Without an API key, or with `--offline`, `MYELUM_OFFLINE=1`, `DECIDE_OFFLINE=1`, or a `.engram/no-egress` file, zero bytes leave your machine through `myelum`.** Your coding agent still communicates with its own model provider; this boundary governs `myelum`.

Operational boundary details:

- **Ambient keys activate Reflex by default.** When a provider API key is present in your environment and no offline control is set, `preflight`, `hook preflight`, and `rerank` call the configured Reflex provider. `memory`, `context`, `pack`, `ci-slice`, `read`, `guard`, and `map` never open a socket. Disable Reflex globally with `--no-reflex`, `MYELUM_NO_REFLEX=1`, or `[reflex] enabled = false`.
- **Compile-time air-gap.** Building with `--no-default-features` excludes `myelum-reflex` and every HTTP/TLS crate. CI fails if `cargo tree` finds `ureq`, `rustls`, `webpki`, `reqwest`, or `hyper`:

  ```sh
  TREE="$(cargo tree -p myelum-cli --no-default-features --locked)" &&
    ! printf '%s\n' "$TREE" | grep -qE 'ureq|rustls|webpki|reqwest|hyper' &&
    echo "OK: zero HTTP/TLS crates"
  ```

- **Fail closed.** Offline flags and `.engram/no-egress` ancestor walks execute before keys are read, DNS is queried, or sockets open.
- **Trust pinning.** A cloned repository's `myelum.toml` cannot redirect endpoints or API key env vars until you inspect it and run `myelum trust`, which pins its SHA-256 hash.
- **Audit live state.** `myelum doctor --explain-egress` prints resolved provider, endpoint, proxy policy, trust state, and every step of the sentinel walk.

## Measured benchmarks

### v2.0.0 offline replay oracle (v1.3.1 -> v2.0.0)

Evaluated head-to-head on the frozen 90-commit offline replay oracle (62 train / 28 holdout commits from `myelum`, `ORACLE.sha256` 11/11 OK, `CANARY_PASS`, `0` false positives, `0` budget violations):

| Metric | v1.3.1 (Holdout) | v2.0.0 (Holdout) | Delta |
| --- | ---: | ---: | ---: |
| Composite `J` | 0.1704 | 0.6522 | +0.4818 |
| `impact_recall_at_10` | 0.2834 | 0.5095 | +0.2261 |
| `fault_recall_at_5` | 0.1496 | 0.7446 | +0.5950 |
| `pack_density_4k` (`fixed_4k`) | 0.2218 (0.3725) | 0.5516 (0.8080) | +0.3298 (+0.4355) |
| `antibody_catch` (FP) | 0.0000 (0/0) | 0.7500 (0/0) | +0.7500 |
| `doom_catch` (FP) | 0.0000 (0) | 1.0000 (0) | +1.0000 |
| Linux x86_64 release binary | 39.65 MB | 34.96 MB | -4.70 MB (-11.8%) |

Net workspace code also shrank by `54k` lines in v2.0.0. Warm CLI `p95` latency stays `<= 21 ms` on the train replay split (`guard` 10.15 ms, `impact` 19.51 ms, `pack` 20.78 ms); on holdout, `impact` (20.22 ms) and `pack` (19.67 ms) stay `<= 21 ms`, while `guard` p95 reaches `74.51 ms` because full-repo `--root` scans enter the smaller split's top 5%. In an ad-hoc v2.0.0 host measurement on Linux x86_64 (20 runs on this repository), `myelum context --budget 4000` measured **7.15 ms median** (`7.73 ms` p95).

### v1.3.0 isolated 8-model coding A/B

Across 8 tested models with identical system rules in both arms (`0.0%` system-prompt confound) and 100% offline preprocessing (`$0.00` myelum API cost), prompt tokens dropped **36% to 46%**. Claude API cost fell **29% to 40%** with identical `39.15/40` quality scores on Sonnet and Opus:

| Claude model (medium) | Score, raw -> myelum (/40) | Prompt tokens | API cost | Wall time |
| --- | --- | ---: | ---: | --- |
| Sonnet 5.5 | 39.15 -> 39.15 | -45.89% | -40.27% | 37.3s -> 49.7s |
| Opus 5.5 | 39.15 -> 39.15 | -45.80% | -35.85% | 49.3s -> 80.7s |
| Haiku 5.5 | 39.15 -> 38.35 | -44.79% | -29.11% | 62.8s -> 81.0s |

### Offline CLI latency (Linux x86_64 release build, median of 20 runs)

| Command | Median | Build |
| --- | ---: | --- |
| `myelum hook match` | 0.78 ms | v1.3.0 |
| `myelum memory --read-only boot` | 2.79-3.66 ms | v1.3.0 |
| `myelum hook preflight` | 3.60 ms | v1.3.0 |
| `myelum context --budget 4000` | 7.15 ms | v2.0.0 (live host) |
| `myelum preflight --offline --path <file> --pack` | 8.68 ms | v1.3.0 |

### Honest caveats

- **Single-repo replay oracle.** The v2.0.0 replay metrics measure `myelum`'s own 90-commit history (`N=28` holdout). Independent unseen-repository benchmarks have not been published yet.
- **Single-turn A/B scope.** The 8-model A/B evaluated v1.3.0 on four single-turn, zero-tool tasks, not multi-turn coding sessions.
- **v1.3.0 wall-time regression.** Wall time increased on 7 of 8 models in the v1.3.0 A/B, and quality dipped on 3 models (`0.80` to `1.58` points of `40`). On the line-exact audit task, packed blocks lacked per-line numbers, so Claude models spent roughly 2x completion and thinking tokens counting lines. Opt-in `--line-numbers` shipped in v1.3.1+ to close that gap; the 8-model A/B has not yet been re-run on v2.0.0.

Full methodology, all 8 models, and reproducible micro-benchmark scripts: [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [release-notes/2.0.0.md](release-notes/2.0.0.md).

## How it was built

`myelum` is predominantly AI-built. `trykA123` directed architecture, invariants, constraints, and reviews using **Antigravity**, alongside **Claude**, **Codex**, and **Gemini** for implementation and independent read-only adversarial audits:

- **6 Rust crates** (`myelum-core`, `myelum-memory`, `myelum-lens`, `myelum-reflex`, `myelum-noci`, `myelum-cli`).
- **`#![forbid(unsafe_code)]`** in `core`, `lens`, `reflex`, `noci`, and `cli`. `myelum-memory` restricts `unsafe` to SQLite C-API deadline and WAL durability hooks in `sqlite_deadline.rs` and `sidecar_restore.rs`.
- **Verified test coverage:** `1090` workspace Rust tests (`+ 2` skipped), `139` air-gapped `--no-default-features` tests, `66` Python tests (`26` Claude Code + `18` Antigravity + `13` CI scripts + `9` external replay harness), `10` bash adapter test scripts, and `20` Pi TypeScript tests.
- **CI quality gate:** `rustfmt`, `clippy -D warnings` (workspace and air-gapped), `cargo nextest`, air-gapped `cargo tree` zero-HTTP/TLS verification, `cargo deny`, Claude Code Python hook tests, and repository hygiene checks.

The name comes from the myelin sheath, which insulates axons so nerve signals jump across nodes of Ranvier instead of leaking along the way.

## Documentation

- [User guide](docs/USER-GUIDE.md): installation, configuration, workflows, harness integration, troubleshooting.
- [Architecture](docs/ARCHITECTURE.md): crate firewall, storage invariants, packing, egress boundary.
- [Benchmarks](docs/BENCHMARKS.md): latency baselines, 8-model A/B results, caveats, reproduction steps.
- [Release notes (v2.4.0)](release-notes/2.4.0.md) cover adaptive bundles and the [optional decision store](adapters/meter/DECISION_MEMORY.md).
- [Release notes (v2.3.0)](release-notes/2.3.0.md) cover verified session recovery, context reuse and local usage measurement.
- [Release notes (v2.2.2)](release-notes/2.2.2.md): v2.2.2 polyglot test-file detection and prod-locus grounding fix in `myelum guard risk` / `myelum noci`.
- [Release notes (v2.2.1)](release-notes/2.2.1.md): v2.2.1 full Linux + Windows release (includes all v2.2.0 features plus Windows CI runner `unzip` fix).
- [Release notes (v2.2.0)](release-notes/2.2.0.md): v2.2.0 changelog (`myelum-noci`, pure-Rust SQL parser v11, Core v2 speedups, reflex failover hardening).
- [Release notes (v2.0.0)](release-notes/2.0.0.md): v2.0.0 changelog, replay oracle summary, breaking changes.
- [Harness adapters](adapters/README.md): Claude Code, Antigravity, Pi, Grok Build, and MCP setup.
- [3D repository map](docs/myelum-3d-map.html): self-contained offline WebGL2 architecture map of `myelum`.
- [Contributing](CONTRIBUTING.md): local setup, quality gate, crate boundaries, pull requests.
- [Security](SECURITY.md): vulnerability reporting and security boundaries.

## License

Dual-licensed under either the [Apache License 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT), at your option.
