[myelum](../README.md) / [Documentation](README.md) / Context

# Read and verify code

Start with the narrowest request that answers the question. Use one session ID for related reads while your agent retains the earlier text. Rotate it when the agent loses that context.

| What you know | Command | What it returns |
| --- | --- | --- |
| The previous task | [`resume`](#resume-a-session) | Open handoff, pins and file evidence |
| A file or literal | [`focus`](#inspect-one-file) | Declarations, matching text or a line range |
| Names from the task | [`brief`](#find-source-from-a-task) | A bounded selection with optional dependencies |
| Several exact locations | [`gather`](#read-related-code) | Merged ranges and receipts for repeat reads |
| What changed in Git | [`verify`](#plan-tests) | Advisory risk and a plan for affected tests |
| A proposed edit | [`guard`](#screen-a-diff) | Findings for the diff or a repeated edit sequence |

## Resume a session

Run `myelum --offline resume` for a short account of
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
At the root of a linked Git worktree, `resume` and `brief --engine` can read
the registered main checkout's ledger. Git must link both checkouts to each
other. A local registration takes precedence. File checks, HEAD, risk and
test selection refer to the current checkout. Writes still require registration.

At the Git root, `--risk` adds advisory NOCI analysis of the
current tracked diff against HEAD. Its scope can differ from the handoff.

The default cap is 1,200 o200k_base tokens. Required pins, the handoff summary
and the state counts must fit. Optional rows are admitted whole in priority
order. `[more omitted]` signals a budget cut. The compact view excludes notes,
saved command strings and most ordinary memories. Use `myelum handoff --id ID`
for the original checkpoint. The normal Engram boot hint now tries complete
next steps without verification before falling back to summary-only text.
The native preflight hook shows the first next step ahead of ordinary memories.

## Inspect one file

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

## Find source from a task

Run `brief` from the project root. `--max-tokens` is an alias for `--budget`.
For a Rust method on a generic type, use `Owner.method` without type arguments.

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

### Bring in project memory

Use `--engine` at a registered Git root. It joins source with available Engram memories, handoff evidence, NOCI risk and Lens test suggestions. Include a session ID. Use `--boot-supplied` when the host already attached the boot packet.

In this repository, try the two functions that compute and verify impact results.

```sh
myelum --offline brief --engine --bundle --session impact-review \
  --cache-window 0/0 --stats impact_blast_op collect_one_file_blast
```

Read source on stdout and inspect the selection counters on stderr. A limited scan can miss relevant files. Test suggestions have not run.

### Adapt to an observed cache window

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
[Codex bridge](../adapters/codex/README.md) and
[Antigravity bridge](../adapters/antigravity/meter/README.md).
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

## Read related code

If a Java selector misses a method, `gather` can suggest looking in the
declared superclass. The hint does not claim the method exists there.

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

### Persistent offline reads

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

## Plan tests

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
64 source inputs, 512 candidate tests, 8 MiB of source and 24 distinct test selections.

In a monorepo, Myelum checks up to 512 changed paths for the nearest Cargo
manifest or Gradle wrapper. Project-wide suggestions leave unmatched files
marked uncovered. A clean checkout does not imply coverage of the last commit
or of downstream Rust crates. Python suggestions exclude `conftest.py` and
`__init__.py`. On Linux, `--run` prefers the interpreter in `VIRTUAL_ENV`
when set. Plans omit the absolute interpreter path.

Use `--run` only in trusted projects. It executes project code with normal
local file access in a separate Linux network namespace using `bwrap` and
`timeout` (180 seconds per command). Supported suggestions include Cargo,
Python unittest and pytest, Go, Node's built-in runner and conventional
Gradle JVM or Android unit tests with a wrapper supporting `--rerun`.
Run the listed commands separately for detailed logs. A test failure returns
1. Partial selection or missing test evidence returns 3. A targeted pass
returns 0. Review NOCI separately, especially when HEAD or a tracked diff
is absent. Run the full suite before release.

## Screen a diff

When a Rust diff starts inside a test module, Myelum checks the new line
numbers and context against the local file before excluding test-only unwrap,
file read and HTTP findings. Supply `--root` when piping a diff from another
checkout. This changes the findings and NOCI explanations. The raw NOCI model
still scores the submitted diff.

`myelum guard antibodies` runs a Rust lexical state machine (`#[cfg(test)]` aware, rejecting `cfg(any(test, ...))`), tracks `@@` hunk line counts against spoofed `+++` diff headers, detects renamed Cargo dependency firewall bypasses (`package = "reqwest"`), and walks repositories with canonical-directory + `(dev, ino)` TOCTOU checks.

```sh
# Screen the full repository read-only
myelum guard antibodies --root . --json

# Screen a unified diff from stdin before commit or edit
git diff --cached | myelum guard antibodies --stdin --json
```

Example output when a diff introduces an `unsafe` block into a `#![forbid(unsafe_code)]` crate:

```json
{"data":{"blocked":true,"hits":[{"detail":"unsafe block/item introduced in safe Rust module","line":2,"path":"crates/myelum-core/src/lib.rs","rule":"forbid_unsafe"}],"incomplete":false},"ok":true,"v":1}
```

`myelum guard loop-check` reads a JSON history of edits on stdin. It flags exact repeats, renamed retries, reversals and stalled checks.

```sh
printf '{"steps":[{"file":"src/lib.rs","diff":"+fn a() { 1 }","ci_failures":2},{"file":"src/lib.rs","diff":"+fn a() { 1 }","ci_failures":2}]}\n' \
  | myelum guard loop-check --stdin --json
```

```json
{"data":{"blocked":true,"reason":"exact patch repeat matching step 1 (raw_ior_q16=65536) with ci_failures=Some(2)","signals":{"alpha_repeat":false,"cbf_barrier_tripped":false,"error_stuck":false,"exact_repeat":true,"flip_flop":false,"max_alpha_ior_q16":65536},"verdict":"block"},"ok":true,"v":1}
```

## Measure a session

Use [the shared meter](../adapters/meter/README.md) to compare a pair of observed
runs, or to price per-model usage without rounding away tiny differences.
The [Codex](../adapters/codex/meter/README.md) and
[Antigravity](../adapters/antigravity/meter/README.md) adapters use the same binary. Unknown tariffs stay unpriced. Signed packet differences remain
separate from API-equivalent run costs.

See [Benchmarks](BENCHMARKS.md) for the distinction between local token counts and a provider invoice.
