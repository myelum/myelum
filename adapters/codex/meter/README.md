# Codex usage adapter

`usage.py` is the reusable consumer used by the local KINO monitor. It tracks
the active model and converts cumulative Codex token snapshots to increments.
An equal snapshot adds nothing. A counter reset starts another series.
A compacted context alone does not reset a provider counter.

When `total_token_usage` includes `reasoning_output_tokens`, the adapter
tracks its changes across model switches. Each model and the overall report
show reasoning and non-reasoning output separately. Missing or inconsistent
subset counts leave the affected breakdown null. A gap in cumulative reasoning
counts can also leave the next model's increment unknown. Only the original
billable counters go to the meter for pricing.

To measure a single authorized local JSONL stream with Myelum on PATH, run

```sh
python3 -B adapters/codex/meter/codex_usage.py < "$selected_rollout"
(cd adapters/codex/meter && python3 -B -m unittest discover)
```

The supplied stream stays local. The CLI outputs numeric totals, model IDs,
coverage flags and the [API-equivalent cost](../../meter/README.md) when
supported. It never writes the journal, reads credentials or discovers
other sessions. Lines above 1 MiB are skipped. A skipped turn invalidates
the current model, a skipped usage event marks the result partial.

## Compare two runs

Select two complete local rollouts covering the same task and check the
outcome of each run independently. Use A for the baseline and B for the
candidate. With Myelum on PATH, run

```sh
python3 -B adapters/codex/meter/compare.py A.jsonl B.jsonl --prices adapters/meter/pricing.json
```

Omit `--prices` to use the meter's default catalog. Both runs must report
nonzero usage for the same single known model. The adapter rejects partial
reports, reads each file in place, and passes only model IDs and counters
to one `myelum --offline meter --compare --stdin` process.

All deltas are **A minus B**. A positive `delta_tokens` means B used fewer
input plus output tokens. Cached input and reasoning are already included.
Missing reasoning leaves the reasoning delta null. Missing applicable rates
leave `delta_usd` null. Dollar amounts are API-equivalent estimates.

The comparison covers recorded counters across each entire file. It cannot
detect every missing event or prove equal task quality, causal savings,
or a change in the amount billed.

## Live integrations

For live integrations keep one Usage object per active journal, feed each
turn through context and each cumulative snapshot through observe. Call report
with the executable, project root and an optional verified ledger containing
partial, delta, referenceTokens, payloadTokens and readTokens. Results for
unchanged counters are cached for up to 60 seconds. A missing CLI or price
leaves numeric counters readable. Keep overlapping-read attribution local to
the host where file identities and repeat events can be checked.

## Shared Engram run store

The optional Linux collector works with the existing local Engram telemetry
library in `~/.agents/tools/engram-telemetry`. It reuses that library's
lock, store validation, atomic replacement and backup. It does not change
the other collectors. Its Python version must support the store library.

The collector scans the local Codex sessions and archive directories. It
keys each run by a hash of the rollout UUID and skips unchanged files.
A newer `token_usage_record` supplies cumulative `thread_token_usage` for
the matching thread. Per-request usage and UI counters are never added to
that total. Older journals fall back to cumulative `token_count` events.
The same preference applies to the single-file and paired adapters.
Missing, malformed or decreasing coverage cannot erase a stored run.
The latest activity of a running session may appear on the next poll.

`tokens.input` excludes both cache categories. `reasoningOutputTokens`
is part of `tokens.output`. Rows contain no conversation text, commands,
project paths, raw thread IDs or reasoning content. Unknown packet counts
and estimates are null. A summary tool may display their empty sum as zero.
The collector cannot recover prior command counts from usage totals.

To use the installed shared store with a local Myelum build, first check
the numeric preview and then enable the timer from this directory.

```sh
python3 -B collect_codex.py --dry-run
install -d -m700 ~/.local/share/myelum/adapters/meter ~/.config/systemd/user
install -m700 usage.py codex_usage.py collect_codex.py compare.py ~/.local/share/myelum/adapters/meter/
install -m600 myelum-codex-collect.{timer,service} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now myelum-codex-collect.timer
systemctl --user start myelum-codex-collect.service
```

The service has a private network namespace and a five-minute timer.
Stop polling with `systemctl --user disable --now myelum-codex-collect.timer`.

For optional CLI counters on Unix, a private, regular file at
`~/.config/myelum/codex-activity-v1` with mode 0600 containing `on` and
one newline enables collection. Use `off` to stop. With a Codex thread
ID, successful recognized commands increment a per-thread map in
`~/.local/state/myelum/codex-activity-v1`. Only fixed command names and
counts are recorded. The collector merges them into `engramCommands`.
This is best effort. Concurrent writers can miss increments. Explicit
`--no-cache`, `--read-only`, help, dry runs, errors, MCP calls, unrecognized
argument layouts and other harnesses are outside this count. A successful
`brief` can still elect to emit no source. Command counts do not measure
tokens saved.
