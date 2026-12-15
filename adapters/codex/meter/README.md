# Codex usage adapter

`usage.py` is the reusable consumer used by the local KINO monitor. It tracks
the active model and converts cumulative Codex token snapshots to increments.
An equal snapshot adds nothing. A counter reset starts another series.
A compacted context alone does not reset a provider counter.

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

For live integrations keep one Usage object per active journal, feed each
turn through context and each cumulative snapshot through observe. Call report
with the executable, project root and an optional verified ledger containing
partial, delta, referenceTokens, payloadTokens and readTokens. Results for
unchanged counters are cached for up to 60 seconds. A missing CLI or price
leaves numeric counters readable. Keep overlapping-read attribution local to
the host where file identities and repeat events can be checked.
