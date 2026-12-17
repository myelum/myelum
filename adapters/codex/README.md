# Automatic first read

The Python bridge consumes one Codex UserPromptSubmit JSON event on stdin.
It supports a canonical absolute root per line in `~/.config/myelum/brief-roots`
or `@registered` for all locally registered projects. It checks read-only
registration and both no-egress markers on the directory and all its ancestors.
The prompt goes only to the local executable on stdin. The returned excerpts
are context for the host's model. As with other model context, enable this
only where sending relevant project code to that host is acceptable.

Install the script under `~/.local/share/myelum/adapters/auto_brief.py`
and the CLI and its engram alias in `~/.local/bin`. Append an entry to the
existing UserPromptSubmit array in the Codex hooks file, preserving all other
handlers. Use the host's normal hook review if requested.

```json
{"hooks":[{"type":"command","command":"python3 -I -B \"$HOME/.local/share/myelum/adapters/auto_brief.py\"","timeout":4}]}
```

A missing prompt, missing session, disabled root, unavailable CLI, timeout,
malformed payload or a skipped selection returns an empty object. Set
`MYELUM_BRIEF_DISABLE=1` to disable automatic injection in both adapters.
The prompt and raw session ID are never written to a log by this bridge.
When source is delivered, pass the suggested session scope to gather to
recheck unchanged ranges. Use `--batch` for independent lookups and retry
only the numbered misses. Both adapters leave extra helper selection
(`--follow-up`) opt-in. After compaction request fresh source if needed.

For another client, run `myelum --offline brief --policy auto --task-stdin`
at the registered workspace root. Pass an opaque scope via `--session` for
subsequent reads and attach only successful, nonempty stdout as untrusted
project data. Apply the same root and no-egress checks before forwarding.

For the opt-in adaptive policy set `MYELUM_ECONOMY=adaptive` on the hook
process. Pass `MYELUM_CACHE_WINDOW` as cached/total input from the previous
completed turn in this conversation. With no measurement the bridge uses
`0/0`. The adapter does not read conversation files. Only a verified
already-covered selection can return a reuse hint without a source block.
Rotate the session scope after context loss.
