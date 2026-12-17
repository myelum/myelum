# Evidence Delta Bridge

`learned_brief.py --delta-stdin` is an opt-in bridge mode that passes a `myelum --offline brief --policy auto` packet through the sibling `evidence_delta.compact_brief` module using caller-supplied verified file ranges.

All existing safety and gating rules remain unchanged:

- Requires `--session-policy` (and therefore `--features`).
- Honors `MYELUM_BRIEF_DISABLE=1`, `.engram/no-egress` / `.myelum/no-egress`, `~/.config/myelum/brief-roots`, and `--engine` opt-in (`engine-roots`).
- Invokes `myelum` with `--offline`, `--policy auto`, and `DECIDE_OFFLINE=1`.
- Non-`--delta-stdin` invocations keep their exact prior behavior.
- No token or cost reduction is guaranteed; actual compaction depends on overlap between the generated brief and verified ranges. Inspect the numeric `audit` dictionary returned by the bridge rather than assuming savings.

## Same-Turn Trust Model

The caller is trusted to supply only verified ranges that the caller **also provides to the model separately in the same request**. Do not feed ranges from a stale cache, prior turn, or unverified disk snapshot.

`learned_brief.py` never opens, reads, or stats any filesystem path listed in `verified`. It validates the bounded JSON envelope strictly (UTF-8, no duplicate keys, no floats/constants, relative paths without traversal or control characters, positive integer start lines, and `MAX_TASK` on the extracted `task` bytes) and sends **only** the `task` bytes to the `myelum` subprocess.

## Python API (`evidence_delta.compact_brief`)

```python
import evidence_delta

packet_text = "@ src/parser.py\n10:11\ndef parse(buf):\n    return buf\n"
standard_hint = "Use targeted reads for remaining edits."
verified = [
    ("src/parser.py", 10, "def parse(buf):\n    return buf"),
]

packet, guidance, audit = evidence_delta.compact_brief(
    packet_text,
    standard_hint,
    verified,
)
```

`compact_brief(packet_text, standard_hint, verified)` returns a 3-tuple `(packet, guidance, audit)` where `packet` and `guidance` are strings and `audit` is a dictionary of numeric metrics.

Compaction only elides lines inside real Myelum `@ <rel_path>` / `<start>:<end>` hunks where the relative path, 1-based line numbers, and exact line text match the caller-supplied verified range. Provide verified `body` strings with no trailing LF so splitting does not introduce a trailing empty line mismatch. Any path, line, or text gap is left intact, and when a hunk or packet cannot be safely compacted, `compact_brief` falls back conservatively and returns the original packet unchanged (`audit["applied"] == 0`).

## Workspace Hint (`workspace_hint.add_workspace_hint`)

After compaction succeeds (`audit.get("applied") == 1` only), `learned_brief.py` calls `workspace_hint.add_workspace_hint(guidance, cwd)` (using `os.getcwd()`) before serializing the JSON output. `add_workspace_hint` checks `git rev-parse` locally in `cwd` and advises when no git repository is present. It is not applied on conservative fallback, skip, disabled, or error paths.

## CLI Input and Output

### Command

```sh
python3 learned_brief.py \
  --myelum /path/to/myelum \
  --history /path/to/history.json \
  --phase followup \
  --session s1 \
  --features '{"files":1,"targets":2,"verified":1}' \
  --session-policy \
  --delta-stdin <<'EOF'
{"task":"Fix boundary check in parser","verified":[["src/parser.py",10,"def parse(buf):\n    return buf"]]}
EOF
```

### Stdin JSON Schema

```json
{"task":"Fix boundary check in parser","verified":[["src/parser.py",10,"def parse(buf):\n    return buf"]]}
```

- `task`: UTF-8 string, encoded length bounded by `MAX_TASK` (16384 bytes).
- `verified`: list of `[rel_path, start_line, body]` triples (1-based positive `start_line`, relative path without control characters or empty/`.`/`..` segments, and `body` with no trailing LF).

### Stdout and Stderr

- On adaptive success, stdout contains **only** one JSON object for the caller:

```json
{"packet":"...","guidance":"...","audit":{}}
```

- On skip, disabled, or error, stdout is empty.
- Stderr always emits only the fixed single-line JSON telemetry record (`action`, `reason`, `eligible`, `rows`, `task_bytes`, `out_bytes`, `rc`) with no raw task, packet, verified content, or subprocess logs.
