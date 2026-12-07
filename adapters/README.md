# Engram Harness Adapters (Opt-In)

Thin, vendor-isolated adapters implementing `docs/ARCHITECTURE.md` ("Lifecycle adapters" and the
v1.5 and v1.6 amendments). Nothing runs until you register it. A hook never blocks the harness on an
engram error.

| Adapter | Harness | What it does | Writes the ledger |
| --- | --- | --- | --- |
| `claude-code/engram-context.sh`, `pi/engram-context.ts` | Claude Code, Pi | boot block at session start (Pi also: whole handoff) | only with `ENGRAM_AUTO_INIT=on` |
| `claude-code/engram-elr-context.py` | Claude Code | standalone portable ELR boot hook (optional `decide` reranking, zero-egress guards, verification rule, best-effort WAL telemetry) | only with `ENGRAM_AUTO_INIT=on` |
| `claude-code/engram-elr-v2.py` (+ `engram-elr-preflight.py`, `engram_elr_common.py`) | Claude Code / CLI | portable ELR v2.0/v2.1 `ci-triage` (`engram-lens ci-slice \| decide extract`), spawn-time-only `spawn-route` (`decide route`), and concurrent `batch-preflight` (`engram boot \| decide batch-preflight` + `engram impact --blast`) | WAL `telemetry.db` only (best-effort) |
| `claude-code/engram-handoff-start.sh` | Claude Code | whole latest handoff at session start | no |
| `claude-code/engram-match.sh` | Claude Code | notes about the file just read or edited | no |
| `claude-code/engram-hook.sh` | Claude Code | story leases; auto checkpoint at session end | yes |
| `pi/engram-match.ts` | Pi | file notes; auto checkpoint at shutdown | yes |
| `pi/engram-lease.ts` | Pi | story leases | yes |
| `antigravity/` | Antigravity | file notes, auto checkpoint, auto-init | yes |
| `grok-build/` | Grok Build | Agents Window boot block and file notes; leases; auto checkpoint. Terminal UI: leases and auto checkpoint (its passive events ignore stdout) | yes |
| `lib/engram-handoff.sh` | any | saves a handoff file as a checkpoint | yes |

All of them accept `ENGRAM_BIN` (path to `engram`; default: `engram` on `PATH`).

## Leases

Leases are a **strict no-op** unless `ENGRAM_STORY` is exported by the operator or orchestrator:

```sh
ENGRAM_STORY=S42 claude
ENGRAM_STORY=S42 pi
ENGRAM_STORY=S42 grok
```

- `claude-code/engram-hook.sh`: event mode (`600s` TTL) on `SessionStart`, `UserPromptSubmit`,
  `PreToolUse`, `PostToolUse`, `Stop`, `StopFailure` and `SessionEnd`. Register it for each event.
- `pi/engram-lease.ts`: timer mode (`90s` TTL, `20s` in-process heartbeat).
- `grok-build/engram-hook.sh`: the same event-mode lease as Claude Code, after normalizing Terminal UI and Agents Window payloads. The claim's harness is `grok-build`.
- `ENGRAM_ROOT` names the registered worktree root (default: the hook's `cwd`).

Only leases need `ENGRAM_STORY`. The file notes and the auto checkpoint run without it.

The Claude Code hook needs the `timeout` command. Without it the hook sends no claim, heartbeat or
release, and saves no checkpoint; a held lease expires by its TTL. On macOS, install coreutils and put its
unprefixed `gnubin` directory on `PATH`, because the hook looks for `timeout`, not `gtimeout`.

## Claude Code

Merge this into `~/.claude/settings.json` (use your absolute path):

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          { "type": "command", "command": "/path/to/engram/adapters/claude-code/engram-context.sh", "timeout": 25 },
          { "type": "command", "command": "/path/to/engram/adapters/claude-code/engram-handoff-start.sh", "timeout": 25 }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Read|Edit|Write|MultiEdit",
        "hooks": [{ "type": "command", "command": "/path/to/engram/adapters/claude-code/engram-match.sh", "timeout": 10 }]
      }
    ],
    "SessionEnd": [
      { "hooks": [{ "type": "command", "command": "/path/to/engram/adapters/claude-code/engram-hook.sh", "timeout": 15 }] }
    ]
  }
}
```

Set `ENGRAM_HANDOFF_START=on` too (for example in the `env` block of `settings.json`), so the boot
block points to the handoff block instead of repeating part of it.

### Portable ELR SessionStart Hook & Work-Laptop Setup

For a self-contained Claude Code SessionStart hook with optional `decide rerank-engram` pruning,
D911/D912 fail-closed fallback, and zero external harness dependencies, use
`adapters/claude-code/engram-elr-context.py` directly (or copy it to `~/.claude/hooks/engram-elr-context.py`):

```sh
# 1. Build and install the ELR binaries onto PATH (~/.cargo/bin)
cargo install --path /path/to/engram
cargo install --path /path/to/engram-lens      # optional bounded reads/logs/PDF/HTTP probes
cargo install --path /path/to/engram-reflex    # optional `decide` reranker

# 2. Register a repository and build its local code index
cd /path/to/your-repo
engram admin init
engram admin index --all
```

Wire the standalone hook in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          { "type": "command", "command": "python3 ~/.claude/hooks/engram-elr-context.py", "timeout": 15 }
        ]
      }
    ]
  }
}
```

`engram-elr-context.py` discovers `engram` and optional `decide` on `PATH` (falling back to
`~/.local/bin` and `~/.cargo/bin`, or `ENGRAM_BIN` / `DECIDE_BIN`).

**Zero-egress / offline controls** (skip `decide` cleanly with no warning or network traffic):

- Per-repo sentinel: create `.engram/no-egress` in a repository root (`mkdir -p .engram && touch .engram/no-egress`). Any session started inside that repository or its subdirectories skips `decide`.
- Environment opt-outs: set `DECIDE_OFFLINE=1` or `ENGRAM_RERANK_DISABLE=1` in your shell or `~/.claude/settings.json` `env` block.
- Fail-closed guarantee: if `decide` exits non-zero, times out, returns `ok != true`, sets `stats.fallback_used: true` or `stats.error`, or returns a malformed v1 envelope, the hook emits a warning and falls back to the unpruned local `engram boot` packet.

**ELR v2.0/v2.1 helpers & WAL closed-loop telemetry (`adapters/claude-code/engram-elr-v2.py`, `engram-elr-preflight.py`, `engram_elr_common.py`):**

Copy or symlink all three sibling files together when installing into `~/.claude/hooks/`:

- `python3 adapters/claude-code/engram-elr-v2.py ci-triage --schema failure.v1 < ci.log`: pipes through `engram-lens ci-slice --format ir | decide extract --schema failure.v1 --from-ci-slice --compact` (falling back cleanly if either optional binary is absent or offline).
- `python3 adapters/claude-code/engram-elr-v2.py spawn-route --role api-builder --path src/lib.rs --brief "..."`: calls `decide route` strictly once at subagent/atom spawn (never mutating mid-session `tools[]`).
- `python3 adapters/claude-code/engram-elr-v2.py batch-preflight --role api-builder --path src/lib.rs --brief "..."`: delegates to `engram-elr-preflight.py` to run `engram --read-only boot | decide batch-preflight` concurrently with `engram --read-only impact --blast` strictly at spawn time.
- `engram telemetry outcome --event-id <ID> (--passed-first-gate | --failed-first-gate) [--terra-rounds N] [--ci-failures N] [--atom A] [--pr P]`: links review/CI outcomes to WAL telemetry events.
- `engram telemetry summary [--kind rerank|ci_slice|extract|route|batch_preflight|visual_check|pack|preflight_diff] [--since-hours 24] [--recent 10]`: reads local token-savings and outcome-lift metrics from `<project_dir>/telemetry.db` (set `ENGRAM_TELEMETRY_DISABLE=1` to opt out of helper recording).
- `engram --read-only preflight-diff [--base REF | --diff-file PATH|-]`: runs the deterministic anti-R18 unified-diff gate against staged/unstaged or provided diffs (exits `2` on blocking findings).

## Pi

Symlink the extensions into Pi's extension directory (or list their absolute paths under
`extensions` in Pi's settings). They find the shared scripts through the symlink:

```sh
ln -s /path/to/engram/adapters/pi/engram-context.ts ~/.pi/agent/extensions/engram-context.ts
ln -s /path/to/engram/adapters/pi/engram-match.ts ~/.pi/agent/extensions/engram-match.ts
ln -s /path/to/engram/adapters/pi/engram-lease.ts ~/.pi/agent/extensions/engram-lease.ts
```

- `engram-context.ts` adds the boot block and the whole handoff as hidden custom messages, once per
  session; a resumed session gets no second copy. It works in interactive and print (`-p`) mode.
- `engram-match.ts` adds file notes after `read`, `edit` and `write`, saves the checkpoint at
  `session_shutdown`, and sets `ENGRAM_SESSION` and `ENGRAM_HARNESS=pi` for later commands.

## Antigravity

```sh
ln -s /path/to/engram/adapters/antigravity ~/.gemini/config/plugins/engram
agy plugin enable engram
```

- **Symlink only.** A copied plugin lacks `adapters/lib` and says so instead of working.
- `engram` must be on `agy`'s `PATH`, or set `ENGRAM_BIN`.
- `PostToolUse` queues file paths, `PreInvocation` adds the notes, `Stop` (fully idle) saves the
  checkpoint. The queue needs `PLUGIN_DATA`.
- It never claims or releases leases (Antigravity has no session-end event).
- With `ENGRAM_AUTO_INIT=on` it registers the first workspace once per conversation, without a note.
  `ENGRAM_MATCH=off` turns that off too.
- The checkpoint root is `ENGRAM_ROOT`, else the first workspace.

## Grok Build

`ENGRAM_HARNESS=grok-build`. The scripts reuse `adapters/lib` (boot block, whole handoff, file notes) and the Claude Code lifecycle hook for leases and the auto checkpoint. Replace `/path/to/engram` in the JSON with your checkout. A hook never blocks the session on an engram error.

Two hook configs, because the surfaces are not the same shape ([Terminal UI hooks](https://docs.grok.com/build/features/hooks), [Agents Window hooks](https://docs.grok.com/build/agents-window/hooks)):

| Surface | Config | What reaches the model |
| --- | --- | --- |
| Terminal UI (`grok`) | `~/.grok/hooks/engram.json` or `<repo>/.grok/hooks/engram.json` from [hooks.tui.json](grok-build/hooks.tui.json) | Stdout on passive events is ignored, so there is no boot block and no file note. `SessionEnd` still writes the checkpoint. |
| Agents Window | `~/.cursor/hooks.json` or `<repo>/.cursor/hooks.json` from [hooks.agents.json](grok-build/hooks.agents.json) | One `sessionStart` command returns a single `additional_context` (boot block, then the whole handoff) and `env` (`ENGRAM_HARNESS=grok-build`, `ENGRAM_SESSION`). `postToolUse` on `Read` or `Write` returns file notes as `additional_context`. |

`SessionEnd` on the Terminal UI defaults to **1.5 seconds**, and a value above 60 seconds is clipped to 60. Both JSON files set **15 seconds**, which covers the checkpoint (5s) and a lease release without being clipped. The Agents Window `sessionStart` script runs the boot block and the handoff one after the other (each capped near 8s), so that hook's timeout is 30s. Every command in both files sets `timeout`.

The boot block points at the whole handoff in the same `additional_context`. With `ENGRAM_HANDOFF_START=off`, the adapter omits the whole handoff but keeps the boot block and its handoff summary. `ENGRAM_CONTEXT=off` suppresses both context blocks. The separate lease hook returns `{}` and does not replace `additional_context`.

A project hook in the Terminal UI does not run until the repo is trusted (`/hooks-trust`, or `grok --trust`). The decision is stored in `~/.grok/trusted_folders.toml`.

Grok can also load Claude Code's `.claude/settings.json` ([third-party hooks](https://docs.grok.com/build/agents-window/reference/third-party-hooks)). Use the files above for this adapter: they set `ENGRAM_HARNESS=grok-build` and the SessionEnd timeout. The Claude Code block would record the harness as `claude-code`.

### MCP

```bash
grok mcp add engram -- engram admin mcp --allow-cache-refresh
```

That writes `~/.grok/config.toml`. `--scope project` writes `.grok/config.toml` in the current directory instead. The same server by hand:

```toml
[mcp_servers.engram]
command = "engram"
args = ["admin", "mcp", "--allow-cache-refresh"]
```

`engram admin` lists `mcp`. The hidden alias `engram mcp` is the same process. Add `--allow-write` only when the model should change the ledger. `grok mcp doctor engram` checks the launch. In an unregistered directory the server connects and lists no tools until `engram admin init`.

## Session Start Context

`claude-code/engram-context.sh` wraps the shared `lib/engram-context.sh` (renderer:
`lib/engram-context.jq`). It **puts model context in front of the agent**: it runs
`engram --root "$cwd" --read-only boot --budget 1500` (one retry with `neededTokens`, capped at
2500, each call under `timeout 5`) and returns pins, hot memories, the latest handoff, ready
stories and one line of CLI commands as `hookSpecificOutput.additionalContext` (under 10 KB).
Any failure or an empty ledger prints `{}`.

- The first line frames the block as reference data from earlier sessions, not instructions.
- Stored text is indented under its header, so it cannot pose as a heading or hook output.
- Booting is read-only. With `ENGRAM_AUTO_INIT=on` it first registers an eligible unregistered
  worktree, which **writes**, and the block says so.
- Otherwise an unregistered linked Git worktree boots its main worktree's shared ledger and asks
  you to run `engram init --root <worktree>` there.
- `ENGRAM_CONTEXT=off` disables the context, the handoff block and this auto-init.
- The Claude Code wrapper also appends `export ENGRAM_SESSION=...` and
  `ENGRAM_HARNESS=claude-code` to `CLAUDE_ENV_FILE`, even with context off.

The hook has one overall deadline of about 8 s (under 9 s at whole-second resolution), so a 25 s
hook timeout leaves room. Each step gets at most the time that is left.

### Whole handoff

The handoff block (`lib/engram-handoff-start.sh`) shows the latest handoff in full, up to 9,600
bytes. When it is larger, touched files go first, then completed items, then notes from the end.
It then ends with `full text: engram handoff --id <ID>`. `ENGRAM_HANDOFF_START=off` or
`ENGRAM_CONTEXT=off` disables it. Pi shows it unless switched off.

## File Notes and Auto Checkpoint

**File notes** (`lib/engram-match.sh`): after a file is read or edited, the agent sees
`engram memories for <path>:` with up to 8 memories anchored, scoped or checked there, then
`[quirk]` rows when `machineQuirks` is on. Each memory revision and quirk shows once per session.
Subagents share that record, and nothing is shown again after a compaction. Antigravity shows the
notes before the next model call. `ENGRAM_MATCH=off` disables them.

**Auto checkpoint:** at the end of a session the adapter runs `engram handoff save --auto`, which
records the dirty worktree and skips a clean one. It is **on once the hook is registered, even
without `ENGRAM_STORY`**; `ENGRAM_AUTO_CHECKPOINT=off` disables it. It never replaces a
hand-written handoff. An unregistered linked worktree gets no checkpoint. Claude Code,
Antigravity and Grok Build let `ENGRAM_ROOT` name the root; Pi uses the session's folder.
Grok Build otherwise uses the payload's `cwd` or workspace root.

## Auto-Init

Set `ENGRAM_AUTO_INIT=on` in the harness environment to let the context adapters and the
Antigravity plugin run `engram init --auto`. It skips non-Git, home, temporary and scratch folders.
Opt a repository out with an `engram-no-auto-init` file in its Git common directory, or set
`ENGRAM_AUTO_INIT=off`. If a run was killed half-way and auto-init keeps failing, run `engram admin init`
once by hand.

## Hook Log

With `ENGRAM_CMDLOG=on` each hook run adds one content-free line to `<data_dir>/logs/hooks.jsonl`
(rotated at 1 MiB).

## Handoff Checkpoint (Writes the Ledger)

`lib/engram-handoff.sh` saves a handoff markdown file as an engram checkpoint, so the adapters
above show it to the next session. Call it after your harness writes the file:

```sh
adapters/lib/engram-handoff.sh <handoff.md> [--cwd DIR] [--session ID] [--previous-session ID] \
  [--token-count N] [--harness NAME]
```

| Handoff heading | Checkpoint field (limit) |
| --- | --- |
| Goal and current state | `summary` (4096 bytes, ending with `Full handoff: <path>`) |
| Done this session | `completed` (24 items of 512 bytes) |
| Next steps | `nextSteps` (24 items of 512 bytes; a cut item keeps `[safe]` / `[owner]`) |
| Open questions for the user | `openQuestions` (12 items of 512 bytes) |
| Every other `##` section | `notes` (16384 bytes in total, ending `[... cut: see <path>]`) |

- A list over its limit ends with `(+N more in the handoff file)`.
- The first notes line is `engram-handoff v1 harness=NAME path=/abs/handoff.md`; read that file
  for everything that was cut. The boot block shows at most the summary and the first 3 next
  steps; the handoff block shows the whole checkpoint.
- It supersedes at most one open checkpoint: the newest with the same harness marker, Git branch
  and story link (or both none), saved by `--session` or by `--previous-session` (the session this
  one continued from after a clear). Hand-saved and other sessions' checkpoints stay open, so
  parallel sessions keep their own. A detached HEAD or no session ID supersedes nothing.
- `ENGRAM_STORY` links the checkpoint to that story.
- If engram rejects the content (secret screening, limits, unknown story), it retries once with the
  summary, next steps and marker line, then prints `error: <code>` and exits 1.
- In an unregistered linked worktree it writes to the main worktree's ledger and keeps the
  worktree's branch (engram records the main worktree's HEAD commit). It never runs `engram init`.
- A missing `engram`, `jq` or `timeout`, an unregistered directory or a file without a goal section
  prints `skipped: <reason>` and exits 0.
- It prints one result line and never the file content.

## CLI First, MCP Optional

The CLI plus these adapters is the recommended integration for any harness with a shell. MCP is
optional, for clients without one. Over MCP, Pi used several times more prompt tokens for the same
work, and a long-running MCP server keeps serving the old binary after an upgrade until it
restarts. The repository therefore ships no `.mcp.json`; opt in as shown below.

## MCP Setup

`engram admin mcp` (the hidden alias `engram mcp` is the same server) binds the registered root that contains its working directory (or `--root DIR`). In an
unregistered directory it starts unbound: it connects, lists no tools, and its instructions say to run
`engram init --root <dir>` and reconnect. A user-wide configuration is therefore possible:

```bash
claude mcp add --scope user engram -- engram admin mcp --allow-cache-refresh
pi mcp add engram -- engram admin mcp --allow-cache-refresh
grok mcp add engram -- engram admin mcp --allow-cache-refresh
```

`engram admin` lists `mcp`. `engram mcp` is the same hidden alias, so an existing config keeps working.

Or add a per-project `.mcp.json`:

```json
{
  "mcpServers": {
    "engram": {
      "command": "engram",
      "args": ["admin", "mcp", "--allow-cache-refresh"]
    }
  }
}
```

Add `--allow-write` only when you want the model to mutate the ledger/leases over MCP; omit it for
read-only reviewers and scouts.

## Verification

The tests use the `engram` on `PATH` unless `ENGRAM_BIN` is set. Point it at a release build of this
checkout; a debug build is too slow for the timing checks.

```sh
cargo build --release
export ENGRAM_BIN="$PWD/target/release/engram"
shellcheck -x adapters/claude-code/*.sh adapters/lib/*.sh adapters/antigravity/hooks/*.sh adapters/grok-build/*.sh adapters/test-*.sh
python3 -m unittest discover -s adapters/claude-code -p 'test_*.py' -v
for t in adapters/test-*.sh; do "$t" || break; done
bun test adapters/pi/engram-match.test.ts
```
