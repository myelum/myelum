# Engram Harness Adapters (Opt-In)

Thin, vendor-isolated adapters implementing `docs/ARCHITECTURE.md` ("Lifecycle adapters" and the
v1.5 and v1.6 amendments). Nothing runs until you register it. A hook never blocks the harness on an
engram error.

| Adapter | Harness | What it does | Writes the ledger |
| --- | --- | --- | --- |
| [`live-sync.py`](../docs/SYNC.md) | Codex, Claude Code, Antigravity | New and revised decisions at tool or turn boundaries | no |
| `claude-code/engram-context.sh`, `pi/engram-context.ts` | Claude Code, Pi | boot block at session start (Pi also: whole handoff) | only with `ENGRAM_AUTO_INIT=on` |
| `claude-code/engram-elr-context.py` | Claude Code | standalone portable ELR boot hook (optional `decide rerank-engram`, zero-egress guards, verification rule) | only with `ENGRAM_AUTO_INIT=on` |
| `claude-code/engram-handoff-start.sh` | Claude Code | whole latest handoff at session start | no |
| `claude-code/engram-match.sh` | Claude Code | notes about the file just read or edited | no |
| `claude-code/engram-hook.sh` | Claude Code | auto checkpoint at session end | yes |
| `pi/engram-match.ts` | Pi | file notes; auto checkpoint at shutdown | yes |
| `antigravity/` | Antigravity | file notes, auto checkpoint, auto-init | yes |
| `grok-build/` | Grok Build | Agents Window boot block and file notes; auto checkpoint. Terminal UI: auto checkpoint (its passive events ignore stdout) | yes |
| `lib/engram-handoff.sh` | any | saves a handoff file as a checkpoint | yes |

All of them resolve `myelum` on `PATH` first (or `MYELUM_BIN`), falling back to legacy `engram` / `ENGRAM_BIN` only when `myelum` is absent. No `engram`, `engram-lens`, or `decide` symlinks are required.

The Claude Code and Grok Build `SessionEnd` hooks need the `timeout` command. Without it no
checkpoint is saved. On macOS, install coreutils and put its unprefixed `gnubin` directory on
`PATH`, because the hook looks for `timeout`, not `gtimeout`.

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
# 1. Build and install `myelum` (no legacy symlinks required)
cargo install --path crates/myelum-cli --locked

# 2. Register a repository and build its local L2 code index in one command
cd /path/to/your-repo
myelum init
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

`engram-elr-context.py` discovers `myelum` first on `PATH` (falling back to `~/.local/bin`, `~/.cargo/bin`, `MYELUM_BIN`, or legacy `engram` / `decide` / `ENGRAM_BIN` / `DECIDE_BIN`).

**Size cap**: Claude Code keeps a hook's `additionalContext` whole only up to 10,000 characters
(UTF-16 units); past that the model gets a 2,000 character preview and a file path. The hook keeps
its whole block within 9,600. A larger boot packet is trimmed entry by entry (pinned, invariants,
focus, ready stories, a shortened handoff, then other memories), stays valid JSON with
`truncated: true`, and a line above it says what to run for the rest. `ENGRAM_BOOT_MAX_TOKENS`
cannot raise this cap.

**Zero-egress / offline controls** (skip `decide` cleanly with no warning or network traffic):

- Per-repo sentinel: create `.engram/no-egress` in a repository root (`mkdir -p .engram && touch .engram/no-egress`). Any session started inside that repository or its subdirectories skips `decide`.
- Environment opt-outs: set `DECIDE_OFFLINE=1` or `ENGRAM_RERANK_DISABLE=1` in your shell or `~/.claude/settings.json` `env` block.
- Fail-closed guarantee: if `decide` exits non-zero, times out, returns `ok != true`, sets `stats.fallback_used: true` or `stats.error`, or returns a malformed v1 envelope, the hook emits a warning and falls back to the unpruned local `engram boot` packet.

## Pi

Symlink the extensions into Pi's extension directory (or list their absolute paths under
`extensions` in Pi's settings). They find the shared scripts through the symlink:

```sh
ln -s /path/to/engram/adapters/pi/engram-context.ts ~/.pi/agent/extensions/engram-context.ts
ln -s /path/to/engram/adapters/pi/engram-match.ts ~/.pi/agent/extensions/engram-match.ts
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
- `myelum` must be on `agy`'s `PATH`, or set `MYELUM_BIN` (legacy `engram` / `ENGRAM_BIN` remains supported as fallback).
- `PostToolUse` queues file paths, `PreInvocation` adds the notes, `Stop` (fully idle) saves the
  checkpoint. The queue needs `PLUGIN_DATA`.
- With `ENGRAM_AUTO_INIT=on` it registers the first workspace once per conversation, without a note.
  `ENGRAM_MATCH=off` turns that off too.
- The checkpoint root is `ENGRAM_ROOT`, else the first workspace.
- **Safety guard (`myelum-guard`):** registered as a separate top-level hook entry in `hooks.json`
  (`hooks/guard.py`, stdlib Python only, zero egress, fails open on errors):
  - `PreToolUse` runs `myelum guard antibodies --stdin --json` on edit/write diffs and staged diffs
    before `git commit`. In default `auto` mode, universal security rules and strict workspaces
    (`.engram/guard-strict`, `crates/myelum-cli/Cargo.toml`, or `Cargo.toml` for `engram`/`myelum`)
    emit `deny`; non-strict Rust rules emit `ask`. Clean calls emit empty stdout (never `allow` or `{}`).
  - `PostToolUse` records a bounded per-session edit/check trajectory under `$PLUGIN_DATA/guard-loop/`
    (`0700`/`0600`), and `PreInvocation` runs `myelum guard loop-check --stdin --json` to inject a
    debounced `systemMessage` warning on edit repeats, flip-flop reverts, or stuck failures.
  - Env vars: `MYELUM_GUARD=off` (or `ENGRAM_GUARD=off`) disables guard hooks;
    `MYELUM_GUARD_MODE=auto|deny|ask|warn` overrides `PreToolUse` verdict policy (default `auto`);
    `MYELUM_BIN` overrides binary lookup (`PATH` `myelum`, `~/.local/bin/myelum`,
    `~/.cargo/bin/myelum`, then multi-call `ENGRAM_BIN` / `PATH` `engram`).
  - **Opt-in commit defect risk scoring (`MYELUM_GUARD_RISK=1`, default off):**
    `myelum guard risk --stdin --json` scores unified diffs offline in `< 1 ms` using the embedded
    integer-only VALENCE v1.0 weights (`--model small|nano`, `--warn-threshold 0.65`, advisory
    exit `0` unless `--fail-on-high`). To try it locally in a `PreToolUse` wrapper or Git
    `pre-commit` hook without blocking normal edits, guard the invocation behind
    `[ "${MYELUM_GUARD_RISK:-0}" = "1" ]` and pipe `git diff --cached` into
    `myelum guard risk --stdin --json` (keep `--fail-on-high` off during shadow evaluation).

## Grok Build

`ENGRAM_HARNESS=grok-build`. The scripts reuse `adapters/lib` (boot block, whole handoff, file notes) and the Claude Code `SessionEnd` hook for the auto checkpoint. Replace `/path/to/engram` in the JSON with your checkout. A hook never blocks the session on an engram error.

Two hook configs, because the surfaces are not the same shape ([Terminal UI hooks](https://docs.grok.com/build/features/hooks), [Agents Window hooks](https://docs.grok.com/build/agents-window/hooks)):

| Surface | Config | What reaches the model |
| --- | --- | --- |
| Terminal UI (`grok`) | `~/.grok/hooks/engram.json` or `<repo>/.grok/hooks/engram.json` from [hooks.tui.json](grok-build/hooks.tui.json) | Stdout on passive events is ignored, so there is no boot block and no file note. `SessionEnd` still writes the checkpoint. |
| Agents Window | `~/.cursor/hooks.json` or `<repo>/.cursor/hooks.json` from [hooks.agents.json](grok-build/hooks.agents.json) | One `sessionStart` command returns a single `additional_context` (boot block, then the whole handoff) and `env` (`ENGRAM_HARNESS=grok-build`, `ENGRAM_SESSION`). `postToolUse` on `Read` or `Write` returns file notes as `additional_context`. |

`SessionEnd` on the Terminal UI defaults to **1.5 seconds**, and a value above 60 seconds is clipped to 60. Both JSON files set **15 seconds**, which covers the checkpoint (5s) without being clipped. The Agents Window `sessionStart` script runs the boot block and the handoff one after the other (each capped near 8s), so that hook's timeout is 30s. Every command in both files sets `timeout`.

The boot block points at the whole handoff in the same `additional_context`. With `ENGRAM_HANDOFF_START=off`, the adapter omits the whole handoff but keeps the boot block and its handoff summary. `ENGRAM_CONTEXT=off` suppresses both context blocks. The `sessionEnd` hook returns `{}` and does not replace `additional_context`.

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

`engram admin` lists `mcp`. The hidden alias `engram mcp` is the same process. Add `--allow-write` only when the model should change the ledger. `grok mcp doctor engram` checks the launch. In an unregistered directory without `--root`, the server runs in fail-closed dynamic multi-root mode: it connects, lists enabled tools with an optional `root` argument, binds via `initialize` (`rootUri`/`workspaceFolders`), `roots/list`, or explicit `root`, and rejects unbound calls until `engram init --root <REPO_DIR>`.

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
`engram memories for <path>:` with up to 8 memories anchored or scoped there. Each memory revision shows once per session.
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
work. Linux users can enable [hot reload](../docs/INTEGRATIONS.md#linux-hot-reload) for
long-running servers. Otherwise, reconnect MCP after each upgrade. The repository ships
without a `.mcp.json` file. To opt in, follow the steps below.

## MCP Setup

`engram admin mcp` (the hidden alias `engram mcp` is the same server) pins to one workspace when passed `--root DIR`, or runs in fail-closed dynamic multi-root mode without `--root`. In dynamic mode it always lists enabled tools with an optional `root` argument and resolves the target workspace from `arguments.root`, an absolute `args.path`, MCP `initialize` (`rootUri`/`workspaceFolders`) or `roots/list`, or the startup working directory. Unbound calls fail closed with `unregistered_root` (no single-root global fallback, so a server started in `$HOME` or `/tmp` never silently attaches to an unrelated repository). A user-wide configuration is therefore safe:

```bash
claude mcp add --scope user myelum -- myelum mcp --allow-cache-refresh
pi mcp add myelum -- myelum mcp --allow-cache-refresh
grok mcp add myelum -- myelum mcp --allow-cache-refresh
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

Add `--allow-write` only when you want the model to mutate the ledger over MCP; omit it for
read-only reviewers and scouts.

## Verification

The tests use the `engram` on `PATH` unless `ENGRAM_BIN` is set. Point it at a release build of this
checkout; a debug build is too slow for the timing checks.

```sh
cargo build --release --locked -p myelum-cli
export MYELUM_BIN="$(realpath "${CARGO_TARGET_DIR:-target}/release/myelum")"
adapter_bin="$(mktemp -d)"
ln -s "$MYELUM_BIN" "$adapter_bin/engram"
export ENGRAM_BIN="$adapter_bin/engram"
python3 -B -m unittest discover -s adapters/meter
python3 -B -m unittest discover -s adapters/codex
python3 -B -m unittest discover -s adapters/antigravity
shellcheck -x adapters/claude-code/*.sh adapters/lib/*.sh adapters/antigravity/hooks/*.sh adapters/grok-build/*.sh adapters/test-*.sh
python3 -m unittest discover -s adapters/claude-code -p 'test_*.py' -v
for t in adapters/test-*.sh; do bash "$t" || exit 1; done
bun test adapters/pi/engram-match.test.ts
```
