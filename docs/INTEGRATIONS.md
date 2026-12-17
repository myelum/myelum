[myelum](../README.md) / [Documentation](README.md) / Integrations

# Connect an agent

Start with one integration. If two hooks attach the same context at session start, the agent pays for both copies.

| Interface | Best fit | Setup |
| --- | --- | --- |
| CLI | An agent can run shell commands in the repository | [Read a symbol](CONTEXT.md#inspect-one-file) |
| MCP | The host needs named tools with a defined workspace | [Run a read-only server](#mcp) |
| Hooks | The host exposes events such as session start or file edits | [Codex](#codex), [Claude Code](#claude-code), [Antigravity](#antigravity), [Pi and Grok Build](#pi-and-grok-build) |

Run `myelum --offline init` at the Git root for project memory. Register linked worktrees separately. Script adapters that call `engram` also need the [compatibility link](USER-GUIDE.md#compatibility-links).

## MCP

Start a local server over standard input and output. In a client configuration, substitute the absolute path to the registered repository.

```json
{
  "mcpServers": {
    "myelum": {
      "command": "myelum",
      "args": ["--offline", "mcp", "--read-only", "--root", "/absolute/project"]
    }
  }
}
```

`--read-only` disables cache refresh and ledger writes. If you need derived index refresh, replace that flag with `--allow-cache-refresh`. Enable `--allow-write` only for clients that should change the ledger. For clients that choose the workspace at runtime, see [multi-root setup](../adapters/README.md#mcp-setup).

If a call returns `unregistered_root`, check the selected directory with `myelum doctor` and register the correct Git root.

### Share decisions while working

Use [incremental decision sync](SYNC.md) to receive new, revised and withdrawn decisions without repeating the boot packet. Any client can use the read-only `engram_sync` tool. For hands-free polling, register the optional hook or call `myelum sync --session ID` at the start of each turn.

### Linux hot reload

Linux builds support hot reload starting with Myelum 2.4.2. Enable it **once** in the MCP server environment, then reconnect Myelum in the host. A process started before this change cannot upgrade itself.

In Codex, add this line inside the existing `[mcp_servers.myelum]` table in `~/.codex/config.toml`. Merge it with any existing environment entries.

```toml
env = { MYELUM_MCP_HOT_RELOAD = "1" }
```

In Antigravity or another JSON client, add `"MYELUM_MCP_HOT_RELOAD": "1"` to the `env` object of the Myelum server. Keep the existing command and arguments.

Install only verified binaries into a directory you control. Stage the new executable in the same directory and rename it over the old one, as in the [Linux installation steps](USER-GUIDE.md#linux). The server checks for a replacement between requests. A compatible build takes over without a second client handshake. If the replacement fails its startup check, the previous version continues serving. Calls already sent are never replayed.

To change MCP arguments, permissions or environment variables, reconnect the server. Other platforms and installations without the opt-in still need a reconnect after upgrading.

## Codex

To add the read-only server from a registered project on Linux, run the following command. The absolute root binds this entry to the current project.

```sh
codex mcp add myelum -- myelum --offline mcp --read-only --root "$PWD"
```

For task-based selection, install the [optional prompt hook](../adapters/codex/README.md). Configure project access before enabling it. An empty automatic selection is a valid result.

## Claude Code

Merge the following entries into `~/.claude/settings.json`.

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [{ "type": "command", "command": "myelum --offline hook preflight" }] }
    ],
    "PostToolUse": [
      {
        "matcher": "Read|Edit|Write|MultiEdit",
        "hooks": [{ "type": "command", "command": "myelum --offline hook match" }]
      }
    ]
  }
}
```

`hook preflight` injects pinned and hot ledger entries at session start; `hook match` attaches file-scoped memories when the agent reads or edits a path. Reflex also requires [explicit consent](USER-GUIDE.md#configuration).

The [portable Python hook](../adapters/claude-code/engram-elr-context.py) is an alternative when the host needs an explicit output limit. See [Claude Code setup](../adapters/README.md#claude-code).

## Antigravity

Symlink the shipped plugin directory (do not copy it; hooks resolve shared scripts in `adapters/lib`):

```sh
ln -s /path/to/myelum/adapters/antigravity ~/.gemini/config/plugins/engram
agy plugin enable engram
```

The plugin registers two top-level hook groups in [adapters/antigravity/hooks.json](../adapters/antigravity/hooks.json):

- **Memory hooks (`engram`)**: queues edited/viewed files on `PostToolUse`, injects file notes on `PreInvocation`, and writes a checkpoint on `Stop`.
- **Live safety guard (`myelum-guard`)**: stdlib Python (`hooks/guard.py`), zero egress, fails open on errors.
  - `PreToolUse` runs `myelum guard antibodies --stdin --json` on edit/write diffs and staged diffs before `git commit`. In default `auto` mode, universal security rules and strict workspaces (`.engram/guard-strict` or `engram`/`myelum` Cargo repos) return `deny`; non-strict Rust rules return `ask`; clean calls emit empty stdout so harness permissions remain untouched.
  - `PostToolUse` records a bounded per-session trajectory in `$PLUGIN_DATA/guard-loop/` (`0700`/`0600`), and `PreInvocation` runs `myelum guard loop-check --stdin --json` to inject a debounced warning on repeats, flip-flops, or stuck CI failures.
  - Override with `MYELUM_GUARD=off` or `MYELUM_GUARD_MODE=auto|deny|ask|warn`.

For session statistics and optional adaptive selection, see the [Antigravity meter](../adapters/antigravity/meter/README.md).

## Pi and Grok Build

Use the [Pi extensions](../adapters/README.md#pi) or the [Grok Build hooks](../adapters/README.md#grok-build). Install one session-start provider at a time.

## Adaptive reads and decision memory

For an updated Codex or Antigravity hook, `MYELUM_ECONOMY=adaptive` enables bounded dependency selection. Supply `MYELUM_CACHE_WINDOW` per invocation, using `0/0` for unknown usage. See [how the budget changes](CONTEXT.md#adapt-to-an-observed-cache-window).

The following Python modules ship in the source tree separately from the release binaries. They require a trusted host to supply validated inputs.

| Module | Required input |
| --- | --- |
| [Session policy](../adapters/meter/SESSION_POLICY.md) | Comparable whole-session observations |
| [Evidence delta](../adapters/meter/EVIDENCE_DELTA.md) | Verified file ranges for this turn |
| [Decision memory](../adapters/meter/DECISION_MEMORY.md) | Scope, requirements, fresh evidence, checks and expiry |

Keep retrieved source and memory separate from instructions. Recheck a decision after a failed check, a changed requirement, or missing evidence.
