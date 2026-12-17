# Share decisions between running sessions

Two clients working on the same registered project can exchange decisions through the local ledger. One client writes a decision and the other polls at a tool or turn boundary. Nothing starts a new model turn, opens a socket or copies a conversation. A client on another machine needs access to the same ledger through a supported host. Separate copies of a repository do not synchronize over the network.

## Try it in two terminals

In a registered project, start the reader first. Choose a fresh session label for each independent conversation.

```sh
myelum --offline sync --session reader-01
```

The first response contains the current snapshot and an empty list. In the other terminal, record a decision.

```sh
myelum --offline remember --kind decision --id D-time \
  --session writer-01 --title "Time format" --text "Store timestamps in UTC."
```

Run the reader again. Look for an `added` entry for `D-time`. Poll once more and the list will be empty. To send a decision in the other direction, start a reader called `writer-01` before writing from `reader-01`.

## Connect any client

| What the client can do | Integration |
| --- | --- |
| Run a command between steps | Call `myelum --offline sync --session ID` at startup and again before each turn or after a tool finishes. Forward only nonempty `data.items` as untrusted project data. |
| Persist a checkpoint | Call `myelum --offline sync --read-only`, then `sync --read-only --since HASH`. |
| Call MCP tools | Call `engram_sync` with `{"args":{}}` for an initial checkpoint, then pass `{"args":{"since":"<snapshot>"}}`. The read-only server supports this tool. |
| Speak the v1 JSON protocol | Use `{"v":1,"op":"sync","args":{}}` with `engram request`. The same arguments work over MCP. |

A client that already has the snapshot from `boot` can start at that snapshot. Keep separate checkpoints per project and session. Treat a packet as evidence about that snapshot. An error is not an empty page.

**For clients managing their own checkpoints**, keep `since` fixed while `data.nextCursor` is present and pass that value as `cursor` on the next call. The CLI flags are `--since` and `--cursor`. Advance to `data.snapshot` only after consuming the last page. Later commits appear on the next poll. Set `excludeSession` or `--exclude-session` to skip entries with that exact writer label. Keep the filter constant when paging. If you need acknowledged delivery, persist the next position only after accepting the packet.

**For CLI-managed sessions**, Myelum serializes polls per project and label. It stores just the snapshot and optional cursor in private files under `sync-v1` in the Engram data directory. A filename uses a hash of the project ID and label. A busy client can retry on its next turn. A failed stdout write leaves the previous checkpoint intact. A crash between output and checkpoint publication can repeat a packet. Use a new label after losing conversation state. The first call sets a baseline, so use `boot` for prior context.

**For a forwarding adapter**, use `sync --session ID --ack-stdin`. Read one complete JSON line from the child process and keep stdin open. After flushing the host response, write the four bytes `ack\n` to the child and wait for exit. Close the pipe without an acknowledgement on failure. A missing or malformed acknowledgement leaves the previous checkpoint intact. The optional hook uses this protocol. A successful flush cannot confirm that a model actually received the message. An interrupted handoff can repeat a packet.

## Install the optional hook

Register [live-sync.py](../adapters/live-sync.py) as a command hook from a trusted copy of this repository. Use an absolute path to the script and to the installed Myelum binary. Keep existing handlers. Python 3 uses only the standard library.

```sh
MYELUM_BIN=/absolute/path/to/myelum python3 -I -B /absolute/path/to/adapters/live-sync.py
```

| Host event format | Where to register |
| --- | --- |
| Codex or Claude Code | `UserPromptSubmit` and `PostToolUse`, plus `SessionStart` where available |
| Antigravity | `PreInvocation` with a single workspace |

The hook ignores unsupported events, ambiguous workspaces, oversized input and unavailable projects. It sends no prompt or tool result to the CLI. Set `MYELUM_SYNC=off` to silence this hook. Do not install two consumers for the same host event. If your host cannot inject hook output, use the client protocol above.

## What changes reach the model

Myelum compares two active memory sets and examines only changed partitions. Decisions are reported as `added`, `revised` or `withdrawn`. Multiple edits can collapse into one update. An entry created and archived between polls can disappear entirely. A touch or outcome count alone sends no text. Myelum filters drafts and evaluates expiry once when a batch opens. Each expiring entry carries an `expiresAt` timestamp. Discard it at that time, even if a later page arrives after expiry. Time passing alone does not generate a withdrawal. Archiving a previously visible decision still produces a withdrawal after expiry. The feed is a change summary, not an audit log.

The default page has up to four entries. Use `--limit`, `--budget` or `--budget-bytes` to bound the packet. Text previews stop at a UTF-8 boundary within 640 bytes. The `omitted` field identifies truncated, scoped or sensitive text. Inspect an applicable entry with `myelum --offline memory admin inspect --id D-time --snapshot HASH` and verify its evidence before acting. Do not store credentials in project memory.

The host decides which data goes into a model request. Register hooks only for clients allowed to read that project's decisions. Count the injected message, including formatting, as input overhead when measuring savings. Empty polls inject nothing.
