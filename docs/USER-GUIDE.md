# myelum User Guide

This guide walks through installing `myelum`, configuring offline and reflex behavior, running everyday memory/lens/reflex workflows, integrating agent harnesses, and troubleshooting common issues.

## 1. Getting Started

### Prerequisites

- Rust toolchain `1.99` or newer (workspace uses Rust edition `2024`).
- Git (for repository registration, worktree discovery, and `pack --since`).
- `myelum pack`, `myelum ci-slice`, and `myelum lens read` are built into the Rust binary and require zero external tools.

### Installing the Binary

**Standard build** (includes Memory, Lens, and optional System-1 Reflex):

```sh
cargo install --path crates/myelum-cli --locked
```

**Air-gapped / zero-network build** (omits `myelum-reflex` and all HTTP/TLS crates at compile time):

```sh
cargo install --path crates/myelum-cli --locked --no-default-features
```

To install into `~/.local/bin` from a release build:

```sh
cargo build --release --locked -p myelum-cli
install -m 755 target/release/myelum ~/.local/bin/myelum
```

### Compatibility Symlinks (Multi-Call Dispatch)

If existing scripts, hooks, or muscle memory invoke `engram`, `engram-lens`, or `decide`, point them at the single `myelum` binary:

```sh
ln -sf ~/.local/bin/myelum ~/.local/bin/engram
ln -sf ~/.local/bin/myelum ~/.local/bin/engram-lens
ln -sf ~/.local/bin/myelum ~/.local/bin/decide
```

`myelum` inspects `argv[0]` at startup and routes directly to the matching subsystem with identical CLI flags and exit codes.

### Verifying Your Installation

Run `myelum doctor` inside any directory (or with `--root /path/to/repo`):

```sh
myelum doctor
myelum doctor --json
```

`myelum doctor` performs read-only checks and reports:

- Compiled features (`memory`, `lens`, `reflex`)
- Effective configuration source and flags (`offline`, `reflex_enabled`, `visual_enabled`, budgets, timeouts)
- Egress status (`.engram/no-egress` sentinel check and offline environment variables)
- SQLite ledger health (`healthy`, `unregistered`, or `error`) without ever printing secrets or raw `$HOME` paths

## 2. Configuration Walkthrough

### Creating `myelum.toml`

`myelum` searches for configuration in this precedence order:

1. `--config <PATH>` (explicit CLI override)
2. `./myelum.toml` (project-local configuration in the current directory)
3. `~/.config/myelum/config.toml` (user-level default)
4. Built-in defaults

Generate a starter configuration file:

```sh
# Project-local config
myelum config init

# Or user-level config
myelum config init --path ~/.config/myelum/config.toml
```

Pass `--force` to overwrite an existing file. The starter template includes commented plug-and-play recipes under `[reflex]` for OpenRouter ZDR, BYOK OpenAI / OpenRouter Chat / work HTTPS gateways, local hosted Ollama / `llama-server` / vLLM, and air-gapped offline mode:

```toml
# myelum workspace configuration
offline = false
default_budget_tokens = 2500
preflight_timeout_ms = 1500

[reflex]
enabled = true
# provider = "openai-compatible"
# base_url = "https://api.openai.com/v1"
# decision_model = "gpt-4o-mini"
# extract_model = "gpt-4o-mini"
# api_key_env = "OPENAI_API_KEY"

[visual]
enabled = false
```

The parser is strict: it rejects duplicate keys, duplicate sections, unknown keys or sections, non-boolean/non-integer types, pasted raw secrets in `api_key_env`, non-loopback plaintext `http://` URLs, URLs with credentials (`user:pass@`), and out-of-range values (`default_budget_tokens` must be `128..=100000`; `preflight_timeout_ms` must be `1..=120000`; `reflex.timeout_ms` must be `100..=120000`).

Inspect the effective merged configuration (including active `[reflex]` provider, models, base URL, `api_key_env`, boolean `api_key_present`, and offline reasons; secret values are never printed):

```sh
myelum config show --human
myelum config show
```

### Enabling Strict Offline / Zero-Egress Mode

You can enforce zero-egress mode at any scope. All of these block outbound network calls before any key read, DNS lookup, or socket dial:

- **Per-repository sentinel** (recommended for private/air-gapped repos):
  ```sh
  mkdir -p .engram && touch .engram/no-egress
  ```
  `myelum` walks both lexical ancestry and OS-resolved symlink ancestry up to `.git`, so running from subdirectories or symlinks into a protected repo still enforces offline mode.
- **Environment variables** (any of `1`, `true`, `yes`, `on`):
  ```sh
  export MYELUM_OFFLINE=1
  # Compatible aliases also honored:
  # export DECIDE_OFFLINE=1
  # export ENGRAM_RERANK_OFFLINE=1
  ```
- **Per-command CLI flag**:
  ```sh
  myelum --offline preflight --path src/lib.rs --brief "Audit storage locks"
  ```
- **Config file**: Set `offline = true` in `myelum.toml` or `~/.config/myelum/config.toml`.
- **Disable Reflex completely at runtime**: Set `MYELUM_NO_REFLEX=1`, pass `--no-reflex`, or set `[reflex] enabled = false`.

### Provider-Agnostic `[reflex]` Configuration (BYOK, Work Gateways, Local Hosted)

All Reflex rerank workflows (`myelum preflight`, `myelum hook preflight`, `myelum rerank` / `decide rerank-engram`) can be configured in a single `myelum.toml` or `~/.config/myelum/config.toml` file under `[reflex]`, while remaining 100% backward-compatible with `~/.config/decide/config.json` and `DECIDE_*` environment variables (precedence: explicit `decide --config <json>` or `DECIDE_*` env > `myelum.toml` `[reflex]` > `~/.config/decide/config.json` > defaults).

#### Recipe 1: Default OpenRouter ZDR

Uses `OPENROUTER_API_KEY` from the environment or `~/.config/secrets/ai-keys.env`:

```toml
[reflex]
enabled = true
provider = "openrouter"
decision_model = "liquid/d1.3-ultra"
```

#### Recipe 2: OpenAI BYOK or OpenRouter Chat

```toml
[reflex]
enabled = true
provider = "openai-compatible"
base_url = "https://api.openai.com/v1"
decision_model = "gpt-4o-mini"
api_key_env = "OPENAI_API_KEY"
timeout_ms = 4000
```

To use an OpenRouter Chat model (such as `openai/gpt-6-luna`):

```toml
[reflex]
enabled = true
provider = "openai-compatible"
base_url = "https://openrouter.ai/api/v1"
decision_model = "openai/gpt-6-luna"
api_key_env = "OPENROUTER_API_KEY"
```

#### Recipe 3: Corporate / LiteLLM / Copilot-Compatible HTTPS Gateway

Custom remote HTTPS gateways require explicit opt-in (`allow_custom_base_url = true`) and an environment variable name in `api_key_env` (never paste a raw secret into `myelum.toml`):

```toml
[reflex]
enabled = true
provider = "openai-compatible"
base_url = "https://llm-gateway.corp.example/v1"
allow_custom_base_url = true
decision_model = "gpt-4o-mini"
api_key_env = "WORK_AI_KEY"
timeout_ms = 5000
```

#### Recipe 4: Local Hosted Ollama / `llama-server` / vLLM (Keyless Loopback)

Strict loopback URLs (`http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...`) work without `allow_custom_base_url` and send keyless requests (omitting `Authorization`) when `api_key_env` is empty or unset. Zero-egress controls (`.engram/no-egress`, `--offline`, `MYELUM_OFFLINE=1`) still block loopback requests with 0 sockets dialed.

```toml
[reflex]
enabled = true
provider = "openai-compatible"
base_url = "http://127.0.0.1:11434/v1"
decision_model = "qwen2.5:7b"
api_key_env = ""
timeout_ms = 5000
```

Legacy `~/.config/decide/config.json` files (or `DECIDE_CONFIG`) continue to work unchanged when `[reflex]` fields are omitted from `myelum.toml`.

## 3. Everyday Workflows

### A. Project Memory & Handoffs (`myelum memory` / `engram`)

Initialize a repository once and build its per-worktree L2 symbol index:

```sh
cd /path/to/repo
myelum memory admin init
myelum memory admin index --all
```

Record a verified architectural decision or invariant (with optional file evidence, tags, or pinning):

```sh
myelum remember \
  --kind decision \
  --title "Keep WAL sidecars on writable close" \
  --text "All writable SQLite connections use SidecarConnection so read-only sandboxes never fail on missing -wal/-shm." \
  --evidence crates/myelum-memory/src/store/sidecars.rs:250-325 \
  --tags sqlite,sandbox
```

Inspect verified file outlines or search persisted ledger memories:

```sh
# Verified outline of a single file
myelum outline crates/myelum-memory/src/store/sidecars.rs

# Search persisted ledger memories
myelum memory memory-search --query "WAL sidecar"
```

Save and read structured session handoffs for clean context rollovers:

```sh
myelum handoff-save \
  --summary "Completed config parser and added CLI doctor JSON mode." \
  --completed "Added strict duplicate-key TOML parser" \
  --next-step "Run full workspace nextest and clippy gate" \
  --file crates/myelum-core/src/config.rs \
  --supersede-latest

# Inspect latest open handoffs
myelum handoff
```

Fetch a deterministic bounded boot packet (strictly read-only):

```sh
myelum memory --read-only boot --budget 2500
```

### B. Blast-Radius Radar (`myelum impact --blast`)

Before editing a file, compute its blast radius (line budget, symbols, callers, co-changed files, linked memories, and test gates without executing any tests):

```sh
myelum impact --blast crates/myelum-core/src/config.rs
```

### C. Deterministic Context Slicing & AST Packing (`myelum lens` / `engram-lens`)

Pack full target implementations alongside 1-line tree-sitter signatures of caller files under a strict token budget (100% offline and deterministic):

```sh
# Whole file target + folded callers
myelum pack \
  --target crates/myelum-core/src/config.rs \
  --caller crates/myelum-cli/src/dispatch.rs \
  --caller crates/myelum-cli/src/doctor.rs \
  --budget-tokens 2500

# Specific symbol target (including qualified Type::method syntax) in JSON format
myelum pack \
  --target crates/myelum-core/src/config.rs:MyelumConfig::load_with_env \
  --caller crates/myelum-cli/src/dispatch.rs \
  --format json \
  --root /path/to/repo
```

Slice verbose CI, Cargo, or test logs into a compact failure window:

```sh
# Compact ir.v1 JSON from stdin
cargo test --workspace 2>&1 | myelum ci-slice --format ir

# Human-readable text window from a log file (via lens alias `log`)
myelum lens log --format text build.log
```

Perform bounded local line-range reads:

```sh
# Read exact inclusive line ranges
myelum lens read crates/myelum-cli/src/main.rs --range 1:55
```

### D. Fast Boot-Memory Reranking (`myelum decide` / `decide`)

Rerank non-pinned Engram boot memories for a specific task (pinned invariants are always preserved):

```sh
myelum rerank \
  --root /path/to/repo \
  --task "Fix strict read-only WAL sidecar locking"
```

### E. Unified One-Shot Preflight (`myelum preflight`)

Run `boot`, `impact --blast`, and optional Reflex memory reranking concurrently in a single process with zero subprocess forks:

```sh
# Online (single rerank call + concurrent local impact --blast)
myelum preflight \
  --path crates/myelum-core/src/config.rs \
  --brief "Add validation bounds for preflight_timeout_ms"

# Guaranteed zero-socket offline preflight with compact JSON
myelum --offline preflight \
  --path crates/myelum-core/src/config.rs \
  --compact
```

The output conforms to `myelum.preflight.v1` and includes `boot`, `impact`, `route`, `offline`, `sockets_dialed`, and `elapsed_ms`.

## 4. Agent Harness Integration

The CLI plus thin opt-in hooks in `adapters/` is the recommended integration for shell-capable coding agents. See [adapters/README.md](../adapters/README.md) for full setup instructions and JSON snippets.

- **Claude Code**: Wire `adapters/claude-code/engram-elr-context.py` on `SessionStart` for bounded boot packets with optional `decide` reranking and fail-closed fallback, or use the native hooks (`myelum --offline hook preflight`, `myelum hook match`) or shell hooks (`engram-context.sh`, `engram-handoff-start.sh`, `engram-match.sh`, `engram-hook.sh`).
- **Stdio MCP server**: For clients without a shell or where MCP is preferred, launch `myelum mcp --allow-cache-refresh` (or `engram admin mcp --allow-cache-refresh`). Add `--allow-write` only when the agent should mutate the ledger; omit it for read-only reviewers and scouts.
- **Antigravity**: Symlink `adapters/antigravity` into your Antigravity plugins directory (`~/.gemini/config/plugins/engram`) and enable it with `agy plugin enable engram`.
- **Pi**: Symlink `adapters/pi/engram-context.ts` and `engram-match.ts` into `~/.pi/agent/extensions/`.
- **Grok Build**: Use `adapters/grok-build/hooks.tui.json` (Terminal UI), `adapters/grok-build/hooks.agents.json` (Agents Window), or `grok mcp add engram -- engram admin mcp --allow-cache-refresh`.
- **Codex**: Uses the `myelum` / `engram` CLI and stdio MCP server directly (no vendor adapter scripts needed).

## 5. Troubleshooting

### Reflex fell back to offline mode

Check `myelum doctor` to see why egress is blocked:

- A `.engram/no-egress` sentinel exists in the repository (or in an ancestor directory reached through a symlink).
- One of `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, or `ENGRAM_RERANK_OFFLINE` is set to a truthy value (or non-UTF-8).
- `offline = true` is set in `myelum.toml` or `~/.config/myelum/config.toml`.
- `--offline` was passed on the command line.

If you intentionally want online calls in a non-sensitive repo, remove `.engram/no-egress` and unset the offline environment variables.

### Missing API key or forbidden secrets file

- Set `OPENROUTER_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, or your custom `reflex.api_key_env` variable in your environment or in `~/.config/secrets/ai-keys.env`.
- Never paste a raw secret (`sk-...`, `ghp_...`, etc.) into `reflex.api_key_env` in `myelum.toml`; `myelum` rejects it at config parse time.
- Never point `secrets_file` in `~/.config/decide/config.json` at `anthropic.env` or set `api_key_env = "ANTHROPIC_API_KEY"`; `myelum-reflex` explicitly rejects both.
- If you point `base_url` (or `DECIDE_BASE_URL`) to a custom remote HTTPS gateway, opt in with `allow_custom_base_url = true` in `myelum.toml` (or `--allow-custom-base-url` / `DECIDE_ALLOW_CUSTOM_BASE_URL=1`) and configure `api_key_env` or `DECIDE_CUSTOM_API_KEY`. Plaintext `http://` is permitted only on strict loopback (`127.0.0.1`, `localhost`, `[::1]`).

### Air-gapped build reports `reflex feature is disabled` (exit code `2`)

Your `myelum` binary was compiled with `--no-default-features`, which strips `myelum-reflex` and all HTTP crates. Commands under `myelum preflight` automatically use `local_fallback` (`sockets_dialed: 0`), while explicit reflex commands (`decide`, `rerank`, `rerank-engram`) fail closed. Rebuild without `--no-default-features` (or pass `--features reflex`) if you need network-backed Reflex reranking.

### Read-only sandbox fails with missing WAL sidecars or `engram.db.close.lock`

Sandboxed agents running with a read-only data directory cannot create SQLite `-wal`/`-shm` sidecars or `<db>.close.lock`. Run one command with a writable data directory (for example `engram --read-only status` or `myelum memory admin status`) from your normal shell to initialize `engram.db.close.lock` and restore the WAL sidecars.

### `myelum doctor` reports `sqlite: status=unregistered`

The current directory is not yet registered in the global root registry. Register it from inside the repository root:

```sh
cd /path/to/repo
myelum memory admin init
myelum memory admin index --all
```

### `myelum` rejects `myelum.toml` with a parse error

`myelum-core` uses a strict TOML parser that rejects duplicate keys (including equivalent forms like `reflex.enabled = true` and `[reflex] enabled = false` in the same file), unknown keys or sections, quoted booleans (`"true"` instead of `true`), and out-of-range numbers. Run `myelum config init --path /tmp/sample.toml` to compare against the canonical schema.
