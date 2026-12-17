[myelum](../README.md) / [Documentation](README.md) / User guide

# Set up Myelum

[Install](#install) · [Try a repeat read](#try-a-repeat-read) · [Project memory](#project-memory) · [Configuration](#configuration) · [Troubleshooting](#troubleshooting)

## Install

Choose one build from [GitHub Releases](https://github.com/myelum/myelum/releases/latest). Git is useful for project history and change analysis. Rust is only needed when building from source.

| Build | Archive prefix | When to use it |
| --- | --- | --- |
| Standard | `myelum-` | Local commands with the option to enable Reflex later |
| Offline | `myelum-offline-` | Environments that exclude HTTP and TLS dependencies from Myelum |

The following commands install the standard build. Use a new download directory and check the archive against the published checksum before extracting it. For the offline archive, use the `myelum-offline` prefix and install its executable under the name `myelum`.

### Linux

```sh
(
  set -eu
  ver=2.4.2
  case "$(uname -m)" in
    x86_64|aarch64) target="$(uname -m)-unknown-linux-gnu" ;;
    *) echo "Build from source on this architecture" >&2; exit 1 ;;
  esac
  cd "$(mktemp -d)"
  base="https://github.com/myelum/myelum/releases/download/v$ver"
  archive="myelum-$ver-$target.tar.gz"
  curl -fsSLO "$base/$archive"
  curl -fsSLO "$base/SHA256SUMS.txt"
  sha256sum --check SHA256SUMS.txt --ignore-missing
  tar -xzf "$archive" myelum
  bin="$HOME/.local/bin"
  mkdir -p "$bin"
  staged=$(mktemp "$bin/.myelum.XXXXXXXX")
  install -m755 myelum "$staged"
  mv -fT "$staged" "$bin/myelum"
)
```

Add `$HOME/.local/bin` to your `PATH` if necessary.

### Windows x86-64

Run in PowerShell.

```powershell
$ErrorActionPreference = "Stop"
$ver = "2.4.2"
$asset = "myelum-$ver-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/myelum/myelum/releases/download/v$ver"
Invoke-WebRequest "$base/$asset" -OutFile $asset
Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile SHA256SUMS.txt
$pattern = '^[0-9a-fA-F]{64}\s+\*?' + [regex]::Escape($asset) + '$'
$entry = @(Select-String -Path SHA256SUMS.txt -Pattern $pattern)
if ($entry.Count -ne 1) { throw "Missing or ambiguous checksum" }
if ((Get-FileHash $asset -Algorithm SHA256).Hash -ne $entry[0].Line.Substring(0,64)) {
    throw "SHA-256 mismatch"
}
Expand-Archive $asset -DestinationPath "$env:LOCALAPPDATA\myelum\bin" -Force
```

Add `%LOCALAPPDATA%\myelum\bin` to your `PATH` and open a new terminal.

### From source

Use Rust 1.99 or newer. Clone the repository, then choose one install command.

```sh
git clone https://github.com/myelum/myelum.git
cd myelum
```

```sh
# Standard
cargo install --locked --path crates/myelum-cli

# Offline
cargo install --locked --path crates/myelum-cli --no-default-features
```

### Compatibility links

Some shell adapters invoke `engram` or `engram-lens`. On Linux, create links next to the executable if those names are free. The binary selects its command set from the name used to launch it.

```sh
bin=$(command -v myelum)
ln -s "$bin" "$(dirname "$bin")/engram"
ln -s "$bin" "$(dirname "$bin")/engram-lens"
```

### Verify the installation

```sh
myelum --version
myelum --offline doctor --json
```

An unregistered directory is expected before setup. You can already read source files.

## Try a repeat read

This example uses a new directory and a two-line Python file. No repository registration or Python runtime is required.

```sh
cd "$(mktemp -d)" || exit 1
printf 'def total(p, q):\n    return p * q\n' > cart.py
myelum --offline gather --session review cart.py:total
myelum --offline gather --session review cart.py:total
```

The second read prints a receipt for the two unchanged lines.

```text
@ cart.py
= 1:2
```

Change the calculation and ask for the same symbol.

```sh
printf 'def total(p, q):\n    return p * max(0, q)\n' > cart.py
myelum --offline gather --session review cart.py:total
```

```text
@ cart.py
1:2
def total(p, q):
    return p * max(0, q)
```

If the earlier output is no longer available, request it again with `--fresh`. Use `--no-cache` to avoid consulting or updating receipts. See [context selection](CONTEXT.md) for budgets, cache windows and lookup limits.

## Project memory

Return to your own Git repository and run the following at its root. The ledger records decisions and handoffs. The per-worktree index can be rebuilt separately.

```sh
myelum --offline init
myelum --offline handoff-save --summary "Inspected the cart total" --next-step "Check returns"
myelum --offline resume
```

Use `myelum --offline admin index --all` to rebuild the index after upgrading. Inspect the [agent integration guide](INTEGRATIONS.md) before adding hooks.

## Configuration

**Reflex starts with consent off.** Provider settings alone do not enable requests. Inspect the saved choice with `myelum consent show` and the effective policy with `myelum doctor --explain-egress`. The scope of these controls is Myelum. A separate coding agent may still send context to its provider.

| Scope | Control |
| --- | --- |
| One command | `myelum --offline …` |
| One repository | Create `.engram/no-egress` or `.myelum/no-egress` at the root |
| All invocations in this shell | `export DECIDE_OFFLINE=1` |
| Persistent Reflex consent | `myelum consent set off`, `local` or `remote` |
| Remove saved consent | `myelum consent revoke` restores the default |

Local consent allows only `127.0.0.1`. Remote consent permits provider access subject to configuration and offline restrictions. Inspect any repository configuration before using `myelum trust`. A saved trust pin and network consent are separate decisions.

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

### Optional provider configuration

These examples configure the destination used by Reflex after consent. Store credentials outside the repository. Review the [configuration reference](ARCHITECTURE.md#configuration-and-dispatch) for accepted fields.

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

For local consent, endpoints on `http://127.0.0.1` work without `allow_custom_base_url` and send keyless requests (omitting `Authorization`) when `api_key_env` is empty or unset. Zero-egress controls (`.engram/no-egress`, `--offline`, `MYELUM_OFFLINE=1`) still block loopback requests with 0 sockets dialed.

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

## Everyday workflows

The source examples below use paths from the Myelum repository. Substitute a real path and symbol from your project. Save a decision only after checking that its evidence matches the current file.

### Record a decision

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
  --file crates/myelum-core/src/config.rs

# Inspect latest open handoffs
myelum handoff
```

Fetch a deterministic bounded boot packet (strictly read-only):

```sh
myelum memory --read-only boot --budget 2500
```

### Find affected callers

Before editing a file, compute its blast radius (line budget, symbols, callers, co-changed files, linked memories, and test gates without executing any tests):

```sh
myelum impact --blast crates/myelum-core/src/config.rs
```

### Pack code and isolate failures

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

### Rerank memories with Reflex

Rerank non-pinned Engram boot memories for a specific task (pinned invariants are always preserved):

```sh
myelum rerank \
  --root /path/to/repo \
  --task "Fix strict read-only WAL sidecar locking"
```

### Combine memory and impact analysis

Run `boot`, `impact --blast`, and optional Reflex memory reranking concurrently in one command:

```sh
# Reranking requires consent and provider configuration
myelum preflight \
  --path crates/myelum-core/src/config.rs \
  --brief "Add validation bounds for preflight_timeout_ms"

# Guaranteed zero-socket offline preflight with compact JSON
myelum --offline preflight \
  --path crates/myelum-core/src/config.rs \
  --compact
```

The output conforms to `myelum.preflight.v1` and includes `boot`, `impact`, `route`, `offline`, `sockets_dialed`, and `elapsed_ms`.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| A read returns only `=` and a range | Supply `--fresh` if the earlier text was lost. |
| `brief --policy auto` returns nothing | Try a known symbol with `focus`. The automatic policy can abstain. |
| An MCP call cannot find the project | Register the Git worktree and confirm the server root. |
| A new command is missing | Check `myelum --version` and the [MCP upgrade procedure](INTEGRATIONS.md#linux-hot-reload). |
| Reflex uses local fallback | Check `myelum consent show` and `myelum doctor --explain-egress`. |

### Reflex fell back to offline mode

Check `myelum doctor` to see why egress is blocked:

- A `.engram/no-egress` sentinel exists in the repository (or in an ancestor directory reached through a symlink).
- One of `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, or `ENGRAM_RERANK_OFFLINE` is set to a truthy value (or non-UTF-8).
- `offline = true` is set in `myelum.toml` or `~/.config/myelum/config.toml`.
- `--offline` was passed on the command line.

### Missing API key or forbidden secrets file

- Set `OPENROUTER_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, or your custom `reflex.api_key_env` variable in your environment or in `~/.config/secrets/ai-keys.env`.
- Never paste a raw secret (`sk-...`, `ghp_...`, etc.) into `reflex.api_key_env` in `myelum.toml`; `myelum` rejects it at config parse time.
- Never point `secrets_file` in `~/.config/decide/config.json` at `anthropic.env` or set `api_key_env = "ANTHROPIC_API_KEY"`; `myelum-reflex` explicitly rejects both.
- If you point `base_url` (or `DECIDE_BASE_URL`) to a custom remote HTTPS gateway, opt in with `allow_custom_base_url = true` in `myelum.toml` (or `--allow-custom-base-url` / `DECIDE_ALLOW_CUSTOM_BASE_URL=1`) and configure `api_key_env` or `DECIDE_CUSTOM_API_KEY`. Plaintext `http://` is permitted only on strict loopback (`127.0.0.1`, `localhost`, `[::1]`).

### Air-gapped build reports `reflex feature is disabled` (exit code `2`)

Your `myelum` binary was compiled with `--no-default-features`, which strips `myelum-reflex` and all HTTP crates. Commands under `myelum preflight` automatically use `local_fallback` (`sockets_dialed: 0`), while explicit reflex commands (`decide`, `rerank`, `rerank-engram`) fail closed. Rebuild without `--no-default-features` (or pass `--features reflex`) if you need network-backed Reflex reranking.

### Read-only sandbox fails with missing WAL sidecars or `engram.db.close.lock`

Sandboxed agents running with a read-only data directory cannot create SQLite `-wal`/`-shm` sidecars or `<db>.close.lock`. Run one command with a writable data directory (for example `myelum --offline admin status`) from your normal shell to initialize `engram.db.close.lock` and restore the WAL sidecars.

### `myelum doctor` reports `sqlite: status=unregistered`

The current directory is not yet registered in the global root registry. Register it from inside the repository root:

```sh
cd /path/to/repo
myelum --offline init
```

### `myelum` rejects `myelum.toml` with a parse error

`myelum-core` uses a strict TOML parser that rejects duplicate keys (including equivalent forms like `reflex.enabled = true` and `[reflex] enabled = false` in the same file), unknown keys or sections, quoted booleans (`"true"` instead of `true`), and out-of-range numbers. Run `myelum config init --path /tmp/sample.toml` to compare against the canonical schema.
