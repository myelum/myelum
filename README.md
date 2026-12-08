# myelum

**The myelin sheath for coding agents: sub-4ms project memory, AST-folded context packing, and fail-closed zero-egress guardrails in one Rust binary.**

[![Release](https://img.shields.io/github/v/release/myelum/myelum)](https://github.com/myelum/myelum/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.99%2B%20(edition%202024)-orange)](Cargo.toml)
[![Zero-Egress](https://img.shields.io/badge/air--gapped-0%20HTTP%2FTLS%20crates-brightgreen)](#air-gapped--zero-network-build)

> **Full disclosure:** Yes, this is mainly AI-built. The human came up with the ideas, steered the architecture ("do that", "make it 48x faster", "prove it with zero-egress tests"), and kept every commit honest with fresh cross-model adversarial reviews. You can take the code and play with it, that's why it's here.

> *Why is it called **myelum**?*
> In biology, the **myelin sheath** wraps nerve fibers so signals leap straight to their destination instead of leaking energy along the way. Coding agents have the exact opposite problem: every turn they dump 40,000+ raw tokens of stale logs, entire caller files, and boilerplate rules into the context window, hoping the model spots the one invariant that actually matters.
>
> `myelum` wraps your repository in a deterministic, local context layer so the right invariants, blast-radius callers, and AST-folded code arrive in **milliseconds**, not megabytes.

---

## Wait: Why Does Your Coding Agent Keep Getting Slower and Pricier?

Let's walk through four questions you have probably asked yourself at 2 AM while watching a coding agent re-read the same 900-line file for the fourth time.

### 1. "Why did my agent forget the invariant we fixed yesterday?"

Because chat transcripts evaporate when you compact or open a new session, while prose `AGENTS.md` dumps grow into 40 KB walls of text that models quietly skim past.

**What if invariants lived in a local SQLite ledger, verified against live source and delivered in 3.9 ms?**

That is **Memory (`myelum memory` / `engram`)**:
- Local SQLite ledger (`engram.db`) plus disposable per-worktree L2 symbol index (`cache.db`).
- Pinned invariants, architectural decisions, story leases, session handoffs, blast-radius queries (`impact --blast`), and deterministic diff checks (`preflight-diff`).
- Precompiled `cl100k_base` budget packing: strict read-only `boot` runs in **~3.9 ms** median (no full B-tree rescan when unchanged).

### 2. "Why am I paying to send 6 entire caller files just to audit 1 function?"

Because naive `cat` / `Read` dumps every helper body, doc test, and unrelated struct in every caller file. Half your prompt budget goes to noise, and reasoning models burn thousands of extra thinking tokens sifting through it.

**What if you kept the target function full (when the budget fits), folded unrelated caller bodies to 1-line tree-sitter signatures, and preserved exact call-site windows automatically?**

That is **Lens (`myelum lens` / `engram-lens`)**:
- 100% offline, deterministic, zero-ML, zero-HTTP Rust tooling (`#![forbid(unsafe_code)]`).
- `myelum pack`: progressive AST degradation ladder with automatic call-site preservation and Git change-aware folding (`--since <rev>`) that keeps modified functions full when within budget and folds or clips with `truncated: true` if the budget is too tight. Cuts code prompt payloads by **~32% to 82%** depending on budget and caller mix in **6-120 ms** (measured locally on Rust workspaces in v1.2.1).
- `myelum ci-slice --format ir`: Stage-0 deterministic CI/Cargo failure slicer that collapses 500-line verbose test logs into structured failure IR before an LLM ever sees them.

### 3. "Can I still use a fast tiny model for routing or reranking without handing my private repo to the internet?"

Yes, **only when you explicitly allow it**, and with a compile-time firewall when you do not.

That is **Reflex (`myelum decide` / `decide`)**:
- Optional System-1 router (`route`), memory reranker (`rerank-engram`), structured extractor (`extract`), single-call `batch-preflight`, and opt-in `visual-check`.
- Works with OpenRouter ZDR, Gemini Decisions, or any `openai-compatible` `/v1/chat/completions` endpoint (BYOK OpenAI, corporate/LiteLLM gateways, or keyless local `127.0.0.1` Ollama / `llama-server` / vLLM) via one `[reflex]` block in `myelum.toml`.
- **Fail-closed zero-egress**: setting `MYELUM_OFFLINE=1`, `DECIDE_OFFLINE=1`, passing `--offline`, or dropping a `.engram/no-egress` sentinel inside a repo blocks all outbound HTTP **before** reading API keys, resolving DNS, or dialing sockets.
- **Trust pinning (`myelum trust`)**: project-local `myelum.toml` files cannot silently hijack `reflex.provider`, `reflex.base_url`, `reflex.api_key_env`, or `visual.enabled = true` until you explicitly pin their SHA-256 hash (`0600` trust store).

### 4. "Do I have to wire 4 separate scripts and spawn Python on every tool call?"

No. One native Rust binary handles everything in-process:

```mermaid
flowchart LR
    Agent["Coding Agent<br/>(Claude Code / Codex / OpenCode / Antigravity / Pi)"]
    CLI["myelum CLI<br/>(single binary, argv[0] compat)"]
    Core["myelum-core<br/>Config, Trust Pinning, Zero-Egress"]
    Mem["myelum-memory (engram)<br/>SQLite Ledger + L2 Symbols + Blast"]
    Lens["myelum-lens (engram-lens)<br/>Tree-sitter AST Pack + CI Slice"]
    Reflex["myelum-reflex (decide)<br/>Optional System-1 Router/Rerank"]

    Agent -->|"myelum context / preflight / hook"| CLI
    CLI --> Core
    CLI --> Mem
    CLI --> Lens
    CLI -.->|"optional feature = reflex"| Reflex
    Mem -->|"engram.db + cache.db (WAL)"| DB[(Local SQLite)]
    Lens -->|"0 HTTP / 0 ML"| Repo[(Git Repo)]
    Reflex -.->|"blocked by .engram/no-egress"| Net((Localhost / HTTPS))
```

| What you run | What happens under the hood | Typical offline latency (Linux x86_64, v1.3.0, 20-iter median) |
| --- | --- | --- |
| `myelum memory --read-only boot` | Pinned invariants + hot decisions under exact `cl100k_base` budget | **~2.8-3.7 ms** |
| `myelum hook match` / `myelum hook preflight` | Native Rust lifecycle hooks (replaces bash/Python hook startup) | **~0.78 ms / ~3.6 ms** |
| `myelum context --path src/lib.rs --budget 4000` | One RO ledger open + blast callers + AST-packed code + stable prelude | **~8.4 ms** |
| `myelum preflight --offline --path src/lib.rs --pack` | Concurrent boot + blast + offline route + AST pack in one call | **~8.7 ms** |
| `myelum pack --target a.rs --caller b.rs --since v1.1.0` | Change-aware AST folding + call-site windows | **~3-17 ms** |

---

## Install for Humans

Choose the fastest path for your machine.

### Option A: Pre-Built Release Binaries (Fastest, No Rust Needed)

Download the latest release from [GitHub Releases](https://github.com/myelum/myelum/releases/latest) and verify its SHA-256 checksum.

**Linux (x86_64):**

```sh
VER="1.3.1"
BASE="https://github.com/myelum/myelum/releases/download/v${VER}"
curl -fsSLO "${BASE}/myelum-${VER}-x86_64-unknown-linux-gnu.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
grep "myelum-${VER}-x86_64-unknown-linux-gnu.tar.gz" SHA256SUMS.txt | sha256sum -c -
tar -xzf "myelum-${VER}-x86_64-unknown-linux-gnu.tar.gz"
install -d ~/.local/bin
install -m 755 myelum ~/.local/bin/myelum
```

**Linux (ARM64 / aarch64):**

```sh
VER="1.3.1"
BASE="https://github.com/myelum/myelum/releases/download/v${VER}"
curl -fsSLO "${BASE}/myelum-${VER}-aarch64-unknown-linux-gnu.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
grep "myelum-${VER}-aarch64-unknown-linux-gnu.tar.gz" SHA256SUMS.txt | sha256sum -c -
tar -xzf "myelum-${VER}-aarch64-unknown-linux-gnu.tar.gz"
install -d ~/.local/bin
install -m 755 myelum ~/.local/bin/myelum
```

**Windows (x86_64 MSVC, PowerShell):**

```powershell
$ver = "1.3.1"
$asset = "myelum-$ver-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/myelum/myelum/releases/download/v$ver"
Invoke-WebRequest "$base/$asset" -OutFile $asset
Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile "SHA256SUMS.txt"
$expected = (Select-String -Path "SHA256SUMS.txt" -Pattern "\b$([regex]::Escape($asset))$").Line.Split()[0].ToLower()
$actual = (Get-FileHash $asset -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA-256 mismatch: expected $expected, got $actual" }
Expand-Archive $asset -DestinationPath "$env:LOCALAPPDATA\myelum\bin" -Force
```

### Option B: Build from Source (Rust `1.99+`, Edition `2024`)

```sh
git clone https://github.com/myelum/myelum.git
cd myelum
cargo install --path crates/myelum-cli --locked
```

### Air-Gapped / Zero-Network Build

Need a provably network-free binary for sensitive repos? Disable the `reflex` feature so zero HTTP or TLS crates exist anywhere in the dependency graph (add `--offline` when building from a pre-fetched or vendored Cargo cache):

```sh
cargo install --path crates/myelum-cli --locked --no-default-features --offline

# Prove zero HTTP/TLS crates are compiled in (fails if cargo tree itself fails):
TREE="$(cargo tree -p myelum-cli --no-default-features --locked)" \
  && ! printf '%s\n' "$TREE" | grep -qE 'ureq|rustls|webpki|reqwest|hyper' \
  && echo "OK: zero HTTP/TLS crates"
```

### Optional: Multi-Call Compatibility Symlinks

`myelum` inspects `argv[0]`, so existing `engram`, `engram-lens`, and `decide` scripts keep working with zero changes:

```sh
ln -sf ~/.local/bin/myelum ~/.local/bin/engram
ln -sf ~/.local/bin/myelum ~/.local/bin/engram-lens
ln -sf ~/.local/bin/myelum ~/.local/bin/decide
```

*(In an air-gapped `--no-default-features` build, invoking `decide` fails closed with a structured JSON error on stderr and exit code `2`.)*

---

## Install by AI

Want your coding agent (Claude Code, Codex, OpenCode, Antigravity, or Pi) to set up `myelum` for you cleanly? Paste this prompt directly into your agent:

```text
Install and verify myelum v1.3.1 on this machine and initialize it for the current repository:
1. Detect OS and CPU architecture. Download the matching myelum v1.3.1 release archive and SHA256SUMS.txt from https://github.com/myelum/myelum/releases/tag/v1.3.1 (or build from source with `cargo install --path crates/myelum-cli --locked` if no pre-built binary matches). Verify the SHA-256 checksum before extracting.
2. Install `myelum` into `~/.local/bin/myelum` (ensure `~/.local/bin` is on PATH) and create multi-call symlinks `engram`, `engram-lens`, and `decide` pointing to `myelum`.
3. Run `myelum --version` and `myelum doctor --explain-egress` to verify health and zero-egress status.
4. Initialize user config at `~/.config/myelum/myelum.toml` with `myelum config init --path ~/.config/myelum/myelum.toml` only if no user config exists yet (never overwrite existing config). Do NOT create or trust any project-local `./myelum.toml` without showing me its sensitive keys and asking first.
5. In the current Git repository, run `myelum memory admin init` and `myelum memory admin index --all`, then verify with `myelum preflight --offline --path <main-file> --pack --compact` and report the version, latency, and doctor status.
```

---

## Your First 60 Seconds with `myelum`

Try these five commands in any Git repository to feel the difference immediately:

```sh
# 1. Inspect health, features, egress boundary, and SQLite status
myelum doctor --explain-egress

# 2. Initialize project memory and L2 tree-sitter symbol index
myelum memory admin init
myelum memory admin index --all

# 3. Record one architectural invariant your agent must never break
myelum memory remember --kind invariant --pin \
  --title "Layer boundary" \
  --text "storage must never import transport; shared helpers live in core."

# 4. Pull unified memory + blast-radius callers + AST-packed code under one token budget
myelum context --path src/lib.rs --budget 4000

# 5. Pack only what changed since a tag, folding untouched functions automatically
myelum pack --target src/lib.rs --caller src/main.rs --since v1.1.0 --budget-tokens 2500
```

Want to see what else is inside?

```sh
# Deterministic Stage-0 CI failure slicing
myelum ci-slice --format ir < ci.log

# Offline pre-commit diff invariant check
myelum --offline preflight-diff

# Local WAL telemetry summary (token & latency savings)
myelum telemetry report
```

---

## Workspace Crates & Dependency Firewall

| Crate | Binary / Lib | Role | HTTP / Network |
| --- | --- | --- | --- |
| `myelum-core` | `myelum_core` (lib) | Shared `MyelumConfig` + `[reflex]`, SHA-256 `myelum trust` store, `.engram/no-egress` guard, loopback URL validation, home-path redaction | None (`serde` only) |
| `myelum-memory` | `engram` (bin + lib) | Authoritative SQLite ledger (`engram.db`), per-worktree L2 `cache.db`, precompiled `cl100k_base` budget packer, `impact --blast`, `preflight-diff`, `telemetry`, stdio MCP (`2025-06-18`) | None |
| `myelum-lens` | `engram-lens` (bin) / `engram_lens` (lib) | Tree-sitter AST packer (`pack`, call-site windows, `--since`), Stage-0 CI log slicer (`ci-slice`), bounded reads/checks, opt-in `http-probe` via pinned `curl` | None in Rust (`http-probe` obeys zero-egress) |
| `myelum-reflex` | `decide` (bin) / `engram_reflex` (lib) | OpenRouter ZDR, Gemini Decisions, and provider-agnostic `openai-compatible` client: `route`, `rerank-engram`, `extract`, `batch-preflight`, opt-in `visual-check` | Sole `ureq` crate (optional via `reflex` feature) |
| `myelum-cli` | `myelum` (bin) | Unified multi-call CLI (`context`, `preflight`, `hook`, `trust`, `telemetry`, `config`, `doctor`, `argv[0]` dispatch) | Optional (`default = ["reflex"]`) |

Four of the five crates (`myelum-core`, `myelum-lens`, `myelum-reflex`, `myelum-cli`) enforce `#![forbid(unsafe_code)]`. `myelum-memory` restricts unsafe FFI solely to bounded SQLite C-API durability controls (`SQLITE_FCNTL_PERSIST_WAL`, `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`, and progress-handler deadlines).

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Crate dependency firewall, Mermaid execution diagrams, SQLite storage and WAL sidecar invariants, AST folding, zero-egress boundary, configuration precedence, and transport layer.
- [docs/USER-GUIDE.md](docs/USER-GUIDE.md): Step-by-step installation, configuration, trust pinning, everyday workflows, harness integration, and troubleshooting.
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md): Reproducible offline CLI micro-benchmarks (`benchmarks/micro.py`), isolated 8-model A/B coding results, and sanitized JSON aggregates (`benchmarks/results/v1.3.0.json`).
- [adapters/README.md](adapters/README.md): Native `myelum hook` lifecycle hooks and MCP setup for Claude Code, Pi, Antigravity, and Grok Build.

---

## Quality Gate

Before committing or merging changes to this workspace:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p myelum-cli --no-default-features --all-targets -- -D warnings
cargo nextest run --workspace
cargo test -p myelum-cli --no-default-features
cargo deny check
```

Workspace verification also includes 26 Python unit tests for the legacy/optional Claude Code adapters in `adapters/claude-code/`.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
