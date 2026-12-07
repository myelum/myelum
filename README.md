# myelum

`myelum` is a unified Rust workspace and single multi-call binary for local coding-agent context engineering. It combines three subsystems behind one strict dependency firewall and zero-egress security boundary:

- **Memory (`myelum-memory` / `engram`)**: Local SQLite project memory ledger, verified tree-sitter code outlines, blast-radius impact radar (`impact --blast`), story leases, session handoffs, WAL telemetry, and deterministic diff gating (`preflight-diff`).
- **Lens (`myelum-lens` / `engram-lens`)**: Deterministic, zero-ML, zero-HTTP bounded file/log inspection, Stage-0 CI log slicing (`ci-slice`), and tree-sitter AST-folded context packaging (`pack`).
- **Reflex (`myelum-reflex` / `decide`)**: Optional System-1 decision router, memory reranker, structured JSON extractor, single-call `batch-preflight`, and strictly opt-in multimodal `visual-check` with fail-closed offline fallbacks. Supports OpenRouter ZDR, Gemini Decisions, and any provider-agnostic `openai-compatible` `/v1/chat/completions` endpoint (OpenAI BYOK, OpenRouter Chat, corporate/LiteLLM/Copilot HTTPS gateways, or keyless local Ollama / `llama-server` / vLLM) configured under `[reflex]` in a single `myelum.toml`.

## Key Design Principles

- **Air-gapped compilation boundary**: The `reflex` Cargo feature is enabled by default in `myelum-cli`, and `myelum-reflex` is the **only** crate in the workspace permitted to depend on `ureq`. Building with `--no-default-features` compiles cleanly with zero HTTP or TLS crates (`ureq`, `rustls`, `webpki`, `reqwest`, `hyper`) in `cargo tree`.
- **Fail-closed zero-egress controls**: Setting `MYELUM_OFFLINE=1`, `DECIDE_OFFLINE=1`, `ENGRAM_RERANK_OFFLINE=1`, passing `--offline`, or placing a `.engram/no-egress` sentinel inside a repository disables outbound HTTP before any key read, DNS lookup, or socket dial.
- **Strict crate and safety boundaries**: `myelum-core`, `myelum-lens`, `myelum-reflex`, and `myelum-cli` enforce `#![forbid(unsafe_code)]`. `myelum-memory` isolates pure domain logic (`src/core/`) from SQLite storage (`src/store/`) and root-confined source verification (`src/source/`).
- **Transparent multi-call compatibility**: Symlinking `engram`, `engram-lens`, or `decide` to the `myelum` binary dispatches directly to the corresponding subsystem via `argv[0]`.
- **Dual-licensed**: Licensed under `MIT OR Apache-2.0`.

## Workspace Crates

| Crate | Binary / Lib | Role | HTTP / Network |
| --- | --- | --- | --- |
| `myelum-core` | `myelum_core` (lib) | Shared `MyelumConfig` + `[reflex]` (`myelum.toml`), `.engram/no-egress` guard, loopback URL validation, home-path redaction | None (`serde` only) |
| `myelum-memory` | `engram` (bin + lib) | Authoritative SQLite ledger (`engram.db`), per-worktree L2 `cache.db`, `impact --blast`, `preflight-diff`, `telemetry`, stdio MCP (`2025-06-18`) | None |
| `myelum-lens` | `engram-lens` (bin) / `engram_lens` (lib) | Deterministic AST packer (`pack`), Stage-0 CI log slicer (`ci-slice`), bounded reads/checks, opt-in `http-probe` via pinned `curl` | None in Rust (`http-probe` is opt-in via `curl` and obeys zero-egress) |
| `myelum-reflex` | `decide` (bin) / `engram_reflex` (lib) | OpenRouter ZDR, Gemini Decisions, and provider-agnostic `openai-compatible` client (BYOK / local Ollama / work gateways): `route`, `rerank-engram`, `extract`, `batch-preflight`, opt-in `visual-check` | Sole `ureq` crate (optional via `reflex` feature) |
| `myelum-cli` | `myelum` (bin) | Unified multi-call CLI (`preflight`, `config`, `doctor`, direct shortcuts, `argv[0]` dispatch) | Optional (`default = ["reflex"]`) |

Workspace verification also includes 26 Python unit tests for the optional Claude Code ELR hooks in `adapters/claude-code/`.

## Quick Install

Prerequisites: Rust toolchain `1.99+` (edition `2024`).

### Standard Build (Memory + Lens + Reflex)

```sh
cargo install --path crates/myelum-cli --locked
```

Or install into `~/.local/bin`:

```sh
cargo build --release --locked -p myelum-cli
install -m 755 target/release/myelum ~/.local/bin/myelum
```

### Air-Gapped / Zero-Network Build

Removes `myelum-reflex` and all HTTP/TLS dependencies from the compiled binary:

```sh
cargo install --path crates/myelum-cli --locked --no-default-features
```

Verify zero HTTP/TLS crates in the air-gapped dependency graph:

```sh
cargo tree -p myelum-cli --no-default-features | grep -E 'ureq|rustls|webpki|reqwest|hyper' && exit 1 || echo "OK: zero HTTP/TLS crates"
```

### Multi-Call Compatibility Symlinks

Point legacy or standalone command names directly at `myelum`:

```sh
ln -sf ~/.local/bin/myelum ~/.local/bin/engram
ln -sf ~/.local/bin/myelum ~/.local/bin/engram-lens
ln -sf ~/.local/bin/myelum ~/.local/bin/decide
```

When invoked as `decide` in an air-gapped `--no-default-features` build, `myelum` fails closed with a structured JSON error on stderr and exit code `2`.

## 60-Second Quickstart

1. **Check installation, features, config, egress status, and SQLite health**:

```sh
myelum doctor
```

2. **Initialize a starter `myelum.toml` and inspect effective configuration**:

```sh
myelum config init
myelum config show --human
```

3. **Register a Git repository and build its local L2 symbol cache**:

```sh
cd /path/to/repo
myelum memory admin init
myelum memory admin index --all
```

4. **Run concurrent in-process preflight** (`boot` + `impact --blast` + `batch-preflight` or local offline fallback):

```sh
myelum preflight --path src/lib.rs --brief "Refactor token budget calculation"
```

5. **Pack full target symbols with 1-line AST-folded caller signatures** (100% offline, deterministic):

```sh
myelum pack --target src/lib.rs:compute --caller src/main.rs --budget-tokens 2500
```

6. **Run memory, lens, and reflex commands directly or via subsystem prefixes**:

```sh
# Memory (also available as `myelum memory ...` or symlinked `engram ...`)
myelum recall "compute" --graph
myelum impact --blast src/lib.rs
myelum --offline preflight-diff

# Lens (also available as `myelum lens ...` or symlinked `engram-lens ...`)
myelum ci-slice --format ir < ci.log
myelum lens read src/lib.rs --range 1:80

# Reflex (also available as `myelum decide ...` or symlinked `decide ...`)
myelum route --role api-builder --path src/lib.rs --brief "Add pagination cursor"
myelum --offline extract --schema failure.v1 --from-ci-slice < sliced.json
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Crate dependency firewall, Mermaid execution diagrams, SQLite storage and WAL sidecar invariants, AST folding, zero-egress boundary, configuration precedence, and transport layer.
- [docs/USER-GUIDE.md](docs/USER-GUIDE.md): Step-by-step installation, configuration, everyday workflows, harness integration, and troubleshooting.
- [adapters/README.md](adapters/README.md): Opt-in lifecycle hooks and MCP setup for Claude Code, Pi, Antigravity, and Grok Build.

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

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
