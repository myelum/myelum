# myelum Architecture

This document is the technical reference for the unified `myelum` Rust Cargo workspace (`edition = "2024"`, MSRV `1.99`, `MIT OR Apache-2.0`). It covers the crate dependency firewall, in-process execution flows, SQLite storage invariants, deterministic AST packaging, zero-egress enforcement, configuration precedence, and transport/adapter boundaries.

## 1. Crate Dependency Graph & Firewall

The workspace is structured around a strict compile-time dependency firewall:

- `myelum-core` is the pure shared foundation (`serde` only; zero SQL, zero HTTP, `#![forbid(unsafe_code)]`).
- `myelum-memory` (`engram` bin/lib) handles local SQLite ledgers, L2 code outlines, impact blast analysis, leases, telemetry, and stdio MCP with zero HTTP dependencies.
- `myelum-lens` (`engram-lens` bin / `engram_lens` lib) provides deterministic tree-sitter AST packaging, Stage-0 CI log slicing, and bounded local inspection (`#![forbid(unsafe_code)]`, zero HTTP crates in Rust).
- `myelum-reflex` (`decide` bin / `engram_reflex` lib) is the **only** crate permitted to depend on `ureq` (`#![forbid(unsafe_code)]`).
- `myelum-cli` (`myelum` bin) unifies all subsystems behind `default = ["reflex"]` (`#![forbid(unsafe_code)]`). Compiling with `--no-default-features` strips `myelum-reflex` and all HTTP/TLS crates (`ureq`, `rustls`, `webpki`, `reqwest`, `hyper`) out of the binary, enforced on every PR in `.github/workflows/ci.yml`.

```mermaid
flowchart TD
    CLI["myelum-cli (bin: myelum, default = reflex)"]
    CORE["myelum-core (lib: config, egress, redact - serde only)"]
    MEM["myelum-memory (bin/lib: engram - SQLite, tree-sitter, gix, tiktoken)"]
    LENS["myelum-lens (bin: engram-lens - tree-sitter, ci-slice, pack)"]
    REFLEX["myelum-reflex (bin: decide - optional feature, sole ureq crate)"]

    CLI --> CORE
    CLI --> MEM
    CLI --> LENS
    CLI -. "optional feature: reflex" .-> REFLEX
    LENS --> CORE
    REFLEX --> CORE

    subgraph AIRGAPPED["Zero-HTTP Air-Gapped Build (--no-default-features)"]
        CLI
        CORE
        MEM
        LENS
    end

    subgraph NETWORK["Optional Network Boundary"]
        REFLEX
    end
```

### Internal Module Boundaries (`myelum-memory`)

Inside `crates/myelum-memory/src/`, strict layer direction prevents storage or I/O details from leaking into domain rules:

| Layer | Directory | Responsibility | Prohibited Dependencies |
| --- | --- | --- | --- |
| Wire contract | `src/contract/` | `RequestV1`, envelopes, error/exit codes, duplicate-key-rejecting JSON parser, RFC 8785 canonical JSON, secret screening, `cl100k_base` budget packer, cursors | SQL, filesystem I/O |
| Pure domain | `src/core/` | `ledger`, `heat`, `tickets`, `activity`, `impact_blast`, `preflight_diff`, `telemetry` | SQL, filesystem, harness names, system clock |
| Storage | `src/store/` | Authoritative `engram.db`, per-worktree `cache.db`, WAL `telemetry.db`, root registry, close-lock sidecar fencing | Must not import `src/source/` |
| Source engine | `src/source/` | Root-confined handles (`RootHandle`), `gix` blob hashing, tree-sitter grammars (Rust, JS, TS/TSX, Python, SQL), bounded discovery | Direct ledger mutation |
| Application | `src/app/` | Single `RequestV1` dispatcher (`AppDispatcher`) with injected store, source reader, and `Clock` | Vendor harness types |
| Transport | `src/transport/` | Thin CLI (`engram`) and stdio MCP (`2025-06-18`) decoders into `RequestV1` | Business logic |

## 2. In-Process `myelum preflight` Execution Flow

`myelum preflight` executes entirely in-process with zero subprocess forks (`crates/myelum-cli/src/preflight.rs`). It combines a strict read-only `boot` packet, concurrent `impact --blast` analysis, and optional single-call `batch-preflight` routing/reranking into one `myelum.preflight.v1` JSON envelope.

```mermaid
sequenceDiagram
    participant Caller as Caller / Agent Harness
    participant CLI as myelum-cli (preflight)
    participant Guard as myelum-core (config + egress)
    participant Mem as myelum-memory (read-only AppDispatcher)
    participant Ref as myelum-reflex (batch-preflight)
    participant API as Decisions / OpenAI-Compatible API

    Caller->>CLI: myelum preflight --path src/lib.rs --brief "..."
    CLI->>Guard: Load MyelumConfig + check env & .engram/no-egress on root and paths
    Guard-->>CLI: effective_offline, timeout_ms, budget_tokens

    CLI->>Mem: run_boot_in_process (open_strict_read_only)
    Mem-->>CLI: Engram v1 boot packet

    par Scoped Thread: Blast Radius (when --path given)
        CLI->>Mem: run_impact_blast_in_process (open_strict_read_only)
        Mem-->>CLI: impact (lineBudget, symbols, callers, coChanged, memories, gates)
    and Main Thread: Reflex / Fallback Stage
        alt Air-gapped (--no-default-features) OR --no-reflex OR boot error
            CLI-->>CLI: local_fallback (sockets_dialed = 0)
        else effective_offline == true (config, --offline, env, or .engram/no-egress)
            CLI->>Ref: batch_preflight (offline = true)
            Ref-->>CLI: Deterministic local rerank + route (sockets_dialed = 0)
        else Online with reflex enabled
            CLI->>Ref: batch_preflight (single batched request, shared timeout_ms)
            Ref->>API: POST Decisions API (m_* scores + pb_* scores + safety nouls)
            API-->>Ref: Calibrated scores (or timeout -> deterministic fallback)
            Ref-->>CLI: Filtered boot packet + batch_preflight.v1 (rerank + route) + sockets_dialed
        end
    end

    CLI-->>Caller: myelum.preflight.v1 JSON (boot, impact, route, sockets_dialed, elapsed_ms)
```

### Downstream Composition with `myelum pack`

Once `myelum preflight` returns `impact.callers` and target paths, callers can feed those paths directly into `myelum pack` (`myelum-lens`) for 100% offline, deterministic AST-folded context packaging:

```mermaid
flowchart LR
    PF["myelum preflight --path src/lib.rs"] --> IMP["impact --blast (targets + callers)"]
    PF --> BOOT["Filtered boot memories + batch_preflight.v1"]
    IMP --> PACK["myelum pack --target ... --caller ..."]
    PACK --> CTX["Token-budgeted AST skeleton + full targets"]
```

## 3. Storage & Confinement Architecture

### Private Data Directory & Database Separation

All persistent memory state lives under the OS user's private application-data directory (`dirs::data_local_dir()/engram`, overridable via `ENGRAM_DATA_DIR`), created with owner-only permissions (`0700` directories, `0600` files on Unix) and verified on open.

Three distinct SQLite databases exist per project/worktree, each opened on its own connection and transaction and **never** joined via SQLite `ATTACH`:

| Database | Scope | Role & Limits |
| --- | --- | --- |
| `engram.db` | Shared per project | Authoritative append-only snapshot ledger (memories, tickets, DAG edges, leases, handoffs, activity, settings, quirks). WAL mode, 512 MiB storage cap (32 MiB reserved WAL headroom), checked on every open. |
| `cache.db` | Disposable per worktree | Derived L2 tree-sitter outline and call-graph index (`PRAGMA application_id = 0x45434143` / `"ECAC"`, format version 5). 256 MiB outline payload cap, 384 MiB total DB+WAL disk cap. Can be rebuilt cleanly at any time. |
| `telemetry.db` | Shared per project | Local WAL database for ELR v2.0/v2.1 token-savings events (`elr_telemetry`), closed-loop review/CI outcomes (`telemetry_outcomes`), and custom anti-pattern rules (`review_antipatterns`). CLI/adapter only; never exposed over MCP. |

### WAL Sidecar Retention & Close-Lock Fencing

SQLite deletes `-wal` and `-shm` sidecar files when the last writable connection to a WAL database closes. In sandboxed or read-only agent environments (where the data directory cannot be written to), a subsequent strict read-only open fails if `-wal` or `-shm` is absent.

`myelum-memory` enforces a fenced close protocol in `crates/myelum-memory/src/store/sidecars.rs`:

1. **Writable open**: Prepares `<db>.close.lock` (`0600`) before opening SQLite and wraps the handle in `SidecarConnection`.
2. **Writable close (`Drop`)**: Acquires an exclusive flock (`LOCK_EX`) on `<db>.close.lock`, drops the SQLite connection, immediately runs `keep_sidecars(db)` (a brief read-only open and `SELECT count(*) FROM sqlite_schema` query that restores `-wal`/`-shm` without unlinking them on close), and releases `LOCK_EX`.
3. **Fail-closed lock error**: If acquiring `LOCK_EX` fails with a fatal OS error (non-`EINTR`), `SidecarConnection::drop` leaks the connection via `std::mem::forget` instead of performing an uncoordinated close that could unlink sidecars under an active strict reader.
4. **Strict read-only open**: Acquires a shared flock (`LOCK_SH`) on `<db>.close.lock` (never creating files) before verifying `engram.db` and its sidecars, waiting cleanly if a writer is mid-close.

### Confinement, Verification & Domain Invariants

- **Root confinement**: `RootHandle` binds `SourceEngine` to a single registered repository root, rejecting path traversal and symlink escapes. L2 reads verify live file bytes against cached `gix` blob hashes (`MAX_RECALL_CANDIDATES = 64`, `MAX_FILE_VALIDATIONS_PER_PAGE = 16`, `INDEX_PAGE_SIZE = 64`, `L2_SERVICE_DEADLINE = 50ms`).
- **Strict JSON & canonicalization**: `parse_strict_json` enforces `MAX_INPUT_BYTES = 2 MiB`, `MAX_JSON_DEPTH = 12`, IEEE-754 safe integer bounds (`-(2^53 - 1)..=(2^53 - 1)`), and duplicate-key rejection at every nesting depth, paired with RFC 8785 canonical JSON for deterministic snapshot hashing.
- **High-precision secret screening**: `crates/myelum-memory/src/contract/secrets.rs` blocks known credential prefixes (`AKIA`, `ghp_`, `github_pat_`, `sk_live_`, `sk-ant-`, `sk-proj-`, `xoxb-`, `AIza`, `npm_`, `glpat-`, `pypi-`, `hf_`, etc.), PEM private key headers, credential assignments, and credential URIs. Bare Shannon entropy is intentionally avoided so SHA-256 digests and UUIDs do not trigger false positives.
- **Deterministic integer heat decay**: `crates/myelum-memory/src/core/heat.rs` ranks unpinned active memories with a shipped 256-entry integer lookup table (`T[r] = round(1_000_000 * 2^(-r/256))`, no runtime `pow()`). Pinned entries score `PIN_HEAT = 1000`; unpinned entries require `BOOT_MIN_HEAT = 32` to appear in `boot`.
- **Lease invariants**: Story claims verify that the target ticket exists at `HEAD`, is a `story` (not an `epic`), is not `done`, and has no unresolved blocking edges in `blocked_stories`. Claims use monotonic heartbeats and support both timer mode (short TTL + periodic heartbeat) and event mode (longer TTL renewed on harness events).
- **Deterministic `preflight-diff` gate**: `crates/myelum-memory/src/core/preflight_diff.rs` scans added unified-diff lines (`+`, honoring `preflight-allow:<CODE>`) against 4 built-in canonical rules (`HTTP_BODY_LEAK`, `UTF8_BYTE_SLICE`, `MISSING_CLOSE_LOCK`, `HARDCODED_LOCAL_PATH`) plus any project rules stored in `telemetry.db`, exiting `2` on blocking findings.

## 4. Deterministic AST Packaging & Slicing (`myelum-lens`)

All core transformation pipelines in `myelum-lens` run 100% in-process with zero ML and zero network access:

### AST-Folded Context Packer (`pack`)

- **Purpose**: Give coding agents full implementation bodies only for explicit edit targets while compressing sibling items and caller files to exact 1-line tree-sitter signatures.
- **Supported grammars**: Rust (`.rs`), TypeScript/TSX (`.ts`, `.mts`, `.cts`, `.tsx`), JavaScript/JSX (`.js`, `.mjs`, `.cjs`, `.jsx`), and Python (`.py`, `.pyi`), with bounded deterministic line folding as a fallback for unsupported text extensions.
- **Target resolution**: Accepts repeatable `--target PATH` (whole file) or `--target PATH:SYMBOL` (including qualified names such as `src/lib.rs:Engine::start`, handling Windows drive prefixes and colon-containing directory names) plus repeatable `--caller PATH` files.
- **Safety & budgeting**: Enforces root confinement (`--root` or canonicalized cwd, rejecting traversal and symlink escapes), caps individual source files at 16 MiB, checks the wall-clock deadline throughout parsing, and assembles sections under a strict `--budget-tokens` limit (`ceil(bytes / 4)`, default `2500`) with targets strictly prioritized over callers. Output is plain `text` or structured `json`.

### Stage-0 CI / Test Log Slicer (`ci-slice`)

- **Purpose**: Reduce multi-megabyte compiler, test, or CI logs into a bounded failure window (`ir.v1` JSON, pretty `json`, or `text`) before handing it to an agent or `extract`.
- **Streaming & limits**: Streams stdin or a regular file up to 128 MiB with deadline enforcement, strips ANSI/OSC/CR progress noise while preserving diagnostic lines, and caps output to `250` lines and `24,000` bytes by default.
- **Fail-safe short-circuiting**: Marks `stage0_resolved = true` only on unambiguous clean logs (`empty` or verified `clean` with zero unexplained lines and zero truncation) or complete single-error Cargo JSON diagnostics. Truncated streams, malformed escapes, warnings without completion, or partial successes never resolve as clean.

### Bounded Inspection & Opt-In `http-probe`

`myelum-lens` also wraps read-only local inspection commands (`read`, `search`, `files`, `tree`, `disk`, `loc`, `ast`, `json`, `diff`, `replace-preview`, `git-state`, `pdf-info`, `pdf-text`, Linux-only `run-check` for `cargo check|test|build|clippy --locked --offline`) with explicit argument vectors (never shell interpolation) and bounded stdout/stderr caps (`12,000` bytes / `100` lines / `10s` default; `120s` for `run-check`).

`http-probe` is strictly opt-in GET/HEAD inspection via system `curl >= 8.4`:

1. Enforces `myelum-core` zero-egress checks first (failing with `PermissionDenied` if offline or `.engram/no-egress` is present).
2. Resolves public hostnames natively and pins the verified public IP addresses, or requires `--loopback` with a literal loopback IP (rejecting hostnames under `--loopback`).
3. Disallows custom headers, proxy overrides, and redirect passthrough, reporting HTTP status separately.

## 5. Reflex & Zero-Egress Boundary (`myelum-reflex` & `myelum-core`)

### Compile-Time & Runtime Egress Firewalls

Out-of-process network calls are isolated behind four layered defenses:

1. **Cargo feature gate**: `myelum-cli` enables `reflex` by default (`default = ["reflex"]`). Building with `--no-default-features` omits `myelum-reflex` and all HTTP/TLS crates entirely.
2. **Runtime opt-out**: Passing `--no-reflex`, setting `MYELUM_NO_REFLEX=1`, or setting `[reflex] enabled = false` in `myelum.toml` blocks reflex subcommands and switches `myelum preflight` to `local_fallback`.
3. **Offline environment variables**: `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, and `ENGRAM_RERANK_OFFLINE` accept truthy values (`1`, `true`, `yes`, `on`). Non-UTF-8 values fail closed into offline mode.
4. **Per-repository `.engram/no-egress` sentinel**: Implemented in `myelum-core/src/egress.rs` and `myelum-reflex/src/egress.rs`. Checks:
   - **Lexical normalized ancestry** up to `.git` (catches symlinks inside a protected repo pointing outside it).
   - **OS-accurate component-by-component resolution** following symlinks *before* collapsing `..`, up to 40 hops (`MAX_SYMLINK_HOPS`), walking ancestors of every intermediate symlink target and final resolved path up to `.git` (catches `/outside/link/../secret` where `link -> /protected/subdir`).
   - **Fail-closed indeterminate handling**: Any `current_dir`, `PWD` validation, symlink loop, or filesystem metadata error returns `SentinelCheck::Indeterminate`, which blocks egress.

### Secret Hygiene, Provider Defaults & Opt-In Multimodal Isolation

- **Home-path redaction**: `myelum_core::scrub_home_paths` replaces `$HOME` and `USERPROFILE` (plus canonicalized targets) with `~` at path boundaries across CLI errors, config errors, and JSON diagnostics.
- **Provider & key isolation (v1.1 provider-agnostic Reflex)**:
  - Supported text providers: `openrouter` (default ZDR Decisions + Chat using `OPENROUTER_API_KEY`), `gemini` (`GEMINI_API_KEY`), and `openai-compatible` (any `/v1/chat/completions` server: OpenAI BYOK `https://api.openai.com/v1`, OpenRouter Chat `https://openrouter.ai/api/v1`, corporate/LiteLLM/Copilot HTTPS gateways with `allow_custom_base_url = true`, or local Ollama / `llama-server` / vLLM on strict loopback `127.0.0.1` / `localhost` / `[::1]`).
  - **BYOK `api_key_env` guard**: `reflex.api_key_env` accepts ONLY an environment variable name (`^[A-Za-z_][A-Za-z0-9_]*$`, max 64 chars) and rejects pasted raw secrets (`sk-...`, `ghp_...`, dashes, whitespace) as well as forbidden `ANTHROPIC_API_KEY` / `anthropic.env`. `myelum doctor` and `myelum config show` report `api_key_env` and boolean `api_key_present` without ever printing a secret value.
  - **Keyless loopback & SSRF protection**: Under `provider = "openai-compatible"`, strict loopback URLs (`http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...`) work out of the box without `allow_custom_base_url` and omit the `Authorization` header when no key is configured, never leaking `OPENAI_API_KEY` or `OPENROUTER_API_KEY` to localhost. Plaintext `http://` on any non-loopback host and URLs containing credentials (`user:pass@`) are always rejected.
  - **Capability-aware OpenAI-compatible payloads (`crates/myelum-reflex/src/openai_compat.rs`)**: Batches `yes_no`, `choice`, and `score` questions into one `response_format: {"type": "json_object"}` `/chat/completions` call, strictly validating every answer's ID, type, option label, and numeric bounds before mapping into `DecisionResponse` (failing closed to `offline_rust` on any parse/schema/HTTP error). Respects `ModelParamProfile` (omitting `temperature` for `gpt-6-luna` / `claude-haiku-5.5` / reasoning models, omitting OpenRouter-only `provider`/`reasoning` fields on non-OpenRouter hosts, and sending `temperature: 0` on generic/local models).
- **Custom gateway protection**: Non-default remote HTTPS endpoints require explicit opt-in via `allow_custom_base_url = true` in `myelum.toml`, `DECIDE_ALLOW_CUSTOM_BASE_URL=1`, or `--allow-custom-base-url`, and resolve keys from `reflex.api_key_env` or `DECIDE_CUSTOM_API_KEY`.
- **Closed-world `visual-check`**: Isolates Gemini `gemini-decision-1` (`GEMINI_API_KEY`) behind strict opt-in (`--enable-visual` or `[visual] enabled = true` in `myelum.toml`). Zero-egress checks execute **before** reading `GEMINI_API_KEY`, reading the screenshot file, or opening any socket. Evaluates 4 built-in checks (`blank_or_crashed`, `clipped_or_overlapping_text`, `broken_layout_or_theme`, `horizontal_overflow`) plus optional `--check id=criteria` predicates.

## 6. Configuration & Multi-Call Dispatch

### Unified Configuration (`myelum-core`)

`MyelumConfig::load` resolves one TOML file (max 256 KiB) in strict precedence order:

1. Explicit `--config <PATH>` CLI flag (error if missing)
2. Project-local `./myelum.toml` in the current working directory
3. User-level `~/.config/myelum/config.toml`
4. Built-in defaults

After loading the file, overrides are applied monotonically:

- `offline = true` if enabled by config, `--offline`, `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, `ENGRAM_RERANK_OFFLINE`, or `.engram/no-egress`.
- `reflex_enabled = false` if disabled by config, `--no-reflex`, `MYELUM_NO_REFLEX=1`, or air-gapped compilation.
- `visual_enabled = true` only when enabled in config or via `--enable-visual`.

The TOML parser (`crates/myelum-core/src/config.rs`) is strictly validating: it rejects duplicate keys (including table/dotted aliases), duplicate sections, unknown keys or sections, malformed booleans/integers, and out-of-range values.

| Canonical Key | Alternate / Table Forms | Type & Range | Default |
| --- | --- | --- | --- |
| `offline` | `offline` | `bool` | `false` |
| `reflex.enabled` | `[reflex] enabled`, `reflex_enabled` | `bool` | `true` |
| `reflex.provider` | `[reflex] provider` | `string` (`openrouter`, `gemini`, `openai-compatible`; aliases `openai`, `openai_compatible`, `openai-compat`) | unset (`openrouter`) |
| `reflex.base_url` | `[reflex] base_url` | `string` (`https://...`, or `http://` on strict loopback only; no userinfo) | unset |
| `reflex.allow_custom_base_url` | `[reflex] allow_custom_base_url` | `bool` | `false` |
| `reflex.decision_model` | `[reflex] decision_model` | `string` (non-empty) | unset |
| `reflex.extract_model` | `[reflex] extract_model` | `string` (non-empty) | unset |
| `reflex.api_key_env` | `[reflex] api_key_env` | `string` (env var name `^[A-Za-z_][A-Za-z0-9_]*$`, max 64 chars, or `""` for keyless loopback) | unset |
| `reflex.timeout_ms` | `[reflex] timeout_ms` | `u64` (`100..=120000`) | unset |
| `visual.enabled` | `[visual] enabled`, `visual_enabled` | `bool` | `false` |
| `default_budget_tokens` | `[budget] default_tokens` | `usize` (`128..=100000`) | `2500` |
| `preflight_timeout_ms` | `[preflight] timeout_ms` | `u64` (`1..=120000`) | `1500` |

Effective Reflex configuration merges in strict precedence order without env mutation or temp files: explicit `decide --config <PATH>` or `DECIDE_*` env > `myelum.toml` `[reflex]` > `~/.config/decide/config.json` > built-in defaults.

### Multi-Call `argv[0]` Dispatch (`myelum-cli`)

`crates/myelum-cli/src/main.rs` inspects the basename of `argv[0]` (stripping `.exe` / `.EXE` on Windows) before parsing unified flags:

| `argv[0]` Basename | Dispatch Target | Air-Gapped (`--no-default-features`) Behavior |
| --- | --- | --- |
| `engram` | `engram::transport::cli::run_cli_from_args` (`myelum-memory`) | Fully functional |
| `engram-lens` | `engram_lens::run_cli_from_args` (`myelum-lens`) | Fully functional |
| `decide` | `engram_reflex::run_cli_from_args` (`myelum-reflex`) | Fails closed: JSON error on stderr, exit code `2` |
| `myelum` (or any other name) | Unified `dispatch::run` router | Unified commands, memory, and lens work; reflex commands fail closed |

When invoked as `myelum`, subsystem commands are available both under explicit namespaces and as direct top-level shortcuts:

- **Unified**: `preflight`, `config <show|init>`, `doctor`
- **Memory**: `memory <...>`, or direct `boot`, `brief`, `remember`, `recall`, `outline`, `impact`, `handoff`, `handoff-save`, `ticket`, `activity`, `preflight-diff`, `telemetry`, `admin`, `mcp`
- **Lens**: `lens <...>` (with short aliases `log` -> `ci-slice`, `http` -> `http-probe`, `pdf` -> `pdf-text`, `cargo` -> `run-check`, `fs` -> `files`), or direct `pack`, `ci-slice`
- **Reflex**: `decide <...>`, or direct `route`, `rerank` (maps to `rerank-engram`), `rerank-engram`, `extract`, `batch-preflight`, `visual-check`

## 7. Harness Adapters & Transport Layer

Zero vendor harness types exist in the Rust crates. All harness-specific integration lives in `adapters/` or connects over standard CLI / stdio MCP:

- **CLI transport (`myelum` / `engram`)**: Recommended default for shell-capable coding agents. Decodes flags into `RequestV1`, runs through `AppDispatcher`, and prints one compact JSON envelope + LF.
- **Stdio MCP server (`engram admin mcp` / `myelum mcp`)**: Implements MCP protocol `2025-06-18` over newline-delimited JSON-RPC (`MAX_MCP_FRAME_BYTES = 2 MiB`, `MAX_RPC_ID_BYTES = 64 bytes`, duplicate-key rejection, strict initialization handshake). Read-only by default; cache refresh requires `--allow-cache-refresh` and ledger/lease mutation requires `--allow-write`. Starts unbound (listing zero tools) in unregistered directories so a single user-wide MCP config is safe everywhere.
- **Thin opt-in adapters (`adapters/`)**:
  - `adapters/claude-code/`: Shell boot/handoff/match/lease hooks plus standalone portable Python ELR hooks (`engram-elr-context.py`, `engram-elr-v2.py`, `engram-elr-preflight.py`, `engram_elr_common.py`).
  - `adapters/antigravity/`: Symlinked plugin (`hooks.json`, `plugin.json`, and `adapters/antigravity/hooks/` scripts `post_tool.sh`, `pre_invocation.sh`, `stop.sh`) for file notes, auto-init, and auto-checkpoints.
  - `adapters/pi/`: TypeScript extensions (`engram-context.ts`, `engram-match.ts`, `engram-lease.ts`).
  - `adapters/grok-build/`: Normalized Terminal UI (`hooks.tui.json`) and Agents Window (`hooks.agents.json`) hooks.
  - **Codex**: CLI and MCP only (no custom adapter scripts required).
