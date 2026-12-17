[myelum](../README.md) / [Documentation](README.md) / Architecture

# How Myelum works

The CLI joins two kinds of evidence. Engram stores project decisions and handoffs in a ledger. Source readers check the working tree for the code that exists now. A saved decision can explain a change, but its recorded checks still need verification.

[Crates](#crate-boundaries) · [Repository map](#repository-map) · [Storage](#storage) · [Network policy](#network-policy) · [Configuration](#configuration-and-dispatch)

## Crate boundaries

The workspace has seven crates. Arrows below follow direct dependencies in their Cargo manifests. The dashed edge exists only when the `reflex` feature is enabled.

```mermaid
flowchart TD
    CLI["myelum-cli"] --> MEM["myelum-memory"]
    CLI --> LENS["myelum-lens"]
    CLI --> NOCI["myelum-noci"]
    CLI --> CORE["myelum-core"]
    CLI -. optional .-> REF["myelum-reflex"]
    MEM --> SYN["myelum-syntax"]
    LENS --> SYN
    MEM --> CORE
    LENS --> CORE
    SYN --> CORE
    REF --> CORE
```

| Crate | Responsibility |
| --- | --- |
| [CLI](../crates/myelum-cli/) | Command dispatch, selection, verification and repository maps |
| [Memory](../crates/myelum-memory/) | Engram ledger, per-worktree indexes, impact analysis and MCP |
| [Lens](../crates/myelum-lens/) | Code packing, line reads and CI log slicing |
| [Syntax](../crates/myelum-syntax/) | Shared language parsing and declaration extraction |
| [NOCI](../crates/myelum-noci/) | Local diff risk scoring and triage |
| [Core](../crates/myelum-core/) | Configuration, egress checks, redaction and token counting |
| [Reflex](../crates/myelum-reflex/) | Optional model requests and ranking |

The [dependency firewall](../tools/ci/check_firewall.py) checks the build without default features. The [unsafe boundary check](../tools/ci/check_unsafe_boundary.py) enforces the workspace rules for Rust code.

## Repository map

<a href="myelum-3d-map.html">
  <picture>
    <source media="(max-width: 640px)" srcset="assets/repository-small.svg">
    <img width="100%" src="assets/repository.svg" alt="449 files in Myelum v2.4.0. Memory has 197, CLI 75 and Lens 49.">
  </picture>
</a>

The [v2.4.0 source snapshot](https://github.com/myelum/myelum/tree/v2.4.0) produced 449 mapped files and 1,361 edges. The scanner skipped 30 shell files. Each spoke in the chart represents one mapped file. Its length scales with the square root of the line count, capped at 1,000 lines. Files are grouped by component, then ordered by path.

Download [the HTML map](myelum-3d-map.html) and open it locally in a WebGL2 browser. GitHub displays the source. The HTML renderer can select a subset of edges to stay within its size budget. Use the JSON report for counts across the full scan.

```sh
myelum --offline map --root . --html project-map.html --json > project-map.json
```

The result contains project paths. Inspect it before sharing.

## From task to source

1. `brief` ranks candidate files and finds matching declarations. `--bundle` may add local helpers within the remaining budget.
2. `--engine` can attach project memory and test suggestions. The optional cache window changes the allowance for speculative helpers.
3. `gather` verifies requested intervals against the working files. The session ledger records delivered ranges. `--fresh` forces delivery when earlier output has been lost.
4. `verify` uses NOCI on the tracked diff and builds a candidate test list. Only `--run` requests execution.

See [context selection](CONTEXT.md) for precise limits, receipt lifetime and exit codes.

### Internal Module Boundaries (`myelum-memory`)

Inside `crates/myelum-memory/src/`, strict layer direction prevents storage or I/O details from leaking into domain rules:

| Layer | Directory | Responsibility | Prohibited Dependencies |
| --- | --- | --- | --- |
| Wire contract | `src/contract/` | `RequestV1`, envelopes, error/exit codes, duplicate-key-rejecting JSON parser, RFC 8785 canonical JSON, secret screening, `bytes/4` budget packer, cursors | SQL, filesystem I/O |
| Pure domain | `src/core/` | `ledger`, `heat`, `boot`, `matching`, `query`, `impact_blast`, `impact_gates`, `impact_lines` | SQL, filesystem, harness names, system clock |
| Storage | `src/store/` | Authoritative `engram.db`, per-worktree `cache.db`, root registry, close-lock sidecar fencing | Must not import `src/source/` |
| Source engine | `src/source/` | Root-confined handles (`RootHandle`), `gix` blob hashing, tree-sitter grammars (Rust, JS, TS/TSX, Python, SQL), bounded discovery | Direct ledger mutation |
| Application | `src/app/` | Single `RequestV1` dispatcher (`AppDispatcher`) with injected store, source reader, and `Clock` | Vendor harness types |
| Transport | `src/transport/` | Thin CLI (`engram`) and stdio MCP (`2025-06-18`) decoders into `RequestV1` | Business logic |

## Preflight execution

`myelum preflight` executes entirely in-process with zero subprocess forks (`crates/myelum-cli/src/preflight.rs`). It combines a strict read-only `boot` packet, concurrent `impact --blast` analysis, and optional `rerank-engram` boot-packet reranking into one `myelum.preflight.v1` JSON envelope.

```mermaid
sequenceDiagram
    participant Caller as Caller / Agent Harness
    participant CLI as myelum-cli (preflight)
    participant Guard as myelum-core (config + egress)
    participant Mem as myelum-memory (read-only AppDispatcher)
    participant Ref as myelum-reflex (rerank-engram)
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
            CLI->>Ref: rerank-engram (offline = true)
            Ref-->>CLI: Deterministic local rerank (sockets_dialed = 0)
        else Online with reflex enabled
            CLI->>Ref: rerank-engram (shared timeout_ms)
            Ref->>API: POST Decisions / OpenAI-compatible API
            API-->>Ref: Calibrated scores (or timeout -> deterministic fallback)
            Ref-->>CLI: Filtered boot packet + rerank stats + sockets_dialed
        end
    end

    CLI-->>Caller: myelum.preflight.v1 JSON (boot, impact, route, sockets_dialed, elapsed_ms)
```

### Downstream Composition with `myelum pack`

Once `myelum preflight` returns `impact.callers` and target paths, callers can feed those paths directly into `myelum pack` (`myelum-lens`) for 100% offline, deterministic AST-folded context packaging:

```mermaid
flowchart LR
    PF["myelum preflight --path src/lib.rs"] --> IMP["impact --blast (targets + callers)"]
    PF --> BOOT["Filtered boot memories"]
    IMP --> PACK["myelum pack --target ... --caller ..."]
    PACK --> CTX["Token-budgeted AST skeleton + full targets"]
```

## Storage

### Private Data Directory & Database Separation

All persistent memory state lives under the OS user's private application-data directory (`dirs::data_local_dir()/engram`, overridable via `ENGRAM_DATA_DIR`), created with owner-only permissions (`0700` directories, `0600` files on Unix) and verified on open.

Two distinct SQLite databases exist per project/worktree, each opened on its own connection and transaction and **never** joined via SQLite `ATTACH`:

| Database | Scope | Role & Limits |
| --- | --- | --- |
| `engram.db` | Shared per project | Authoritative append-only snapshot ledger (memories, handoffs, quirks; retains v6 schema compatibility). WAL mode, 512 MiB storage cap (32 MiB reserved WAL headroom), checked on every open. |
| `cache.db` | Disposable per worktree | Derived L2 tree-sitter outline and call-graph index (`PRAGMA application_id = 0x45434143` / `"ECAC"`, format version 5). 256 MiB outline payload cap, 384 MiB total DB+WAL disk cap. Can be rebuilt cleanly at any time. |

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
- **Context-aware boot scoping & snapshot purity**: `crates/myelum-memory/src/core/boot_scope.rs` and `boot_rank.rs` scope unpinned project-tagged memories against active session context (`latestHandoff`, `--focus`, `--tags`) while preserving pinned items, global/safety shields, and leading-preference invariants at full heat priority. `scopedOmitted` counts both scoped pins excluded from global boot and off-topic project-tagged memories omitted by active session scoping. `--snapshot` pinned boots preserve raw snapshot ordering without live `latestHandoff` scoping so historical reads stay reproducible.
- **Commit-time pin admission**: `crates/myelum-memory/src/store/commit_memory.rs` bounds global pins to `1,536` `bytes/4` tokens / `12,288` bytes when adding or growing pins, while grandfathering existing over-cap v6 ledgers for non-pin, unpin, and shrink commits.

## Source packing and log slicing

All core transformation pipelines in `myelum-lens` run 100% in-process with zero ML and zero network access:

### AST-Folded Context Packer (`pack`)

- **Purpose**: Give coding agents full implementation bodies only for explicit edit targets while compressing sibling items and caller files to exact 1-line tree-sitter signatures.
- **Supported grammars**: Rust (`.rs`), TypeScript/TSX (`.ts`, `.mts`, `.cts`, `.tsx`), JavaScript/JSX (`.js`, `.mjs`, `.cjs`, `.jsx`), and Python (`.py`, `.pyi`), with bounded deterministic line folding as a fallback for unsupported text extensions.
- **Target resolution**: Accepts repeatable `--target PATH` (whole file) or `--target PATH:SYMBOL` (including qualified names such as `src/lib.rs:Engine::start`, handling Windows drive prefixes and colon-containing directory names) plus repeatable `--caller PATH` files.
- **Safety & budgeting**: Enforces root confinement (`--root` or canonicalized cwd, rejecting traversal and symlink escapes), caps individual source files at 16 MiB, checks the wall-clock deadline throughout parsing, and assembles sections under a strict `--budget-tokens` limit (`ceil(bytes / 4)`, default `2500`) with targets strictly prioritized over callers. Output is plain `text` or structured `json`.

### Stage-0 CI / Test Log Slicer (`ci-slice`)

- **Purpose**: Reduce multi-megabyte compiler, test, or CI logs into a bounded failure window (`ir.v1` JSON, pretty `json`, or `text`) before handing it to an agent.
- **Streaming & limits**: Streams stdin or a regular file up to 128 MiB with deadline enforcement, strips ANSI/OSC/CR progress noise while preserving diagnostic lines, and caps output to `250` lines and `24,000` bytes by default.
- **Fail-safe short-circuiting**: Marks `stage0_resolved = true` only on unambiguous clean logs (`empty` or verified `clean` with zero unexplained lines and zero truncation) or complete single-error Cargo JSON diagnostics. Truncated streams, malformed escapes, warnings without completion, or partial successes never resolve as clean.

### Bounded File Inspection (`read`)

`myelum-lens` also provides bounded local file reading (`read`, `crates/myelum-lens/src/read.rs`) with line ranges and strict byte/line caps (`12,000` bytes / `100` lines default) and zero network or subprocess invocation.

## Network policy

### Compile-Time & Runtime Egress Firewalls

Reflex requires explicit consent. The default is off. Local consent permits only `127.0.0.1`. Provider settings and a repository trust pin do not grant consent. Check the effective policy with `myelum doctor --explain-egress`.

The following controls can further restrict access.

1. **Cargo feature gate**: `myelum-cli` enables `reflex` by default (`default = ["reflex"]`). Building with `--no-default-features` omits `myelum-reflex` and all HTTP/TLS crates entirely.
2. **Runtime opt-out**: Passing `--no-reflex`, setting `MYELUM_NO_REFLEX=1`, or setting `[reflex] enabled = false` in `myelum.toml` blocks reflex subcommands and switches `myelum preflight` to `local_fallback`.
3. **Offline environment variables**: `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, and `ENGRAM_RERANK_OFFLINE` accept truthy values (`1`, `true`, `yes`, `on`). Non-UTF-8 values fail closed into offline mode.
4. **Repository markers `.engram/no-egress` and `.myelum/no-egress`**: Implemented in `myelum-core/src/egress.rs` and `myelum-reflex/src/egress.rs`. Checks:
   - **Lexical normalized ancestry** up to `.git` (catches symlinks inside a protected repo pointing outside it).
   - **OS-accurate component-by-component resolution** following symlinks *before* collapsing `..`, up to 40 hops (`MAX_SYMLINK_HOPS`), walking ancestors of every intermediate symlink target and final resolved path up to `.git` (catches `/outside/link/../secret` where `link -> /protected/subdir`).
   - **Fail-closed indeterminate handling**: Any `current_dir`, `PWD` validation, symlink loop, or filesystem metadata error returns `SentinelCheck::Indeterminate`, which blocks egress.

### Secret Hygiene & Provider Defaults

- **Home-path redaction**: `myelum_core::scrub_home_paths` replaces `$HOME` and `USERPROFILE` (plus canonicalized targets) with `~` at path boundaries across CLI errors, config errors, and JSON diagnostics.
- **Provider & key isolation (v1.1 provider-agnostic Reflex)**:
  - Supported text providers: `openrouter` (default ZDR Decisions + Chat using `OPENROUTER_API_KEY`), `gemini` (`GEMINI_API_KEY`), and `openai-compatible` (any `/v1/chat/completions` server: OpenAI BYOK `https://api.openai.com/v1`, OpenRouter Chat `https://openrouter.ai/api/v1`, corporate/LiteLLM/Copilot HTTPS gateways with `allow_custom_base_url = true`, or local Ollama / `llama-server` / vLLM on strict loopback `127.0.0.1` / `localhost` / `[::1]`).
  - **BYOK `api_key_env` guard**: `reflex.api_key_env` accepts ONLY an environment variable name (`^[A-Za-z_][A-Za-z0-9_]*$`, max 64 chars) and rejects pasted raw secrets (`sk-...`, `ghp_...`, dashes, whitespace) as well as forbidden `ANTHROPIC_API_KEY` / `anthropic.env`. `myelum doctor` and `myelum config show` report `api_key_env` and boolean `api_key_present` without ever printing a secret value.
  - **Keyless loopback & SSRF protection**: Under `provider = "openai-compatible"`, strict loopback URLs (`http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...`) work out of the box without `allow_custom_base_url` and omit the `Authorization` header when no key is configured, never leaking `OPENAI_API_KEY` or `OPENROUTER_API_KEY` to localhost. Plaintext `http://` on any non-loopback host and URLs containing credentials (`user:pass@`) are always rejected.
  - **Capability-aware OpenAI-compatible payloads (`crates/myelum-reflex/src/openai_compat.rs`)**: Batches `yes_no`, `choice`, and `score` questions into one `response_format: {"type": "json_object"}` `/chat/completions` call, strictly validating every answer's ID, type, option label, and numeric bounds before mapping into `DecisionResponse` (failing closed to `offline_rust` on any parse/schema/HTTP error). Respects `ModelParamProfile` (omitting `temperature` for `gpt-6-luna` / `claude-haiku-5.5` / reasoning models, omitting OpenRouter-only `provider`/`reasoning` fields on non-OpenRouter hosts, and sending `temperature: 0` on generic/local models).
- **Custom gateway protection**: Non-default remote HTTPS endpoints require explicit opt-in via `allow_custom_base_url = true` in `myelum.toml`, `DECIDE_ALLOW_CUSTOM_BASE_URL=1`, or `--allow-custom-base-url`, and resolve keys from `reflex.api_key_env` or `DECIDE_CUSTOM_API_KEY`.
- **Slimmed Reflex surface**: `myelum-reflex` exposes `rerank-engram` only; removed legacy subcommands (`route`, `extract`, `batch-preflight`, `visual-check`) fail closed with exit code `2`.

## Configuration and dispatch

### Unified Configuration (`myelum-core`)

`MyelumConfig::load` resolves one TOML file (max 256 KiB) in strict precedence order:

1. Explicit `--config <PATH>` CLI flag (error if missing)
2. Project-local `./myelum.toml` in the current working directory
3. User-level `~/.config/myelum/config.toml`
4. Built-in defaults

After loading the file, overrides are applied monotonically:

- `offline = true` if enabled by config, `--offline`, `MYELUM_OFFLINE`, `DECIDE_OFFLINE`, `ENGRAM_RERANK_OFFLINE`, or `.engram/no-egress`.
- `reflex_enabled = false` if disabled by config, `--no-reflex`, `MYELUM_NO_REFLEX=1`, or air-gapped compilation.
- Legacy `visual.enabled` in `myelum.toml` remains parsed and trust-gated for config backwards compatibility (defaults to `false`; `--enable-visual` and `visual-check` are removed).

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

- **Unified**: `init`, `tokens`, `brief`, `focus`, `gather`, `resume`, `verify`, `map`, `meter`, `guard`, `noci`, `consent`, `context`, `hook <event>`, `preflight`, `config <show|init>`, `trust`, `doctor`
- **Memory**: `memory <...>`, or direct `boot`, `remember`, `outline`, `impact`, `handoff`, `handoff-save`, `admin`, `mcp`
- **Lens**: `lens <read|log|pack|ci-slice>` (with `log` -> `ci-slice`), or direct `pack`, `ci-slice`, `read`
- **Reflex**: `decide <rerank-engram>`, or direct `rerank` (maps to `rerank-engram`), `rerank-engram`

## Transports and adapters

For deployment instructions, see [Connect an agent](INTEGRATIONS.md).

- **CLI transport (`myelum` / `engram`)**: Recommended default for shell-capable coding agents. Decodes flags into `RequestV1`, runs through `AppDispatcher`, and prints one compact JSON envelope + LF.
- **Stdio MCP server (`engram admin mcp` / `myelum mcp`)**: Implements MCP protocol `2025-06-18` over newline-delimited JSON-RPC (`MAX_MCP_FRAME_BYTES = 2 MiB`, `MAX_RPC_ID_BYTES = 64 bytes`, duplicate-key rejection, strict initialization handshake). Read-only by default; cache refresh requires `--allow-cache-refresh` and ledger mutation requires `--allow-write`. Explicit `--root` stays strictly confined to one root; without `--root`, runs in fail-closed dynamic multi-root mode, always advertising enabled tools (with optional `root`) and resolving registered roots via `arguments.root`, `initialize` `rootUri`/`workspaceFolders`, MCP `roots/list`, or startup `cwd`.
- **Thin opt-in adapters (`adapters/`)**:
  - `adapters/claude-code/`: Shell boot/handoff/match/checkpoint hooks (`engram-context.sh`, `engram-handoff-start.sh`, `engram-match.sh`, `engram-hook.sh`) plus the standalone portable Python ELR hook (`engram-elr-context.py`).
  - `adapters/antigravity/`: Symlinked plugin (`hooks.json`, `plugin.json`, and `adapters/antigravity/hooks/` scripts `post_tool.sh`, `pre_invocation.sh`, `stop.sh`) for file notes, auto-init, and auto-checkpoints.
  - `adapters/pi/`: TypeScript extensions (`engram-context.ts`, `engram-match.ts`).
  - `adapters/grok-build/`: Normalized Terminal UI (`hooks.tui.json`) and Agents Window (`hooks.agents.json`) hooks.
  - **Codex**: CLI, MCP and an optional [prompt hook](../adapters/codex/README.md).
