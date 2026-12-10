# myelum

**Local memory and token-budgeted code context for AI coding agents. One Rust binary, no cloud required.**

`myelum` keeps your project's invariants, decisions and session handoffs in local SQLite, and packs the code an agent needs with tree-sitter folding under a token budget you set.
Add a `.engram/no-egress` file to a repository and `myelum` makes no network calls for it, failing closed when it cannot tell.

[![Release](https://img.shields.io/github/v/release/myelum/myelum)](https://github.com/myelum/myelum/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Rust](https://img.shields.io/badge/rust-1.99%2B%20(edition%202024)-orange)](Cargo.toml)
[![Air-gapped build](https://img.shields.io/badge/air--gapped%20build-0%20HTTP%2FTLS%20crates-brightgreen)](#zero-egress-and-air-gap-guarantee)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/myelum-overview-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/myelum-overview-light.svg">
  <img alt="Without myelum, full caller files, CI logs and prose rules are pasted into the prompt. With myelum, Memory, Lens and optional Reflex supply a compact prompt inside a token budget. Measured on v1.3.0: 36% to 46% fewer prompt tokens and 29% to 40% lower Claude API cost." src="docs/assets/myelum-overview-light.svg" width="100%">
</picture>

## Quick start

### Install

Prebuilt binaries for Linux x86_64, Linux ARM64 and Windows x86_64 are on [GitHub Releases](https://github.com/myelum/myelum/releases/latest).

**Linux:**

```sh
VER=2.0.0
TARGET=x86_64-unknown-linux-gnu   # ARM64: aarch64-unknown-linux-gnu
BASE=https://github.com/myelum/myelum/releases/download/v$VER
curl -fsSLO "$BASE/myelum-$VER-$TARGET.tar.gz" &&
curl -fsSLO "$BASE/SHA256SUMS.txt" &&
sha256sum -c SHA256SUMS.txt --ignore-missing &&
tar -xzf "myelum-$VER-$TARGET.tar.gz" &&
install -Dm755 myelum ~/.local/bin/myelum
```

**Windows (PowerShell):**

```powershell
$ver = "2.0.0"
$asset = "myelum-$ver-x86_64-pc-windows-msvc.zip"
$base = "https://github.com/myelum/myelum/releases/download/v$ver"
Invoke-WebRequest "$base/$asset" -OutFile $asset
Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile "SHA256SUMS.txt"
$expected = (Select-String -Path "SHA256SUMS.txt" -Pattern "\b$([regex]::Escape($asset))$").Line.Split()[0].ToLower()
$actual = (Get-FileHash $asset -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA-256 mismatch: expected $expected, got $actual" }
Expand-Archive $asset -DestinationPath "$env:LOCALAPPDATA\myelum\bin" -Force
# Add %LOCALAPPDATA%\myelum\bin to your PATH.
```

**From source** (Rust 1.99 or newer):

```sh
git clone https://github.com/myelum/myelum.git && cd myelum
cargo install --path crates/myelum-cli --locked

# Or the air-gapped build, with no HTTP or TLS crates compiled in:
cargo install --path crates/myelum-cli --locked --no-default-features
```

<details>
<summary>Or let your coding agent install it (copy this prompt)</summary>

```text
Install and verify myelum v2.0.0 on this machine and set it up for the current repository:
1. Detect OS and CPU architecture. Download the matching v2.0.0 archive and SHA256SUMS.txt from https://github.com/myelum/myelum/releases/tag/v2.0.0, or build with `cargo install --path crates/myelum-cli --locked` if none matches. Verify the SHA-256 checksum before extracting.
2. Install `myelum` into `~/.local/bin` and make sure it is on PATH. Create symlinks `engram`, `engram-lens` and `decide` pointing to it.
3. Run `myelum --version` and `myelum doctor --explain-egress`, and tell me what can leave this machine.
4. Only if no user config exists, run `myelum config init --path ~/.config/myelum/config.toml`. Never overwrite one. Do not create or trust a project-local `./myelum.toml` without showing me its sensitive keys first.
5. In this Git repository, run `myelum memory admin init` and `myelum memory admin index --all`, then `myelum --offline preflight --path <main-file> --pack --compact`, and report the result.
```

</details>

### Try it in any repo

Replace `src/lib.rs` with one of your own files.

```sh
myelum memory admin init && myelum memory admin index --all     # register the repo, index symbols
myelum context --path src/lib.rs --budget 4000 --line-numbers   # memory + callers + packed code
myelum memory --read-only boot                                  # what a fresh session should know
```

Then pin a rule your agent must not break, so later `context` and `boot` calls carry it:

```sh
myelum memory remember --kind invariant --pin \
  --title "Layer boundary" \
  --text "storage must never import transport; shared helpers live in core."
```

## What it does

`myelum` is the single entry point: one binary instead of wiring up separate `engram`, `engram-lens` and `decide` tools.

| Pillar | Commands | What your agent gets |
| --- | --- | --- |
| **Memory** | `myelum memory`, or `engram` | A SQLite ledger plus a per-worktree symbol index: pinned invariants, decisions, session handoffs, Q16 heat-diffusion blast radius (`myelum impact --blast <path>`), reverse fault localization (`--reverse --error-symbol`), and a stdio MCP server. |
| **Lens** | `myelum lens`, `myelum pack`, `myelum ci-slice` | Offline, deterministic, no ML. Submodular foveated tree-sitter folding with Ranvier outlines, change-aware packing (`--since <rev>`), opt-in line numbers (`--line-numbers`), and CI failure log slicing. |
| **Guard** | `myelum guard antibodies`, `myelum guard loop-check` | Offline safety-invariant diff/repo screening (zero false positives on clean HEAD) and edit doom-loop detection via alpha-renamed patch IoR and integer CBF barriers. |
| **Map** | `myelum map --html` | Offline deterministic 3D Poincare disk x altitude repository map with Tarjan SCCs, 32-byte LBVH, and self-contained `< 60 KiB` WebGL2 HTML (zero external URLs). |
| **Reflex** (optional) | `myelum decide`, `myelum rerank` | Fast boot-memory reranking through OpenRouter, Gemini or any OpenAI-compatible endpoint, including keyless Ollama, `llama-server` or vLLM on loopback. |

Targets stay full when the budget allows. If it is too tight, `pack` folds or clips them and says so.

```sh
# Keep what the last commit changed; unrelated functions fold to one line
myelum pack --target src/lib.rs --caller src/main.rs --since HEAD~1 --budget-tokens 2500

# Turn a long test log into a short structured failure report
cargo test 2>&1 | myelum ci-slice --format ir
```

Existing `engram`, `engram-lens` and `decide` scripts keep working, because `myelum` dispatches on `argv[0]`:

```sh
for name in engram engram-lens decide; do ln -sf ~/.local/bin/myelum ~/.local/bin/$name; done
```

## Use with Claude Code, Codex, Cursor and Pi

Register the repository first (`myelum memory admin init`). In an unregistered directory the hooks stay silent and the MCP server lists no tools.

**Claude Code, native hooks.** Merge into `~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [{ "type": "command", "command": "myelum --offline hook preflight" }] }
    ],
    "PostToolUse": [
      {
        "matcher": "Read|Edit|Write|MultiEdit",
        "hooks": [{ "type": "command", "command": "myelum hook match" }]
      }
    ]
  }
}
```

`hook preflight` adds pinned and recent memories at session start. `hook match` adds the notes about a file when the agent reads or edits it. Remove `--offline` only if you want Reflex to rerank the memories through your provider.

**MCP server** (it cannot change the ledger unless you add `--allow-write`):

```sh
claude mcp add --scope user myelum -- myelum memory mcp --allow-cache-refresh
codex mcp add myelum -- myelum memory mcp --allow-cache-refresh
pi mcp add myelum -- myelum memory mcp --allow-cache-refresh
```

- **Codex:** the CLI and the MCP server are all it needs.
- **Pi:** extensions for boot context and file notes are in [adapters/pi](adapters/pi).
- **Cursor:** there is no dedicated adapter. Point `.cursor/mcp.json` at the same server command, and add `--root <repo>` if it lists no tools. The project's tests do not cover this path.
- **Antigravity and Grok Build:** plugin and hook files ship in [adapters](adapters).

The script adapters (Pi, Antigravity, Grok Build) call `engram`, so create the symlinks above first.

Full setup: [adapters/README.md](adapters/README.md) and the [user guide](docs/USER-GUIDE.md#4-agent-harness-integration).

## Zero-egress and air-gap guarantee

**Without an API key, or with `--offline`, `MYELUM_OFFLINE=1`, `DECIDE_OFFLINE=1` or a `.engram/no-egress` file, zero bytes leave your machine through `myelum`.** Your coding agent still talks to its own model provider; this guarantee covers `myelum`.

Know this:

- **A key already in your environment counts.** Reflex is enabled by default. When a provider key is available and nothing says offline, `preflight`, `hook preflight` and `rerank` call that provider. Memory, `context`, `pack`, `ci-slice` and `read` never do. To switch Reflex off, pass `--no-reflex`, set `MYELUM_NO_REFLEX=1` or set `[reflex] enabled = false`.

Stronger guarantees when you need them:

- **Compile it out.** `--no-default-features` drops `myelum-reflex` and every HTTP and TLS crate. CI fails if `cargo tree` finds `ureq`, `rustls`, `webpki`, `reqwest` or `hyper`:

  ```sh
  TREE="$(cargo tree -p myelum-cli --no-default-features --locked)" &&
    ! printf '%s\n' "$TREE" | grep -qE 'ureq|rustls|webpki|reqwest|hyper' &&
    echo "OK: zero HTTP/TLS crates"
  ```

- **Fail closed.** The offline switches and the sentinel are checked before keys are read, DNS is resolved or a socket is opened.
- **Trust pinning.** A cloned repository's `myelum.toml` cannot redirect your endpoint or key until you review it and run `myelum trust`, which pins its SHA-256.
- **See for yourself.** `myelum doctor --explain-egress` prints the resolved provider, endpoint, config sources, trust state and sentinel walk.

## Measured benchmarks

**36% to 46% fewer prompt tokens across 8 tested models** in an isolated A/B, with identical system rules in both arms (0% system-prompt confound). Claude API cost fell **29% to 40%**, with equal quality scores on Sonnet and Opus (39.15/40 in both arms).

As for myelum's own overhead, memory, Lens, `hook match` and `--offline hook preflight` run locally with zero cloud calls ($0.00 API cost), while optional Reflex reranking with your own key typically processes about 3K tokens per call (under $0.001 on small routing models).

| Claude model (medium) | Score, raw -> myelum (/40) | Prompt tokens | API cost | Wall time |
| --- | --- | ---: | ---: | --- |
| Sonnet 5.5 | 39.15 -> 39.15 | -45.89% | -40.27% | 37.3s -> 49.7s |
| Opus 5.5 | 39.15 -> 39.15 | -45.80% | -35.85% | 49.3s -> 80.7s |
| Haiku 5.5 | 39.15 -> 38.35 | -44.79% | -29.11% | 62.8s -> 81.0s |

The trade-offs, up front:

- This is v1.3.0 on four single-turn, zero-tool coding tasks. It is not a full agent session.
- Wall time went **up** on 7 of the 8 models. Quality was the same on 3, higher on 2 and lower on 3 (by 0.80 to 1.58 points of 40).
- One cause: packed blocks had range headers but no per-line numbers, so on the line-exact audit task the Claude models spent roughly twice the completion and thinking tokens counting lines. v1.3.1 adds opt-in `--line-numbers` to address that directly. The A/B has not been re-run with it.

Offline CLI latency (v1.3.0, Linux x86_64 release build, median of 20 runs):

| Command | Median |
| --- | ---: |
| `myelum hook match` | 0.78 ms |
| `myelum memory --read-only boot` | 2.8-3.7 ms |
| `myelum hook preflight` | 3.6 ms |
| `myelum context` | 8.4 ms |
| `myelum preflight --offline --pack` | 8.7 ms |
| All preprocessing for the four A/B tasks | 31.9 ms total |

Methodology, all 8 models, caveats and the script to reproduce the latencies: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## How it was built

`myelum` is mainly AI-built. Its author steered it using AI coding harnesses, primarily **Antigravity**, alongside **Codex** and **Claude**, with cross-model adversarial reviews and automated verification:

- 900 workspace Rust tests (+ 97 air-gapped `--no-default-features` tests) and 13 Python adapter tests.
- `#![forbid(unsafe_code)]` in `core`, `lens`, `reflex` and `cli`. `myelum-memory` is the exception: it uses `unsafe` for a few SQLite C-API durability controls and deadlines.
- A CI gate with rustfmt, clippy with warnings denied, `cargo deny` and the air-gap dependency check.

The name comes from the myelin sheath, which lets nerve signals jump to their destination instead of leaking along the way.

## Documentation

- [User guide](docs/USER-GUIDE.md): installation, configuration, workflows, harness integration, troubleshooting.
- [Architecture](docs/ARCHITECTURE.md): crate firewall, storage invariants, packing, egress boundary.
- [Benchmarks](docs/BENCHMARKS.md): latency and A/B results with their caveats.
- [Contributing](CONTRIBUTING.md): setup, quality gate, crate boundaries, pull requests.
- [Security](SECURITY.md): how to report a vulnerability, and what is protected.

## License

Dual-licensed under either the [Apache License 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT), at your option.
