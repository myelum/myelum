<p align="center">
  <picture>
    <source media="(max-width: 640px)" srcset="docs/assets/myelum-small.svg">
    <img src="docs/assets/myelum.svg" alt="myelum · Local context for coding agents" width="100%">
  </picture>
</p>

<p align="center">
  <a href="docs/USER-GUIDE.md#install">Install</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="docs/INTEGRATIONS.md">Connect an agent</a> ·
  <a href="https://github.com/myelum/myelum/releases/latest">Releases</a> ·
  <a href="https://github.com/myelum/myelum/actions/workflows/ci.yml">CI</a>
</p>

# Give your agent the code that changed

**Myelum** is a local Rust CLI for coding agents. Ask for a function, save a project decision, or pick up an unfinished change. Myelum checks the working tree before reusing a previous read. The core workflow runs offline without a model or API key.

## Quick start

[Download a binary](https://github.com/myelum/myelum/releases/latest) for Linux or Windows, or [build from source](docs/USER-GUIDE.md#from-source). Run this example in a POSIX shell. It creates a temporary folder with a two-line file. No repository, index or Python installation is required.

```sh
(
  cd "$(mktemp -d)" || exit 1
  cat > cart.py <<'PYTHON'
def total(p, q):
    return p * q
PYTHON
  for pass in 1 2; do
    myelum --offline gather \
      --session review \
      cart.py:total
  done
)
```

The first read returns the function with its file and line range. The second returns `=` and the verified range if the bytes still match. After an edit the next read includes the new code.

<picture>
  <source media="(max-width: 640px)" srcset="docs/assets/reads-small.svg">
  <img src="docs/assets/reads.svg" width="100%" alt="Example with cart.py. The first read returns total, an identical read returns = 1:2, and an edit returns the new function.">
</picture>

[Try the edit](docs/USER-GUIDE.md#try-a-repeat-read) to see the third result. **After a context reset**, pass `--fresh` or start a new session. A previous delivery does not prove that the agent still has the text.

## Pick up a task

Run these commands from the root of your own Git repository. `init` registers the worktree and builds a local index. The handoff is an explicit note for the next session.

```sh
myelum --offline init
myelum --offline handoff-save \
  --summary "Checked totals" \
  --next-step "Test returns"
myelum --offline resume
```

`resume` shows the last open handoff and checks saved file evidence when available. Run `myelum --offline verify` to see which tests the current change may affect. It only plans the checks unless you request execution.

## Choose a workflow

| If you need to… | Start here |
| --- | --- |
| Find a definition from names in a task | [`brief` and adaptive bundles](docs/CONTEXT.md#find-source-from-a-task) |
| Read one symbol, several files, or a specific line range | [`focus` and `gather`](docs/CONTEXT.md#read-related-code) |
| Restore a decision and check its evidence | [Engram memory and handoffs](docs/CONTEXT.md#resume-a-session) |
| Trace callers or shorten a failure log | [Impact analysis and Lens](docs/USER-GUIDE.md#everyday-workflows) |
| Screen a diff and select tests | [Guard and NOCI](docs/CONTEXT.md#plan-tests) |
| Compare complete sessions, including cache costs | [Measurement guide](docs/BENCHMARKS.md) |
| Connect Codex, Antigravity, Claude Code, Pi or Grok Build | [Hooks and MCP](docs/INTEGRATIONS.md) |

## What stays local

Project memory lives in SQLite. The index is separate and can be rebuilt. Reflex, the optional model-assisted reranker, requires explicit consent. Use `--offline` for a single invocation or choose the [offline build](docs/USER-GUIDE.md#install) to omit Reflex and its HTTP and TLS dependencies.

Your agent controls what it sends to its own provider. Review the [configuration guide](docs/USER-GUIDE.md#configuration) before enabling integrations.

## Explore the repository

<a href="docs/ARCHITECTURE.md#repository-map">
  <picture>
    <source media="(max-width: 640px)" srcset="docs/assets/repository-small.svg">
    <img width="100%" src="docs/assets/repository.svg" alt="449 files in Myelum v2.4.0. Memory has 197, CLI 75 and Lens 49.">
  </picture>
</a>

Each spoke represents one mapped file. Longer spokes indicate more lines of code. [Explore the interactive map](docs/ARCHITECTURE.md#repository-map) or [trace the Rust dependencies](docs/ARCHITECTURE.md#crate-boundaries).

## Project

[Release notes](release-notes/2.4.0.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Benchmarks](docs/BENCHMARKS.md)

The project is directed by [trykA123](https://github.com/trykA123), with AI-assisted implementation and review using Antigravity, Claude, Codex and Gemini. The name comes from myelin, the insulating sheath around nerve fibres.

## License

Choose either [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE).
