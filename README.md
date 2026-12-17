<p align="center">
  <picture>
    <source media="(max-width: 640px)" srcset="docs/assets/myelum-small.svg">
    <img src="docs/assets/myelum.svg" alt="myelum · Local context for coding agents" width="100%">
  </picture>
</p>

**Disclosure** · Built with AI using [Claude](https://claude.com/product/claude-code), [Codex](https://openai.com/codex/) and [Antigravity](https://antigravity.google/).

<p align="center">
  <a href="docs/USER-GUIDE.md#install">Install</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="docs/INTEGRATIONS.md">Connect an agent</a> ·
  <a href="https://github.com/myelum/myelum/releases/latest">Releases</a> ·
  <a href="https://github.com/myelum/myelum/actions/workflows/ci.yml">CI</a>
</p>

# Why I built Myelum

I built this for my own projects. I’d ask one coding agent to write a fix and another to review it. The reviewer would suggest something we’d already tried, and there I was, digging through an old chat to find out why it hadn’t worked.

I wanted to save that explanation once and have it follow the project. In the [first release](release-notes/1.1.0.md), I put three tools into one Rust CLI. Engram kept the notes, Lens pulled out the relevant code, and Reflex helped pick which notes to show the agent.

Now I can [leave a task half-finished](docs/CONTEXT.md#resume-a-session) in Codex and pick it up in Antigravity. I get the last decision, what we tried and what to do next. Myelum also checks the files I linked to the handoff, so I know when to take a second look at an old conclusion.

## How much did that save?

At first I thought I’d cut the context I sent to Codex by **80.7%**. Then I counted the code Codex went back for. Across [261 comparisons in six of my projects](docs/BENCHMARKS.md#my-december-log), those extra reads added 386,720 tokens. That brought the reduction down to **47.6%** compared with reading full files and the original session notes.

A shorter prompt can still mean a longer evening. In an [earlier test with eight models](docs/BENCHMARKS.md#historical-coding-study--v130), tasks that finished in both runs used 36% to 46% fewer prompt tokens with Myelum. Seven of the eight models took longer overall.

## Quick start

Myelum stores project memory locally. You can run this example offline without a model or API key.

[Download a binary](https://github.com/myelum/myelum/releases/latest) for Linux or Windows, or [build from source](docs/USER-GUIDE.md#from-source). Run this example in a POSIX shell. It creates a temporary folder with a two-line file. No repository, index or Python installation is required.

```sh
(
  set -e
  dir=$(mktemp -d)
  cd "$dir"
  cat >cart.py <<PY
def total(p, q):
    return p * q
PY
  for i in 1 2; do
    myelum gather \
      --session r \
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

Run these commands at the root of your Git repository. The first command registers the worktree and builds a local index. On subsequent visits, start with `resume`.

```sh
myelum init
myelum resume
myelum verify
```

[Save a handoff](docs/USER-GUIDE.md#project-memory) to leave a decision and a next step for the next session. `resume` checks saved file evidence when available. `verify` suggests tests for the current change and runs them only when requested.

## Choose a workflow

| If you need to… | Start here |
| --- | --- |
| Find a definition from names in a task | [`brief` and adaptive bundles](docs/CONTEXT.md#find-source-from-a-task) |
| Read one symbol, several files, or a specific line range | [`focus` and `gather`](docs/CONTEXT.md#read-related-code) |
| Share decisions between active sessions | [Incremental sync over CLI and MCP](docs/SYNC.md) |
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

[Release notes](release-notes/2.4.2.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Benchmarks](docs/BENCHMARKS.md)

Myelum takes its name from myelin, the insulating sheath around nerve fibres.

## License

Choose either [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE).
