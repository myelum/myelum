# Contributing to myelum

Bug reports, fixes and focused improvements are welcome. For anything security related, read [SECURITY.md](SECURITY.md) first and do not open a public issue with details.

## Local setup

You need:

- Rust 1.99 or newer (edition 2024), with `rustfmt` and `clippy`.
- [`cargo-nextest`](https://nexte.st/) and [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny).
- Git, plus Python 3 for the adapter tests.
- For the full `lens` integration tests, the command line backends CI installs: `rg`, `fd`, `eza`, `dust`, `tokei`, `ast-grep`, `jaq`, `difft`, `sd`, `pdfinfo` and `pdftotext`. `myelum lens doctor` shows which ones you have.

```sh
git clone https://github.com/myelum/myelum.git
cd myelum
cargo build --locked
cargo run -p myelum-cli -- --help
```

Keep `CARGO_TARGET_DIR` out of `/tmp` and `~/.cache`. Some `init --auto` tests create fixtures inside the target directory, and `myelum` treats those locations as scratch space.

## Quality gate

Run all of this before you commit. CI runs it on every pull request.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p myelum-cli --no-default-features --all-targets -- -D warnings
cargo nextest run --workspace
cargo test -p myelum-cli --no-default-features
cargo deny check
python3 -m unittest discover -s adapters/claude-code -p 'test_*.py' -v
```

Then confirm the air-gapped build still pulls in no HTTP or TLS crates:

```sh
TREE="$(cargo tree -p myelum-cli --no-default-features --locked)" &&
  ! printf '%s\n' "$TREE" | grep -qE 'ureq|rustls|webpki|reqwest|hyper' &&
  echo "OK: zero HTTP/TLS crates"
```

If you change anything under `adapters/`, also run the shell and Pi checks in [adapters/README.md](adapters/README.md#verification).

## Architecture boundaries

These are rules, not preferences. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the full picture.

| Crate | Owns | Must not |
| --- | --- | --- |
| `crates/myelum-core` | Shared config, trust pinning, the no-egress guard, home-path redaction | Use SQL or HTTP, or contain `unsafe` |
| `crates/myelum-memory` | SQLite ledger, symbol index, blast radius, `preflight-diff`, telemetry, MCP | Depend on HTTP crates |
| `crates/myelum-lens` | Deterministic inspection, `ci-slice`, `pack` | Use ML or HTTP crates, or contain `unsafe` |
| `crates/myelum-reflex` | Routing, reranking, extraction, `visual-check` | Contain `unsafe`. It is the **only** crate allowed to depend on `ureq` |
| `crates/myelum-cli` | The `myelum` multi-call binary, with `reflex` as an optional default feature | Contain `unsafe`, or fail to build with `--no-default-features` |

Also:

- Harness-specific code lives in `adapters/`. No vendor types in Rust.
- Inside `myelum-memory`, keep the layer direction (`contract`, `core`, `store`, `source`, `app`, `transport`) described in the architecture document.
- Keep product Rust files at 450 lines or fewer (600 is the hard limit). Inline `#[cfg(test)]` modules do not count.
- Offline behavior fails closed. If a change cannot tell whether egress is allowed, it must block it.

## Pull requests

- Branch from `main` and keep one concern per pull request.
- Add or update tests for behavior changes. For a bug fix, include a test that fails without the fix.
- Keep default output stable. Put new output formats behind a flag.
- Update [docs/USER-GUIDE.md](docs/USER-GUIDE.md) when a command or flag changes.
- Quote performance and token numbers only from [docs/BENCHMARKS.md](docs/BENCHMARKS.md). New numbers come with the way to reproduce them.
- Never commit secrets, real credentials, personal data or local filesystem paths, including in fixtures and logs.
- Use short [Conventional Commits](https://www.conventionalcommits.org/) subjects, such as `fix(lens): keep CR bytes in numbered blocks`.
- Say in the description what you ran and what passed, and what you could not test.
