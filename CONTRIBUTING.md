# Contributing to Myelum

Bug reports, fixes and focused improvements are welcome. For anything security related, read [SECURITY.md](SECURITY.md) first and do not open a public issue with details.

## Local setup

Install the following tools before running the checks.

- Rust 1.99 or newer (edition 2024), with `rustfmt` and `clippy`.
- [`cargo-nextest`](https://nexte.st/) and [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny).
- Git, plus Python 3 for the adapter tests.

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

Use the [architecture guide](docs/ARCHITECTURE.md) to trace dependencies across the workspace.

| Crate | Owns | Must not |
| --- | --- | --- |
| `crates/myelum-core` | Configuration, trust, egress checks, redaction and token counting | Use SQL or HTTP, or contain `unsafe` |
| `crates/myelum-syntax` | Grammar adapters shared by Memory and Lens | Infer declarations from line prefixes or contain `unsafe` |
| `crates/myelum-noci` | Integer diff scoring and triage | Add external dependencies, use floating-point scoring or read the environment |
| `crates/myelum-memory` | SQLite ledger, symbol index, blast radius, handoffs, MCP | Depend on HTTP crates |
| `crates/myelum-lens` | Deterministic `read`, `ci-slice`, and AST-folded `pack` | Use ML or HTTP crates, or contain `unsafe` |
| `crates/myelum-reflex` | Boot-memory reranking (`rerank-engram`) | Contain `unsafe`. It is the **only** crate allowed to depend on `ureq` |
| `crates/myelum-cli` | The `myelum` multi-call binary, with `reflex` as an optional default feature | Contain `unsafe`, or fail to build with `--no-default-features` |

## Implementation rules

- Harness-specific code lives in `adapters/`. No vendor types in Rust.
- Inside `myelum-memory`, keep the layer direction (`contract`, `core`, `store`, `source`, `app`, `transport`) described in the architecture document.
- Keep product Rust files at 450 lines or fewer (600 is the hard limit). Inline `#[cfg(test)]` modules do not count.
- Offline behavior fails closed. If a change cannot tell whether egress is allowed, it must block it.

## Documentation changes

Run the examples from the directory named in the guide. Test commands that save state with a temporary ledger. Keep sample output short enough to compare with the command that produced it.

Check relative links and heading anchors in the rendered page. For diagrams, include a text equivalent, check both light and dark backgrounds, and verify the narrow layout. Identify the source revision and units for every measured figure.

## Pull requests

- Branch from `main` and keep one concern per pull request.
- Add or update tests for behavior changes. For a bug fix, include a test that fails without the fix.
- Keep default output stable. Put new output formats behind a flag.
- Update [docs/USER-GUIDE.md](docs/USER-GUIDE.md) when a command or flag changes.
- Quote performance and token numbers only from [docs/BENCHMARKS.md](docs/BENCHMARKS.md). New numbers come with the way to reproduce them.
- Never commit secrets, real credentials, personal data or local filesystem paths, including in fixtures and logs.
- Use short [Conventional Commits](https://www.conventionalcommits.org/) subjects, such as `fix(lens): keep CR bytes in numbered blocks`.
- Say in the description what you ran and what passed, and what you could not test.
