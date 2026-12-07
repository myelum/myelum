# myelum — Unified Rust Workspace Agent Instructions

## Workspace Architecture & Dependency Firewall

- `crates/myelum-core/` — Pure shared core (`#![forbid(unsafe_code)]`, zero SQL, zero HTTP). Shared `MyelumConfig`, `.engram/no-egress` guard, and home-path redaction.
- `crates/myelum-memory/` — Local SQLite project memory, verified code outlines, impact blast radar, closed-loop telemetry & `preflight-diff` (`engram` lib/bin, zero HTTP deps).
- `crates/myelum-lens/` — Deterministic, zero-ML, zero-HTTP bounded inspection, `ci-slice`, and AST-folded context packer `pack` (`engram_lens` lib / `engram-lens` bin, `#![forbid(unsafe_code)]`).
- `crates/myelum-reflex/` — System-1 Decisions API client, `route`, `rerank`, `extract`, `batch-preflight`, and opt-in `visual-check` (`engram_reflex` lib / `decide` bin, `#![forbid(unsafe_code)]`). **ONLY crate permitted to depend on `ureq`.**
- `crates/myelum-cli/` — Unified `myelum` multi-call binary (`#![forbid(unsafe_code)]`). Optional Cargo feature `reflex` (enabled by default). Building with `--no-default-features` MUST compile cleanly with zero `ureq`/`rustls` crates in `cargo tree`.
- `adapters/` — Thin optional harness adapters (Claude Code, Pi, Antigravity, Grok Build). Zero vendor types in Rust.

## Quality Gate

Run before every commit or merge:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p myelum-cli --no-default-features --all-targets -- -D warnings
cargo nextest run --workspace
cargo test -p myelum-cli --no-default-features
cargo deny check
```

Air-gapped firewall verification:

```sh
cargo tree -p myelum-cli --no-default-features | grep -E 'ureq|rustls|webpki|reqwest|hyper' && exit 1 || true
```

## Size Limits

Keep product Rust files `<= 450` lines (hard 600); inline `#[cfg(test)]` modules are exempt.
