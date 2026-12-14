# myelum - Unified Rust Workspace Agent Instructions

## Workspace Architecture & Dependency Firewall

- `crates/myelum-core/`: Pure shared core (`#![forbid(unsafe_code)]`, zero SQL, zero HTTP). Shared `MyelumConfig`, `.engram/no-egress` guard, and home-path redaction.
- `crates/myelum-memory/`: Local SQLite project memory, verified code outlines, impact blast radar, and session handoffs (`engram` lib/bin, zero HTTP deps).
- `crates/myelum-lens/`: Deterministic, zero-ML, zero-HTTP bounded inspection, `ci-slice`, and AST-folded context packer `pack` (`engram_lens` lib / `engram-lens` bin, `#![forbid(unsafe_code)]`).
- `crates/myelum-reflex/`: System-1 Decisions API client and `rerank-engram` boot-packet reranker (`engram_reflex` lib / `decide` bin, `#![forbid(unsafe_code)]`). **ONLY crate permitted to depend on `ureq`.**
- `crates/myelum-noci/`: Pure-integer, zero-dependency, `#![forbid(unsafe_code)]` Noci diff defect-risk and exact BnB triage engine (Valence v2 core, zero floats, zero HTTP/FS/env reads).
- `crates/myelum-cli/`: Unified `myelum` multi-call binary (`#![forbid(unsafe_code)]`). Optional Cargo feature `reflex` (enabled by default). Building with `--no-default-features` MUST compile cleanly with zero `ureq`/`rustls` crates in `cargo tree`.
- `adapters/`: Thin optional harness adapters (Claude Code, Pi, Antigravity, Grok Build). Zero vendor types in Rust.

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

Keep first-party product Rust files `<= 450` lines (hard 600); inline `#[cfg(test)]` modules are exempt.

Recorded vendored-engine exceptions (`crates/myelum-noci/src/`, upstream `valence-v2 @ 1bd45db` / `engram-perf @ 2e51005`, kept structurally aligned with upstream for bit-exact parity and diff auditability, hardened to `#![forbid(unsafe_code)]` with zero external dependencies and zero process-environment access):

- `crates/myelum-noci/src/s4.rs` (1,827 lines): S4 quantized diff-structure feature extractor
- `crates/myelum-noci/src/novel.rs` (1,680 lines): unified diff tokenizer & bounded feature scanner
- `crates/myelum-noci/src/compat.rs` (1,042 lines): v1.0/v1.1 184-dim feature extraction compatibility layer
- `crates/myelum-noci/src/intern.rs` (1,021 lines): reusable `Workspace` & symbol/bitset interning tables
- `crates/myelum-noci/src/model.rs` (978 lines): `VALENCE1` binary weight codec & validation
- `crates/myelum-noci/src/v05.rs` (725 lines): wave-64 spectral/structural feature accumulators
- `crates/myelum-noci/src/tables.rs` (654 lines): static language keyword/guard/verb lookup tables
- `crates/myelum-noci/src/infer.rs` (529 lines): fixed-point MLP, ODT forest, & BnB triage inference
