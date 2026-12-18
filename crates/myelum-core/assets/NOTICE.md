# Third-Party Vocabulary Assets Notice

This directory contains BPE merge vocabulary tables vendored for offline,
build-time compilation into Myelum's `.mbt` v1 binary table format.

## Upstream Provenance

- Upstream project: OpenAI `tiktoken` (`o200k_base`, `cl100k_base`)
- Vendored source package: `tiktoken-rs` v0.12.1 (`license = "MIT"` in crate `Cargo.toml` and `README.md`)
- Verification: `crates/myelum-core/build.rs` verifies the exact pinned SHA-256 digests below before compiling `.mbt` tables.

## Pinned Asset Digests (SHA-256)

| File | SHA-256 |
| --- | --- |
| `o200k_base.tiktoken` | `446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d` |
| `cl100k_base.tiktoken` | `223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7` |

## MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
