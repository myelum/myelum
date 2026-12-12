# Myelum External Unseen-Commit Replay Harness

Zero-dependency Python 3 harness reproducing the 8-repository / 800-case unseen commit evaluation
for `myelum impact --blast` alongside the permanent Git co-change oracle.

## Guarantees

1. **Read-only source clones:** Clones each repository via `git clone --no-hardlinks` into an
   isolated temporary directory with its own private `ENGRAM_DATA_DIR` (`0700`), preserving full
   local packfile speed while never mutating `--repos-dir`, and scrubs `GIT_*` and `*_API_KEY`
   environment variables.
2. **Honest denominators:** Commits are selected BEFORE invoking Myelum (or loaded from a pinned
   JSONL manifest). Failed or empty predictions stay in the denominator with recall `0.0`.
3. **Permanent Git oracle:** Last 100 non-merge commits touching the seed, source-extension
   filtered (`.py`, `.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`), skipping commits with `> 30`
   source files, `1 / len(files)` weighting over regular files existing at the parent commit.
4. **Statistical reporting:** Computes macro recall@5, macro recall@10, MRR, test/production
   recall@10, within-repo paired bootstrap 95% CI, repo-cluster bootstrap 95% CI,
   freshness / `callerCoverage` distributions, and p50/p95 wall latency.

## Usage

```sh
python3 tools/external_eval/replay.py \
  --myelum-bin /path/to/myelum \
  --repos-dir /path/to/cloned-repos \
  --out-jsonl /tmp/cases.jsonl \
  --out-summary /tmp/summary.json
```

Run unit tests:

```sh
python3 -m unittest discover -s tools/external_eval -v
```
