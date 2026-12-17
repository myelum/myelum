# Context Policy (adapters/meter)

Opt-in contextual extension to [COST_POLICY.md](COST_POLICY.md) built from `context_signals.py`, `feedback.py --contextual`, `cost_policy.py`, and `learned_brief.py --features`. Contextual gating has no implicit activation, no automatic instrumentation, and no hidden hooks. Without `--contextual` or `--features`, runtime checks, opt-in root files, permissions, rates, and pairing follow [COST_POLICY.md](COST_POLICY.md).

## Externally Verified Pre-Action Signals and Privacy
Callers must construct `targets` and `delivered` from externally verified pre-action records measured before the brief action runs, never from post-action outcomes or unverified guesses. `context_signals.py` takes no CLI arguments, reads stdin JSON up to 4 MiB, and requires exact top-level keys `targets` and `delivered`. `targets` must be non-empty, `delivered` may be empty, each list holds at most 10,000 rows, duplicate JSON keys and non-finite constants fail closed, and conflicting `sha256` values for the same `(file, target)` fail closed. Every `file`, `target`, and `sha256` field must be a 64-character lowercase ASCII hex SHA-256 string, keeping file paths, repo identifiers, symbols, prompts, and source text out of policy inputs and history files.

```json
{
  "targets": [
    {
      "file": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "target": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "sha256": "0011223344556677001122334455667700112233445566770011223344556677"
    }
  ],
  "delivered": [
    {
      "file": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "target": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "sha256": "0011223344556677001122334455667700112233445566770011223344556677"
    }
  ]
}
```

## Features, Buckets, and Unmatched Legacy Rows
`context_signals.py` emits only exact integer counts for `files`, `targets`, and `verified`, where `1 <= files <= targets <= 10000` and `0 <= verified <= targets` (booleans and floats are rejected by `validate_features` and `learned_brief.py --features`). `cost_policy.py` buckets valid features into complexity (`local` for 1 file and at most 2 targets, `paired` for 2 files and 2 targets, otherwise `broad`) and coverage (`none` for 0 verified, `full` when verified equals targets, otherwise `partial`).

`decide_context` validates every row in `history.json` before filtering to the active `(complexity, coverage)` bucket. Unmatched legacy rows without `features` remain schema-valid, count toward `history_rows`, and still trigger `invalid_history` if malformed or conflicted, yet contribute zero rows to `bucket_rows` and never match any bucket. Mixed histories therefore fail safe to `adaptive` for a bucket until enough contextual rows accumulate in that bucket.

## Vetoes, Small Samples, Carryover, and No Causal Claims
`decide_context` and `select_context` fail safe to `adaptive` on `invalid_phase`, `invalid_features`, `invalid_history`, rejected or conflicted rows, quality vetoes, or insufficient `bucket_rows`. Splitting history across nine `(complexity, coverage)` buckets increases small-sample variance, and sequential turns or warm caches can create carryover across runs. Bucket outcomes guide conservative local gating only and make no causal claims.

## Opt-In Features Workflow and CLI Examples
Attach validated `features` objects to cohort rows before running `feedback.py --contextual`, then pass the pre-action `features` JSON explicitly to `cost_policy.py` or `learned_brief.py --features`. All root allowlists, `0400`/`0600` history permissions, fold separation rules, and no-egress markers from [COST_POLICY.md](COST_POLICY.md) still apply.

```sh
# 1. Extract numeric pre-action features from strict SHA-256 records
FEATS=$(python3 adapters/meter/context_signals.py < signals.json)

# 2. Build and evaluate contextual cohorts without mixing train and eval folds
umask 077
python3 adapters/meter/feedback.py train --rates rates.json --fold train-c1 --contextual < c1.json > h1.json
python3 adapters/meter/feedback.py eval --rates rates.json --fold eval-c1 --contextual < eval1.json
jq -s 'add' h1.json > history.json && chmod 600 history.json

# 3. Query contextual policy directly (stdin <= 1 MiB)
jq -n --arg phase first --argjson features "$FEATS" --slurpfile rows history.json \
  '{phase:$phase,rows:$rows[0],features:$features}' \
  | python3 adapters/meter/cost_policy.py

# 4. Run opt-in brief wrapper with explicit pre-action features
printf '%s' "$TASK" | python3 adapters/meter/learned_brief.py \
  --myelum /abs/path/to/myelum --history /abs/path/to/history.json \
  --phase first --session s1 --cache-window 0/0 --budget 1800 \
  --features "$FEATS"
```
