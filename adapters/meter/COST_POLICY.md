# Cost Policy Meter (adapters/meter)

Opt-in local cost-gating and evaluation helpers (`cost_policy.py`, `learned_brief.py`, `feedback.py`). Never automatically installed, hooked, or enabled by default. Requires Python 3.10+ on POSIX (stdlib only; `jq` optional for merging cohorts).

## Opt-In and Runtime Controls
- `learned_brief.py` invokes `myelum --offline brief` (`DECIDE_OFFLINE=1`, 5s timeout, `<= 16 KiB` task stdin) only when all checks pass; otherwise it skips (exit 0) or errors (exit 1):
  - `MYELUM_BRIEF_DISABLE=1` skips (`disabled_env`).
  - Any `.engram/no-egress` or `.myelum/no-egress` marker in cwd, realpath, or any ancestor skips (`no_egress`).
  - Repo realpath must match a line in `~/.config/myelum/brief-roots` (`not_opted_in`); `--engine` also requires `~/.config/myelum/engine-roots` (`engine_not_opted_in`).
  - `--history` must be an absolute path to a regular, non-symlink file `<= 1 MiB`, owned by the caller with POSIX mode `0400` or `0600`.

## Rates File
JSON object (`<= 1 MiB`) mapping each `host` key to `[fresh, cached, output]` USD per 1M tokens (finite non-negative decimals). `output` covers all output tokens including `reasoning` (optional subset `<= output`, never billed separately). Fresh tokens equal `input - cached`; costs round half-up to integer picodollars.
- Use a unique `host` key per runner, model, and pricing tier (e.g. `runner-model-tier`, fictitious sample key and rates below) so rate or model changes never mix.

```json
{"runner-model-tier": [1.0, 0.1, 5.0]}
```

## Sample Row and Pairing
Input to `feedback.py` is a JSON array (`<= 16 MiB`). Rows pair on `(host, project, fold)` across arms `A` and `B` for turns `0, 1, 2` (or `1, 2` with `--no-warmup`). Turn `0` requires `action: "warmup"` and `quality: true`. Measured turns (`1` = `first`, `2` = `followup`) require arm `A` to use `adaptive`, and arm `B` to use `skip` in `train` (or `adaptive`/`skip` in `eval`). `warmup` and `skip` rows must have `packet: 0`. `reasoning` may be `null` or `0..output`.
- Use a unique `fold` label per new cohort (`train-*` for train, `eval-*` for eval; train folds cannot start with `eval`, eval folds cannot start with `train`). Training IDs hash `[fold, host, project, turn]` with SHA-256, so reusing a fold across cohorts causes conflicts.

```json
{"host":"runner-model-tier","project":"repo-a","arm":"A","fold":"train-c1","turn":1,"action":"adaptive","calls":2,"input":12000,"cached":8000,"output":900,"reasoning":200,"packet":1400,"quality":true}
```

## CLI Commands
```sh
# 1. Opt in a repo (add to engine-roots too if using --engine)
mkdir -p ~/.config/myelum && realpath /path/to/repo >> ~/.config/myelum/brief-roots

# 2. Build per-cohort training history, merge with jq, and lock permissions
umask 077
python3 adapters/meter/feedback.py train --rates rates.json --fold train-c1 < c1.json > h1.json
python3 adapters/meter/feedback.py train --rates rates.json --fold train-c2 < c2.json > h2.json
jq -s 'add' h1.json h2.json > history.json && chmod 600 history.json

# 3. Evaluate a held-out cohort
python3 adapters/meter/feedback.py eval --rates rates.json --fold eval-c1 < eval1.json

# 4. Query policy directly (stdin <= 1 MiB)
jq -n --arg phase first --slurpfile rows history.json '{phase:$phase,rows:$rows[0]}' \
  | python3 adapters/meter/cost_policy.py

# 5. Run opt-in brief wrapper
printf '%s' "$TASK" | python3 adapters/meter/learned_brief.py \
  --myelum /abs/path/to/myelum --history /abs/path/to/history.json \
  --phase first --session s1 --cache-window 0/0 --budget 1800
```

## Exact Screening
- `feedback.py train`: rejects incomplete pairs, duplicate turns, mixed folds, nonzero `packet` on `warmup`/`skip` rows (must have `packet == 0`), or zero-cost measured turns. Additionally excludes `followup` (turn 2) whenever `first` (turn 1) failed (`quality: false`) on either arm, and discards a no-op turn ONLY when both arms succeeded (`quality: true`) and arm `A` (`adaptive`) had `packet == 0`, retaining `skip` failures for veto (except on a `followup` excluded after a failed `first`).
- `cost_policy.py`: validates strict JSON (no duplicate keys, no NaN/Inf, `<= 100,000` rows). Identical duplicate IDs deduplicate; any malformed row (`rejected > 0`) or conflicting ID (`conflicts > 0`) fails closed to `adaptive` (`invalid_history`).
- Within the requested `phase`, any `skip` failure (`skip.ok == false`) fails closed to `adaptive` (`skip_quality_failure`). `adaptive` failures are counted (`adaptive_failures`) and excluded from cost math.
- Cache comparability keeps pairs with `|cached_a/input_a - cached_b/input_b| <= 5 pp` (exact integer check `100 * |ca*ib - cb*ia| <= 5 * ia * ib`); others count as `incomparable`.
- Per-pair symmetric relative saving is `(cost_a - cost_b) / max(cost_a, cost_b)` in exact `Fraction` math. Returns `skip` (`skip_verified_cheaper`) only if `skip_failures == 0`, `eligible >= 2`, exact mean saving `>= 0.05` (`1/20`), and `3 * votes >= 2 * eligible` (`cost_b < cost_a`). All other cases fail closed to `adaptive`.
- `feedback.py eval`: sums turns 1+2 per pair; `matched` requires both arms passing both turns (`both_ok`) and combined cache gap `<= 5 pp` (`20 * |ca*ib - cb*ia| <= ia * ib`).

Callers can also train `cost_policy.py` directly with externally normalized costs instead of `feedback.py` (which has no cache-write rate support). `cost_policy.py` makes no pricing or harness assumptions and enforces a strict row schema: a row ID, `phase`, boolean `ok`, `input` that includes `cached`, and positive integer costs in the same unit within each pair. Repeated cohorts in history do not auto-expire, so invalidating a failing cohort must be deliberate.

## Output Meaning
- `cost_policy.py` (stdout JSON): `action` (`adaptive` or `skip`), `eligible`, `reason` (`skip_verified_cheaper`, `skip_quality_failure`, `insufficient_pairs`, `mean_below_threshold`, `votes_below_threshold`, `no_clear_advantage`, `invalid_*`), saving stats (`votes`, `vote_share`, `mean`, `min_saving`, `max_saving`, `stddev`), and audit counts (`rows_seen`, `rejected`, `duplicates`, `conflicts`, `other_phase`, `skip_failures`, `adaptive_failures`, `incomparable`). Exit 0 on valid input, 1 on `invalid_input`.
- `learned_brief.py`: brief bundle on stdout (empty on skip/error); one-line JSON telemetry on stderr (`action`, `reason`, `eligible`, `rows`, `task_bytes`, `out_bytes`, `rc`).
- `feedback.py eval` (stdout JSON): `fold`, `all` and `matched` aggregates (`pair_count`, `both_ok_count`, `cache_matched_count`, `matched_count`, per-arm token/call/packet totals, `cost_usd`, `cache_ratio`, `quality_pass`, `change_b_vs_a.delta` and `.pct`), `per_host` splits, and per-pair details in `pairs`.

## Caveats
- Possible carryover: warmup, turn-1 state, shared prompt caches, or sequential runs can leak context or cache heat across turns or arms.
- Post-treatment cache conditioning: briefing changes prompt prefix and length, so cache hit rate is measured post-treatment; filtering on `<= 5 pp` cache gap can introduce selection bias.
- No causal or savings promises: outputs summarize observed paired runs under supplied rates; this is a fail-closed gating heuristic, not a causal estimate or guarantee of future savings or quality.
- Manual opt-in only: never automatically installed or activated; operators manage root allowlists, rate tables, and cohort hygiene.
