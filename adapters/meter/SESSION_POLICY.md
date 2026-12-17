# Myelum Session Policy

Opt-in whole-session feedback policy for Python 3.10+ stdlib on POSIX, independent of model and harness. No model or harness IDs enter decisions. See [CONTEXT_POLICY.md](CONTEXT_POLICY.md) and [COST_POLICY.md](COST_POLICY.md).

## Scope and limits

Only the initial decision varies between arms. The adaptive arm runs `adaptive` on turn 1 and all followups. The skip arm runs `skip` on turn 1 and `adaptive` on all followups. Full turn costs already include cache reads, output, reasoning, re-reads, and any late brief. Never add packet or recovery cost again. Later packet delta (`late_packet_delta`) is an audit metric only and is neither proof of actual re-reads nor a separate charge. This policy makes no savings or quality promises, applies only within matching buckets, and fails closed to `adaptive` on thin, conflicting, or invalid data.

## Contract ownership

The host owns bounded task selection, consistent non-overlapping folds, optional paired warmup execution, metering, and `rates.json` host-keyed arrays of three USD rates per million tokens (`[fresh, cached, output]`, `output` including reasoning; unsupported writes rejected), converted to integer picodollars. Myelum owns history validation, bucket lookup, fail-closed gating, `session_policy.py`, `learned_brief.py`, and `session_feedback.py`.

## History schema

History is a JSON array of strict row objects with exact keys `id`, `features`, `adaptive`, and `skip`. `id` is a 64-character lowercase hex string. `features` stores validated turn-1 pre-decision features checked via `cost_policy.validate_features` and bucketed via `cost_policy.bucket`. Both `adaptive` and `skip` are equal-length arrays of `2..1000` turns (one initial turn and `1..999` followups), with `skip[0].packet == 0`. Each turn has exact keys `cost` (positive int in one consistent unit across the entire history, CLI picodollars), `input` (positive int including cache), `cached` (nonnegative int `<= input`), `ok` (bool), and `packet` (nonnegative int). All integers enforce strict non-bool signed 64-bit bounds.

Example valid single-row history JSON.

```json
[{"id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","features":{"files":2,"targets":2,"verified":2},"adaptive":[{"cost":900,"input":1000,"cached":600,"ok":true,"packet":120},{"cost":500,"input":800,"cached":600,"ok":true,"packet":40}],"skip":[{"cost":600,"input":900,"cached":540,"ok":true,"packet":0},{"cost":550,"input":850,"cached":640,"ok":true,"packet":80}]}]
```

## Decision interface

`session_policy.decide_session(rows, phase, features)` returns a dict containing `action` (`"adaptive"` or `"skip"`), `reason`, `eligible`, `votes`, and numeric audit metrics. `session_policy.select_session(rows, phase, features, generate)` returns `(decision, packet_or_None)` and calls `generate` only when `action` is `"adaptive"`.

- Followup phase always returns `adaptive`.
- Every row is validated up front. Exact duplicates deduplicate, while `id` conflicts or malformed rows fail closed to `adaptive`.
- Decisions read only rows in the same complexity and coverage bucket.
- Any `skip` quality failure (`ok` false) anywhere in a matching-bucket session vetoes `skip` for that bucket.
- Sessions with any `adaptive` quality failure or a no-op initial `adaptive[0].packet == 0` are excluded.
- Eligibility requires all turns `ok` in both arms and aggregate session-level cache gap `<= 5pp` exact (not per turn).
- `skip` requires at least 4 eligible sessions, at least 2/3 votes with cheaper total session cost for `skip`, exact mean symmetric savings `>= 5%` (threshold on the mean across eligible pairs), and pooled `skip` cost strictly below pooled `adaptive` cost.

## Host selection and CLI

The host selects bounded tasks on fixed projects and assigns consistent fold labels prefixed by mode (`train-1`, `eval-1`). Sessions are grouped by `(host, project, fold)` with a consistent variable turn count `2..1000` and identical turn-1 features across arms `A` and `B`. Optional paired warmup turn `0` must appear in both arms or neither, carries `turns` and no packet, and may have zero cost while turns `>= 1` require positive cost. In `train` mode, turn 1 must be `adaptive` for `A` and `skip` for `B`. In `eval` mode, turn 1 may take either action. All turns `>= 2` must use `adaptive`. Matched session reporting requires both quality pass and aggregate cache match (`<= 5pp`), converting `--rates rates.json` (host-keyed array of three USD rates per million tokens `[fresh, cached, output]`, `output` including reasoning; unsupported writes rejected) into integer picodollars on a stdin JSON array.

Example single `session_feedback.py` input row (paired rows across arms `A` and `B` for all turns `1..turns` are required in the stdin JSON array; keys `host`, `project`, `fold`, `arm`, `turns`, `turn`, `action`, `quality`, `calls`, `input`, `cached`, `packet`, `output`, `features`):

```json
{"host":"h1","project":"p1","fold":"train-1","arm":"A","turns":2,"turn":1,"action":"adaptive","quality":true,"calls":1,"input":1000,"cached":600,"packet":120,"output":200,"features":{"files":2,"targets":2,"verified":2}}
```

Opt-in execution in `learned_brief.py` reads the task from stdin and passes `--session-policy`, `--features JSON`, `--phase` (`first` or `followup`), `--history ABS`, `--myelum ABS`, and `--session` scope.

```sh
python3 learned_brief.py --session-policy --features '{"files":2,"targets":2,"verified":2}' --phase first --history /abs/history.json --myelum /abs/myelum --session s1 < /abs/task.txt
umask 077
python3 session_feedback.py train --fold train-1 --rates /abs/rates.json < /abs/train.json > /abs/history.json
python3 session_feedback.py eval --fold eval-1 --rates /abs/rates.json < /abs/eval.json
```
