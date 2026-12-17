from __future__ import annotations

import json
import math
import sys
from collections.abc import Callable
from fractions import Fraction
from typing import Any, BinaryIO, TextIO, TypeVar

PHASES = frozenset(("first", "followup"))
_ROW_KEYS = frozenset(("id", "phase", "adaptive", "skip"))
_ARM_KEYS = frozenset(("cost", "cached", "input", "ok"))
_CLI_KEYS = frozenset(("rows", "phase"))
_FEAT_KEYS = frozenset(("files", "targets", "verified"))
_CTX_ROW_KEYS = _ROW_KEYS | frozenset(("features",))
_CTX_CLI_KEYS = _CLI_KEYS | frozenset(("features",))
_HEX = frozenset("0123456789abcdef")
MIN_ELIGIBLE = 2
MIN_MEAN_SAVING = Fraction(1, 20)
MAX_CACHE_GAP_PCT = 5
MAX_STDIN_BYTES = 1_048_576
T = TypeVar("T")
_MAX_I64, _MAX_ROWS = (1 << 63) - 1, 100_000
_Arm = tuple[int, int, int, bool]
_CanonRow = tuple[str, _Arm, _Arm]
_Feat = tuple[int, int, int]
_ZERO_AUDIT: dict[str, int | float] = {
    "votes": 0,
    "vote_share": 0.0,
    "mean": 0.0,
    "min_saving": 0.0,
    "max_saving": 0.0,
    "stddev": 0.0,
    "rows_seen": 0,
    "rejected": 0,
    "duplicates": 0,
    "conflicts": 0,
    "other_phase": 0,
    "skip_failures": 0,
    "adaptive_failures": 0,
    "incomparable": 0,
}


def _result(
    action: str, reason: str, eligible: int = 0, **audit: float
) -> dict[str, Any]:
    return {
        "action": action,
        "eligible": eligible,
        "reason": reason,
        **_ZERO_AUDIT,
        **audit,
    }


def _parse_arm(raw: Any) -> _Arm | None:
    if not isinstance(raw, dict) or raw.keys() != _ARM_KEYS:
        return None
    cost, cached, inp, ok = raw["cost"], raw["cached"], raw["input"], raw["ok"]
    if (
        type(cost) is not int
        or type(cached) is not int
        or type(inp) is not int
        or type(ok) is not bool
    ):
        return None
    if (
        cost <= 0
        or cost > _MAX_I64
        or inp <= 0
        or inp > _MAX_I64
        or cached < 0
        or cached > inp
    ):
        return None
    return (cost, cached, inp, ok)


def _parse_row(raw: Any) -> tuple[str, _CanonRow] | None:
    if not isinstance(raw, dict) or raw.keys() != _ROW_KEYS:
        return None
    row_id, phase = raw["id"], raw["phase"]
    if (
        type(row_id) is not str
        or len(row_id) != 64
        or not all(c in _HEX for c in row_id)
    ):
        return None
    if type(phase) is not str or phase not in PHASES:
        return None
    adaptive, skip = _parse_arm(raw["adaptive"]), _parse_arm(raw["skip"])
    return (
        None if adaptive is None or skip is None else (row_id, (phase, adaptive, skip))
    )


def _cache_comparable(adaptive: _Arm, skip: _Arm) -> bool:
    return (
        100 * abs(adaptive[1] * skip[2] - skip[1] * adaptive[2])
        <= MAX_CACHE_GAP_PCT * adaptive[2] * skip[2]
    )


def _frac_sum(values: list[Fraction]) -> Fraction:
    cur = values
    while len(cur) > 1:
        nxt = [cur[i] + cur[i + 1] for i in range(0, len(cur) - 1, 2)]
        if len(cur) & 1:
            nxt.append(cur[-1])
        cur = nxt
    return cur[0] if cur else Fraction(0)


def decide(rows: Any, phase: Any) -> dict[str, Any]:
    if type(phase) is not str or phase not in PHASES:
        return _result("adaptive", "invalid_phase")
    if not isinstance(rows, list) or len(rows) > _MAX_ROWS:
        return _result("adaptive", "invalid_rows")
    seen: dict[str, _CanonRow] = {}
    conflicted: set[str] = set()
    rejected = duplicates = 0
    for raw in rows:
        parsed = _parse_row(raw)
        if parsed is None:
            rejected += 1
            continue
        row_id, canon = parsed
        if row_id in conflicted:
            continue
        prev = seen.get(row_id)
        if prev is None:
            seen[row_id] = canon
        elif prev == canon:
            duplicates += 1
        else:
            del seen[row_id]
            conflicted.add(row_id)
    if rejected or conflicted:
        return _result(
            "adaptive",
            "invalid_history",
            rows_seen=len(rows),
            rejected=rejected,
            duplicates=duplicates,
            conflicts=len(conflicted),
        )
    other_phase = skip_failures = adaptive_failures = incomparable = votes = 0
    savings: list[Fraction] = []
    for row_phase, adaptive, skip in seen.values():
        if row_phase != phase:
            other_phase += 1
            continue
        if not skip[3]:
            skip_failures += 1
            continue
        if not adaptive[3]:
            adaptive_failures += 1
            continue
        if not _cache_comparable(adaptive, skip):
            incomparable += 1
            continue
        a_cost, s_cost = adaptive[0], skip[0]
        votes += int(s_cost < a_cost)
        savings.append(Fraction(a_cost - s_cost, max(a_cost, s_cost)))
    eligible = len(savings)
    mean_exact = _frac_sum(savings) / eligible if eligible else Fraction(0)
    mean_f = float(mean_exact)
    savings_f = sorted(float(x) for x in savings)
    var = (
        math.fsum((x - mean_f) ** 2 for x in savings_f) / (eligible - 1)
        if eligible >= 2
        else 0.0
    )
    audit: dict[str, int | float] = {
        "votes": votes,
        "vote_share": votes / eligible if eligible else 0.0,
        "mean": mean_f,
        "min_saving": savings_f[0] if eligible else 0.0,
        "max_saving": savings_f[-1] if eligible else 0.0,
        "stddev": math.sqrt(var),
        "rows_seen": len(rows),
        "rejected": rejected,
        "duplicates": duplicates,
        "conflicts": len(conflicted),
        "other_phase": other_phase,
        "skip_failures": skip_failures,
        "adaptive_failures": adaptive_failures,
        "incomparable": incomparable,
    }
    if skip_failures > 0:
        return _result("adaptive", "skip_quality_failure", eligible, **audit)
    if eligible < MIN_ELIGIBLE:
        return _result("adaptive", "insufficient_pairs", eligible, **audit)
    mean_ok, votes_ok = mean_exact >= MIN_MEAN_SAVING, 3 * votes >= 2 * eligible
    if mean_ok and votes_ok:
        return _result("skip", "skip_verified_cheaper", eligible, **audit)
    if not mean_ok and not votes_ok:
        return _result("adaptive", "no_clear_advantage", eligible, **audit)
    return _result(
        "adaptive",
        "mean_below_threshold" if not mean_ok else "votes_below_threshold",
        eligible,
        **audit,
    )


def select_brief(
    rows: Any, phase: Any, generate: Callable[[], T]
) -> tuple[dict[str, Any], T | None]:
    decision = decide(rows, phase)
    return (decision, None) if decision["action"] == "skip" else (decision, generate())


def validate_features(x: Any) -> bool:
    if not isinstance(x, dict) or x.keys() != _FEAT_KEYS:
        return False
    f, t, v = x["files"], x["targets"], x["verified"]
    return (
        type(f) is int
        and type(t) is int
        and type(v) is int
        and 1 <= f <= t <= 10_000
        and 0 <= v <= t
    )


def _bucket_tuple(feat: _Feat) -> tuple[str, str]:
    f, t, v = feat
    return (
        "local" if f == 1 and t <= 2 else "paired" if f == 2 and t == 2 else "broad",
        "none" if v == 0 else "full" if v == t else "partial",
    )


def bucket(x: Any) -> tuple[str, str]:
    if not validate_features(x):
        raise ValueError("invalid_features")
    return _bucket_tuple((x["files"], x["targets"], x["verified"]))


def _ctx_result(
    action: str,
    reason: str,
    comp: str | None = None,
    cov: str | None = None,
    bucket_rows: int = 0,
    history_rows: int = 0,
    **audit: float,
) -> dict[str, Any]:
    res = _result(action, reason, **audit)
    res.update(
        complexity=comp,
        coverage=cov,
        bucket_rows=bucket_rows,
        history_rows=history_rows,
    )
    return res


def _parse_ctx_row(
    raw: Any,
) -> tuple[str, tuple[_CanonRow, _Feat | None], dict[str, Any]] | None:
    if not isinstance(raw, dict):
        return None
    keys = raw.keys()
    feat: _Feat | None = None
    if keys == _ROW_KEYS:
        base = raw
    elif keys == _CTX_ROW_KEYS:
        rf = raw["features"]
        if not validate_features(rf):
            return None
        feat = (rf["files"], rf["targets"], rf["verified"])
        base = {k: raw[k] for k in _ROW_KEYS}
    else:
        return None
    parsed = _parse_row(base)
    return None if parsed is None else (parsed[0], (parsed[1], feat), base)


def decide_context(rows: Any, phase: Any, features: Any) -> dict[str, Any]:
    comp, cov = bucket(features) if validate_features(features) else (None, None)
    if type(phase) is not str or phase not in PHASES:
        return _ctx_result("adaptive", "invalid_phase", comp, cov)
    if comp is None:
        return _ctx_result("adaptive", "invalid_features")
    if not isinstance(rows, list) or len(rows) > _MAX_ROWS:
        return _ctx_result(
            "adaptive",
            "invalid_history",
            comp,
            cov,
            history_rows=len(rows) if isinstance(rows, list) else 0,
        )
    seen: dict[str, tuple[tuple[_CanonRow, _Feat | None], dict[str, Any]]] = {}
    conflicted: set[str] = set()
    rejected = duplicates = 0
    for raw in rows:
        parsed = _parse_ctx_row(raw)
        if parsed is None:
            rejected += 1
            continue
        row_id, canon, base = parsed
        if row_id in conflicted:
            continue
        prev = seen.get(row_id)
        if prev is None:
            seen[row_id] = (canon, base)
        elif prev[0] == canon:
            duplicates += 1
        else:
            del seen[row_id]
            conflicted.add(row_id)
    if rejected or conflicted:
        return _ctx_result(
            "adaptive",
            "invalid_history",
            comp,
            cov,
            0,
            len(rows),
            rows_seen=len(rows),
            rejected=rejected,
            duplicates=duplicates,
            conflicts=len(conflicted),
        )
    target = (comp, cov)
    selected = [
        base
        for (_, feat), base in seen.values()
        if feat is not None and _bucket_tuple(feat) == target
    ]
    res = decide(selected, phase)
    res.update(
        complexity=comp,
        coverage=cov,
        bucket_rows=len(selected),
        history_rows=len(rows),
        duplicates=duplicates,
    )
    return res


def select_context(
    rows: Any, phase: Any, features: Any, generate: Callable[[], T]
) -> tuple[dict[str, Any], T | None]:
    decision = decide_context(rows, phase, features)
    return (decision, None) if decision["action"] == "skip" else (decision, generate())


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate_key")
        out[k] = v
    return out


def _reject_const(_: str) -> Any:
    raise ValueError("invalid_constant")


def main(stdin: BinaryIO | TextIO | None = None, stdout: TextIO | None = None) -> int:
    in_s = getattr(sys.stdin, "buffer", sys.stdin) if stdin is None else stdin
    out_s = sys.stdout if stdout is None else stdout
    try:
        raw = in_s.read(MAX_STDIN_BYTES + 1)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if (
            not isinstance(raw, (bytes, bytearray))
            or not raw
            or len(raw) > MAX_STDIN_BYTES
        ):
            raise ValueError
        payload = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_dup_keys,
            parse_constant=_reject_const,
        )
        if not isinstance(payload, dict) or payload.keys() not in (
            _CLI_KEYS,
            _CTX_CLI_KEYS,
        ):
            raise ValueError
        rows, phase = payload["rows"], payload["phase"]
        if not isinstance(rows, list) or type(phase) is not str or phase not in PHASES:
            raise ValueError
        res = (
            decide_context(rows, phase, payload["features"])
            if "features" in payload
            else decide(rows, phase)
        )
        out_s.write(json.dumps(res, separators=(",", ":"), allow_nan=False) + "\n")
        return 0
    except (OSError, RecursionError, TypeError, ValueError):
        try:
            out_s.write(
                json.dumps(_result("adaptive", "invalid_input"), separators=(",", ":"))
                + "\n"
            )
        except (OSError, TypeError, ValueError):
            return 1
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
