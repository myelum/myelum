from __future__ import annotations

import importlib.util
import re
import sys
from collections.abc import Callable
from fractions import Fraction
from pathlib import Path
from typing import Any

_MAX_ROWS, _MIN_TURNS, _MAX_TURNS, _MIN_ELIGIBLE = 10_000, 2, 1_000, 4
_MAX_CACHE_GAP_PCT, _MIN_SAVINGS, _MAX_I64 = 5, Fraction(1, 20), (1 << 63) - 1
_PHASES = frozenset(("first", "followup"))
_ROW_KEYS = frozenset(("id", "features", "adaptive", "skip"))
_TURN_KEYS = frozenset(("cost", "input", "cached", "ok", "packet"))
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)


def _load_cost_policy() -> Any:
    path = Path(__file__).resolve().with_name("cost_policy.py")
    mod = sys.modules.get("cost_policy")
    if (
        mod is not None
        and isinstance(getattr(mod, "__file__", None), str)
        and Path(mod.__file__).resolve() == path
    ):
        return mod
    spec = importlib.util.spec_from_file_location("_myelum_cost_policy", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CP = _load_cost_policy()


def _parse_arm(
    turns: Any, zero_init_pkt: bool
) -> tuple[tuple[Any, ...], tuple[int, ...]] | None:
    if not isinstance(turns, list) or not (_MIN_TURNS <= len(turns) <= _MAX_TURNS):
        return None
    out: list[tuple[int, int, int, bool, int]] = []
    tc = ti = tk = tp = 0
    ok_all = 1
    for i, t in enumerate(turns):
        if not isinstance(t, dict) or t.keys() != _TURN_KEYS:
            return None
        c, n, k, ok, p = t["cost"], t["input"], t["cached"], t["ok"], t["packet"]
        if not (
            type(c) is int
            and 1 <= c <= _MAX_I64
            and type(n) is int
            and 1 <= n <= _MAX_I64
            and type(k) is int
            and 0 <= k <= n
            and type(ok) is bool
            and type(p) is int
            and 0 <= p <= _MAX_I64
            and (not zero_init_pkt or i != 0 or p == 0)
        ):
            return None
        tc, ti, tk, tp = tc + c, ti + n, tk + k, tp + p
        if tc > _MAX_I64 or ti > _MAX_I64 or tp > _MAX_I64:
            return None
        ok_all &= int(ok)
        out.append((c, n, k, ok, p))
    ic, ip = out[0][0], out[0][4]
    return tuple(out), (tc, ti, tk, ic, ok_all, ip, tp - ip)


def _parse_row(row: Any) -> tuple[str, tuple[Any, ...]] | None:
    if not isinstance(row, dict) or row.keys() != _ROW_KEYS:
        return None
    rid, feat, adap, skip = row["id"], row["features"], row["adaptive"], row["skip"]
    if (
        type(rid) is not str
        or len(rid) != 64
        or not _HEX64.fullmatch(rid)
        or not _CP.validate_features(feat)
    ):
        return None
    pa, ps = _parse_arm(adap, False), _parse_arm(skip, True)
    if pa is None or ps is None or len(pa[0]) != len(ps[0]):
        return None
    return rid, (
        (feat["files"], feat["targets"], feat["verified"]),
        _CP.bucket(feat),
        pa[0],
        ps[0],
        pa[1],
        ps[1],
    )


def _res(
    action: str,
    reason: str,
    complexity: str | None = None,
    coverage: str | None = None,
    eligible: int = 0,
    votes: int = 0,
    mean: float = 0.0,
    adaptive_cost: int = 0,
    skip_cost: int = 0,
    early_delta: int = 0,
    late_delta: int = 0,
    net_delta: int = 0,
    late_packet_delta: int = 0,
    reversals: int = 0,
    incomparable: int = 0,
    skip_failures: int = 0,
) -> dict[str, Any]:
    return dict(locals())


def decide_session(rows: Any, phase: Any, features: Any) -> dict[str, Any]:
    if type(phase) is not str or phase not in _PHASES:
        return _res("adaptive", "invalid_phase")
    if not _CP.validate_features(features):
        return _res("adaptive", "invalid_features")
    comp, cov = _CP.bucket(features)
    if phase == "followup":
        return _res("adaptive", "followup", comp, cov)
    if not isinstance(rows, list) or len(rows) > _MAX_ROWS:
        return _res("adaptive", "invalid_rows", comp, cov)
    seen: dict[str, tuple[Any, ...]] = {}
    for row in rows:
        parsed = _parse_row(row)
        if parsed is None:
            return _res("adaptive", "malformed_rows", comp, cov)
        if seen.setdefault(parsed[0], parsed[1]) != parsed[1]:
            return _res("adaptive", "id_conflict", comp, cov)
    target = (comp, cov)
    eligible = votes = ac = sc = early = late = late_pkt = rev = incomp = sfail = 0
    savings: list[Fraction] = []
    for _, bkt, _, _, a, s in seen.values():
        if bkt != target:
            continue
        if not s[4]:
            sfail += 1
            continue
        if a[5] == 0:
            continue
        if not a[4]:
            continue
        if 100 * abs(a[2] * s[1] - s[2] * a[1]) > _MAX_CACHE_GAP_PCT * a[1] * s[1]:
            incomp += 1
            continue
        eligible += 1
        ac, sc = ac + a[0], sc + s[0]
        if ac > _MAX_I64 or sc > _MAX_I64:
            return _res("adaptive", "overflow", comp, cov)
        early, late, late_pkt = (
            early + a[3] - s[3],
            late + (s[0] - s[3]) - (a[0] - a[3]),
            late_pkt + s[6] - a[6],
        )
        votes += s[0] < a[0]
        rev += s[3] < a[3] and s[0] >= a[0]
        savings.append(Fraction(a[0] - s[0], max(a[0], s[0])))
    mean_f = _CP._frac_sum(savings) / eligible if eligible else Fraction(0)
    m = (
        comp,
        cov,
        eligible,
        votes,
        float(mean_f),
        ac,
        sc,
        early,
        late,
        early - late,
        late_pkt,
        rev,
        incomp,
        sfail,
    )
    reason = (
        "skip_failure_veto"
        if sfail
        else "insufficient_samples"
        if eligible < _MIN_ELIGIBLE
        else "insufficient_votes"
        if votes * 3 < 2 * eligible
        else "insufficient_savings"
        if mean_f < _MIN_SAVINGS
        else "pooled_not_cheaper"
        if sc >= ac
        else "skip_verified"
    )
    return _res("skip" if reason == "skip_verified" else "adaptive", reason, *m)


def select_session(
    rows: Any, phase: Any, features: Any, generate: Callable[[], Any]
) -> tuple[dict[str, Any], Any]:
    decision = decide_session(rows, phase, features)
    return (decision, None) if decision["action"] == "skip" else (decision, generate())
