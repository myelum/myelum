#!/usr/bin/env python3
import argparse
import hashlib
import json
import sys
from decimal import ROUND_HALF_UP, Decimal

MAX_STDIN, MAX_RATES, MAX_I64 = 16 * 1024 * 1024, 1024 * 1024, (1 << 63) - 1
PICO, RATE_TO_PICO = Decimal(10**12), Decimal(10**6)
METRICS = ("input", "cached", "fresh", "output", "reasoning", "calls", "packet")


def die(msg):
    sys.stderr.write(f"error: {msg}\n")
    sys.exit(1)


def bad_const(v):
    raise ValueError(v)


def no_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(k)
        out[k] = v
    return out


def is_uint(v):
    return type(v) is int and 0 <= v <= MAX_I64


def is_str(v):
    if not (isinstance(v, str) and bool(v) and v.strip() == v):
        return False
    try:
        v.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def usd(pico):
    return float(Decimal(pico) / PICO)


def ratio(n, d):
    return None if d == 0 else round(float(Decimal(n) / Decimal(d)), 6)


def pct_chg(a, b):
    return (
        None
        if a is None or b is None or a == 0
        else round(float(Decimal((b - a) * 100) / Decimal(a)), 6)
    )


def load_json(raw, limit, dec=False):
    if len(raw) > limit:
        die("input exceeds size limit")
    kw = {
        "parse_constant": bad_const,
        "object_pairs_hook": no_dups,
        **({"parse_float": Decimal, "parse_int": Decimal} if dec else {}),
    }
    try:
        return json.loads(raw.decode("utf-8"), **kw)
    except (UnicodeDecodeError, ValueError, ArithmeticError, RecursionError):
        die("invalid JSON")


def load_rates(path):
    try:
        with open(path, "rb") as f:
            data = load_json(f.read(MAX_RATES + 1), MAX_RATES, dec=True)
    except OSError:
        die("cannot read rates file")
    if not isinstance(data, dict):
        die("rates must be JSON object")
    rates = {}
    for host, vals in data.items():
        if not is_str(host) or not isinstance(vals, list) or len(vals) != 3:
            die("invalid rate entry")
        if not all(
            isinstance(x, Decimal)
            and x.is_finite()
            and x >= 0
            and abs(x.adjusted()) <= 18
            and abs(x.as_tuple().exponent) <= 24
            for x in vals
        ):
            die("invalid rate value")
        rates[host] = (vals[0], vals[1], vals[2])
    return rates


def load_validate_features():
    import importlib.util
    from pathlib import Path

    try:
        cand = Path(__file__).resolve().parent / "cost_policy.py"
        if not cand.is_file():
            die("cannot load cost_policy.py")
    except OSError:
        die("cannot load cost_policy.py")
    spec = importlib.util.spec_from_file_location("_feedback_cost_policy", cand)
    if spec is None or spec.loader is None:
        die("cannot load cost_policy.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except (ImportError, OSError):
        sys.modules.pop(spec.name, None)
        die("cannot load cost_policy.py")
    fn = getattr(mod, "validate_features", None)
    if not callable(fn):
        sys.modules.pop(spec.name, None)
        die("cannot load cost_policy.py")
    return fn


def parse_row(row, mode, req_turns, rates, contextual=False, validate_features=None):
    if not isinstance(row, dict):
        die("row must be object")
    host, proj, arm, fold = (
        row.get("host"),
        row.get("project"),
        row.get("arm"),
        row.get("fold"),
    )
    turn, action, qual = row.get("turn"), row.get("action"), row.get("quality")
    if not (is_str(host) and is_str(proj) and is_str(fold)) or host not in rates:
        die("invalid host, project, or fold")
    if (
        arm not in ("A", "B")
        or type(turn) is not int
        or turn not in req_turns
        or type(qual) is not bool
    ):
        die("invalid arm, turn, or quality")
    if turn == 0 and (action != "warmup" or not qual):
        die("invalid or failed warmup")
    if turn != 0 and (
        (arm == "A" and action != "adaptive")
        or (
            arm == "B"
            and (
                action != "skip"
                if mode == "train"
                else action not in ("adaptive", "skip")
            )
        )
    ):
        die("invalid arm action")
    calls, inp, cached = row.get("calls"), row.get("input"), row.get("cached")
    out, pkt, reas = row.get("output"), row.get("packet"), row.get("reasoning")
    if (
        not all(is_uint(x) for x in (calls, inp, cached, out, pkt))
        or calls <= 0
        or inp <= 0
        or cached > inp
    ):
        die("invalid numeric counter")
    if action in ("skip", "warmup") and pkt > 0:
        die("invalid packet counter")
    cw_keys = ("cache_write_input_tokens", "cache_write_tokens", "cache_write")
    stack = [row]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if k in cw_keys and v is not None and not (type(v) is int and v == 0):
                    die("unsupported cache write tokens")
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    if reas is not None and (not is_uint(reas) or reas > out):
        die("invalid reasoning counter")
    fresh, r = inp - cached, rates[host]
    try:
        pico = (
            Decimal(fresh) * r[0] + Decimal(cached) * r[1] + Decimal(out) * r[2]
        ) * RATE_TO_PICO
        cost = int(pico.to_integral_value(rounding=ROUND_HALF_UP))
    except (ArithmeticError, ValueError):
        die("invalid cost")
    if cost < 0 or cost > MAX_I64 or (mode == "train" and turn != 0 and cost == 0):
        die("invalid cost")
    res = {
        "host": host,
        "project": proj,
        "arm": arm,
        "fold": fold,
        "turn": turn,
        "action": action,
        "calls": calls,
        "input": inp,
        "cached": cached,
        "fresh": fresh,
        "output": out,
        "reasoning": reas,
        "packet": pkt,
        "quality": qual,
        "cost": cost,
    }
    if contextual and turn != 0:
        if validate_features is None:
            validate_features = load_validate_features()
        if "features" not in row or validate_features(row["features"]) is not True:
            die("invalid or missing features")
        feats = row["features"]
        res["features"] = {
            "files": feats["files"],
            "targets": feats["targets"],
            "verified": feats["verified"],
        }
    return res


def group_pairs(raw_rows, mode, req_turns, rates, fold_arg, contextual=False):
    if not isinstance(raw_rows, list):
        die("stdin must be JSON array")
    if fold_arg is not None and not is_str(fold_arg):
        die("invalid fold label")
    target = fold_arg if fold_arg is not None else mode
    if (mode == "train" and target.lower().startswith("eval")) or (
        mode == "eval" and target.lower().startswith("train")
    ):
        die("invalid fold for mode")
    vf = load_validate_features() if contextual and raw_rows else None
    pairs, matched_any = {}, False
    for raw in raw_rows:
        r = parse_row(raw, mode, req_turns, rates, contextual, vf)
        f = r["fold"]
        if mode == "train":
            if f != target:
                die("mixed or unexpected fold in train")
        else:
            if f.lower().startswith("train"):
                die("mixed train and eval folds")
            if fold_arg is None and f != "eval":
                die("unexpected fold in eval")
            if f != target:
                continue
        matched_any = True
        arm_map = pairs.setdefault((r["host"], r["project"], f), {}).setdefault(
            r["arm"], {}
        )
        if r["turn"] in arm_map:
            die("duplicate row")
        arm_map[r["turn"]] = r
    if raw_rows and not matched_any:
        die("no rows matched fold")
    req_set = set(req_turns)
    for arms in pairs.values():
        if set(arms) != {"A", "B"} or any(set(arms[a]) != req_set for a in ("A", "B")):
            die("incomplete pair")
        if contextual:
            for turn in req_turns:
                if (
                    turn != 0
                    and arms["A"][turn]["features"] != arms["B"][turn]["features"]
                ):
                    die("mismatched features")
    return pairs, target


def run_train(pairs, contextual=False):
    out = []
    for host, proj, fold in sorted(pairs, key=lambda k: (k[2], k[0], k[1])):
        arms = pairs[(host, proj, fold)]
        first_ok = arms["A"][1]["quality"] and arms["B"][1]["quality"]
        for turn, phase in ((1, "first"), (2, "followup")):
            if turn == 2 and not first_ok:
                continue
            a, b = arms["A"][turn], arms["B"][turn]
            if a["packet"] == 0 and a["quality"] and b["quality"]:
                continue
            raw_id = json.dumps(
                [fold, host, proj, turn], separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            rec = {
                "id": hashlib.sha256(raw_id).hexdigest(),
                "phase": phase,
                "adaptive": {
                    "cost": a["cost"],
                    "cached": a["cached"],
                    "input": a["input"],
                    "ok": a["quality"],
                },
                "skip": {
                    "cost": b["cost"],
                    "cached": b["cached"],
                    "input": b["input"],
                    "ok": b["quality"],
                },
            }
            if contextual:
                rec["features"] = a["features"]
            out.append(rec)
    print(json.dumps(out, separators=(",", ":")))


def summarize(items):
    def agg(arm):
        rs = [r for it in items for r in it[arm]]
        s = {
            k: sum(r[k] for r in rs)
            for k in ("input", "cached", "fresh", "output", "calls", "packet")
        }
        cp = sum(r["cost"] for r in rs)
        s["reasoning"] = (
            None
            if (not rs or any(r["reasoning"] is None for r in rs))
            else sum(r["reasoning"] for r in rs)
        )
        s.update(
            cost_pico=cp,
            cost_usd=usd(cp),
            cache_ratio=ratio(s["cached"], s["input"]),
            quality_pass=sum(1 for it in items if it["ok_" + arm]),
        )
        return s

    sa, sb = agg("A"), agg("B")
    delta = {
        k: (None if sa[k] is None or sb[k] is None else sb[k] - sa[k]) for k in METRICS
    }
    delta["cost_usd"] = usd(sb["cost_pico"] - sa["cost_pico"])
    delta["cache_ratio_pp"] = (
        None
        if (sa["input"] == 0 or sb["input"] == 0)
        else round(
            float(
                Decimal((sb["cached"] * sa["input"] - sa["cached"] * sb["input"]) * 100)
                / Decimal(sa["input"] * sb["input"])
            ),
            6,
        )
    )
    pct = {k: pct_chg(sa[k], sb[k]) for k in METRICS}
    pct["cost_usd"] = pct_chg(sa["cost_pico"], sb["cost_pico"])
    sa.pop("cost_pico")
    sb.pop("cost_pico")
    return {
        "pair_count": len(items),
        "both_ok_count": sum(1 for it in items if it["both_ok"]),
        "cache_matched_count": sum(1 for it in items if it["cache_matched"]),
        "matched_count": sum(1 for it in items if it["matched"]),
        "A": sa,
        "B": sb,
        "change_b_vs_a": {"delta": delta, "pct": pct},
    }


def run_eval(pairs, fold_label, contextual=False):
    items, pair_rows, by_host = [], [], {}
    for host, proj, fold in sorted(pairs):
        arms = pairs[(host, proj, fold)]
        ar, br = [arms["A"][1], arms["A"][2]], [arms["B"][1], arms["B"][2]]
        ia, ca = ar[0]["input"] + ar[1]["input"], ar[0]["cached"] + ar[1]["cached"]
        ib, cb = br[0]["input"] + br[1]["input"], br[0]["cached"] + br[1]["cached"]
        ok_a, ok_b = (
            ar[0]["quality"] and ar[1]["quality"],
            br[0]["quality"] and br[1]["quality"],
        )
        both_ok = ok_a and ok_b
        cache_ok = ia > 0 and ib > 0 and 20 * abs(ca * ib - cb * ia) <= ia * ib
        matched = both_ok and cache_ok
        ca_p, cb_p = ar[0]["cost"] + ar[1]["cost"], br[0]["cost"] + br[1]["cost"]
        item = {
            "A": ar,
            "B": br,
            "ok_A": ok_a,
            "ok_B": ok_b,
            "both_ok": both_ok,
            "cache_matched": cache_ok,
            "matched": matched,
        }
        items.append(item)
        by_host.setdefault(host, []).append(item)
        pair_row = {
            "host": host,
            "project": proj,
            "actions": {
                "A": {"first": ar[0]["action"], "followup": ar[1]["action"]},
                "B": {"first": br[0]["action"], "followup": br[1]["action"]},
            },
            "quality": {"A": ok_a, "B": ok_b, "both_ok": both_ok},
            "cache_ratio": {
                "A": ratio(ca, ia),
                "B": ratio(cb, ib),
                "abs_diff_pp": None
                if not (ia > 0 and ib > 0)
                else round(
                    float(Decimal(abs(ca * ib - cb * ia) * 100) / Decimal(ia * ib)),
                    6,
                ),
            },
            "cache_matched": cache_ok,
            "matched": matched,
            "cost_usd": {
                "A": usd(ca_p),
                "B": usd(cb_p),
                "delta_b_minus_a": usd(cb_p - ca_p),
                "pct_b_vs_a": pct_chg(ca_p, cb_p),
            },
        }
        if contextual:
            pair_row["features"] = {
                "first": ar[0]["features"],
                "followup": ar[1]["features"],
            }
        pair_rows.append(pair_row)
    print(
        json.dumps(
            {
                "fold": fold_label,
                "all": summarize(items),
                "matched": summarize([it for it in items if it["matched"]]),
                "per_host": {
                    h: {
                        "all": summarize(hs),
                        "matched": summarize([it for it in hs if it["matched"]]),
                    }
                    for h, hs in sorted(by_host.items())
                },
                "pairs": pair_rows,
            },
            indent=2,
        )
    )


def main():
    p = argparse.ArgumentParser(prog="feedback.py")
    p.add_argument("mode", choices=("train", "eval"))
    p.add_argument("--rates", required=True)
    p.add_argument("--fold", default=None)
    p.add_argument("--no-warmup", action="store_true")
    p.add_argument("--contextual", action="store_true")
    args = p.parse_args()
    req_turns = (1, 2) if args.no_warmup else (0, 1, 2)
    raw = load_json(sys.stdin.buffer.read(MAX_STDIN + 1), MAX_STDIN)
    pairs, target = group_pairs(
        raw, args.mode, req_turns, load_rates(args.rates), args.fold, args.contextual
    )
    if args.mode == "train":
        run_train(pairs, args.contextual)
    else:
        run_eval(pairs, target, args.contextual)


if __name__ == "__main__":
    main()
