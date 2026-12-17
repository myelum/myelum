#!/usr/bin/env python3
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

PARTS = ("first", "later", "total")
SUM_KEYS = ("input", "cached", "fresh", "output", "calls")


def load_feedback():
    path = Path(__file__).resolve().parent / "feedback.py"
    spec = importlib.util.spec_from_file_location("feedback", path)
    if not path.is_file() or spec is None or spec.loader is None:
        sys.stderr.write("error: cannot load feedback.py\n")
        sys.exit(1)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def add_i64(fb, total, val):
    total += val
    if total < 0 or total > fb.MAX_I64:
        fb.die("integer overflow")
    return total


def sum_i64(fb, vals, opt=False):
    total = 0
    for v in vals:
        if opt and v is None:
            return None
        total = add_i64(fb, total, v)
    return total


def cache_matched(ca, ia, cb, ib):
    return 20 * abs(ca * ib - cb * ia) <= ia * ib


def cache_gap_pp(ca, ia, cb, ib):
    return round(100.0 * abs(ca * ib - cb * ia) / (ia * ib), 6)


def parse_groups(fb, mode, rates, fold, rows):
    if not isinstance(rows, list) or not rows:
        fb.die("input must be non-empty JSON array")
    vf, groups = fb.load_validate_features(), {}
    for row in rows:
        if not isinstance(row, dict):
            fb.die("row must be object")
        arm, turns, turn = row.get("arm"), row.get("turns"), row.get("turn")
        if type(arm) is not str or arm not in ("A", "B"):
            fb.die("invalid arm")
        if type(turns) is not int or not (2 <= turns <= 1000):
            fb.die("invalid turns")
        if type(turn) is not int or not (0 <= turn <= turns):
            fb.die("invalid turn")
        copy = {**row, "arm": "B"}
        norm = fb.parse_row(
            copy,
            "eval",
            range(turns + 1),
            rates,
            contextual=(turn == 1),
            validate_features=vf,
        )
        norm["arm"] = arm
        if norm["fold"] != fold:
            fb.die("fold mismatch")
        if turn != 0 and norm["cost"] <= 0:
            fb.die("zero cost")
        if turn >= 2 and norm["action"] != "adaptive":
            fb.die("invalid followup action")
        if (
            mode == "train"
            and turn == 1
            and norm["action"] != ("adaptive" if arm == "A" else "skip")
        ):
            fb.die("invalid train initial action")
        key = (norm["host"], norm["project"], norm["fold"])
        grp = groups.setdefault(key, {"turns": turns, "A": {}, "B": {}})
        if grp["turns"] != turns:
            fb.die("inconsistent turns in group")
        if turn in grp[arm]:
            fb.die("duplicate row")
        grp[arm][turn] = norm
    ordered = []
    for key in sorted(groups):
        grp = groups[key]
        n, a, b = grp["turns"], grp["A"], grp["B"]
        if (0 in a) != (0 in b):
            fb.die("unpaired warmup")
        expected = set(range(0 if 0 in a else 1, n + 1))
        if set(a) != expected or set(b) != expected:
            fb.die("incomplete or mismatched turns")
        if a[1]["features"] != b[1]["features"]:
            fb.die("mismatched initial features")
        ordered.append((key, n, 0 in a, a, b))
    return ordered


def arm_summary(fb, seq):
    first, later = seq[0], seq[1:]
    cf, cl = first["cost"], sum_i64(fb, (r["cost"] for r in later))
    pf, pl = first["packet"], sum_i64(fb, (r["packet"] for r in later))
    res = {
        "first_action": first["action"],
        "quality": all(r["quality"] for r in seq),
        "cost": {"first": cf, "later": cl, "total": add_i64(fb, cf, cl)},
        "packet": {"first": pf, "later": pl, "total": add_i64(fb, pf, pl)},
        "reasoning": sum_i64(fb, (r["reasoning"] for r in seq), opt=True),
    }
    for k in SUM_KEYS:
        res[k] = sum_i64(fb, (r[k] for r in seq))
    return res


def run_train(fb, ordered):
    out = []
    for (host, proj, fold), n, _w, a, b in ordered:
        seq_a = [a[t] for t in range(1, n + 1)]
        seq_b = [b[t] for t in range(1, n + 1)]
        arm_summary(fb, seq_a)
        arm_summary(fb, seq_b)
        raw_id = json.dumps([fold, host, proj], separators=(",", ":")).encode("utf-8")
        out.append(
            {
                "id": hashlib.sha256(raw_id).hexdigest(),
                "features": a[1]["features"],
                "adaptive": [
                    {
                        "cost": r["cost"],
                        "input": r["input"],
                        "cached": r["cached"],
                        "ok": r["quality"],
                        "packet": r["packet"],
                    }
                    for r in seq_a
                ],
                "skip": [
                    {
                        "cost": r["cost"],
                        "input": r["input"],
                        "cached": r["cached"],
                        "ok": r["quality"],
                        "packet": r["packet"],
                    }
                    for r in seq_b
                ],
            }
        )
    return out


def agg_arm(fb, items, arm):
    res = {
        "first_actions": {
            act: sum(1 for p in items if p[arm]["first_action"] == act)
            for act in ("adaptive", "skip")
        },
        "quality_ok": sum(1 for p in items if p[arm]["quality"]),
        "cost": {k: sum_i64(fb, (p[arm]["cost"][k] for p in items)) for k in PARTS},
        "packet": {k: sum_i64(fb, (p[arm]["packet"][k] for p in items)) for k in PARTS},
        "reasoning": sum_i64(fb, (p[arm]["reasoning"] for p in items), opt=True)
        if items
        else None,
    }
    for k in SUM_KEYS:
        res[k] = sum_i64(fb, (p[arm][k] for p in items))
    return res


def summarize_bucket(fb, items):
    a_tot, b_tot = agg_arm(fb, items, "A"), agg_arm(fb, items, "B")
    ia, ca, ib, cb = a_tot["input"], a_tot["cached"], b_tot["input"], b_tot["cached"]
    has_inp = ia > 0 and ib > 0
    return {
        "pairs": len(items),
        "turns": sum_i64(fb, (p["turns"] for p in items)),
        "pooled_cache_matched": cache_matched(ca, ia, cb, ib) if has_inp else False,
        "cache_gap_pp": cache_gap_pp(ca, ia, cb, ib) if has_inp else None,
        "first_actions": {"A": a_tot["first_actions"], "B": b_tot["first_actions"]},
        "quality": {
            "A": a_tot["quality_ok"],
            "B": b_tot["quality_ok"],
            "both": sum(1 for p in items if p["A"]["quality"] and p["B"]["quality"]),
        },
        "late_packet_delta": b_tot["packet"]["later"] - a_tot["packet"]["later"],
        "cost_delta": {k: b_tot["cost"][k] - a_tot["cost"][k] for k in PARTS},
        "A": a_tot,
        "B": b_tot,
    }


def run_eval(fb, fold, ordered):
    pairs = []
    for (host, proj, fl), n, has_w, a, b in ordered:
        sa = arm_summary(fb, [a[t] for t in range(1, n + 1)])
        sb = arm_summary(fb, [b[t] for t in range(1, n + 1)])
        ia, ca, ib, cb = sa["input"], sa["cached"], sb["input"], sb["cached"]
        pairs.append(
            {
                "host": host,
                "project": proj,
                "fold": fl,
                "turns": n,
                "warmup": has_w,
                "cache_matched": cache_matched(ca, ia, cb, ib),
                "matched": cache_matched(ca, ia, cb, ib)
                and sa["quality"]
                and sb["quality"],
                "cache_gap_pp": cache_gap_pp(ca, ia, cb, ib),
                "first_actions": {"A": sa["first_action"], "B": sb["first_action"]},
                "quality": {"A": sa["quality"], "B": sb["quality"]},
                "late_packet_delta": sb["packet"]["later"] - sa["packet"]["later"],
                "cost_delta": {k: sb["cost"][k] - sa["cost"][k] for k in PARTS},
                "A": sa,
                "B": sb,
            }
        )
    return {
        "mode": "eval",
        "fold": fold,
        "pairs": pairs,
        "totals": {
            "all": summarize_bucket(fb, pairs),
            "matched": summarize_bucket(fb, [p for p in pairs if p["matched"]]),
        },
    }


def main():
    fb = load_feedback()
    ap = argparse.ArgumentParser(prog="session_feedback.py")
    ap.add_argument("mode", choices=("train", "eval"))
    ap.add_argument("--rates", required=True)
    ap.add_argument("--fold", required=True)
    args = ap.parse_args()
    prefix = f"{args.mode}-"
    if (
        not fb.is_str(args.fold)
        or args.fold != args.fold.strip()
        or not args.fold.startswith(prefix)
        or len(args.fold) <= len(prefix)
    ):
        fb.die("invalid fold label")
    rates = fb.load_rates(args.rates)
    rows = fb.load_json(sys.stdin.buffer.read(fb.MAX_STDIN + 1), fb.MAX_STDIN)
    ordered = parse_groups(fb, args.mode, rates, args.fold, rows)
    res = (
        run_train(fb, ordered)
        if args.mode == "train"
        else run_eval(fb, args.fold, ordered)
    )
    sys.stdout.write(json.dumps(res, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
