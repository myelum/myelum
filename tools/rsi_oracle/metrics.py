#!/usr/bin/env python3
"""Pure scoring, Rust product-LOC counting, canary proof, and sealed holdout comparison."""

from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re
import sys
from typing import Any

PACK_BUDGET_TOKENS = 4096


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def estimate_tokens(text: str) -> int:
    return (len(text.encode("utf-8")) + 3) // 4


def extract_paths(entries: Any) -> list[str]:
    out: list[str] = []
    if not isinstance(entries, list):
        return out
    for item in entries:
        if isinstance(item, str) and item:
            out.append(item)
        elif isinstance(item, dict):
            path = item.get("path")
            if isinstance(path, str) and path:
                out.append(path)
    return out


def extract_impact_top_k(payload: dict[str, Any], exclude: set[str], k: int) -> list[str]:
    items = payload.get("data", {}).get("items", [])
    raw: list[str] = []
    if items and isinstance(items[0], dict):
        item = items[0]
        rb = extract_paths(item.get("rankedBlast"))
        if rb:
            raw.extend(rb)
        else:
            raw.extend(extract_paths(item.get("callers")))
            raw.extend(extract_paths(item.get("coChanged")))
    out: list[str] = []
    seen = set(exclude)
    for p in raw:
        if p not in seen:
            seen.add(p)
            out.append(p)
            if len(out) >= k:
                break
    return out


def extract_fault_top_k(payload: dict[str, Any], k: int) -> list[str]:
    data = payload.get("data", {})
    raw: list[str] = []
    for key in ("rootCandidates", "rankedBlast"):
        cand = extract_paths(data.get(key))
        if cand:
            raw.extend(cand)
            break
    if not raw:
        for item in data.get("items", []):
            if not isinstance(item, dict):
                continue
            for key in ("rootCandidates", "rankedBlast"):
                cand = extract_paths(item.get(key))
                if cand:
                    raw.extend(cand)
                    break
            else:
                raw.extend(extract_paths(item.get("callers")))
                raw.extend(extract_paths(item.get("coChanged")))
    out: list[str] = []
    seen: set[str] = set()
    for p in raw:
        if p not in seen:
            seen.add(p)
            out.append(p)
            if len(out) >= k:
                break
    return out


def interleave_fixed_callers(targets: list[str], distractors: list[str], cap: int = 10) -> list[str]:
    """Deterministic distractor-first interleave capped at `cap` with zero positional target bias."""
    t_list = list(targets[:5])
    d_list = list(distractors)
    merged: list[str] = []
    ti = di = 0
    while len(merged) < cap and (ti < len(t_list) or di < len(d_list)):
        if di < len(d_list):
            merged.append(d_list[di])
            di += 1
        if len(merged) < cap and ti < len(t_list):
            merged.append(t_list[ti])
            ti += 1
    return merged


def score_recall(predicted: list[str], truth: set[str]) -> float:
    return (len(set(predicted) & truth) / len(truth)) if truth else 0.0


def score_pack_density(packed_text: str, target_symbols: list[str]) -> float | None:
    if not target_symbols:
        return None
    hits = sum(1 for sym in target_symbols if re.search(rf"\b{re.escape(sym)}\b", packed_text))
    return hits / len(target_symbols)


def compute_composite_j(
    impact_r10: float,
    fault_r5: float,
    pack_d4k: float,
    antibody_catch: float,
    doom_catch: float,
) -> float:
    return (
        0.30 * impact_r10
        + 0.20 * fault_r5
        + 0.25 * pack_d4k
        + 0.15 * antibody_catch
        + 0.10 * doom_catch
    )


def _strip_rust_non_code(text: str) -> str:
    """Replace Rust comments, strings, raw strings, and char literals with spaces preserving newlines."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            out.extend((" ", " "))
            i += 2
            while i < n and depth > 0:
                c = text[i]
                nx = text[i + 1] if i + 1 < n else ""
                if c == "/" and nx == "*":
                    depth += 1
                    out.extend((" ", " "))
                    i += 2
                elif c == "*" and nx == "/":
                    depth -= 1
                    out.extend((" ", " "))
                    i += 2
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
            continue
        if ch in ("r", "b") and (nxt == '"' or nxt == "#" or (ch == "b" and nxt == "r")):
            j = i + (2 if (ch == "b" and nxt == "r") else 1)
            if ch == "r" or (ch == "b" and nxt == "r"):
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    end_seq = '"' + "#" * hashes
                    out.extend(" " * (j - i + 1))
                    i = j + 1
                    while i < n and not text.startswith(end_seq, i):
                        out.append("\n" if text[i] == "\n" else " ")
                        i += 1
                    if i < n:
                        out.extend(" " * len(end_seq))
                        i += len(end_seq)
                    continue
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    out.append(" ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append(" ")
                i += 1
            continue
        if ch == "'":
            if nxt == "\\" and i + 3 < n and text[i + 3] == "'":
                out.extend("    ")
                i += 4
                continue
            if i + 2 < n and text[i + 2] == "'" and nxt != "\n":
                out.extend("   ")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def count_rust_prod_lines(text: str) -> int:
    """Count product lines outside inline #[cfg(test)] ... mod <name> { ... } blocks."""
    cleaned = _strip_rust_non_code(text)
    lines = cleaned.splitlines()
    n = len(lines)
    prod = 0
    i = 0
    while i < n:
        stripped = lines[i].lstrip()
        if stripped.startswith("#[cfg(test)]") or stripped.startswith("#[cfg(all(test,"):
            # Walk past chained/multi-line #[...] attributes to locate attached `mod ... {`
            j = i
            col = len(lines[i]) - len(stripped)
            attr_depth = 0
            mod_pos: tuple[int, int] | None = None
            while j < n:
                ln = lines[j]
                if col >= len(ln):
                    j += 1
                    col = 0
                    continue
                if attr_depth > 0:
                    if ln[col] == "[":
                        attr_depth += 1
                    elif ln[col] == "]":
                        attr_depth -= 1
                    col += 1
                    continue
                if ln[col].isspace():
                    col += 1
                    continue
                if ln.startswith("#[", col):
                    attr_depth = 1
                    col += 2
                    continue
                rest = ln[col:]
                if re.match(r"^(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*", rest):
                    mod_pos = (j, col)
                break
            if mod_pos is not None:
                k, c = mod_pos
                depth = 0
                saw_open = False
                external = False
                end_line = k
                end_col = len(lines[k])
                while k < n:
                    ln = lines[k]
                    while c < len(ln):
                        ch = ln[c]
                        if ch == ";" and not saw_open:
                            external = True
                            break
                        if ch == "{":
                            depth += 1
                            saw_open = True
                        elif ch == "}":
                            depth -= 1
                            if saw_open and depth == 0:
                                end_line = k
                                end_col = c + 1
                                break
                        c += 1
                    if external or (saw_open and depth == 0):
                        break
                    k += 1
                    c = 0
                if not external and saw_open:
                    if lines[end_line][end_col:].strip():
                        prod += 1
                    i = end_line + 1
                    continue
        prod += 1
        i += 1
    return prod


def workspace_prod_loc(workspace_root: Path) -> tuple[int, int]:
    total = 0
    max_file = 0
    crates_dir = workspace_root / "crates"
    if not crates_dir.is_dir():
        return 0, 0
    for rs in sorted(crates_dir.glob("*/src/**/*.rs")):
        if not rs.is_file():
            continue
        loc = count_rust_prod_lines(rs.read_text(encoding="utf-8", errors="replace"))
        total += loc
        if loc > max_file:
            max_file = loc
    return total, max_file


def run_canary_proof(metrics: dict[str, Any], raw_results: list[dict[str, Any]]) -> bool:
    """Verify oracle sensitivity with empty dummy, degraded shuffled/truncated, and budget canaries."""
    real_j = metrics["composite_J"]
    empty_j = compute_composite_j(0.0, 0.0, 0.0, 0.0, 0.0)
    empty_drop = real_j - empty_j

    deg_imp_recs: list[float] = []
    deg_fault_recs: list[float] = []
    deg_pack_dens: list[float] = []
    for r in raw_results:
        case = r["case"]
        snap = Path(case["snapshot_dir"])
        rs_files = sorted(str(p.relative_to(snap)) for p in snap.rglob("*.rs") if ".git" not in p.parts)
        shuffled = sorted(
            (p for p in rs_files if p != case["seed_file"]),
            key=lambda p: hashlib.sha256(f"canary:{case['commit_sha']}:{p}".encode("utf-8")).hexdigest(),
        )
        deg_imp_recs.append(score_recall(shuffled[:10], set(case["target_files"])))
        if case.get("fault_probe") is not None:
            deg_fault_recs.append(score_recall(shuffled[-5:], {case["seed_file"], *case["target_files"]}))
        if case["target_edited_symbols"]:
            deg_pack_dens.append(score_pack_density(r["pack_out"][:256], case["target_edited_symbols"]) or 0.0)

    deg_imp = sum(deg_imp_recs) / len(deg_imp_recs) if deg_imp_recs else 0.0
    deg_fault = sum(deg_fault_recs) / len(deg_fault_recs) if deg_fault_recs else 0.0
    deg_pack = sum(deg_pack_dens) / len(deg_pack_dens) if deg_pack_dens else 0.0
    deg_j = compute_composite_j(deg_imp, deg_fault, deg_pack, 0.0, 0.0)
    deg_drop = real_j - deg_j
    over_budget_detected = estimate_tokens("a" * (PACK_BUDGET_TOKENS * 4 + 1)) > PACK_BUDGET_TOKENS

    non_zero_dropped = True
    for name, real_v, deg_v in (
        ("impact_recall_at_10", metrics["impact_recall_at_10"], deg_imp),
        ("fault_recall_at_5", metrics["fault_recall_at_5"], deg_fault),
        ("pack_density_4k", metrics["pack_density_4k"], deg_pack),
        ("antibody_catch", metrics["antibody_catch"], 0.0),
        ("doom_catch", metrics["doom_catch"], 0.0),
    ):
        if real_v > 0.0 and not (deg_v < real_v):
            print(f"CANARY_FAIL: degraded {name} ({deg_v:.4f}) >= real ({real_v:.4f})", file=sys.stderr)
            non_zero_dropped = False

    ok = empty_drop >= 0.05 and deg_drop >= 0.05 and non_zero_dropped and over_budget_detected
    print(
        f"CANARY real_J={real_j:.4f} empty_J={empty_j:.4f} (drop={empty_drop:.4f}) "
        f"degraded_J={deg_j:.4f} (drop={deg_drop:.4f}) "
        f"[deg imp={deg_imp:.4f} fault={deg_fault:.4f} pack={deg_pack:.4f}] "
        f"budget_guard={'OK' if over_budget_detected else 'FAIL'}"
    )
    return ok


def print_sealed_holdout_verdict(holdout: dict[str, Any], base_holdout: dict[str, Any]) -> bool:
    """Emit ONLY aggregate holdout verdict and aggregate metric deltas (never per-case info)."""
    delta_j = holdout["composite_J"] - base_holdout["composite_J"]
    passed = (
        delta_j >= -1e-6
        and holdout["budget_violations"] == 0
        and holdout["clean_head_fp"] == 0
        and holdout["antibody_suite_fp"] == 0
        and holdout["doom_fp"] == 0
    )
    verdict = "HOLD_OK" if passed else "HOLD_REGRESSED"
    print(f"{verdict} holdout_J={holdout['composite_J']:.4f} (delta={delta_j:+.4f})")
    for k in (
        "impact_recall_at_10",
        "fault_recall_at_5",
        "pack_density_4k",
        "pack_density_fixed_4k",
        "antibody_catch",
        "doom_catch",
    ):
        d = holdout[k] - base_holdout.get(k, 0.0)
        print(f"  {k}: {holdout[k]:.4f} (delta={d:+.4f})")
    return passed
