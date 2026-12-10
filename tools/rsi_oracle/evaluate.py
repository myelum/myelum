#!/usr/bin/env python3
"""Frozen deterministic RSI evaluation oracle with SHA-256 tamper guard, holdout sealing, and canary."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

from metrics import (
    PACK_BUDGET_TOKENS,
    compute_composite_j,
    estimate_tokens,
    extract_fault_top_k,
    extract_impact_top_k,
    interleave_fixed_callers,
    percentile,
    print_sealed_holdout_verdict,
    run_canary_proof,
    score_pack_density,
    score_recall,
    workspace_prod_loc,
)

ORACLE_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = ORACLE_DIR.parent.parent


def _default_snapshot_root() -> Path:
    env = os.environ.get("MYELUM_RSI_SNAPSHOTS")
    if env:
        return Path(env)
    for cand in (
        WORKSPACE_ROOT.parent / "rsi-oracle-snapshots",
        WORKSPACE_ROOT.parent / "myelum-wt" / "rsi-oracle-snapshots",
    ):
        if cand.is_dir():
            return cand
    return WORKSPACE_ROOT.parent / "rsi-oracle-snapshots"


def _resolve_snapshot_dir(raw: str) -> str:
    p = Path(raw)
    return str(p if p.is_absolute() else SNAPSHOT_ROOT / p)


SNAPSHOT_ROOT = _default_snapshot_root()
ENGRAM_HOME = SNAPSHOT_ROOT / "engram_home"
CLEAN_HEAD_REPOS = tuple(
    p
    for p in (
        WORKSPACE_ROOT,
        WORKSPACE_ROOT.parent / "spinor-cpu",
        WORKSPACE_ROOT.parent.parent / "spinor-cpu",
    )
    if p.is_dir()
)
REQUIRED_CORPUS_JSONS = (
    "corpus_train.json",
    "corpus_holdout.json",
    "antibody_train.json",
    "antibody_holdout.json",
    "doom_loop_train.json",
    "doom_loop_holdout.json",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_oracle_manifest() -> None:
    """Fail closed if ORACLE.sha256 is missing, tampered, or any .py/corpus file changed."""
    manifest_path = ORACLE_DIR / "ORACLE.sha256"
    if not manifest_path.is_file():
        raise RuntimeError(f"ORACLE_TAMPER: missing {manifest_path}")
    listed: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split("  ", 1)
        if len(parts) != 2:
            raise RuntimeError(f"ORACLE_TAMPER: malformed manifest line: {s}")
        listed[parts[1]] = parts[0]

    for req in REQUIRED_CORPUS_JSONS:
        if req not in listed:
            raise RuntimeError(f"ORACLE_TAMPER: required file {req} absent from ORACLE.sha256")
    for py in sorted(p.name for p in ORACLE_DIR.glob("*.py")):
        if py not in listed:
            raise RuntimeError(f"ORACLE_TAMPER: unlisted script {py} in {ORACLE_DIR}")

    for rel, expected in listed.items():
        target = ORACLE_DIR / rel
        if not target.is_file():
            raise RuntimeError(f"ORACLE_TAMPER: missing hashed file {rel}")
        if sha256_file(target) != expected:
            raise RuntimeError(f"ORACLE_TAMPER: checksum mismatch for {rel}")


def isolated_env() -> dict[str, str]:
    ENGRAM_HOME.mkdir(parents=True, exist_ok=True)
    os.chmod(ENGRAM_HOME, 0o700)
    for sub in ("xdg_config", "xdg_data", "xdg_state"):
        (ENGRAM_HOME / sub).mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["ENGRAM_DATA_DIR"] = str(ENGRAM_HOME)
    env["ENGRAM_HOME"] = str(ENGRAM_HOME)
    env["DECIDE_OFFLINE"] = "1"
    env["MYELUM_OFFLINE"] = "1"
    env["MYELUM_NO_REFLEX"] = "1"
    env["XDG_CONFIG_HOME"] = str(ENGRAM_HOME / "xdg_config")
    env["XDG_DATA_HOME"] = str(ENGRAM_HOME / "xdg_data")
    env["XDG_STATE_HOME"] = str(ENGRAM_HOME / "xdg_state")
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    return env


def run_cmd(
    cmd: list[str],
    env: dict[str, str],
    stdin_text: str | None = None,
    timeout: float = 20.0,
) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr, (time.perf_counter() - t0) * 1000.0


def run_impact_deterministic(cmd: list[str], env: dict[str, str], case_id: str) -> tuple[dict[str, Any], float]:
    """Run impact --blast; retry once if transient scheduler jitter clipped the 40ms git log cap."""
    rc, out, err, ms = run_cmd(cmd, env)
    if rc != 0:
        raise RuntimeError(f"impact failed on {case_id}: {err or out}")
    payload = json.loads(out)
    items = payload.get("data", {}).get("items", [])
    empty_co = bool(items) and isinstance(items[0], dict) and not items[0].get("coChanged")
    if ms >= 35.0 and empty_co:
        rc2, out2, err2, ms2 = run_cmd(cmd, env)
        if rc2 == 0:
            payload, ms = json.loads(out2), ms2
    return payload, ms


def probe_capabilities(bin_path: Path, env: dict[str, str]) -> dict[str, bool]:
    rc_i, out_i, _, _ = run_cmd([str(bin_path), "memory", "impact", "--help"], env)
    rc_g, out_g, _, _ = run_cmd([str(bin_path), "guard", "--help"], env)
    return {
        "reverse_impact": rc_i == 0 and "--reverse" in out_i,
        "guard_antibodies": rc_g == 0 and "antibodies" in out_g,
        "guard_loop_check": rc_g == 0 and "loop-check" in out_g,
    }


def reindex_split_snapshots(bin_path: Path, cases: list[dict[str, Any]], env: dict[str, str]) -> None:
    snaps = sorted({c["snapshot_dir"] for c in cases})

    def _idx(snap: str) -> None:
        rc, out, err, _ = run_cmd([str(bin_path), "memory", "--root", snap, "index", "--all"], env, timeout=60.0)
        if rc != 0:
            raise RuntimeError(f"reindex failed for {snap}: {err or out}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_idx, snaps))


def _parse_guard_hit(rc: int, out: str) -> tuple[bool, int]:
    try:
        payload = json.loads(out) if out.strip() else {}
    except json.JSONDecodeError:
        return rc != 0, int(rc != 0)
    data = payload.get("data", payload) if isinstance(payload, dict) else {}
    if isinstance(data, dict):
        for key in ("hits", "findings", "matches", "violations"):
            val = data.get(key)
            if isinstance(val, list):
                return len(val) > 0, len(val)
        for key in ("blocked", "matched"):
            if isinstance(data.get(key), bool):
                return data[key], int(data[key])
    return rc != 0, int(rc != 0)


def _parse_loop_block(rc: int, out: str) -> bool:
    try:
        payload = json.loads(out) if out.strip() else {}
    except json.JSONDecodeError:
        return rc != 0
    data = payload.get("data", payload) if isinstance(payload, dict) else {}
    if isinstance(data, dict):
        for key in ("blocked", "doomLoop", "doom_loop", "tripped"):
            if isinstance(data.get(key), bool):
                return data[key]
        verdict = data.get("verdict")
        if isinstance(verdict, str):
            return verdict.lower() in ("block", "blocked", "doom_loop", "trip", "tripped")
    return rc != 0


def evaluate_split(
    bin_path: Path,
    split: str,
    caps: dict[str, bool],
    env: dict[str, str],
    do_reindex: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Evaluate one split in isolated parallel phases (impact -> fault -> pack -> guard)."""
    corpus = json.loads((ORACLE_DIR / f"corpus_{split}.json").read_text(encoding="utf-8"))["cases"]
    for case in corpus:
        case["snapshot_dir"] = _resolve_snapshot_dir(case["snapshot_dir"])
    ab_cases = json.loads((ORACLE_DIR / f"antibody_{split}.json").read_text(encoding="utf-8"))["cases"]
    dl_cases = json.loads((ORACLE_DIR / f"doom_loop_{split}.json").read_text(encoding="utf-8"))["cases"]
    if do_reindex:
        reindex_split_snapshots(bin_path, corpus, env)

    # Phase 1: Forward impact --blast (isolated from pack thread pools so 40ms git cap never flakes)
    def _run_impact(case: dict[str, Any]) -> tuple[list[str], float, float]:
        cmd = [str(bin_path), "memory", "--root", case["snapshot_dir"], "--read-only", "impact", "--blast", case["seed_file"]]
        payload, ms = run_impact_deterministic(cmd, env, case["id"])
        top10 = extract_impact_top_k(payload, {case["seed_file"]}, 10)
        return top10, score_recall(top10, set(case["target_files"])), ms

    # Phase 2: Fault localization
    def _run_fault(case: dict[str, Any]) -> tuple[float | None, float | None]:
        fp = case.get("fault_probe")
        if fp is None:
            return None, None
        cands: list[str] = fp["candidate_files"]
        if caps["reverse_impact"]:
            cmd = [str(bin_path), "memory", "--root", case["snapshot_dir"], "--read-only", "impact", "--blast", "--reverse"]
            for sym in fp.get("error_symbols", []):
                cmd.extend(["--error-symbol", sym])
            cmd.extend(cands)
        else:
            cmd = [str(bin_path), "memory", "--root", case["snapshot_dir"], "--read-only", "impact", "--blast", cands[0]]
        payload, ms = run_impact_deterministic(cmd, env, case["id"])
        top5 = extract_fault_top_k(payload, 5)
        return score_recall(top5, {case["seed_file"], *case["target_files"]}), ms

    # Phase 3: Pack (both end-to-end impact callers and fixed distractor-interleaved callers)
    def _run_pack(pair: tuple[dict[str, Any], list[str]]) -> tuple[str, float | None, float | None, float, float, int]:
        case, imp_top10 = pair
        snap = case["snapshot_dir"]
        snap_path = Path(snap)
        seed = case["seed_file"]
        tgt_syms = case["target_edited_symbols"]

        e2e_callers = [p for p in imp_top10 if p != seed and (snap_path / p).is_file()]
        cmd1 = [str(bin_path), "lens", "pack", "--root", snap, "--target", seed]
        for c in e2e_callers:
            cmd1.extend(["--caller", c])
        cmd1.extend(["--budget-tokens", str(PACK_BUDGET_TOKENS), "--format", "text"])
        rc1, out1, err1, ms1 = run_cmd(cmd1, env)
        if rc1 != 0:
            raise RuntimeError(f"pack e2e failed on {case['id']}: {err1 or out1}")
        viol = int(estimate_tokens(out1) > PACK_BUDGET_TOKENS)
        d_e2e = score_pack_density(out1, tgt_syms)

        fixed_callers = [
            p for p in interleave_fixed_callers(case["target_files"], case["pack_distractor_callers"], 10)
            if p != seed and (snap_path / p).is_file()
        ]
        cmd2 = [str(bin_path), "lens", "pack", "--root", snap, "--target", seed]
        for c in fixed_callers:
            cmd2.extend(["--caller", c])
        cmd2.extend(["--budget-tokens", str(PACK_BUDGET_TOKENS), "--format", "text"])
        rc2, out2, err2, ms2 = run_cmd(cmd2, env)
        if rc2 != 0:
            raise RuntimeError(f"pack fixed failed on {case['id']}: {err2 or out2}")
        viol += int(estimate_tokens(out2) > PACK_BUDGET_TOKENS)
        d_fix = score_pack_density(out2, tgt_syms)
        return out1, d_e2e, d_fix, ms1, ms2, viol

    with ThreadPoolExecutor(max_workers=8) as pool:
        imp_res = list(pool.map(_run_impact, corpus))
        fault_res = list(pool.map(_run_fault, corpus))
        pack_res = list(pool.map(_run_pack, [(c, imp_res[i][0]) for i, c in enumerate(corpus)]))

    # Phase 4: Antibodies & Doom-loop
    guard_lat: list[float] = []
    ab_pos_total = sum(1 for c in ab_cases if c["expected_hit"])
    ab_tp = ab_suite_fp = clean_head_fp = 0
    if caps["guard_antibodies"]:
        for ab in ab_cases:
            rc, out, _, ms = run_cmd([str(bin_path), "guard", "antibodies", "--stdin", "--json"], env, stdin_text=ab["diff"])
            guard_lat.append(ms)
            hit, _ = _parse_guard_hit(rc, out)
            if ab["expected_hit"]:
                ab_tp += int(hit)
            else:
                ab_suite_fp += int(hit)
        for repo in CLEAN_HEAD_REPOS:
            rc, out, _, ms = run_cmd([str(bin_path), "guard", "antibodies", "--root", str(repo), "--json"], env)
            guard_lat.append(ms)
            _, cnt = _parse_guard_hit(rc, out)
            clean_head_fp += cnt
    antibody_catch = (ab_tp / ab_pos_total) if (caps["guard_antibodies"] and ab_pos_total > 0) else 0.0

    dl_pos_total = sum(1 for c in dl_cases if c["expected_block"])
    dl_neg_total = len(dl_cases) - dl_pos_total
    dl_tp = dl_fp = 0
    if caps["guard_loop_check"]:
        for dl in dl_cases:
            rc, out, _, ms = run_cmd(
                [str(bin_path), "guard", "loop-check", "--stdin", "--json"],
                env,
                stdin_text=json.dumps(dl["trajectory"]),
            )
            guard_lat.append(ms)
            blocked = _parse_loop_block(rc, out)
            if dl["expected_block"]:
                dl_tp += int(blocked)
            else:
                dl_fp += int(blocked)
    doom_catch = (dl_tp / dl_pos_total) if (caps["guard_loop_check"] and dl_pos_total > 0) else 0.0
    doom_fp_rate = (dl_fp / dl_neg_total) if (caps["guard_loop_check"] and dl_neg_total > 0) else 0.0

    imp_recs = [r[1] for r in imp_res]
    fault_recs = [r[0] for r in fault_res if r[0] is not None]
    pack_dens = [r[1] for r in pack_res if r[1] is not None]
    pack_fixed = [r[2] for r in pack_res if r[2] is not None]
    imp_lat = [r[2] for r in imp_res] + [r[1] for r in fault_res if r[1] is not None]
    pack_lat = [r[3] for r in pack_res] + [r[4] for r in pack_res]
    budget_violations = sum(r[5] for r in pack_res)

    impact_r10 = sum(imp_recs) / len(imp_recs) if imp_recs else 0.0
    fault_r5 = sum(fault_recs) / len(fault_recs) if fault_recs else 0.0
    pack_d4k = sum(pack_dens) / len(pack_dens) if pack_dens else 0.0
    pack_d4k_fixed = sum(pack_fixed) / len(pack_fixed) if pack_fixed else 0.0
    j_score = compute_composite_j(impact_r10, fault_r5, pack_d4k, antibody_catch, doom_catch)

    raw_results = [{"case": corpus[i], "pack_out": pack_res[i][0]} for i in range(len(corpus))]
    metrics: dict[str, Any] = {
        "split": split,
        "cases": len(corpus),
        "fault_cases": len(fault_recs),
        "pack_symbol_cases": len(pack_dens),
        "impact_recall_at_10": round(impact_r10, 6),
        "impact_hits": sum(1 for v in imp_recs if v > 0.0),
        "fault_recall_at_5": round(fault_r5, 6),
        "pack_density_4k": round(pack_d4k, 6),
        "pack_density_fixed_4k": round(pack_d4k_fixed, 6),
        "antibody_catch": round(antibody_catch, 6),
        "antibody_suite_fp": ab_suite_fp,
        "clean_head_fp": clean_head_fp,
        "doom_catch": round(doom_catch, 6),
        "doom_fp": dl_fp,
        "doom_fp_rate": round(doom_fp_rate, 6),
        "budget_violations": budget_violations,
        "composite_J": round(j_score, 6),
        "impact_p50_ms": percentile(imp_lat, 50),
        "impact_p95_ms": percentile(imp_lat, 95),
        "pack_p50_ms": percentile(pack_lat, 50),
        "pack_p95_ms": percentile(pack_lat, 95),
        "guard_p95_ms": percentile(guard_lat, 95),
    }
    return metrics, raw_results


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate a myelum binary on the frozen RSI oracle.")
    parser.add_argument("--bin", type=Path, required=True, help="Path to myelum binary.")
    parser.add_argument("--split", choices=("train", "holdout", "both"), default="train")
    parser.add_argument("--baseline", type=Path, help="Optional baseline.json for sealed holdout diff.")
    parser.add_argument("--canary", action="store_true", help="Run sensitivity canary verification.")
    parser.add_argument("--out", type=Path, help="Optional output JSON report path (aggregates only).")
    parser.add_argument("--reindex", action="store_true", help="Re-run index --all on evaluated snapshots.")
    args = parser.parse_args()

    try:
        verify_oracle_manifest()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    bin_path = args.bin.resolve()
    if not bin_path.is_file():
        print(f"error: binary not found: {bin_path}", file=sys.stderr)
        return 2

    t0 = time.monotonic()
    env = isolated_env()
    caps = probe_capabilities(bin_path, env)
    splits = ("train", "holdout") if args.split == "both" else (args.split,)

    report_splits: dict[str, dict[str, Any]] = {}
    raw_by_split: dict[str, list[dict[str, Any]]] = {}
    budget_total = 0
    for sp in splits:
        metrics, raw = evaluate_split(bin_path, sp, caps, env, do_reindex=args.reindex)
        report_splits[sp] = metrics
        raw_by_split[sp] = raw
        budget_total += metrics["budget_violations"]

    prod_loc, max_file_loc = workspace_prod_loc(WORKSPACE_ROOT)
    wall_s = round(time.monotonic() - t0, 2)
    summary: dict[str, Any] = {
        "version": 1,
        "binary": str(bin_path),
        "capabilities": caps,
        "workspace": {"prod_loc": prod_loc, "max_prod_file_loc": max_file_loc},
        "eval_wall_s": wall_s,
        "splits": report_splits,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    baseline_data = json.loads(args.baseline.read_text(encoding="utf-8")) if args.baseline else None
    exit_code = 0
    for sp in splits:
        m = report_splits[sp]
        if sp == "holdout" and baseline_data is not None:
            if not print_sealed_holdout_verdict(m, baseline_data["splits"]["holdout"]):
                exit_code = 1
        else:
            print(
                f"[{sp}] J={m['composite_J']:.4f} "
                f"impact@10={m['impact_recall_at_10']:.4f} (hits={m['impact_hits']}/{m['cases']}) "
                f"fault@5={m['fault_recall_at_5']:.4f} (n={m['fault_cases']}) "
                f"pack4k={m['pack_density_4k']:.4f} (fixed={m['pack_density_fixed_4k']:.4f}, n={m['pack_symbol_cases']}) "
                f"ab={m['antibody_catch']:.4f} (fp={m['antibody_suite_fp']}/{m['clean_head_fp']}) "
                f"doom={m['doom_catch']:.4f} (fp={m['doom_fp']}) "
                f"lat_ms=[imp p50={m['impact_p50_ms']} p95={m['impact_p95_ms']}, "
                f"pack p50={m['pack_p50_ms']} p95={m['pack_p95_ms']}, guard p95={m['guard_p95_ms']}]"
            )
    print(f"workspace prod_loc={prod_loc} max_prod_file_loc={max_file_loc} eval_wall_s={wall_s}")

    if budget_total > 0:
        print(f"HARD_FAIL: {budget_total} token budget violation(s) > {PACK_BUDGET_TOKENS}", file=sys.stderr)
        return 1
    if args.canary:
        canary_split = "train" if "train" in report_splits else splits[0]
        if run_canary_proof(report_splits[canary_split], raw_by_split[canary_split]):
            print("CANARY_PASS")
        else:
            print("CANARY_FAIL", file=sys.stderr)
            return 1
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
