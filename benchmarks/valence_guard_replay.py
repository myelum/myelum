#!/usr/bin/env python3
"""Offline chronological SZZ replay evaluation for `myelum guard risk` (VALENCE v1.0).

Strictly offline, read-only on target repositories, zero network calls.
Evaluates `target/release/myelum guard risk --stdin --json` on non-merge commit history
of `myelum` and `engram`, measuring:
  - End-to-end CLI wall latency and reported in-process elapsed_us (p50, p95, p99)
  - Chronological SZZ fix-inducing ROC-AUC, PR-AUC, Brier, Recall@20%LOC vs churn/file baselines
  - Size-stratified AUC (<=10, 11..50, >50 LOC)
  - Alarm rates on trivial edits (<=10 LOC, docs-only, tests-only)
  - Top-10 highest-risk commits for human sanity inspection
"""

from __future__ import annotations

import json
import math
import os
import pathlib
import random
import re
import struct
import subprocess
import sys
import time
from collections import defaultdict

WORKTREE = pathlib.Path(__file__).resolve().parent.parent
MYELUM_BIN = WORKTREE / "target" / "release" / "myelum"
BENCH_BIN = WORKTREE / "target" / "release" / "examples" / "bench_diffs"
OUT_JSON = WORKTREE / "benchmarks" / "results" / "valence_guard_replay.json"

def resolve_repos() -> list[tuple[str, pathlib.Path]]:
    base = pathlib.Path(
        os.environ.get("MYELUM_EVAL_REPOS_DIR", str(WORKTREE.parent.parent))
    )
    repos = []
    for name in ("myelum", "engram"):
        cand = base / name
        if not cand.is_dir():
            cand = WORKTREE.parent / name
        repos.append((name, cand))
    return repos


REPOS = resolve_repos()

CLEAN_ENV = {
    k: v
    for k, v in os.environ.items()
    if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")
}

CONV_FIX_RE = re.compile(r"^fix(\([^)]*\))?!?:", re.I)
BROAD_FIX_RE = re.compile(
    r"(^fix(\([^)]*\))?!?:|\b(fix|fixed|fixes|bug|bugfix|hotfix|revert|regression|race|leak|crash|panic|bypass|vuln|broken|flake|deadlock)\b)",
    re.I,
)
SKIP_FIX_PREFIX_RE = re.compile(r"^(docs|style|chore\(deps\)|chore\(release\)):", re.I)

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
DOC_EXTS = {".md", ".txt", ".rst", ".adoc", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".pdf"}


def git_run(repo: pathlib.Path, args: list[str], binary: bool = False):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        env=CLEAN_ENV,
        capture_output=True,
        text=not binary,
        check=True,
    )


def is_fix_commit(subject: str) -> bool:
    s = subject.strip()
    if SKIP_FIX_PREFIX_RE.match(s):
        return False
    return bool(CONV_FIX_RE.match(s) or BROAD_FIX_RE.search(s))


def is_ignorable_code_line(text: str) -> bool:
    t = text.strip()
    if not t:
        return True
    return t.startswith(("//", "#", "/*", "*", "*/", "<!--", "--"))


def is_doc_path(path: str) -> bool:
    p = path.lower()
    if p.startswith("docs/") or p.endswith("readme.md") or p.endswith("changelog.md"):
        return True
    return pathlib.Path(p).suffix in DOC_EXTS


def is_test_path(path: str) -> bool:
    p = path.lower()
    parts = p.split("/")
    fname = parts[-1]
    if any(seg in ("test", "tests", "__tests__", "testdata", "fixtures") for seg in parts[:-1]):
        return True
    return (
        fname.startswith("test_")
        or fname.startswith("test-")
        or fname.endswith("_test.rs")
        or fname.endswith("_test.py")
        or fname.endswith("_test.go")
        or fname.endswith(".test.ts")
        or fname.endswith(".spec.ts")
    )


def parse_deleted_lines_by_file(diff_text: str) -> dict[str, list[int]]:
    deleted: dict[str, list[int]] = defaultdict(list)
    cur_file: str | None = None
    old_line = 0
    for line in diff_text.splitlines():
        if line.startswith("--- a/"):
            cur_file = line[6:].split("\t", 1)[0]
        elif line.startswith("--- /dev/null"):
            cur_file = None
        elif line.startswith("@@ "):
            m = HUNK_RE.match(line)
            if m:
                old_line = int(m.group(1))
        elif cur_file is not None and old_line > 0:
            if line.startswith("-") and not line.startswith("---"):
                if not is_ignorable_code_line(line[1:]):
                    deleted[cur_file].append(old_line)
                old_line += 1
            elif line.startswith(" "):
                old_line += 1
    return deleted


def blame_file_lines(repo: pathlib.Path, parent_sha: str, filepath: str) -> dict[int, str]:
    try:
        res = git_run(repo, ["blame", "--porcelain", "-w", "-M", "-C", parent_sha, "--", filepath])
    except subprocess.CalledProcessError:
        return {}
    mapping: dict[int, str] = {}
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and len(parts[0]) == 40 and parts[0].isalnum():
            try:
                sha = parts[0]
                final_ln = int(parts[2])
                mapping[final_ln] = sha
            except ValueError:
                pass
    return mapping


def parse_diff_stats(diff_bytes: bytes) -> tuple[int, int, int, list[str]]:
    text = diff_bytes.decode("utf-8", errors="replace")
    la = 0
    ld = 0
    files: list[str] = []
    for line in text.splitlines():
        if line.startswith("diff --git "):
            parts = line.split(" b/", 1)
            if len(parts) == 2:
                files.append(parts[1].strip('"'))
        elif line.startswith("+") and not line.startswith("+++"):
            la += 1
        elif line.startswith("-") and not line.startswith("---"):
            ld += 1
    return la, ld, len(files), files


def roc_auc(labels: list[int], scores: list[float]) -> float | None:
    pairs = sorted(zip(scores, labels), key=lambda x: x[0])
    n_pos = sum(labels)
    n_neg = len(labels) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    rank_sum = 0.0
    i = 0
    n = len(pairs)
    while i < n:
        j = i + 1
        while j < n and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = 0.5 * (i + 1 + j)
        pos_in_tie = sum(pairs[k][1] for k in range(i, j))
        rank_sum += pos_in_tie * avg_rank
        i = j
    return (rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def pr_auc(labels: list[int], scores: list[float]) -> float | None:
    n_pos = sum(labels)
    if n_pos == 0:
        return None
    pairs = sorted(zip(scores, labels), key=lambda x: x[0], reverse=True)
    tp = 0
    ap = 0.0
    for idx, (_, y) in enumerate(pairs, start=1):
        if y == 1:
            tp += 1
            ap += tp / idx
    return ap / n_pos


def recall_at_20_loc(
    labels: list[int], scores: list[float], locs: list[int], density: bool = True
) -> float | None:
    n_pos = sum(labels)
    tot_loc = sum(max(1, x) for x in locs)
    if n_pos == 0 or tot_loc == 0:
        return None
    budget = 0.20 * tot_loc
    if density:
        order = sorted(range(len(labels)), key=lambda i: scores[i] / max(1, locs[i]), reverse=True)
    else:
        order = sorted(range(len(labels)), key=lambda i: scores[i], reverse=True)
    used = 0
    caught = 0
    for idx in order:
        c = max(1, locs[idx])
        if used + c > budget and used > 0:
            break
        used += c
        caught += labels[idx]
    return caught / n_pos


def paired_auc_bootstrap(
    labels: list[int], scores_a: list[float], scores_b: list[float], n_boot: int = 1000, seed: int = 42
) -> dict | None:
    n = len(labels)
    if n < 5 or sum(labels) == 0 or sum(labels) == n:
        return None
    rng = random.Random(seed)
    deltas = []
    wins = 0
    for _ in range(n_boot):
        idxs = [rng.randrange(n) for _ in range(n)]
        yb = [labels[i] for i in idxs]
        s = sum(yb)
        if s == 0 or s == n:
            continue
        aa = roc_auc(yb, [scores_a[i] for i in idxs])
        ab = roc_auc(yb, [scores_b[i] for i in idxs])
        if aa is None or ab is None:
            continue
        d = aa - ab
        deltas.append(d)
        if d > 0:
            wins += 1
    if not deltas:
        return None
    deltas.sort()
    base_a = roc_auc(labels, scores_a)
    base_b = roc_auc(labels, scores_b)
    return {
        "delta": round((base_a or 0.0) - (base_b or 0.0), 4),
        "ci95_lo": round(percentile(deltas, 2.5), 4),
        "ci95_hi": round(percentile(deltas, 97.5), 4),
        "win_pct": round(100.0 * wins / len(deltas), 1),
    }


def split_file_diffs(diff_bytes: bytes) -> list[bytes]:
    marker = b"diff --git "
    starts = []
    pos = 0
    while True:
        idx = diff_bytes.find(marker, pos)
        if idx < 0:
            break
        if idx == 0 or diff_bytes[idx - 1 : idx] == b"\n":
            starts.append(idx)
        pos = idx + len(marker)
    chunks = []
    for i, st in enumerate(starts):
        en = starts[i + 1] if i + 1 < len(starts) else len(diff_bytes)
        chunks.append(diff_bytes[st:en])
    return chunks


def run_warm_rust_bench(diffs: list[bytes]) -> dict:
    if not BENCH_BIN.is_file():
        return {"error": f"missing {BENCH_BIN}"}
    payload = bytearray()
    for d in diffs:
        payload.extend(struct.pack("<I", len(d)))
        payload.extend(d)
    proc = subprocess.run(
        [str(BENCH_BIN)],
        input=bytes(payload),
        capture_output=True,
        check=True,
    )
    raw = json.loads(proc.stdout.decode("utf-8"))
    out = {"count": raw["count"], "passes": raw["passes"], "checksum": raw["checksum"]}
    for key in ("small_total", "nano_total", "extract_only", "small_infer_only", "nano_infer_only"):
        st = raw[key]
        out[f"{key}_us"] = {
            "p50": round(st["p50_ns"] / 1000.0, 2),
            "p95": round(st["p95_ns"] / 1000.0, 2),
            "p99": round(st["p99_ns"] / 1000.0, 2),
            "mean": round(st["mean_ns"] / 1000.0, 2),
            "max": round(st["max_ns"] / 1000.0, 2),
        }
    return out


def percentile(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    k = (len(s) - 1) * (p / 100.0)
    lo = int(math.floor(k))
    hi = min(len(s) - 1, lo + 1)
    frac = k - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def score_cli(diff_bytes: bytes, model: str) -> tuple[dict, float]:
    t0 = time.perf_counter_ns()
    proc = subprocess.run(
        [str(MYELUM_BIN), "guard", "risk", "--stdin", "--json", "--model", model],
        input=diff_bytes,
        capture_output=True,
        check=True,
    )
    wall_us = (time.perf_counter_ns() - t0) / 1000.0
    return json.loads(proc.stdout.decode("utf-8")), wall_us


def collect_repo(name: str, repo: pathlib.Path) -> tuple[list[dict], list[bytes]]:
    out = git_run(repo, ["log", "--reverse", "--no-merges", "--format=%H\t%P\t%ct\t%s"]).stdout
    commits = []
    sha_to_idx: dict[str, int] = {}
    for line in out.strip().splitlines():
        parts = line.split("\t", 3)
        if len(parts) < 4:
            continue
        sha, parents, ts, subj = parts
        parent_list = parents.split()
        if len(parent_list) != 1:
            # Skip root commit (no parent) and any multi-parent merge
            continue
        sha_to_idx[sha] = len(commits)
        commits.append(
            {
                "repo": name,
                "sha": sha,
                "parent": parent_list[0],
                "ts": int(ts),
                "subject": subj,
                "is_fix": is_fix_commit(subj),
                "blamed_by": [],
            }
        )

    # Chronological SZZ blame pass
    for idx, c in enumerate(commits):
        if not c["is_fix"]:
            continue
        diff_txt = git_run(repo, ["show", "--format=", "-U0", c["sha"]], binary=True).stdout.decode(
            "utf-8", errors="replace"
        )
        del_by_file = parse_deleted_lines_by_file(diff_txt)
        for fp, lines in del_by_file.items():
            if is_doc_path(fp) or is_test_path(fp):
                continue
            bmap = blame_file_lines(repo, c["parent"], fp)
            seen_anc: set[str] = set()
            for ln in lines:
                anc = bmap.get(ln)
                if anc and anc in sha_to_idx and sha_to_idx[anc] < idx and anc not in seen_anc:
                    seen_anc.add(anc)
                    commits[sha_to_idx[anc]]["blamed_by"].append(c["sha"][:8])

    # Score every commit with both Small and Nano via target/release/myelum
    records = []
    diffs_raw: list[bytes] = []
    n_tot = len(commits)
    censor_cut = int(n_tot * 0.90)
    for idx, c in enumerate(commits):
        diff_bytes = git_run(repo, ["show", "--format=", c["sha"]], binary=True).stdout
        diffs_raw.append(diff_bytes)
        la, ld, nf, files = parse_diff_stats(diff_bytes)
        churn = la + ld
        docs_only = bool(files) and all(is_doc_path(f) for f in files)
        tests_only = bool(files) and all(is_test_path(f) for f in files)
        small_res, small_wall_us = score_cli(diff_bytes, "small")
        nano_res, nano_wall_us = score_cli(diff_bytes, "nano")
        records.append(
            {
                "repo": name,
                "idx": idx,
                "repo_total": n_tot,
                "right_censored_ok": idx < censor_cut,
                "sha": c["sha"][:10],
                "ts": c["ts"],
                "subject": c["subject"],
                "is_fix": c["is_fix"],
                "szz_buggy": 1 if c["blamed_by"] else 0,
                "blamed_by_count": len(c["blamed_by"]),
                "diff_bytes": len(diff_bytes),
                "la": la,
                "ld": ld,
                "churn": churn,
                "nf": nf,
                "docs_only": docs_only,
                "tests_only": tests_only,
                "small": small_res,
                "small_wall_us": round(small_wall_us, 1),
                "nano": nano_res,
                "nano_wall_us": round(nano_wall_us, 1),
            }
        )
    return records, diffs_raw


def summarize_subset(rows: list[dict], label_key: str = "szz_buggy") -> dict:
    labels = [r[label_key] for r in rows]
    n = len(rows)
    n_pos = sum(labels)
    small_p = [r["small"]["prob_q16"] / 65535.0 for r in rows]
    nano_p = [r["nano"]["prob_q16"] / 65535.0 for r in rows]
    churn_s = [math.log1p(r["churn"]) for r in rows]
    la_s = [math.log1p(r["la"]) for r in rows]
    nf_s = [float(r["nf"]) for r in rows]
    locs = [r["churn"] for r in rows]

    def brier(ps: list[float]) -> float:
        return sum((p - y) ** 2 for p, y in zip(ps, labels)) / max(1, n)

    strata = {}
    for sname, pred in [
        ("small_le_10", lambda r: r["churn"] <= 10),
        ("med_11_50", lambda r: 10 < r["churn"] <= 50),
        ("large_gt_50", lambda r: r["churn"] > 50),
    ]:
        sub = [r for r in rows if pred(r)]
        sy = [r[label_key] for r in sub]
        strata[sname] = {
            "n": len(sub),
            "pos": sum(sy),
            "small_auc": roc_auc(sy, [r["small"]["prob_q16"] for r in sub]),
            "nano_auc": roc_auc(sy, [r["nano"]["prob_q16"] for r in sub]),
            "churn_auc": roc_auc(sy, [r["churn"] for r in sub]),
        }

    bands = defaultdict(int)
    for r in rows:
        bands[r["small"]["band"]] += 1

    thresh_sweep = {}
    for thr_bps in (5000, 6500, 7500, 8000):
        flagged = [r for r in rows if r["small"]["prob_bps"] >= thr_bps]
        tp = sum(r[label_key] for r in flagged)
        prec = tp / len(flagged) if flagged else None
        rec = tp / n_pos if n_pos else None
        thresh_sweep[f"{thr_bps / 10000:.2f}"] = {
            "flagged": len(flagged),
            "flagged_pct": round(100.0 * len(flagged) / max(1, n), 1),
            "tp": tp,
            "precision": round(prec, 4) if prec is not None else None,
            "recall": round(rec, 4) if rec is not None else None,
        }

    trivial_groups = {}
    for gname, pred in [
        ("tiny_le_10_all", lambda r: r["churn"] <= 10),
        ("tiny_le_10_docs_or_tests", lambda r: r["churn"] <= 10 and (r["docs_only"] or r["tests_only"])),
        ("docs_only_all", lambda r: r["docs_only"]),
        ("tests_only_all", lambda r: r["tests_only"]),
    ]:
        sub = [r for r in rows if pred(r)]
        m = len(sub)
        n_hi = sum(1 for r in sub if r["small"]["band"] == "high")
        n_unc = sum(1 for r in sub if r["small"]["band"] == "uncertain")
        n_low = sum(1 for r in sub if r["small"]["band"] == "low")
        trivial_groups[gname] = {
            "n": m,
            "high": n_hi,
            "high_pct": round(100.0 * n_hi / max(1, m), 1) if m else 0.0,
            "uncertain": n_unc,
            "uncertain_pct": round(100.0 * n_unc / max(1, m), 1) if m else 0.0,
            "low": n_low,
            "mean_prob": round(sum(r["small"]["prob_bps"] for r in sub) / (10000.0 * max(1, m)), 4)
            if m
            else 0.0,
        }

    return {
        "n": n,
        "pos": n_pos,
        "base_rate": round(n_pos / max(1, n), 4),
        "small": {
            "auc": roc_auc(labels, small_p),
            "pr_auc": pr_auc(labels, small_p),
            "brier": round(brier(small_p), 4),
            "mean_prob": round(sum(small_p) / max(1, n), 4),
            "recall_at_20_loc_cbs": recall_at_20_loc(labels, small_p, locs, density=True),
            "recall_at_20_loc_raw": recall_at_20_loc(labels, small_p, locs, density=False),
            "bands_at_065": dict(bands),
        },
        "nano": {
            "auc": roc_auc(labels, nano_p),
            "pr_auc": pr_auc(labels, nano_p),
            "brier": round(brier(nano_p), 4),
            "mean_prob": round(sum(nano_p) / max(1, n), 4),
            "recall_at_20_loc_cbs": recall_at_20_loc(labels, nano_p, locs, density=True),
            "recall_at_20_loc_raw": recall_at_20_loc(labels, nano_p, locs, density=False),
        },
        "baselines": {
            "log1p_churn_auc": roc_auc(labels, churn_s),
            "log1p_la_auc": roc_auc(labels, la_s),
            "nf_auc": roc_auc(labels, nf_s),
            "log1p_churn_r20_cbs": recall_at_20_loc(labels, churn_s, locs, density=True),
            "nf_r20_cbs": recall_at_20_loc(labels, nf_s, locs, density=True),
        },
        "paired_bootstrap_small_vs": {
            "log1p_churn": paired_auc_bootstrap(labels, small_p, churn_s),
            "log1p_la": paired_auc_bootstrap(labels, small_p, la_s),
            "nf": paired_auc_bootstrap(labels, small_p, nf_s),
        },
        "strata": strata,
        "threshold_sweep_small": thresh_sweep,
        "trivial_alarms_small": trivial_groups,
    }


def main() -> int:
    if not MYELUM_BIN.is_file():
        print(f"ERROR: missing release binary {MYELUM_BIN}", file=sys.stderr)
        return 1

    all_rows: list[dict] = []
    all_diffs: list[bytes] = []
    per_repo: dict[str, list[dict]] = {}
    for name, path in REPOS:
        print(f"[replay] scanning {name} ({path})...", flush=True)
        rows, diffs = collect_repo(name, path)
        per_repo[name] = rows
        all_rows.extend(rows)
        all_diffs.extend(diffs)
        print(
            f"  {name}: n={len(rows)}, szz_buggy={sum(r['szz_buggy'] for r in rows)}, "
            f"fix_commits={sum(1 for r in rows if r['is_fix'])}",
            flush=True,
        )

    # Single-file edit-time diff stream (for edit-time warm latency simulation)
    single_file_diffs: list[bytes] = []
    for d in all_diffs:
        single_file_diffs.extend(split_file_diffs(d))

    print(
        f"[replay] running warm in-process Rust bench on {len(all_diffs)} commits "
        f"and {len(single_file_diffs)} single-file edits...",
        flush=True,
    )
    warm_commits = run_warm_rust_bench(all_diffs)
    warm_single_file = run_warm_rust_bench(single_file_diffs)

    diff_sizes = [float(r["diff_bytes"]) for r in all_rows]
    churn_sizes = [float(r["churn"]) for r in all_rows]
    sf_sizes = [float(len(d)) for d in single_file_diffs]

    small_wall = [r["small_wall_us"] for r in all_rows]
    nano_wall = [r["nano_wall_us"] for r in all_rows]
    small_inproc = [float(r["small"]["elapsed_us"]) for r in all_rows]
    nano_inproc = [float(r["nano"]["elapsed_us"]) for r in all_rows]

    top10 = sorted(all_rows, key=lambda r: (r["small"]["prob_q16"], r["small"]["logit_q16"]), reverse=True)[:10]
    top10_summary = [
        {
            "repo": r["repo"],
            "sha": r["sha"],
            "idx_of_total": f"{r['idx'] + 1}/{r['repo_total']}",
            "right_censored_ok": r["right_censored_ok"],
            "prob_bps": r["small"]["prob_bps"],
            "logit_q16": r["small"]["logit_q16"],
            "band": r["small"]["band"],
            "churn": r["churn"],
            "nf": r["nf"],
            "diff_bytes": r["diff_bytes"],
            "szz_buggy": r["szz_buggy"],
            "blamed_by_count": r["blamed_by_count"],
            "is_fix": r["is_fix"],
            "subject": r["subject"],
        }
        for r in top10
    ]

    result = {
        "total_commits": len(all_rows),
        "total_single_file_diffs": len(single_file_diffs),
        "diff_size_stats": {
            "commit_bytes": {
                "p50": round(percentile(diff_sizes, 50), 1),
                "p95": round(percentile(diff_sizes, 95), 1),
                "mean": round(sum(diff_sizes) / max(1, len(diff_sizes)), 1),
            },
            "commit_churn_loc": {
                "p50": round(percentile(churn_sizes, 50), 1),
                "p95": round(percentile(churn_sizes, 95), 1),
                "mean": round(sum(churn_sizes) / max(1, len(churn_sizes)), 1),
            },
            "single_file_bytes": {
                "p50": round(percentile(sf_sizes, 50), 1),
                "p95": round(percentile(sf_sizes, 95), 1),
                "mean": round(sum(sf_sizes) / max(1, len(sf_sizes)), 1),
            },
        },
        "repos": {name: summarize_subset(rows) for name, rows in per_repo.items()},
        "repos_right_censored_90pct": {
            name: summarize_subset([r for r in rows if r["right_censored_ok"]])
            for name, rows in per_repo.items()
        },
        "pooled_all": summarize_subset(all_rows),
        "pooled_right_censored_90pct": summarize_subset(
            [r for r in all_rows if r["right_censored_ok"]]
        ),
        "latency_us": {
            "cli_wall_small": {
                "p50": round(percentile(small_wall, 50), 1),
                "p95": round(percentile(small_wall, 95), 1),
                "p99": round(percentile(small_wall, 99), 1),
                "mean": round(sum(small_wall) / max(1, len(small_wall)), 1),
            },
            "cli_wall_nano": {
                "p50": round(percentile(nano_wall, 50), 1),
                "p95": round(percentile(nano_wall, 95), 1),
                "p99": round(percentile(nano_wall, 99), 1),
                "mean": round(sum(nano_wall) / max(1, len(nano_wall)), 1),
            },
            "cli_inproc_cold_small": {
                "p50": round(percentile(small_inproc, 50), 1),
                "p95": round(percentile(small_inproc, 95), 1),
                "p99": round(percentile(small_inproc, 99), 1),
                "mean": round(sum(small_inproc) / max(1, len(small_inproc)), 1),
            },
            "cli_inproc_cold_nano": {
                "p50": round(percentile(nano_inproc, 50), 1),
                "p95": round(percentile(nano_inproc, 95), 1),
                "p99": round(percentile(nano_inproc, 99), 1),
                "mean": round(sum(nano_inproc) / max(1, len(nano_inproc)), 1),
            },
            "warm_inproc_commits": warm_commits,
            "warm_inproc_single_file_edits": warm_single_file,
        },
        "top10_highest_risk_small": top10_summary,
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n")
    print(f"[replay] wrote {OUT_JSON}")
    print(json.dumps({k: result[k] for k in ("total_commits", "latency_us")}, indent=2))
    for k in ("myelum", "engram"):
        s = result["repos"][k]
        print(
            f"  [{k}] n={s['n']} pos={s['pos']} ({s['base_rate']*100:.1f}%) "
            f"Small AUC={s['small']['auc']:.4f} Nano AUC={s['nano']['auc']:.4f} "
            f"Churn AUC={s['baselines']['log1p_churn_auc']:.4f} NF AUC={s['baselines']['nf_auc']:.4f}"
        )
    p = result["pooled_all"]
    print(
        f"  [POOLED] n={p['n']} pos={p['pos']} ({p['base_rate']*100:.1f}%) "
        f"Small AUC={p['small']['auc']:.4f} Nano AUC={p['nano']['auc']:.4f} "
        f"Churn AUC={p['baselines']['log1p_churn_auc']:.4f} NF AUC={p['baselines']['nf_auc']:.4f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
