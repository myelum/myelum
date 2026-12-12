#!/usr/bin/env python3
"""External unseen-commit replay harness for Myelum impact --blast (Atom 1).

Zero third-party dependencies (Python 3 stdlib only).

Features:
- Selects or replays pinned unseen commits across repositories BEFORE invoking Myelum
  so failed or empty predictions always stay in the denominator (recall = 0.0).
- Evaluates Myelum alongside the permanent Git co-change oracle (100 non-merge commits,
  source-extension filtered, <= 30 files/commit, 1 / len(files) weight, live regular files).
- Clones source repositories via `git clone --local` into an isolated temporary workspace
  with a private `ENGRAM_DATA_DIR` (mode 0700) so `--repos-dir` is never mutated.
- Reports macro recall@5, recall@10, MRR, test/prod recall@10, within-repo paired
  bootstrap 95% CI, repository-cluster bootstrap 95% CI, leave-one-repo-out macro recall,
  freshness/callerCoverage distributions, failed cases, and p50/p95 latency.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SOURCE_EXTS = (".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs")

DEFAULT_REPOS = [
    ("flask", "pallets/flask"),
    ("httpx", "encode/httpx"),
    ("axum", "tokio-rs/axum"),
    ("hono", "honojs/hono"),
    ("ripgrep", "BurntSushi/ripgrep"),
    ("pydantic-settings", "pydantic/pydantic-settings"),
    ("tokio", "tokio-rs/tokio"),
    ("express", "expressjs/express"),
]

# Seed exclusion pattern matching the historical 8-repo unseen commit selection.
SEED_TEST_RE = re.compile(r"(^|/)(tests?|__tests__)/|test_|_test\.|\.test\.|\.spec\.")

# Test/production classifier matching the Opus adversarial review breakdown.
EVAL_TEST_RE = re.compile(
    r"(^|/)(tests?|__tests__|testing|spec)(/|$)"
    r"|(_test|\.test|\.spec|_spec)\.[a-z]+$"
    r"|(^|/)test_[^/]*\.py$"
    r"|(^|/)conftest\.py$"
)


def is_seed_test_path(path: str) -> bool:
    return bool(SEED_TEST_RE.search(path))


def is_eval_test_path(path: str) -> bool:
    return bool(EVAL_TEST_RE.search(path))


def scrubbed_env(data_dir: str) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_") and not k.endswith("_API_KEY")
    }
    env["ENGRAM_DATA_DIR"] = data_dir
    env["ENGRAM_CMDLOG"] = "off"
    env["DECIDE_OFFLINE"] = "1"
    env["MYELUM_OFFLINE"] = "1"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_NO_LAZY_FETCH"] = "1"
    return env


def run_cmd(
    args: list[str],
    cwd: str,
    env: dict[str, str],
    timeout: int = 180,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def unique_non_seed(paths: list[str], seed: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for p in paths:
        if p == seed or p in seen:
            continue
        seen.add(p)
        out.append(p)
    return out


def recall_at_k(gold: list[str], ranked: list[str], k: int, filt=None) -> float | None:
    targets = {p for p in gold if filt is None or filt(p)}
    if not targets:
        return None
    return len(targets & set(ranked[:k])) / len(targets)


def reciprocal_rank(gold: list[str], ranked: list[str], k: int = 10) -> float:
    targets = set(gold)
    if not targets:
        return 0.0
    for idx, path in enumerate(ranked[:k], start=1):
        if path in targets:
            return 1.0 / idx
    return 0.0


def git_cochange_baseline(
    repo_dir: str,
    seed: str,
    env: dict[str, str],
    limit_commits: int = 100,
    max_files: int = 30,
    top_k: int = 16,
) -> list[str]:
    """Permanent Git oracle matching Section 9.2 and opus-repro-myelum-replay2.py."""
    log_res = run_cmd(
        ["git", "--no-pager", "log", "--no-merges", "--format=%H", "-n", str(limit_commits), "--", seed],
        cwd=repo_dir,
        env=env,
    )
    if log_res.returncode != 0:
        return []
    scores: collections.Counter[str] = collections.Counter()
    for commit in log_res.stdout.split():
        dt = run_cmd(
            ["git", "--no-pager", "diff-tree", "--no-commit-id", "--name-only", "-r", commit],
            cwd=repo_dir,
            env=env,
        )
        if dt.returncode != 0:
            continue
        files = [f for f in dt.stdout.splitlines() if f.endswith(SOURCE_EXTS)]
        if not (1 <= len(files) <= max_files):
            continue
        weight = 1.0 / len(files)
        for path in files:
            if path == seed:
                continue
            full = os.path.join(repo_dir, path)
            if os.path.isfile(full) and not os.path.islink(full):
                scores[path] += weight
    return [path for path, _ in scores.most_common(top_k)]


def resolve_tip_commit(src_repo: str, env: dict[str, str]) -> str:
    for ref in ("origin/HEAD", "HEAD"):
        res = run_cmd(["git", "rev-parse", "--verify", ref], cwd=src_repo, env=env)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    raise RuntimeError(f"failed to resolve tip commit in {src_repo}")


def select_repo_cases(
    repo_name: str,
    repo_dir: str,
    tip_commit: str,
    cases_per_repo: int,
    env: dict[str, str],
    scan_limit: int = 4000,
) -> list[dict[str, Any]]:
    """Deterministically selects unseen commits BEFORE invoking Myelum."""
    log_res = run_cmd(
        ["git", "--no-pager", "log", "--no-merges", "--format=%H", "-n", str(scan_limit), tip_commit],
        cwd=repo_dir,
        env=env,
    )
    if log_res.returncode != 0:
        raise RuntimeError(f"git log failed for {repo_name}: {log_res.stderr}")
    selected: list[dict[str, Any]] = []
    for commit in log_res.stdout.split():
        if len(selected) >= cases_per_repo:
            break
        ns_res = run_cmd(
            ["git", "--no-pager", "diff-tree", "--no-commit-id", "--name-status", "-r", commit],
            cwd=repo_dir,
            env=env,
        )
        if ns_res.returncode != 0:
            continue
        changed = [
            parts[1]
            for line in ns_res.stdout.splitlines()
            for parts in [line.split("\t")]
            if len(parts) >= 2 and parts[0] == "M" and parts[1].endswith(SOURCE_EXTS)
        ]
        seeds = [p for p in changed if not is_seed_test_path(p)]
        if not (2 <= len(changed) <= 12) or not seeds:
            continue
        parent_res = run_cmd(
            ["git", "rev-parse", "--verify", f"{commit}^"],
            cwd=repo_dir,
            env=env,
        )
        if parent_res.returncode != 0:
            continue
        parent = parent_res.stdout.strip()
        numstat_res = run_cmd(
            ["git", "--no-pager", "diff-tree", "--no-commit-id", "--numstat", "-r", commit],
            cwd=repo_dir,
            env=env,
        )
        churn: dict[str, int] = {}
        if numstat_res.returncode == 0:
            for line in numstat_res.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and parts[0].isdigit() and "=>" not in parts[2]:
                    churn[parts[2]] = int(parts[0])
        seed = max(seeds, key=lambda p: (churn.get(p, 0), p))
        gold = sorted(set(changed) - {seed})
        selected.append(
            {
                "repository": repo_name,
                "commit": commit,
                "parent": parent,
                "seed": seed,
                "gold": gold,
            }
        )
    return selected


def load_manifest(path: str, allowed_repos: set[str] | None) -> dict[str, list[dict[str, Any]]]:
    """Loads pinned cases from either myelum.replay.case.v2 JSONL or legacy replay JSONL."""
    by_repo: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            repo = row.get("repository") or row.get("repo")
            commit = row.get("commit") or row.get("c")
            if not repo or not commit:
                continue
            if allowed_repos is not None and repo not in allowed_repos:
                continue
            by_repo[repo].append(
                {
                    "repository": repo,
                    "commit": commit,
                    "parent": row.get("parent"),
                    "seed": row["seed"],
                    "gold": sorted(row["gold"]),
                }
            )
    return by_repo


def prepare_local_clone(
    repo_name: str,
    src_repo: str,
    scratch_root: str,
    env: dict[str, str],
) -> tuple[str, str]:
    tip = resolve_tip_commit(src_repo, env)
    dst = os.path.join(scratch_root, "repos", repo_name)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    # `--no-hardlinks` works across filesystems, preserves full local packfile speed
    # (unlike `--shared` alternates), and never mutates `src_repo`.
    res = run_cmd(
        ["git", "clone", "--no-hardlinks", "--quiet", src_repo, dst],
        cwd=scratch_root,
        env=env,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git clone failed for {repo_name}: {res.stderr}")
    return dst, tip


def evaluate_case(
    myelum_bin: str,
    repo_dir: str,
    case: dict[str, Any],
    is_first: bool,
    env: dict[str, str],
) -> dict[str, Any]:
    commit = case["commit"]
    parent = case.get("parent")
    if not parent:
        p_res = run_cmd(["git", "rev-parse", "--verify", f"{commit}^"], cwd=repo_dir, env=env)
        if p_res.returncode != 0:
            raise RuntimeError(f"missing parent for {commit} in {case['repository']}")
        parent = p_res.stdout.strip()

    co_res = run_cmd(["git", "checkout", "-q", "-f", "--detach", parent], cwd=repo_dir, env=env)
    if co_res.returncode != 0:
        raise RuntimeError(f"git checkout {parent} failed: {co_res.stderr}")

    if is_first:
        init_res = run_cmd([myelum_bin, "memory", "admin", "init"], cwd=repo_dir, env=env)
        if init_res.returncode != 0:
            raise RuntimeError(
                f"myelum init failed in {case['repository']}: {init_res.stdout} {init_res.stderr}"
            )

    idx_res = run_cmd([myelum_bin, "memory", "admin", "index", "--all"], cwd=repo_dir, env=env)
    idx_ok = idx_res.returncode == 0
    idx_skipped: dict[str, Any] = {}
    if idx_ok:
        try:
            idx_json = json.loads(idx_res.stdout)
            idx_skipped = idx_json.get("data", {}).get("skipped", {}) or {}
        except Exception:
            idx_ok = False

    seed = case["seed"]
    gold = sorted(case["gold"])
    t0 = time.perf_counter()
    imp_res = run_cmd(
        [myelum_bin, "--offline", "impact", "--blast", seed],
        cwd=repo_dir,
        env=env,
    )
    elapsed_us = int((time.perf_counter() - t0) * 1_000_000)

    failed = False
    fail_reason: str | None = None
    cache_status: str | None = None
    target_freshness: str | None = None
    caller_coverage: str | None = None
    truncated = False
    cochanged_count = 0
    ranked: list[str] = []

    if imp_res.returncode != 0:
        failed = True
        fail_reason = f"exit_{imp_res.returncode}"
    else:
        try:
            payload = json.loads(imp_res.stdout)
            truncated = bool(payload.get("truncated", False))
            items = payload.get("data", {}).get("items", [])
            if not items:
                failed = True
                fail_reason = "empty_items"
            else:
                item = items[0]
                cache_status = item.get("cacheStatus")
                target_freshness = item.get("targetFreshness")
                caller_coverage = item.get("callerCoverage")
                cochanged_count = len(item.get("coChanged", []))
                raw_ranked = [
                    x["path"]
                    for x in item.get("rankedBlast", [])
                    if isinstance(x, dict) and isinstance(x.get("path"), str)
                ]
                ranked = unique_non_seed([p for p in raw_ranked if p.endswith(SOURCE_EXTS)], seed)
        except Exception as exc:
            failed = True
            fail_reason = f"parse_error:{exc}"

    git_rank = git_cochange_baseline(repo_dir, seed, env)
    rec_myelum_5 = 0.0 if failed else (recall_at_k(gold, ranked, 5) or 0.0)
    rec_myelum_10 = 0.0 if failed else (recall_at_k(gold, ranked, 10) or 0.0)
    mrr_myelum = 0.0 if failed else reciprocal_rank(gold, ranked, 10)
    rec_git_5 = recall_at_k(gold, git_rank, 5) or 0.0
    rec_git_10 = recall_at_k(gold, git_rank, 10) or 0.0
    mrr_git = reciprocal_rank(gold, git_rank, 10)

    return {
        "schema": "myelum.replay.case.v2",
        "repository": case["repository"],
        "commit": commit,
        "parent": parent,
        "seed": seed,
        "gold": gold,
        "git": git_rank[:16],
        "ranked": ranked[:16],
        "failed": failed,
        "fail_reason": fail_reason,
        "truncated": truncated,
        "cochanged_count": cochanged_count,
        "index": {
            "ok": idx_ok,
            "skipped": idx_skipped,
        },
        "cache": {
            "status": cache_status,
            "target": target_freshness,
            "caller_coverage": caller_coverage,
        },
        "recall_git_5": rec_git_5,
        "recall_git_10": rec_git_10,
        "mrr_git": mrr_git,
        "recall_myelum_5": rec_myelum_5,
        "recall_myelum_10": rec_myelum_10,
        "mrr_myelum": mrr_myelum,
        "elapsed_us": elapsed_us,
    }


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return ordered[idx]


def macro_metric(by_repo: dict[str, list[dict[str, Any]]], fn) -> float:
    repo_means: list[float] = []
    for rows in by_repo.values():
        vals = [v for v in (fn(r) for r in rows) if v is not None]
        if vals:
            repo_means.append(sum(vals) / len(vals))
    return sum(repo_means) / len(repo_means) if repo_means else 0.0


def paired_within_repo_bootstrap(
    by_repo: dict[str, list[dict[str, Any]]],
    delta_fn,
    iters: int = 4000,
    seed: int = 7,
) -> dict[str, float]:
    rng = random.Random(seed)
    repos = sorted(by_repo)
    if not repos:
        return {"point_pp": 0.0, "lo95_pp": 0.0, "hi95_pp": 0.0}
    deltas = {r: [delta_fn(row) for row in by_repo[r]] for r in repos}
    point = sum(sum(v) / len(v) for v in deltas.values()) / len(repos)
    samples: list[float] = []
    for _ in range(iters):
        acc = 0.0
        for r in repos:
            vals = deltas[r]
            acc += sum(rng.choices(vals, k=len(vals))) / len(vals)
        samples.append(acc / len(repos))
    samples.sort()
    lo_idx = int(iters * 0.025)
    hi_idx = min(iters - 1, int(iters * 0.975))
    return {
        "point_pp": round(point * 100.0, 2),
        "lo95_pp": round(samples[lo_idx] * 100.0, 2),
        "hi95_pp": round(samples[hi_idx] * 100.0, 2),
    }


def cluster_repo_bootstrap(
    by_repo: dict[str, list[dict[str, Any]]],
    delta_fn,
    iters: int = 4000,
    seed: int = 11,
) -> dict[str, float]:
    rng = random.Random(seed)
    repos = sorted(by_repo)
    if not repos:
        return {"point_pp": 0.0, "lo95_pp": 0.0, "hi95_pp": 0.0}
    repo_means = [
        sum(delta_fn(row) for row in by_repo[r]) / len(by_repo[r]) for r in repos
    ]
    point = sum(repo_means) / len(repo_means)
    samples: list[float] = []
    for _ in range(iters):
        picked = rng.choices(repo_means, k=len(repo_means))
        samples.append(sum(picked) / len(picked))
    samples.sort()
    lo_idx = int(iters * 0.025)
    hi_idx = min(iters - 1, int(iters * 0.975))
    return {
        "point_pp": round(point * 100.0, 2),
        "lo95_pp": round(samples[lo_idx] * 100.0, 2),
        "hi95_pp": round(samples[hi_idx] * 100.0, 2),
    }


def summarize_results(
    results: list[dict[str, Any]],
    bootstrap_iters: int = 4000,
    seed: int = 7,
) -> dict[str, Any]:
    by_repo: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in results:
        by_repo[row["repository"]].append(row)

    status_counts = collections.Counter(row["cache"]["status"] or "none" for row in results)
    target_counts = collections.Counter(row["cache"]["target"] or "none" for row in results)
    cov_counts = collections.Counter(
        row["cache"]["caller_coverage"] or "none" for row in results
    )
    lat_ms = [row["elapsed_us"] / 1000.0 for row in results]
    failed_cases = sum(1 for row in results if row["failed"])
    truncated_cases = sum(1 for row in results if row["truncated"])

    myelum_r5 = macro_metric(by_repo, lambda r: r["recall_myelum_5"])
    myelum_r10 = macro_metric(by_repo, lambda r: r["recall_myelum_10"])
    myelum_mrr = macro_metric(by_repo, lambda r: r["mrr_myelum"])
    myelum_test_r10 = macro_metric(
        by_repo,
        lambda r: 0.0
        if (r["failed"] and any(is_eval_test_path(p) for p in r["gold"]))
        else recall_at_k(r["gold"], r["ranked"], 10, is_eval_test_path),
    )
    myelum_prod_r10 = macro_metric(
        by_repo,
        lambda r: 0.0
        if (r["failed"] and any(not is_eval_test_path(p) for p in r["gold"]))
        else recall_at_k(r["gold"], r["ranked"], 10, lambda p: not is_eval_test_path(p)),
    )

    git_r5 = macro_metric(by_repo, lambda r: r["recall_git_5"])
    git_r10 = macro_metric(by_repo, lambda r: r["recall_git_10"])
    git_mrr = macro_metric(by_repo, lambda r: r["mrr_git"])
    git_test_r10 = macro_metric(
        by_repo, lambda r: recall_at_k(r["gold"], r["git"], 10, is_eval_test_path)
    )
    git_prod_r10 = macro_metric(
        by_repo,
        lambda r: recall_at_k(r["gold"], r["git"], 10, lambda p: not is_eval_test_path(p)),
    )

    within_ci = paired_within_repo_bootstrap(
        by_repo,
        lambda r: r["recall_myelum_10"] - r["recall_git_10"],
        iters=bootstrap_iters,
        seed=seed,
    )
    cluster_ci = cluster_repo_bootstrap(
        by_repo,
        lambda r: r["recall_myelum_10"] - r["recall_git_10"],
        iters=bootstrap_iters,
        seed=seed + 4,
    )

    per_repo: dict[str, dict[str, Any]] = {}
    for repo in sorted(by_repo):
        rows = by_repo[repo]
        n = len(rows)
        mr10 = sum(r["recall_myelum_10"] for r in rows) / n
        gr10 = sum(r["recall_git_10"] for r in rows) / n
        rlat = [r["elapsed_us"] / 1000.0 for r in rows]
        per_repo[repo] = {
            "cases": n,
            "failed": sum(1 for r in rows if r["failed"]),
            "myelum_recall_10": round(mr10, 4),
            "git_recall_10": round(gr10, 4),
            "delta_pp": round((mr10 - gr10) * 100.0, 2),
            "fresh_status_rate": round(
                sum(1 for r in rows if r["cache"]["status"] == "fresh") / n, 4
            ),
            "fresh_target_rate": round(
                sum(1 for r in rows if r["cache"]["target"] == "fresh") / n, 4
            ),
            "verification_limit_cases": sum(
                1
                for r in rows
                if r["cache"]["caller_coverage"] == "verification_limit_reached"
            ),
            "p50_ms": round(percentile(rlat, 0.50), 2),
            "p95_ms": round(percentile(rlat, 0.95), 2),
        }

    wins = sum(1 for r in results if r["recall_myelum_10"] > r["recall_git_10"])
    losses = sum(1 for r in results if r["recall_myelum_10"] < r["recall_git_10"])
    ties = len(results) - wins - losses

    return {
        "total_cases": len(results),
        "failed_cases": failed_cases,
        "truncated_cases": truncated_cases,
        "myelum": {
            "macro_recall_5": round(myelum_r5, 4),
            "macro_recall_10": round(myelum_r10, 4),
            "macro_mrr": round(myelum_mrr, 4),
            "test_recall_10": round(myelum_test_r10, 4),
            "prod_recall_10": round(myelum_prod_r10, 4),
        },
        "git_baseline": {
            "macro_recall_5": round(git_r5, 4),
            "macro_recall_10": round(git_r10, 4),
            "macro_mrr": round(git_mrr, 4),
            "test_recall_10": round(git_test_r10, 4),
            "prod_recall_10": round(git_prod_r10, 4),
        },
        "paired_bootstrap_within_repo_95ci": within_ci,
        "paired_bootstrap_repo_cluster_95ci": cluster_ci,
        "head_to_head": {"wins": wins, "losses": losses, "ties": ties},
        "freshness": {
            "cache_status": dict(status_counts),
            "target_freshness": dict(target_counts),
            "caller_coverage": dict(cov_counts),
        },
        "latency_ms": {
            "p50": round(percentile(lat_ms, 0.50), 2),
            "p95": round(percentile(lat_ms, 0.95), 2),
        },
        "per_repo": per_repo,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Myelum external unseen-commit replay harness")
    p.add_argument("--myelum-bin", required=True, help="Path to compiled myelum binary")
    p.add_argument(
        "--repos-dir",
        required=True,
        help="Read-only directory containing pre-cloned git repositories",
    )
    p.add_argument(
        "--repos",
        default=",".join(name for name, _ in DEFAULT_REPOS),
        help="Comma-separated repository names to evaluate",
    )
    p.add_argument("--cases-per-repo", type=int, default=100)
    p.add_argument(
        "--manifest",
        default=None,
        help="Optional pinned cases JSONL (myelum.replay.case.v2 or legacy replay format)",
    )
    p.add_argument("--write-manifest", default=None, help="Write selected cases manifest JSONL")
    p.add_argument("--out-jsonl", default=None, help="Write per-case myelum.replay.case.v2 JSONL")
    p.add_argument("--out-summary", default=None, help="Write aggregate JSON summary")
    p.add_argument("--bootstrap-iters", type=int, default=4000)
    p.add_argument("--seed", type=int, default=7)
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_names = [r.strip() for r in args.repos.split(",") if r.strip()]
    allowed = set(repo_names)
    pinned = load_manifest(args.manifest, allowed) if args.manifest else None

    scratch = tempfile.mkdtemp(prefix="myelum-eval-")
    results: list[dict[str, Any]] = []
    manifest_rows: list[dict[str, Any]] = []
    out_fh = open(args.out_jsonl, "w", encoding="utf-8") if args.out_jsonl else None

    try:
        for repo_name in repo_names:
            src_repo = os.path.join(args.repos_dir, repo_name)
            if not os.path.isdir(src_repo):
                raise FileNotFoundError(f"repository not found: {src_repo}")
            data_dir = os.path.join(scratch, "data", repo_name)
            os.makedirs(data_dir, mode=0o700, exist_ok=True)
            env = scrubbed_env(data_dir)
            t0 = time.perf_counter()
            local_repo, tip = prepare_local_clone(repo_name, src_repo, scratch, env)
            if pinned is not None:
                cases = pinned.get(repo_name, [])[: args.cases_per_repo]
            else:
                cases = select_repo_cases(repo_name, local_repo, tip, args.cases_per_repo, env)
            manifest_rows.extend(cases)
            repo_rows: list[dict[str, Any]] = []
            for idx, case in enumerate(cases):
                row = evaluate_case(args.myelum_bin, local_repo, case, idx == 0, env)
                results.append(row)
                repo_rows.append(row)
                if out_fh is not None:
                    out_fh.write(json.dumps(row) + "\n")
                    out_fh.flush()
            dt = time.perf_counter() - t0
            mr10 = sum(r["recall_myelum_10"] for r in repo_rows) / max(1, len(repo_rows))
            gr10 = sum(r["recall_git_10"] for r in repo_rows) / max(1, len(repo_rows))
            fresh = sum(1 for r in repo_rows if r["cache"]["status"] == "fresh")
            fails = sum(1 for r in repo_rows if r["failed"])
            print(
                f"{repo_name:18s} n={len(repo_rows):3d} fail={fails} "
                f"myelum={mr10:.4f} git={gr10:.4f} delta={(mr10 - gr10) * 100:+.2f}pp "
                f"fresh={fresh}/{len(repo_rows)} ({dt:.1f}s)",
                flush=True,
            )

        if args.write_manifest:
            with open(args.write_manifest, "w", encoding="utf-8") as mf:
                for row in manifest_rows:
                    mf.write(json.dumps(row) + "\n")

        summary = summarize_results(results, bootstrap_iters=args.bootstrap_iters, seed=args.seed)
        if args.out_summary:
            Path(args.out_summary).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2), flush=True)
        return 0
    finally:
        if out_fh is not None:
            out_fh.close()
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
