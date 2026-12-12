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
        raise RuntimeError(
            f"git log oracle failed for {seed!r} in {repo_dir} "
            f"(exit {log_res.returncode}): {log_res.stderr.strip()}"
        )
    scores: collections.Counter[str] = collections.Counter()
    for commit in log_res.stdout.split():
        dt = run_cmd(
            ["git", "--no-pager", "diff-tree", "--no-commit-id", "--name-only", "-r", commit],
            cwd=repo_dir,
            env=env,
        )
        if dt.returncode != 0:
            raise RuntimeError(
                f"git diff-tree oracle failed for commit {commit} in {repo_dir} "
                f"(exit {dt.returncode}): {dt.stderr.strip()}"
            )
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


def validate_repo_name(repo: Any, context: str) -> str:
    """Validate a canonical single-segment repository identifier (no path traversal or ./ aliases)."""
    if not isinstance(repo, str):
        raise ValueError(f"{context}: repository name must be a non-empty string")
    if (
        not repo
        or repo != repo.strip()
        or repo in {".", ".."}
        or "/" in repo
        or "\\" in repo
        or "\x00" in repo
        or any(ch.isspace() for ch in repo)
    ):
        raise ValueError(
            f"{context}: invalid repository identifier {repo!r} "
            "(must be a canonical single-segment name with no path separators)"
        )
    return repo


def resolve_commit_sha(repo_dir: str, rev: str, env: dict[str, str]) -> str:
    """Resolve any Git revision string to its canonical lowercase 40-char commit SHA."""
    res = run_cmd(
        ["git", "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
        cwd=repo_dir,
        env=env,
    )
    sha = res.stdout.strip().lower()
    if res.returncode != 0 or len(sha) != 40 or any(ch not in "0123456789abcdef" for ch in sha):
        raise ValueError(
            f"failed to resolve commit revision {rev!r} in {repo_dir}: {res.stderr.strip()}"
        )
    return sha


def load_excluded_revisions(
    paths: list[str],
    allowed_repos: set[str] | None = None,
) -> dict[str, list[str]]:
    """Strictly load excluded (repository, commit) revisions from one or more JSONL files."""
    by_repo: dict[str, list[str]] = collections.defaultdict(list)
    for path in paths:
        count = 0
        with open(path, encoding="utf-8") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"exclude manifest {path}:{line_no}: invalid JSON: {exc}"
                    ) from exc
                if not isinstance(row, dict):
                    raise ValueError(
                        f"exclude manifest {path}:{line_no}: expected JSON object"
                    )
                repo = row.get("repository") if "repository" in row else row.get("repo")
                commit = row.get("commit") if "commit" in row else row.get("c")
                repo = validate_repo_name(repo, f"exclude manifest {path}:{line_no}")
                if (
                    not isinstance(commit, str)
                    or not commit.strip()
                    or any(ch.isspace() for ch in commit)
                ):
                    raise ValueError(
                        f"exclude manifest {path}:{line_no}: missing valid 'commit'/'c'"
                    )
                count += 1
                if allowed_repos is not None and repo not in allowed_repos:
                    continue
                by_repo[repo].append(commit)
        if count == 0:
            raise ValueError(f"exclude manifest {path} contains no cases")
    return by_repo


def resolve_excluded_commits_for_repo(
    repo_name: str,
    repos_dir: str,
    real_src: str,
    local_repo: str,
    excluded_by_repo: dict[str, list[str]],
    env: dict[str, str],
) -> set[str]:
    """Canonicalize excluded repo identities by realpath and resolve all matching commit SHAs."""
    matched_revs: list[str] = []
    unmapped_revs: list[str] = []
    for excl_repo, revs in excluded_by_repo.items():
        excl_path = os.path.join(repos_dir, excl_repo)
        if os.path.isdir(excl_path):
            if os.path.realpath(excl_path) == real_src:
                matched_revs.extend(revs)
        elif excl_repo == repo_name:
            matched_revs.extend(revs)
        else:
            unmapped_revs.extend(revs)

    resolved: set[str] = set()
    for rev in matched_revs:
        try:
            resolved.add(resolve_commit_sha(local_repo, rev, env))
        except ValueError as exc:
            raise ValueError(
                f"invalid excluded commit {rev!r} for repository {repo_name!r}: {exc}"
            ) from exc

    # Defense-in-depth: also catch any renamed/unmapped repo entry whose commit SHA exists in local_repo.
    for rev in unmapped_revs:
        res = run_cmd(
            ["git", "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
            cwd=local_repo,
            env=env,
        )
        sha = res.stdout.strip().lower()
        if res.returncode == 0 and len(sha) == 40 and all(ch in "0123456789abcdef" for ch in sha):
            resolved.add(sha)

    return resolved


def canonicalize_and_validate_cases(
    repo_name: str,
    repo_dir: str,
    cases: list[dict[str, Any]],
    env: dict[str, str],
    *,
    exclude_commits: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Canonicalize commit SHAs, reject duplicate identities, enforce parent & holdout disjointness."""
    canonical_cases: list[dict[str, Any]] = []
    seen_shas: dict[str, str] = {}
    excluded = exclude_commits or set()
    for case in cases:
        raw_commit = case["commit"]
        canon_commit = resolve_commit_sha(repo_dir, raw_commit, env)
        if canon_commit in seen_shas:
            raise ValueError(
                f"duplicate canonical commit {canon_commit} in {repo_name!r}: "
                f"{raw_commit!r} aliases {seen_shas[canon_commit]!r}"
            )
        seen_shas[canon_commit] = raw_commit
        if canon_commit in excluded:
            raise ValueError(
                f"holdout overlap in {repo_name!r}: commit {canon_commit} "
                f"(from {raw_commit!r}) appears in an excluded manifest"
            )
        actual_parent = resolve_commit_sha(repo_dir, f"{canon_commit}^", env)
        supplied_parent = case.get("parent")
        if supplied_parent is not None:
            canon_supplied = resolve_commit_sha(repo_dir, supplied_parent, env)
            if canon_supplied != actual_parent:
                raise ValueError(
                    f"parent mismatch for {canon_commit} in {repo_name!r}: "
                    f"supplied {supplied_parent!r} ({canon_supplied}), actual parent is {actual_parent!r}"
                )
        updated = dict(case)
        updated["commit"] = canon_commit
        updated["parent"] = actual_parent
        canonical_cases.append(updated)
    return canonical_cases


def select_repo_cases(
    repo_name: str,
    repo_dir: str,
    tip_commit: str,
    cases_per_repo: int,
    env: dict[str, str],
    scan_limit: int = 4000,
    exclude_commits: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Deterministically selects unseen commits BEFORE invoking Myelum."""
    log_res = run_cmd(
        ["git", "--no-pager", "log", "--no-merges", "--format=%H", "-n", str(scan_limit), tip_commit],
        cwd=repo_dir,
        env=env,
    )
    if log_res.returncode != 0:
        raise RuntimeError(f"git log failed for {repo_name}: {log_res.stderr}")
    excluded = {c.lower() for c in (exclude_commits or set())}
    selected: list[dict[str, Any]] = []
    for raw_commit in log_res.stdout.split():
        commit = raw_commit.lower()
        if commit in excluded:
            continue
        if len(selected) >= cases_per_repo:
            break
        ns_res = run_cmd(
            ["git", "--no-pager", "diff-tree", "--no-commit-id", "--name-status", "-r", commit],
            cwd=repo_dir,
            env=env,
        )
        if ns_res.returncode != 0:
            raise RuntimeError(
                f"git diff-tree --name-status failed for {commit} in {repo_name} "
                f"(exit {ns_res.returncode}): {ns_res.stderr.strip()}"
            )
        changed = [
            parts[1]
            for line in ns_res.stdout.splitlines()
            for parts in [line.split("\t")]
            if len(parts) >= 2 and parts[0] == "M" and parts[1].endswith(SOURCE_EXTS)
        ]
        seeds = [p for p in changed if not is_seed_test_path(p)]
        if not (2 <= len(changed) <= 12) or not seeds:
            continue
        parents_res = run_cmd(
            ["git", "rev-list", "--parents", "-n", "1", commit],
            cwd=repo_dir,
            env=env,
        )
        if parents_res.returncode != 0:
            raise RuntimeError(
                f"git rev-list --parents failed for {commit} in {repo_name} "
                f"(exit {parents_res.returncode}): {parents_res.stderr.strip()}"
            )
        parent_tokens = parents_res.stdout.strip().split()
        if len(parent_tokens) < 2:
            # Genuine root commit has no parent.
            continue
        parent = parent_tokens[1]
        numstat_res = run_cmd(
            ["git", "--no-pager", "diff-tree", "--no-commit-id", "--numstat", "-r", commit],
            cwd=repo_dir,
            env=env,
        )
        if numstat_res.returncode != 0:
            raise RuntimeError(
                f"git diff-tree --numstat failed for {commit} in {repo_name} "
                f"(exit {numstat_res.returncode}): {numstat_res.stderr.strip()}"
            )
        churn: dict[str, int] = {}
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
    """Loads and strictly validates pinned cases from myelum.replay.case.v2 or legacy JSONL."""
    by_repo: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    seen_keys: set[tuple[str, str]] = set()
    total_valid = 0
    with open(path, encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"manifest {path}:{line_no}: invalid JSON: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"manifest {path}:{line_no}: expected JSON object")
            repo = row.get("repository") if "repository" in row else row.get("repo")
            commit = row.get("commit") if "commit" in row else row.get("c")
            repo = validate_repo_name(repo, f"manifest {path}:{line_no}")
            if not isinstance(commit, str) or not commit.strip() or any(ch.isspace() for ch in commit):
                raise ValueError(f"manifest {path}:{line_no}: missing valid 'commit'/'c'")
            seed = row.get("seed")
            if not isinstance(seed, str) or not seed.strip():
                raise ValueError(f"manifest {path}:{line_no}: missing non-empty 'seed'")
            raw_gold = row.get("gold")
            if (
                not isinstance(raw_gold, list)
                or not raw_gold
                or not all(isinstance(g, str) and bool(g.strip()) for g in raw_gold)
            ):
                raise ValueError(f"manifest {path}:{line_no}: 'gold' must be a non-empty list of paths")
            if seed in raw_gold:
                raise ValueError(f"manifest {path}:{line_no}: 'gold' must not contain seed {seed!r}")
            parent = row.get("parent")
            if parent is not None and (
                not isinstance(parent, str) or not parent.strip() or any(ch.isspace() for ch in parent)
            ):
                raise ValueError(f"manifest {path}:{line_no}: invalid 'parent' value {parent!r}")
            key = (repo, commit)
            if key in seen_keys:
                raise ValueError(f"manifest {path}:{line_no}: duplicate case ({repo!r}, {commit!r})")
            seen_keys.add(key)
            total_valid += 1
            if allowed_repos is not None and repo not in allowed_repos:
                continue
            by_repo[repo].append(
                {
                    "repository": repo,
                    "commit": commit,
                    "parent": parent,
                    "seed": seed,
                    "gold": sorted(set(raw_gold)),
                }
            )
    if total_valid == 0:
        raise ValueError(f"manifest {path} contains no cases")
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
    p_res = run_cmd(["git", "rev-parse", "--verify", f"{commit}^"], cwd=repo_dir, env=env)
    if p_res.returncode != 0 or not p_res.stdout.strip():
        raise RuntimeError(
            f"missing parent for {commit} in {case['repository']}: {p_res.stderr.strip()}"
        )
    actual_parent = p_res.stdout.strip()
    supplied_parent = case.get("parent")
    if supplied_parent is not None:
        if not isinstance(supplied_parent, str) or not supplied_parent.strip():
            raise ValueError(f"invalid parent value for {commit} in {case['repository']}")
        sup_res = run_cmd(
            ["git", "rev-parse", "--verify", f"{supplied_parent}^{{commit}}"],
            cwd=repo_dir,
            env=env,
        )
        if sup_res.returncode != 0 or sup_res.stdout.strip() != actual_parent:
            raise ValueError(
                f"parent mismatch for {commit} in {case['repository']}: "
                f"supplied {supplied_parent!r}, actual {commit}^ is {actual_parent!r}"
            )
    parent = actual_parent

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
    idx_fail_reason: str | None = None
    if idx_ok:
        try:
            idx_json = json.loads(idx_res.stdout)
            if not isinstance(idx_json, dict) or idx_json.get("ok") is not True:
                idx_ok = False
                idx_fail_reason = "index_not_ok"
            else:
                idx_skipped = idx_json.get("data", {}).get("skipped", {}) or {}
        except Exception as exc:
            idx_ok = False
            idx_fail_reason = f"index_parse_error:{exc}"
    else:
        idx_fail_reason = f"index_exit_{idx_res.returncode}"

    seed = case["seed"]
    gold = sorted(set(case["gold"]))
    failed = not idx_ok
    fail_reason: str | None = idx_fail_reason
    cache_status: str | None = None
    target_freshness: str | None = None
    caller_coverage: str | None = None
    truncated = False
    cochanged_count = 0
    ranked: list[str] = []
    elapsed_us = 0

    if idx_ok:
        t0 = time.perf_counter()
        imp_res = run_cmd(
            [myelum_bin, "--offline", "impact", "--blast", seed],
            cwd=repo_dir,
            env=env,
        )
        elapsed_us = int((time.perf_counter() - t0) * 1_000_000)

        if imp_res.returncode != 0:
            failed = True
            fail_reason = f"exit_{imp_res.returncode}"
        else:
            try:
                payload = json.loads(imp_res.stdout)
                if not isinstance(payload, dict) or payload.get("ok") is not True:
                    failed = True
                    fail_reason = "impact_not_ok"
                else:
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
                        ranked = unique_non_seed(
                            [p for p in raw_ranked if p.endswith(SOURCE_EXTS)], seed
                        )
            except Exception as exc:
                failed = True
                fail_reason = f"parse_error:{exc}"

    git_rank = git_cochange_baseline(repo_dir, seed, env)
    if failed:
        ranked = []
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
    if not results:
        raise ValueError("cannot summarize empty evaluation results")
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


def evaluate_promotion_gate(
    summary: dict[str, Any],
    *,
    min_delta_pp: float | None = None,
    min_ci_lo_pp: float | None = None,
    max_fail_rate: float | None = None,
) -> dict[str, Any]:
    """Evaluate configured promotion thresholds against a replay summary."""
    enforced = (
        min_delta_pp is not None or min_ci_lo_pp is not None or max_fail_rate is not None
    )
    if max_fail_rate is not None and not (0.0 <= max_fail_rate <= 1.0):
        raise ValueError(f"--gate-max-fail-rate must be in [0.0, 1.0], got {max_fail_rate}")
    total_cases = int(summary["total_cases"])
    failed_cases = int(summary["failed_cases"])
    if total_cases <= 0:
        raise ValueError("promotion gate requires total_cases > 0")
    within_ci = summary["paired_bootstrap_within_repo_95ci"]
    point_pp = float(within_ci["point_pp"])
    lo95_pp = float(within_ci["lo95_pp"])
    fail_rate = failed_cases / total_cases

    failures: list[str] = []
    if min_delta_pp is not None and point_pp < min_delta_pp:
        failures.append(f"point delta {point_pp:+.2f}pp < required {min_delta_pp:+.2f}pp")
    if min_ci_lo_pp is not None and lo95_pp < min_ci_lo_pp:
        failures.append(
            f"within-repo 95% CI lower bound {lo95_pp:+.2f}pp < required {min_ci_lo_pp:+.2f}pp"
        )
    if max_fail_rate is not None and fail_rate > max_fail_rate:
        failures.append(
            f"failed case rate {fail_rate:.4f} ({failed_cases}/{total_cases}) > max {max_fail_rate:.4f}"
        )

    return {
        "enforced": enforced,
        "passed": (not failures) if enforced else True,
        "thresholds": {
            "min_delta_pp": min_delta_pp,
            "min_ci_lo_pp": min_ci_lo_pp,
            "max_fail_rate": max_fail_rate,
        },
        "observed": {
            "point_pp": point_pp,
            "within_repo_ci_lo95_pp": lo95_pp,
            "fail_rate": round(fail_rate, 6),
        },
        "failures": failures,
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
    p.add_argument(
        "--exclude-manifest",
        action="append",
        default=[],
        help="Prior evaluation manifest/results JSONL whose canonical commits must be disjoint (repeatable)",
    )
    p.add_argument("--write-manifest", default=None, help="Write selected cases manifest JSONL")
    p.add_argument("--out-jsonl", default=None, help="Write per-case myelum.replay.case.v2 JSONL")
    p.add_argument("--out-summary", default=None, help="Write aggregate JSON summary")
    p.add_argument("--bootstrap-iters", type=int, default=4000)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument(
        "--gate-min-delta-pp",
        type=float,
        default=None,
        help="Fail with exit code 2 if point macro recall@10 delta (pp) is below this threshold",
    )
    p.add_argument(
        "--gate-ci-lo-pp",
        type=float,
        default=None,
        help="Fail with exit code 2 if within-repo 95%% CI lower bound (pp) is below this threshold",
    )
    p.add_argument(
        "--gate-max-fail-rate",
        type=float,
        default=None,
        help="Fail with exit code 2 if failed case fraction exceeds this threshold (0.0..1.0)",
    )
    p.add_argument(
        "--enforce-holdout-gate",
        action="store_true",
        help="Enforce v2.1.0 holdout promotion gate (--gate-ci-lo-pp -1.0, --gate-max-fail-rate 0.0)",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    raw_repos = [r.strip() for r in args.repos.split(",") if r.strip()]
    if not raw_repos:
        raise ValueError("at least one repository must be specified via --repos")
    repo_names: list[str] = []
    seen_repos: set[str] = set()
    for raw_repo in raw_repos:
        repo = validate_repo_name(raw_repo, "--repos")
        if repo in seen_repos:
            raise ValueError(f"duplicate repository {repo!r} in --repos")
        seen_repos.add(repo)
        repo_names.append(repo)
    if args.cases_per_repo <= 0:
        raise ValueError(f"--cases-per-repo must be positive, got {args.cases_per_repo}")

    min_ci_lo_pp = args.gate_ci_lo_pp
    max_fail_rate = args.gate_max_fail_rate
    if args.enforce_holdout_gate:
        if not args.exclude_manifest:
            raise ValueError(
                "--enforce-holdout-gate requires at least one --exclude-manifest "
                "to prove canonical commit disjointness from prior tuning/evaluation sets"
            )
        if min_ci_lo_pp is None:
            min_ci_lo_pp = -1.0
        if max_fail_rate is None:
            max_fail_rate = 0.0

    allowed = set(repo_names)
    pinned = load_manifest(args.manifest, allowed) if args.manifest else None
    excluded_all = (
        load_excluded_revisions(args.exclude_manifest, None)
        if args.exclude_manifest
        else {}
    )
    if pinned is not None:
        for repo_name in repo_names:
            available = pinned.get(repo_name, [])
            if not available:
                raise ValueError(f"manifest has 0 cases for requested repository {repo_name!r}")
            if len(available) < args.cases_per_repo:
                raise ValueError(
                    f"manifest has only {len(available)} cases for {repo_name!r}, "
                    f"expected at least {args.cases_per_repo}"
                )

    scratch = tempfile.mkdtemp(prefix="myelum-eval-")
    results: list[dict[str, Any]] = []
    manifest_rows: list[dict[str, Any]] = []
    excluded_total = 0
    seen_repo_realpaths: dict[str, str] = {}
    out_fh = open(args.out_jsonl, "w", encoding="utf-8") if args.out_jsonl else None

    try:
        for repo_name in repo_names:
            src_repo = os.path.join(args.repos_dir, repo_name)
            if not os.path.isdir(src_repo):
                raise FileNotFoundError(f"repository not found: {src_repo}")
            real_src = os.path.realpath(src_repo)
            if real_src in seen_repo_realpaths:
                raise ValueError(
                    f"duplicate repository target: {repo_name!r} and {seen_repo_realpaths[real_src]!r} "
                    f"both resolve to {real_src}"
                )
            seen_repo_realpaths[real_src] = repo_name
            data_dir = os.path.join(scratch, "data", repo_name)
            os.makedirs(data_dir, mode=0o700, exist_ok=True)
            env = scrubbed_env(data_dir)
            t0 = time.perf_counter()
            local_repo, tip = prepare_local_clone(repo_name, src_repo, scratch, env)
            excluded_shas = resolve_excluded_commits_for_repo(
                repo_name,
                args.repos_dir,
                real_src,
                local_repo,
                excluded_all,
                env,
            )
            if args.exclude_manifest and not excluded_shas:
                raise ValueError(
                    f"exclude manifest(s) contain 0 commits for evaluated repository {repo_name!r}; "
                    "cannot verify holdout disjointness with an ineffective exclusion set"
                )
            excluded_total += len(excluded_shas)
            if pinned is not None:
                validated = canonicalize_and_validate_cases(
                    repo_name,
                    local_repo,
                    pinned[repo_name],
                    env,
                    exclude_commits=excluded_shas,
                )
                cases = validated[: args.cases_per_repo]
            else:
                cases = select_repo_cases(
                    repo_name,
                    local_repo,
                    tip,
                    args.cases_per_repo,
                    env,
                    exclude_commits=excluded_shas,
                )
                if len(cases) < args.cases_per_repo:
                    raise ValueError(
                        f"selected only {len(cases)} eligible cases for {repo_name!r}, "
                        f"expected {args.cases_per_repo}"
                    )
                cases = canonicalize_and_validate_cases(
                    repo_name,
                    local_repo,
                    cases,
                    env,
                    exclude_commits=excluded_shas,
                )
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
            mr10 = sum(r["recall_myelum_10"] for r in repo_rows) / len(repo_rows)
            gr10 = sum(r["recall_git_10"] for r in repo_rows) / len(repo_rows)
            fresh = sum(1 for r in repo_rows if r["cache"]["status"] == "fresh")
            fails = sum(1 for r in repo_rows if r["failed"])
            print(
                f"{repo_name:18s} n={len(repo_rows):3d} fail={fails} "
                f"myelum={mr10:.4f} git={gr10:.4f} delta={(mr10 - gr10) * 100:+.2f}pp "
                f"fresh={fresh}/{len(repo_rows)} ({dt:.1f}s)",
                flush=True,
            )

        expected_total = len(repo_names) * args.cases_per_repo
        if len(results) != expected_total:
            raise RuntimeError(
                f"unexpected total evaluated cases: got {len(results)}, expected {expected_total}"
            )

        if args.write_manifest:
            with open(args.write_manifest, "w", encoding="utf-8") as mf:
                for row in manifest_rows:
                    mf.write(json.dumps(row) + "\n")

        summary = summarize_results(results, bootstrap_iters=args.bootstrap_iters, seed=args.seed)
        summary["disjoint_from"] = {
            "manifests": list(args.exclude_manifest),
            "excluded_commits_total": excluded_total,
            "overlap_commits": 0,
            "verified": bool(args.exclude_manifest),
        }
        gate = evaluate_promotion_gate(
            summary,
            min_delta_pp=args.gate_min_delta_pp,
            min_ci_lo_pp=min_ci_lo_pp,
            max_fail_rate=max_fail_rate,
        )
        summary["promotion_gate"] = gate
        if args.out_summary:
            Path(args.out_summary).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2), flush=True)
        if gate["enforced"] and not gate["passed"]:
            print(
                "PROMOTION GATE FAILED: " + "; ".join(gate["failures"]),
                file=sys.stderr,
                flush=True,
            )
            return 2
        return 0
    finally:
        if out_fh is not None:
            out_fh.close()
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
