#!/usr/bin/env python3
"""Offline Track 2 evaluation for VALENCE-Rerank (`myelum-reflex` candidate prototype).

Strictly read-only on local Engram SQLite databases and git repositories.
Zero network calls, zero OpenRouter calls, zero modifications to production `rerank.rs`.
Never writes raw private text, personal names, secrets, or host paths to disk.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import math
import os
import pathlib
import random
import re
import sqlite3
import struct
import subprocess
import sys
import time
from collections import defaultdict

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from features import (  # noqa: E402
    DECONFOUNDED_INDICES,
    FEATURE_NAMES,
    NONNEG_MATCH_INDICES,
    PATH_RE,
    SYM_RE,
    MEMID_RE,
    LinearQ10Model,
    OdtQ10Model,
    extract_packet_features,
    extract_tags,
    is_protected_memory,
)

OUT_JSON = SCRIPT_DIR / "results.json"

CLEAN_ENV = {
    k: v
    for k, v in os.environ.items()
    if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")
}

HOST_PATH_RE = re.compile(
    r"(?:/[A-Za-z0-9_.-]+){2,}/(?:engram|myelum|navo|myelum-wt/[A-Za-z0-9_.-]+)/"
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

STOP_SYMS = frozenset(
    {
        "no_egress", "max_tokens", "read_only", "next_steps", "git_head", "touched_files",
        "true_false", "non_merge", "dry_run", "all_targets", "default_features",
        "Co_Authored", "SessionStart", "PreToolUse", "PostToolUse", "TodoWrite",
    }
)

# Exact engram src/core/heat.rs half-lives (minutes) and initial heat (milli)
KIND_DECAY_PARAMS = {
    "invariant": (90 * 1440, 1000),
    "decision": (30 * 1440, 950),
    "blocker": (7 * 1440, 1000),
    "finding": (14 * 1440, 800),
    "file": (2 * 1440, 750),
    "dead_end": (14 * 1440, 800),
}

DECAY_TABLE = [int(round(1_000_000 * (2.0 ** (-r / 256.0)))) for r in range(256)]


def compute_engram_heat(kind: str, pinned: bool, last_touch_secs: int, as_of_secs: int) -> int:
    """Exact deterministic integer decay matching engram src/core/heat.rs."""
    if pinned:
        return 1000
    age_min = max(0, (as_of_secs // 60) - (last_touch_secs // 60))
    hl, weight = KIND_DECAY_PARAMS.get((kind or "finding").lower(), (14 * 1440, 800))
    k = (age_min * 256) // hl
    if k >= 16 * 256:
        return 0
    shift = k // 256
    rem = k % 256
    return (weight * DECAY_TABLE[rem]) // (1_000_000 << shift)


def scrub_text(text: str) -> str:
    """Strip absolute host paths and email addresses to repo-relative clean text."""
    s = HOST_PATH_RE.sub("", text or "")
    s = EMAIL_RE.sub("<redacted>", s)
    return s


def est_memory_bytes(mem: dict) -> int:
    """Matches crates/myelum-reflex/src/rerank.rs compact JSON byte footprint."""
    obj = {
        "id": mem["id"],
        "kind": mem["kind"],
        "heat": mem.get("heat", 500),
        "title": mem["title"],
        "text": mem["text"],
    }
    if mem["pinned"]:
        obj["pinned"] = True
    return len(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def est_tokens_from_bytes(n_bytes: int) -> int:
    return int(round(n_bytes / 4.0))


def load_memories_readonly(db_path: str) -> list[dict]:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = con.execute(
        """
        SELECT r.logical_id, r.kind, r.pinned, r.archived, r.last_touch,
               r.evidence_path, r.evidence_symbol, r.title, t.text
        FROM memory_rev r
        JOIN memory_text t ON r.text_id = t.text_id
        ORDER BY r.last_touch ASC
        """
    ).fetchall()
    con.close()

    first_seen: dict[str, int] = {}
    latest: dict[str, tuple] = {}
    for row in rows:
        lid = row[0]
        if lid not in first_seen:
            first_seen[lid] = int(row[4])
        latest[lid] = row

    mems: list[dict] = []
    for lid, row in latest.items():
        if row[3] != 0:
            continue
        title = scrub_text(row[7] or "")
        text = scrub_text(row[8] or "")
        tags = extract_tags(text)
        ev_path = scrub_text(row[5] or "").lstrip("./")
        ev_sym = row[6] or ""
        full = f"{title}\n{text}"
        paths = {p.rstrip(".,;:)") for p in PATH_RE.findall(full)}
        if ev_path:
            paths.add(ev_path)
        syms = {s for s in SYM_RE.findall(full) if len(s) >= 5 and s not in STOP_SYMS}
        if ev_sym and len(ev_sym) >= 4:
            syms.add(ev_sym)
        mems.append(
            {
                "id": lid,
                "kind": row[1] or "finding",
                "pinned": bool(row[2]),
                "protected": is_protected_memory(row[1] or "", bool(row[2]), tags),
                "created_at": first_seen[lid],
                "last_touch": int(row[4]),
                "tags": tags,
                "evidence_path": ev_path,
                "evidence_symbol": ev_sym,
                "title": title,
                "text": text,
                "paths_lc": {p.lower() for p in paths},
                "dirs_lc": {"/".join(p.split("/")[:2]).lower() for p in paths if "/" in p},
                "syms_lc": {s.lower() for s in syms},
                "raw_bytes": 0,
            }
        )
        mems[-1]["raw_bytes"] = est_memory_bytes(mems[-1])
    return mems


def git_run(repo: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", repo, *args],
        env=CLEAN_ENV,
        capture_output=True,
        text=True,
        errors="replace",
    )


def git_range_evidence(repo: str, sha1: str, sha2: str) -> tuple[set[str], list[str], set[str]]:
    if not sha1 or not sha2 or sha1 == sha2:
        return set(), [], set()
    chk = git_run(repo, ["merge-base", "--is-ancestor", sha1, sha2])
    if chk.returncode != 0:
        return set(), [], set()
    files = {
        f.strip().lower()
        for f in git_run(repo, ["diff", "--name-only", f"{sha1}..{sha2}"]).stdout.splitlines()
        if f.strip()
    }
    msgs = [
        m.strip()
        for m in git_run(repo, ["log", "--format=%s", f"{sha1}..{sha2}"]).stdout.splitlines()
        if m.strip()
    ]
    diff_txt = git_run(repo, ["diff", "-U0", f"{sha1}..{sha2}"]).stdout
    syms = _extract_diff_symbols(diff_txt)
    return files, msgs, syms


def _extract_diff_symbols(diff_txt: str) -> set[str]:
    syms: set[str] = set()
    for line in diff_txt.splitlines():
        if line.startswith("@@ ") or (
            line.startswith("+")
            and not line.startswith("+++")
            and any(k in line for k in ("fn ", "struct ", "enum ", "def ", "class ", "const "))
        ):
            for s in SYM_RE.findall(line):
                if len(s) >= 5 and s not in STOP_SYMS:
                    syms.add(s.lower())
    return syms


def label_candidate_exogenous(
    mem: dict,
    exec_paths: set[str],
    exec_dirs: set[str],
    exec_syms: set[str],
    exec_ids: set[str],
) -> int:
    """Exogenous ground-truth relevance derived strictly from post-boot execution."""
    if mem["id"] in exec_ids:
        return 1
    if mem["paths_lc"] & exec_paths:
        return 1
    sym_hits = len(mem["syms_lc"] & exec_syms)
    if sym_hits >= 2:
        return 1
    if (mem["dirs_lc"] & exec_dirs) and sym_hits >= 1:
        return 1
    return 0


def build_real_tasks() -> list[dict]:
    base = os.path.expanduser("~/.local/share/engram/projects")
    db_map = {
        "engram": glob.glob(os.path.join(base, "b1780389d05aecd2*", "engram.db")),
        "navo": glob.glob(os.path.join(base, "00b779f204dd298a*", "engram.db")),
        "myelum": glob.glob(os.path.join(base, "188d203d118b56c8*", "engram.db")),
    }
    if not all(db_map.values()):
        raise RuntimeError("Local Engram SQLite databases not found; use --synthetic-selftest")

    engram_mems = load_memories_readonly(db_map["engram"][0])
    navo_mems = load_memories_readonly(db_map["navo"][0])
    myelum_mems = load_memories_readonly(db_map["myelum"][0])

    tasks: list[dict] = []
    seen_brief_hashes: set[str] = set()

    repos_root = pathlib.Path(
        os.environ.get("MYELUM_EVAL_REPOS_DIR", str(SCRIPT_DIR.parent.parent.parent.parent))
    )
    repo_path = lambda name: str(repos_root / name)

    # Suite H: Chronological Handoff -> Future Execution transitions
    sources_h = [
        ("engram", db_map["engram"][0], engram_mems, repo_path("engram")),
        ("navo", db_map["navo"][0], navo_mems, repo_path("navo")),
        ("myelum", db_map["myelum"][0], engram_mems + myelum_mems, repo_path("myelum")),
    ]
    for project, h_db, mem_pool, repo in sources_h:
        con = sqlite3.connect(f"file:{h_db}?mode=ro", uri=True)
        hrows = con.execute(
            """
            SELECT handoff_id, created_at, branch, git_head, summary,
                   next_steps_json, completed_json, touched_files_json, notes
            FROM handoffs ORDER BY created_at ASC, handoff_id ASC
            """
        ).fetchall()
        con.close()

        for i in range(len(hrows) - 1):
            h1, h2 = hrows[i], hrows[i + 1]
            t1 = int(h1[1])
            ns = json.loads(h1[5]) if h1[5] else []
            raw_brief = " ".join(ns).strip() if ns else (h1[4] or "").strip()
            brief = scrub_text(raw_brief)
            if len(brief) < 25:
                continue
            bhash = hashlib.sha256(f"{project}:H:{brief}".encode("utf-8")).hexdigest()[:16]
            if bhash in seen_brief_hashes:
                continue

            gfiles, gmsgs, gsyms = git_range_evidence(repo, h1[3] or "", h2[3] or "")
            touched = json.loads(h2[7]) if h2[7] else []
            comp = json.loads(h2[6]) if h2[6] else []
            exec_text = scrub_text(
                "\n".join(comp) + "\n" + (h2[4] or "") + "\n" + "\n".join(gmsgs)
            )
            exec_paths = (
                gfiles
                | {scrub_text(p).lstrip("./").lower() for p in touched if isinstance(p, str)}
                | {p.rstrip(".,;:)").lower() for p in PATH_RE.findall(exec_text)}
            )
            exec_dirs = {"/".join(p.split("/")[:2]) for p in exec_paths if "/" in p}
            exec_syms = gsyms | {
                s.lower() for s in SYM_RE.findall(exec_text) if len(s) >= 5 and s not in STOP_SYMS
            }
            exec_ids = set(MEMID_RE.findall(exec_text + "\n" + (h2[8] or "")))
            if not (exec_paths or exec_syms or exec_ids):
                continue

            active_all = [m for m in mem_pool if m["created_at"] < t1 - 60]
            prot_bytes = sum(m["raw_bytes"] for m in active_all if m["protected"])
            prot_count = sum(1 for m in active_all if m["protected"])
            cands = []
            for m in active_all:
                if m["protected"]:
                    continue
                heat = compute_engram_heat(m["kind"], m["pinned"], m["created_at"], t1)
                y = label_candidate_exogenous(m, exec_paths, exec_dirs, exec_syms, exec_ids)
                cm = dict(m)
                cm["heat"] = heat
                cm["label"] = y
                cands.append(cm)

            if len(cands) < 10:
                continue
            cands.sort(key=lambda x: (x["heat"], x["created_at"], x["id"]), reverse=True)
            n_pos = sum(c["label"] for c in cands)
            if not (1 <= n_pos <= len(cands) - 3):
                continue

            seen_brief_hashes.add(bhash)
            tasks.append(
                {
                    "task_id": f"{project}_H_{h1[0]}",
                    "project": project,
                    "suite": "handoff_exec",
                    "ts": t1,
                    "branch": (h1[2] or "main").strip(),
                    "brief": brief,
                    "protected_count": prot_count,
                    "protected_bytes": prot_bytes,
                    "candidates": cands,
                }
            )

    # Suite C: Chronological Commit-Title -> Modified Files & Symbols
    sources_c = [
        ("engram", engram_mems, repo_path("engram")),
        ("navo", navo_mems, repo_path("navo")),
        ("myelum", engram_mems + myelum_mems, repo_path("myelum")),
    ]
    for project, mem_pool, repo in sources_c:
        log_out = git_run(repo, ["log", "--reverse", "--no-merges", "--format=%H\t%ct\t%s"]).stdout
        for line in log_out.splitlines():
            parts = line.split("\t", 2)
            if len(parts) < 3:
                continue
            sha, ts_s, subj = parts
            ts = int(ts_s)
            brief = scrub_text(subj.strip())
            if len(brief) < 12:
                continue
            active_all = [m for m in mem_pool if m["created_at"] < ts - 60]
            cands_raw = [m for m in active_all if not m["protected"]]
            if len(cands_raw) < 10:
                continue

            files = {
                f.strip().lower()
                for f in git_run(repo, ["show", "--format=", "--name-only", sha]).stdout.splitlines()
                if f.strip()
            }
            dirs = {"/".join(f.split("/")[:2]) for f in files if "/" in f}
            diff_txt = git_run(repo, ["show", "--format=", "-U0", sha]).stdout
            syms = _extract_diff_symbols(diff_txt)
            ids = set(MEMID_RE.findall(brief))

            prot_bytes = sum(m["raw_bytes"] for m in active_all if m["protected"])
            prot_count = sum(1 for m in active_all if m["protected"])
            cands = []
            for m in cands_raw:
                heat = compute_engram_heat(m["kind"], m["pinned"], m["created_at"], ts)
                y = label_candidate_exogenous(m, files, dirs, syms, ids)
                cm = dict(m)
                cm["heat"] = heat
                cm["label"] = y
                cands.append(cm)

            cands.sort(key=lambda x: (x["heat"], x["created_at"], x["id"]), reverse=True)
            n_pos = sum(c["label"] for c in cands)
            if not (1 <= n_pos <= len(cands) - 3):
                continue

            tasks.append(
                {
                    "task_id": f"{project}_C_{sha[:10]}",
                    "project": project,
                    "suite": "commit_diff",
                    "ts": ts,
                    "branch": "git",
                    "brief": brief,
                    "protected_count": prot_count,
                    "protected_bytes": prot_bytes,
                    "candidates": cands,
                }
            )

    return tasks


def build_synthetic_tasks(n_tasks: int = 40, seed: int = 7) -> list[dict]:
    """Deterministic synthetic self-test tasks (zero external DB required)."""
    rng = random.Random(seed)
    domains = [
        ("sqlite", "src/store/ledger.rs", "SidecarKeeper", ["sqlite", "wal", "storage"]),
        ("reflex", "crates/myelum-reflex/src/rerank.rs", "rerank_engram", ["reflex", "rerank", "offline"]),
        ("guard", "crates/myelum-cli/src/guard_risk.rs", "score_unified_diff", ["guard", "valence", "risk"]),
        ("terminal", "crates/navo-term/src/conpty.rs", "ConPtySession", ["windows", "conpty", "terminal"]),
        ("map", "crates/myelum-lens/src/map_html.rs", "build_poincare_map", ["map", "webgl", "lbvh"]),
    ]
    tasks = []
    t0 = 1_795_000_000
    for ti in range(n_tasks):
        proj = ("engram", "myelum", "navo")[ti % 3]
        dom_idx = ti % len(domains)
        dom, path, sym, tags = domains[dom_idx]
        brief = f"Fix regression in {dom} pipeline around {path.split('/')[-1]} and verify {sym} behavior"
        cands = []
        for ci in range(24):
            d_i = dom_idx if ci < 3 else (dom_idx + 1 + (ci % 4)) % len(domains)
            d_name, d_path, d_sym, d_tags = domains[d_i]
            rel = 1 if ci < 3 else 0
            age = rng.randint(1, 20) * 3600
            heat = rng.randint(400, 960)
            mem = {
                "id": f"DEC-{ti:02x}{ci:02x}ab",
                "kind": ("decision", "finding", "blocker")[ci % 3],
                "pinned": False,
                "protected": False,
                "created_at": t0 + ti * 7200 - age,
                "last_touch": t0 + ti * 7200 - age,
                "tags": set(d_tags),
                "evidence_path": d_path if rel or ci % 3 == 0 else "",
                "evidence_symbol": d_sym if rel else "",
                "title": f"{d_name} note {ci}",
                "text": f"Details about {d_path} symbol {d_sym} in {d_name} [tags: {', '.join(d_tags)}]",
                "heat": heat,
                "label": rel,
            }
            mem["raw_bytes"] = est_memory_bytes(mem)
            cands.append(mem)
        cands.sort(key=lambda x: x["heat"], reverse=True)
        tasks.append(
            {
                "task_id": f"{proj}_SYN_{ti}",
                "project": proj,
                "suite": "synthetic",
                "ts": t0 + ti * 7200,
                "branch": "syn",
                "brief": brief,
                "protected_count": 3,
                "protected_bytes": 1200,
                "candidates": cands,
            }
        )
    return tasks


def assign_sprint_groups(tasks: list[dict], gap_secs: int = 48 * 3600) -> dict[str, str]:
    """Groups contiguous tasks within each project (<=48h apart) to block sprint leakage."""
    by_proj: dict[str, list[dict]] = defaultdict(list)
    for t in tasks:
        by_proj[t["project"]].append(t)
    groups: dict[str, str] = {}
    for proj, plist in by_proj.items():
        plist.sort(key=lambda x: x["ts"])
        gid = 0
        prev_ts = None
        for t in plist:
            if prev_ts is not None and (t["ts"] - prev_ts) > gap_secs:
                gid += 1
            groups[t["task_id"]] = f"{proj}_sprint_{gid}"
            prev_ts = t["ts"]
    return groups


def make_group_kfolds(tasks: list[dict], groups: dict[str, str], k: int = 5) -> list[int]:
    """Greedy balanced GroupKFold assigning whole sprint groups to folds."""
    grp_tasks: dict[str, list[int]] = defaultdict(list)
    for idx, t in enumerate(tasks):
        grp_tasks[groups[t["task_id"]]].append(idx)
    # Sort groups largest first for balanced fold sizes
    sorted_grps = sorted(grp_tasks.items(), key=lambda kv: len(kv[1]), reverse=True)
    fold_sizes = [0] * k
    fold_of = [0] * len(tasks)
    for _g, idxs in sorted_grps:
        best_f = min(range(k), key=lambda f: fold_sizes[f])
        for idx in idxs:
            fold_of[idx] = best_f
        fold_sizes[best_f] += len(idxs)
    return fold_of


# ---------------------------------------------------------------------------
# Ranking, Token Savings, Bootstrap CIs & Stage-0 Cascade Metrics
# ---------------------------------------------------------------------------


def roc_auc(labels: list[int], scores: list[float]) -> float | None:
    n_pos = sum(labels)
    n_neg = len(labels) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    pairs = sorted(zip(scores, labels), key=lambda x: x[0])
    rank_sum = 0.0
    i = 0
    n = len(pairs)
    while i < n:
        j = i + 1
        while j < n and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_r = 0.5 * (i + 1 + j)
        rank_sum += sum(pairs[m][1] for m in range(i, j)) * avg_r
        i = j
    return (rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def task_ranking_metrics(
    labels: list[int],
    scores: list[float],
    heats: list[int],
    cand_bytes: list[int],
    prot_bytes: int,
    k: int = 6,
) -> dict:
    n = len(labels)
    n_pos = sum(labels)
    # Tie-break identically to crates/myelum-reflex/src/rerank.rs: score desc, heat desc, idx asc
    order = sorted(range(n), key=lambda i: (scores[i], heats[i], -i), reverse=True)
    top_idxs = order[:k]
    hits_k = sum(labels[i] for i in top_idxs)
    rec_k = hits_k / n_pos if n_pos else 0.0
    prec_k = hits_k / max(1, len(top_idxs))

    mrr = 0.0
    for rank, idx in enumerate(order, start=1):
        if labels[idx] == 1:
            mrr = 1.0 / rank
            break

    dcg = sum(
        labels[idx] / math.log2(rank + 1) for rank, idx in enumerate(top_idxs, start=1)
    )
    idcg = sum(1.0 / math.log2(rank + 1) for rank in range(1, min(k, n_pos) + 1))
    ndcg_k = dcg / idcg if idcg > 0 else 0.0

    auc = roc_auc(labels, scores)

    cand_bytes_before = sum(cand_bytes)
    cand_bytes_after = sum(cand_bytes[i] for i in top_idxs)
    cand_tok_before = est_tokens_from_bytes(cand_bytes_before)
    cand_tok_after = est_tokens_from_bytes(cand_bytes_after)
    pkt_tok_before = est_tokens_from_bytes(prot_bytes + cand_bytes_before)
    pkt_tok_after = est_tokens_from_bytes(prot_bytes + cand_bytes_after)

    return {
        "recall_at_k": rec_k,
        "precision_at_k": prec_k,
        "mrr": mrr,
        "ndcg_at_k": ndcg_k,
        "auc": auc,
        "cand_tokens_before": cand_tok_before,
        "cand_tokens_saved": max(0, cand_tok_before - cand_tok_after),
        "pkt_tokens_before": pkt_tok_before,
        "pkt_tokens_saved": max(0, pkt_tok_before - pkt_tok_after),
    }


def aggregate_metrics(per_task: list[dict], all_y: list[int], all_s: list[float]) -> dict:
    nt = max(1, len(per_task))
    aucs = [m["auc"] for m in per_task if m["auc"] is not None]
    cand_before = sum(m["cand_tokens_before"] for m in per_task)
    cand_saved = sum(m["cand_tokens_saved"] for m in per_task)
    pkt_before = sum(m["pkt_tokens_before"] for m in per_task)
    pkt_saved = sum(m["pkt_tokens_saved"] for m in per_task)
    return {
        "n_tasks": len(per_task),
        "recall_at_6": round(sum(m["recall_at_k"] for m in per_task) / nt, 4),
        "precision_at_6": round(sum(m["precision_at_k"] for m in per_task) / nt, 4),
        "mrr": round(sum(m["mrr"] for m in per_task) / nt, 4),
        "ndcg_at_6": round(sum(m["ndcg_at_k"] for m in per_task) / nt, 4),
        "macro_auc": round(sum(aucs) / max(1, len(aucs)), 4),
        "pooled_auc": round(roc_auc(all_y, all_s) or 0.0, 4),
        "avg_cand_tokens_saved_at_6": round(cand_saved / nt, 1),
        "cand_tokens_saved_pct_at_6": round(100.0 * cand_saved / max(1, cand_before), 1),
        "avg_pkt_tokens_saved_at_6": round(pkt_saved / nt, 1),
        "pkt_tokens_saved_pct_at_6": round(100.0 * pkt_saved / max(1, pkt_before), 1),
    }


def paired_task_bootstrap(
    metrics_a: list[dict], metrics_b: list[dict], key: str, n_boot: int = 1000, seed: int = 42
) -> dict:
    n = len(metrics_a)
    rng = random.Random(seed)
    deltas = []
    wins = 0
    for _ in range(n_boot):
        idxs = [rng.randrange(n) for _ in range(n)]
        va = [metrics_a[i][key] for i in idxs if metrics_a[i][key] is not None]
        vb = [metrics_b[i][key] for i in idxs if metrics_b[i][key] is not None]
        if not va or not vb:
            continue
        d = (sum(va) / len(va)) - (sum(vb) / len(vb))
        deltas.append(d)
        if d > 0:
            wins += 1
    deltas.sort()
    base_a = [m[key] for m in metrics_a if m[key] is not None]
    base_b = [m[key] for m in metrics_b if m[key] is not None]
    base_d = (sum(base_a) / max(1, len(base_a))) - (sum(base_b) / max(1, len(base_b)))
    lo = deltas[int(0.025 * (len(deltas) - 1))] if deltas else 0.0
    hi = deltas[int(0.975 * (len(deltas) - 1))] if deltas else 0.0
    return {
        "delta": round(base_d, 4),
        "ci95_lo": round(lo, 4),
        "ci95_hi": round(hi, 4),
        "win_pct": round(100.0 * wins / max(1, len(deltas)), 1),
    }


def evaluate_stage0_cascade(
    prepared_tasks: list[dict],
    oof_scores: list[list[float]],
    fold_ids: list[int],
    target_recalls: tuple[float, ...] = (0.95, 0.98, 0.99),
) -> dict:
    """Evaluates Stage-0 safe pre-filtering before LLM Stage-1.

    Calibrates drop thresholds strictly on training folds (honest OOF evaluation) AND reports
    oracle-threshold OOF ceiling. Tests both global score threshold and packet-relative margin
    (never dropping the top-1 candidate in any packet).
    """
    out: dict[str, dict] = {}
    unique_folds = sorted(set(fold_ids))

    for target in target_recalls:
        tag = f"target_{int(round(target * 100))}pct"

        # 1) Global threshold calibrated strictly on training folds (keep at least top-1 per packet)
        tot_pos = 0
        kept_pos = 0
        tot_cands = 0
        dropped_cands = 0
        tot_cand_tok = 0
        saved_cand_tok = 0

        for f in unique_folds:
            train_pos_scores = []
            for ti, t in enumerate(prepared_tasks):
                if fold_ids[ti] == f:
                    continue
                for y, s in zip(t["labels"], oof_scores[ti]):
                    if y == 1:
                        train_pos_scores.append(s)
            train_pos_scores.sort()
            # Choose quantile so >= target fraction of training positives lie >= threshold
            miss_idx = max(0, int(math.floor((1.0 - target) * len(train_pos_scores))) - 1)
            thr = train_pos_scores[miss_idx] if train_pos_scores else -1e9

            for ti, t in enumerate(prepared_tasks):
                if fold_ids[ti] != f:
                    continue
                sc = oof_scores[ti]
                best_idx = max(range(len(sc)), key=lambda i: (sc[i], t["heats"][i]))
                for ci, (y, s, cb) in enumerate(zip(t["labels"], sc, t["cand_bytes"])):
                    tok = est_tokens_from_bytes(cb)
                    tot_cands += 1
                    tot_cand_tok += tok
                    tot_pos += y
                    keep = (ci == best_idx) or (s >= thr)
                    if keep:
                        kept_pos += y
                    else:
                        dropped_cands += 1
                        saved_cand_tok += tok

        # 2) Packet-relative margin (score >= max_in_pkt - margin), calibrated strictly on train folds
        rel_kept_pos = 0
        rel_dropped = 0
        rel_saved_tok = 0
        for f in unique_folds:
            train_pos_gaps = []
            for ti, t in enumerate(prepared_tasks):
                if fold_ids[ti] == f:
                    continue
                mx = max(oof_scores[ti])
                for y, s in zip(t["labels"], oof_scores[ti]):
                    if y == 1:
                        train_pos_gaps.append(mx - s)
            train_pos_gaps.sort()
            keep_idx = min(
                len(train_pos_gaps) - 1,
                int(math.ceil(target * len(train_pos_gaps))) - 1,
            )
            margin = train_pos_gaps[max(0, keep_idx)] if train_pos_gaps else 1e9

            for ti, t in enumerate(prepared_tasks):
                if fold_ids[ti] != f:
                    continue
                sc = oof_scores[ti]
                mx = max(sc)
                best_idx = max(range(len(sc)), key=lambda i: (sc[i], t["heats"][i]))
                for ci, (y, s, cb) in enumerate(zip(t["labels"], sc, t["cand_bytes"])):
                    keep = (ci == best_idx) or ((mx - s) <= margin)
                    if keep:
                        rel_kept_pos += y
                    else:
                        rel_dropped += 1
                        rel_saved_tok += est_tokens_from_bytes(cb)

        # 3) Oracle global threshold across all OOF scores (exact achieved >= target recall)
        all_pos = sorted(
            s
            for ti, t in enumerate(prepared_tasks)
            for y, s in zip(t["labels"], oof_scores[ti])
            if y == 1
        )
        # Find highest threshold achieving >= target recall on OOF
        o_thr = all_pos[0] if all_pos else -1e9
        for cand_thr in sorted(set(all_pos), reverse=True):
            kp = 0
            for ti, t in enumerate(prepared_tasks):
                sc = oof_scores[ti]
                best_idx = max(range(len(sc)), key=lambda i: (sc[i], t["heats"][i]))
                for ci, (y, s) in enumerate(zip(t["labels"], sc)):
                    if y == 1 and (ci == best_idx or s >= cand_thr):
                        kp += 1
            if kp / max(1, tot_pos) >= target:
                o_thr = cand_thr
                break
        o_kept_pos = 0
        o_dropped = 0
        o_saved_tok = 0
        for ti, t in enumerate(prepared_tasks):
            sc = oof_scores[ti]
            best_idx = max(range(len(sc)), key=lambda i: (sc[i], t["heats"][i]))
            for ci, (y, s, cb) in enumerate(zip(t["labels"], sc, t["cand_bytes"])):
                keep = (ci == best_idx) or (s >= o_thr)
                if keep:
                    o_kept_pos += y
                else:
                    o_dropped += 1
                    o_saved_tok += est_tokens_from_bytes(cb)

        out[tag] = {
            "cv_calibrated_global": {
                "achieved_recall": round(kept_pos / max(1, tot_pos), 4),
                "pruned_candidates_pct": round(100.0 * dropped_cands / max(1, tot_cands), 1),
                "llm_input_tokens_saved_pct": round(
                    100.0 * saved_cand_tok / max(1, tot_cand_tok), 1
                ),
            },
            "cv_calibrated_pkt_margin": {
                "achieved_recall": round(rel_kept_pos / max(1, tot_pos), 4),
                "pruned_candidates_pct": round(100.0 * rel_dropped / max(1, tot_cands), 1),
                "llm_input_tokens_saved_pct": round(
                    100.0 * rel_saved_tok / max(1, tot_cand_tok), 1
                ),
            },
            "oof_oracle_global": {
                "achieved_recall": round(o_kept_pos / max(1, tot_pos), 4),
                "pruned_candidates_pct": round(100.0 * o_dropped / max(1, tot_cands), 1),
                "llm_input_tokens_saved_pct": round(
                    100.0 * o_saved_tok / max(1, tot_cand_tok), 1
                ),
            },
        }
    return out


def prepare_regime(
    tasks: list[dict],
    max_candidates: int | None,
    code_grounded_only: bool = False,
) -> tuple[list[dict], list[float]]:
    """Slices each task to top-M by heat (or full pool) and extracts 28-dim Q10 features."""
    prepared = []
    extract_us: list[float] = []
    for t in tasks:
        pool = t["candidates"]
        if code_grounded_only:
            pool = [c for c in pool if c.get("paths_lc") or c.get("syms_lc")]
        cands = pool[:max_candidates] if max_candidates else pool
        n_pos = sum(c["label"] for c in cands)
        if len(cands) < 6 or n_pos == 0 or n_pos == len(cands):
            continue
        t0 = time.perf_counter_ns()
        feats, b1, b2, b3 = extract_packet_features(t["brief"], cands, t["ts"])
        extract_us.append((time.perf_counter_ns() - t0) / 1000.0)
        prepared.append(
            {
                "task_id": t["task_id"],
                "project": t["project"],
                "suite": t["suite"],
                "ts": t["ts"],
                "protected_count": t["protected_count"],
                "protected_bytes": t["protected_bytes"],
                "labels": [c["label"] for c in cands],
                "heats": [c["heat"] for c in cands],
                "cand_bytes": [c["raw_bytes"] for c in cands],
                "feats": feats,
                "b1": b1,
                "b2": b2,
                "b3": b3,
            }
        )
    return prepared, extract_us


def evaluate_cv_split(
    prepared: list[dict],
    fold_ids: list[int],
    split_name: str,
) -> dict:
    """Runs leak-free CV over prepared tasks comparing all baselines and VALENCE-Rerank models."""
    n_tasks = len(prepared)
    unique_folds = sorted(set(fold_ids))

    scores: dict[str, list[list[float]]] = {
        "baseline_a_heat": [[float(h) for h in t["heats"]] for t in prepared],
        "baseline_b1_bm25": [[float(s) for s in t["b1"]] for t in prepared],
        "baseline_b2_bm25_struct": [[float(s) for s in t["b2"]] for t in prepared],
        "baseline_b3_bm25_struct_heat": [[float(s) for s in t["b3"]] for t in prepared],
        "valence_deconf_linear_q10": [[] for _ in range(n_tasks)],
        "valence_deconf_odt_q10": [[] for _ in range(n_tasks)],
        "valence_deconf_hybrid_q10": [[] for _ in range(n_tasks)],
        "valence_full28_prior_diag": [[] for _ in range(n_tasks)],
    }

    py_lin_infer_us: list[float] = []
    py_odt_infer_us: list[float] = []

    for f in unique_folds:
        tr_x: list[list[int]] = []
        tr_y: list[int] = []
        for ti, t in enumerate(prepared):
            if fold_ids[ti] == f:
                continue
            tr_x.extend(t["feats"])
            tr_y.extend(t["labels"])

        lin_d = LinearQ10Model.fit(
            tr_x,
            tr_y,
            l2=25.0,
            pos_weight=1.0,
            iters=16,
            active_indices=DECONFOUNDED_INDICES,
            nonneg_indices=NONNEG_MATCH_INDICES,
        )
        odt_d = OdtQ10Model.fit(
            tr_x,
            tr_y,
            n_trees=24,
            depth=3,
            lr=0.12,
            l2=20.0,
            active_indices=DECONFOUNDED_INDICES,
        )
        lin_full = LinearQ10Model.fit(tr_x, tr_y, l2=25.0, pos_weight=1.0, iters=12)

        for ti, t in enumerate(prepared):
            if fold_ids[ti] != f:
                continue
            t0 = time.perf_counter_ns()
            s_lin = lin_d.score_batch(t["feats"])
            py_lin_infer_us.append((time.perf_counter_ns() - t0) / 1000.0)

            t1 = time.perf_counter_ns()
            s_odt = odt_d.score_batch(t["feats"])
            py_odt_infer_us.append((time.perf_counter_ns() - t1) / 1000.0)

            s_hyb = [(a + b) >> 1 for a, b in zip(s_lin, s_odt)]
            s_full = lin_full.score_batch(t["feats"])
            scores["valence_deconf_linear_q10"][ti] = [float(v) for v in s_lin]
            scores["valence_deconf_odt_q10"][ti] = [float(v) for v in s_odt]
            scores["valence_deconf_hybrid_q10"][ti] = [float(v) for v in s_hyb]
            scores["valence_full28_prior_diag"][ti] = [float(v) for v in s_full]

    # Compute per-task metrics for every model
    per_task_by_model: dict[str, list[dict]] = {}
    summary: dict[str, dict] = {}
    for mname, mscores in scores.items():
        pt = []
        all_y = []
        all_s = []
        for ti, t in enumerate(prepared):
            pt.append(
                task_ranking_metrics(
                    t["labels"],
                    mscores[ti],
                    t["heats"],
                    t["cand_bytes"],
                    t["protected_bytes"],
                    k=6,
                )
            )
            all_y.extend(t["labels"])
            all_s.extend(mscores[ti])
        per_task_by_model[mname] = pt
        summary[mname] = aggregate_metrics(pt, all_y, all_s)

    # Per-suite breakdown (handoff_exec vs commit_diff)
    by_suite: dict[str, dict] = {}
    for suite in sorted({t["suite"] for t in prepared}):
        idxs = [i for i, t in enumerate(prepared) if t["suite"] == suite]
        if not idxs:
            continue
        by_suite[suite] = {}
        for mname in scores:
            pt_sub = [per_task_by_model[mname][i] for i in idxs]
            ay = [y for i in idxs for y in prepared[i]["labels"]]
            as_ = [s for i in idxs for s in scores[mname][i]]
            by_suite[suite][mname] = aggregate_metrics(pt_sub, ay, as_)

    # Per-project breakdown
    by_project: dict[str, dict] = {}
    for proj in sorted({t["project"] for t in prepared}):
        idxs = [i for i, t in enumerate(prepared) if t["project"] == proj]
        if not idxs:
            continue
        by_project[proj] = {}
        for mname in scores:
            pt_sub = [per_task_by_model[mname][i] for i in idxs]
            ay = [y for i in idxs for y in prepared[i]["labels"]]
            as_ = [s for i in idxs for s in scores[mname][i]]
            by_project[proj][mname] = aggregate_metrics(pt_sub, ay, as_)

    # Task-level paired 1,000-bootstrap CIs
    boot = {}
    for cand in (
        "valence_deconf_linear_q10",
        "valence_deconf_odt_q10",
        "valence_deconf_hybrid_q10",
        "baseline_b3_bm25_struct_heat",
    ):
        boot[cand] = {}
        for ref in (
            "baseline_a_heat",
            "baseline_b1_bm25",
            "baseline_b2_bm25_struct",
            "baseline_b3_bm25_struct_heat",
        ):
            if cand == ref:
                continue
            boot[cand][f"vs_{ref}"] = {
                "macro_auc": paired_task_bootstrap(
                    per_task_by_model[cand], per_task_by_model[ref], "auc"
                ),
                "ndcg_at_6": paired_task_bootstrap(
                    per_task_by_model[cand], per_task_by_model[ref], "ndcg_at_k"
                ),
                "recall_at_6": paired_task_bootstrap(
                    per_task_by_model[cand], per_task_by_model[ref], "recall_at_k"
                ),
                "mrr": paired_task_bootstrap(
                    per_task_by_model[cand], per_task_by_model[ref], "mrr"
                ),
            }

    # Stage-0 Cascade analysis across key models
    cascade = {
        mname: evaluate_stage0_cascade(prepared, scores[mname], fold_ids)
        for mname in (
            "baseline_a_heat",
            "baseline_b2_bm25_struct",
            "baseline_b3_bm25_struct_heat",
            "valence_deconf_linear_q10",
            "valence_deconf_odt_q10",
            "valence_deconf_hybrid_q10",
        )
    }

    return {
        "split": split_name,
        "n_tasks": n_tasks,
        "total_pairs": sum(len(t["labels"]) for t in prepared),
        "total_positives": sum(sum(t["labels"]) for t in prepared),
        "avg_candidates": round(sum(len(t["labels"]) for t in prepared) / max(1, n_tasks), 1),
        "avg_protected": round(sum(t["protected_count"] for t in prepared) / max(1, n_tasks), 1),
        "models": summary,
        "by_suite": by_suite,
        "by_project": by_project,
        "paired_bootstrap": boot,
        "stage0_cascade": cascade,
        "python_infer_us": {
            "linear_p50": round(_pct(py_lin_infer_us, 50), 2),
            "odt_p50": round(_pct(py_odt_infer_us, 50), 2),
        },
    }


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    k = (len(s) - 1) * (p / 100.0)
    lo = int(math.floor(k))
    hi = min(len(s) - 1, lo + 1)
    frac = k - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def fit_full_model_summary(prepared: list[dict]) -> tuple[dict, LinearQ10Model, OdtQ10Model]:
    xs = [row for t in prepared for row in t["feats"]]
    ys = [y for t in prepared for y in t["labels"]]
    lin = LinearQ10Model.fit(
        xs,
        ys,
        l2=25.0,
        pos_weight=1.0,
        iters=16,
        active_indices=DECONFOUNDED_INDICES,
        nonneg_indices=NONNEG_MATCH_INDICES,
    )
    odt = OdtQ10Model.fit(
        xs,
        ys,
        n_trees=24,
        depth=3,
        lr=0.12,
        l2=20.0,
        active_indices=DECONFOUNDED_INDICES,
    )
    weight_map = {name: w for name, w in zip(FEATURE_NAMES, lin.weights_q10)}
    return (
        {
            "linear_q10_bytes": len(DECONFOUNDED_INDICES) * 2 + 4,
            "odt_q10_bytes": len(odt.trees) * (3 * 3 + 8 * 2) + 4,
            "linear_bias_q10": lin.bias_q10,
            "linear_weights_q10": weight_map,
        },
        lin,
        odt,
    )


def run_rust_latency_bench(
    tasks: list[dict],
    max_candidates: int,
    lin: LinearQ10Model,
    odt: OdtQ10Model,
) -> dict:
    """Compiles standalone zero-dep bench_rerank.rs to /tmp and benchmarks real Rust packet CPU speed."""
    src = SCRIPT_DIR / "bench_rerank.rs"
    if not src.is_file():
        return {"skipped": "bench_rerank.rs not present"}
    bin_path = pathlib.Path("/tmp/valence_rerank_bench_bin")
    comp = subprocess.run(
        ["rustc", "-O", "--edition=2024", str(src), "-o", str(bin_path)],
        capture_output=True,
        text=True,
    )
    if comp.returncode != 0:
        return {"error": f"rustc failed: {comp.stderr[:400]}"}

    # Serialize model + packets in binary frame format (strictly over stdin pipe; never saved to disk)
    buf = bytearray()
    # 28 i16 weights + i32 bias
    for w in lin.weights_q10:
        buf.extend(struct.pack("<h", w))
    buf.extend(struct.pack("<i", lin.bias_q10))
    # ODT: u32 n_trees + i32 base_q12 + per tree: 3*(u8 feat, i16 thr) + 8*i16 leaves
    buf.extend(struct.pack("<Ii", len(odt.trees), odt.base_q12))
    for splits, leaves in odt.trees:
        for feat, thr in splits:
            thr_c = max(-32768, min(32767, thr))
            buf.extend(struct.pack("<Bh", feat, thr_c))
        for lv in leaves:
            buf.extend(struct.pack("<h", lv))

    # Packets (top-max_candidates by heat)
    valid_pkts = []
    for t in tasks:
        cands = t["candidates"][:max_candidates]
        if len(cands) >= 6:
            valid_pkts.append((t["brief"], t["ts"], cands))
    buf.extend(struct.pack("<I", len(valid_pkts)))
    for brief, ts, cands in valid_pkts:
        bb = brief.encode("utf-8")
        buf.extend(struct.pack("<IqI", len(bb), ts, len(cands)))
        buf.extend(bb)
        for c in cands:
            title_b = (c["title"] or "").encode("utf-8")
            text_b = (c["text"] or "").encode("utf-8")
            tags_b = ",".join(sorted(c["tags"])).encode("utf-8")
            evp_b = (c.get("evidence_path") or "").encode("utf-8")
            evs_b = (c.get("evidence_symbol") or "").encode("utf-8")
            id_b = c["id"].encode("utf-8")
            kind_code = {"decision": 1, "finding": 2, "blocker": 3}.get(
                (c["kind"] or "").lower(), 0
            )
            buf.extend(
                struct.pack(
                    "<BqHIIIIII",
                    kind_code,
                    int(c["created_at"]),
                    int(c["heat"]),
                    len(id_b),
                    len(title_b),
                    len(text_b),
                    len(tags_b),
                    len(evp_b),
                    len(evs_b),
                )
            )
            buf.extend(id_b)
            buf.extend(title_b)
            buf.extend(text_b)
            buf.extend(tags_b)
            buf.extend(evp_b)
            buf.extend(evs_b)

    proc = subprocess.run([str(bin_path)], input=bytes(buf), capture_output=True)
    try:
        bin_path.unlink()
    except OSError:
        pass
    if proc.returncode != 0:
        return {"error": f"bench_rerank failed: {proc.stderr.decode('utf-8', errors='replace')[:400]}"}
    return json.loads(proc.stdout.decode("utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline VALENCE-Rerank Track 2 benchmark")
    ap.add_argument("--synthetic-selftest", action="store_true", help="Run deterministic synthetic self-test")
    ap.add_argument("--out", type=pathlib.Path, default=OUT_JSON)
    args = ap.parse_args()

    if args.synthetic_selftest:
        tasks = build_synthetic_tasks()
        mode = "synthetic_selftest"
    else:
        tasks = build_real_tasks()
        mode = "real_local_offline"

    print(f"[rerank-eval] mode={mode}, total raw tasks={len(tasks)}", flush=True)

    # Regime 1: Realistic Boot Packet (top-24 hottest non-protected candidates)
    prep_top24, ext24_us = prepare_regime(tasks, max_candidates=24)
    # Regime 2: Full Active Pool (all active non-protected memories at timestamp t)
    prep_full, extfull_us = prepare_regime(tasks, max_candidates=None)
    # Regime 3: De-confounded Code-Grounded Candidates Only (top-24 among memories with >=1 path/sym)
    prep_cg24, _ = prepare_regime(tasks, max_candidates=24, code_grounded_only=True)
    # Regime 4: Handoff-Exec Suite Alone (pure SessionStart next_steps packets, top-24)
    handoff_only = [t for t in tasks if t["suite"] == "handoff_exec"]
    prep_h24, _ = prepare_regime(handoff_only, max_candidates=24)

    print(
        f"[rerank-eval] top24={len(prep_top24)}, full={len(prep_full)}, "
        f"code_grounded_top24={len(prep_cg24)}, handoff_only_top24={len(prep_h24)}",
        flush=True,
    )

    grp24 = assign_sprint_groups(prep_top24)
    folds24_gkf = make_group_kfolds(prep_top24, grp24, k=5)
    proj_list24 = sorted({t["project"] for t in prep_top24})
    folds24_lopo = [proj_list24.index(t["project"]) for t in prep_top24]

    grp_full = assign_sprint_groups(prep_full)
    folds_full_gkf = make_group_kfolds(prep_full, grp_full, k=5)
    proj_list_full = sorted({t["project"] for t in prep_full})
    folds_full_lopo = [proj_list_full.index(t["project"]) for t in prep_full]

    res_top24_gkf = evaluate_cv_split(prep_top24, folds24_gkf, "top24_sprint_group_5fold")
    res_top24_lopo = evaluate_cv_split(prep_top24, folds24_lopo, "top24_leave_one_project_out")
    res_full_gkf = evaluate_cv_split(prep_full, folds_full_gkf, "full_pool_sprint_group_5fold")
    res_full_lopo = evaluate_cv_split(prep_full, folds_full_lopo, "full_pool_leave_one_project_out")

    res_cg24_gkf = None
    if len(prep_cg24) >= 10:
        grp_cg = assign_sprint_groups(prep_cg24)
        folds_cg = make_group_kfolds(prep_cg24, grp_cg, k=5)
        res_cg24_gkf = evaluate_cv_split(prep_cg24, folds_cg, "code_grounded_top24_group_5fold")

    res_h24_gkf = None
    if len(prep_h24) >= 10:
        grp_h = assign_sprint_groups(prep_h24)
        folds_h = make_group_kfolds(prep_h24, grp_h, k=min(5, len(set(grp_h.values()))))
        res_h24_gkf = evaluate_cv_split(prep_h24, folds_h, "handoff_only_top24_group_cv")

    model_summary, lin_full, odt_full = fit_full_model_summary(prep_top24)
    rust_bench_24 = run_rust_latency_bench(tasks, max_candidates=24, lin=lin_full, odt=odt_full)

    report = {
        "mode": mode,
        "num_features": len(FEATURE_NAMES),
        "deconfounded_features": len(DECONFOUNDED_INDICES),
        "feature_names": list(FEATURE_NAMES),
        "raw_tasks_total": len(tasks),
        "regime_top24_boot_packet": {
            "sprint_group_5fold": res_top24_gkf,
            "leave_one_project_out": res_top24_lopo,
            "python_extract_us": {
                "p50": round(_pct(ext24_us, 50), 1),
                "p95": round(_pct(ext24_us, 95), 1),
                "mean": round(sum(ext24_us) / max(1, len(ext24_us)), 1),
            },
            "rust_warm_inproc_bench": rust_bench_24,
        },
        "regime_code_grounded_top24": res_cg24_gkf,
        "regime_handoff_only_top24": res_h24_gkf,
        "regime_full_active_pool": {
            "sprint_group_5fold": res_full_gkf,
            "leave_one_project_out": res_full_lopo,
            "python_extract_us": {
                "p50": round(_pct(extfull_us, 50), 1),
                "p95": round(_pct(extfull_us, 95), 1),
                "mean": round(sum(extfull_us) / max(1, len(extfull_us)), 1),
            },
        },
        "full_fit_model_footprint": model_summary,
    }

    if not args.synthetic_selftest:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n")
        print(f"[rerank-eval] wrote {args.out}")

    blocks = [
        ("TOP-24 Group5Fold", res_top24_gkf),
        ("TOP-24 LOPO", res_top24_lopo),
        ("CODE-GROUNDED TOP-24 Group5Fold", res_cg24_gkf),
        ("HANDOFF-ONLY TOP-24 GroupCV", res_h24_gkf),
        ("FULL-POOL Group5Fold", res_full_gkf),
    ]
    for label, block in blocks:
        if not block:
            continue
        print(f"\n=== {label} (tasks={block['n_tasks']}, pairs={block['total_pairs']}, pos={block['total_positives']}) ===")
        for mname, m in block["models"].items():
            print(
                f"  {mname:30s} R@6={m['recall_at_6']:.4f} P@6={m['precision_at_6']:.4f} "
                f"MRR={m['mrr']:.4f} NDCG@6={m['ndcg_at_6']:.4f} "
                f"MacroAUC={m['macro_auc']:.4f} PoolAUC={m['pooled_auc']:.4f}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
