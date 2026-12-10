#!/usr/bin/env python3
"""Track 2B head-to-head evaluation: openai/gpt-6-luna (local opencode CLI) vs Track 2 baselines.

Strictly uses local `opencode run --archived -m openai/gpt-6-luna` (ZERO OpenRouter calls).
Runs opencode inside an empty temporary working directory with zero tool calls allowed.
Caches parsed numeric scores per task_id outside git (/tmp/valence_gpt6_luna_cache).
Commits ONLY anonymized IDs, numeric scores, latencies, and aggregate statistics.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import pathlib
import random
import re
import subprocess
import sys
import tempfile
import time
from collections import defaultdict

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import eval_rerank as er  # noqa: E402
from features import (  # noqa: E402
    DECONFOUNDED_INDICES,
    FEATURE_NAMES,
    NONNEG_MATCH_INDICES,
    LinearQ10Model,
)

DEFAULT_MODEL = "openai/gpt-6-luna"
DEFAULT_CACHE_DIR = pathlib.Path("/tmp/valence_gpt6_luna_cache")
DEFAULT_OUT_JSON = SCRIPT_DIR / "results_gpt6_luna.json"
MAX_MEMORY_SNIPPET_CHARS = 500
BM25_FULL_IDX = FEATURE_NAMES.index("bm25_full_q10")

FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n?(.*?)\n?\s*```\s*$", re.S | re.I)


def assert_allowed_model(model: str) -> None:
    low = model.strip().lower()
    if not low.startswith("openai/") or "openrouter" in low:
        raise ValueError(
            f"Forbidden model {model!r}: Track 2B strictly allows openai/* via local opencode (ZERO OpenRouter)"
        )


def assert_egress_allowed(repo_root: pathlib.Path) -> None:
    if os.environ.get("DECIDE_OFFLINE", "").strip() in ("1", "true", "yes"):
        raise RuntimeError("DECIDE_OFFLINE is set; refusing to invoke opencode")
    if (repo_root / ".engram" / "no-egress").exists():
        raise RuntimeError(".engram/no-egress marker present; refusing to invoke opencode")


def anon_id(prefix: str, raw: str) -> str:
    return f"{prefix}_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:10]}"


def format_memory_line(idx: int, mem: dict) -> str:
    """Exact mirror of crates/myelum-reflex/src/rerank.rs::format_memory_line."""
    title = (mem.get("title") or "").strip()
    collapsed = " ".join((mem.get("text") or "").split())
    if len(collapsed) > MAX_MEMORY_SNIPPET_CHARS:
        snippet = collapsed[:MAX_MEMORY_SNIPPET_CHARS] + "..."
    else:
        snippet = collapsed
    mid = mem["id"]
    kind = mem.get("kind") or "note"
    if title:
        return f"[m_{idx}] id={mid} kind={kind} title={title} | {snippet}"
    return f"[m_{idx}] id={mid} kind={kind} | {snippet}"


def build_rerank_prompt(brief: str, cands: list[dict]) -> str:
    """Batched JSON rerank prompt imitating crates/myelum-reflex/src/rerank.rs."""
    n = len(cands)
    lines = [
        "You are a deterministic stateless memory reranker for a coding assistant.",
        "STRICT RULES: Do NOT call any tools, do NOT read files, do NOT run shell commands, do NOT inspect any workspace.",
        "Evaluate strictly from the Task and Candidate project memories provided below.",
        "Return ONLY a single valid JSON object (no markdown fences, no commentary) with exact shape:",
        '{"answers":[{"id":"m_0","relevant":true,"score":0.85}, ...]}',
        f"Include exactly {n} entries covering every id m_0 through m_{n - 1}, with no omissions and no duplicates.",
        "",
        "Guidance (mirrors myelum-reflex):",
        "Rate how relevant each candidate memory [m_i] is to completing the Task below.",
        "Score overlap with the task's subsystem, language, files, symbols, architecture, constraints, or bug;",
        "score unrelated domains (e.g. website/UI notes during a database/backend task) near 0.",
        "Relevance rubric mapped to continuous score in [0.0, 1.0]:",
        "- 0.00..0.19 (level 0): irrelevant to the task",
        "- 0.20..0.49 (level 1): tangential background",
        "- 0.50..0.79 (level 2): directly relevant context or constraint",
        "- 0.80..1.00 (level 3): critical invariant, bug, or requirement for the task",
        "Set relevant=true if score >= 0.50, else relevant=false.",
        "Use fine-grained decimals (2 decimal places) so candidates within the same tier are accurately ordered.",
        "",
        "Task:",
        brief.strip(),
        "",
        "Candidate project memories:",
    ]
    for idx, c in enumerate(cands):
        lines.append(format_memory_line(idx, c))
    return "\n".join(lines)


def _strip_json_payload(raw_text: str) -> str:
    s = raw_text.strip()
    m = FENCE_RE.match(s)
    if m:
        s = m.group(1).strip()
    if not s.startswith("{"):
        start = s.find("{")
        end = s.rfind("}")
        if start != -1 and end > start:
            s = s[start : end + 1]
    return s


def parse_opencode_ndjson(stdout: str, n_cands: int) -> dict:
    """Parses `opencode run --format json` NDJSON stream and validates exact schema."""
    texts: list[str] = []
    step_start: int | None = None
    step_end: int | None = None
    tokens: dict | None = None
    tool_calls = 0

    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        et = str(ev.get("type") or "")
        part = ev.get("part") if isinstance(ev.get("part"), dict) else {}
        pt = str(part.get("type") or "")
        if "tool" in et.lower() or "tool" in pt.lower():
            tool_calls += 1
        elif et == "step_start" and step_start is None:
            ts = ev.get("timestamp")
            if isinstance(ts, (int, float)):
                step_start = int(ts)
        elif et == "step_finish":
            ts = ev.get("timestamp")
            if isinstance(ts, (int, float)):
                step_end = int(ts)
            if isinstance(part.get("tokens"), dict):
                tokens = part["tokens"]
        elif et == "text":
            txt = part.get("text")
            if isinstance(txt, str):
                texts.append(txt)

    if tool_calls > 0:
        raise ValueError(f"opencode invoked {tool_calls} tool call(s); rejecting to prevent leakage")

    joined = "".join(texts).strip()
    if not joined:
        raise ValueError("empty text output from opencode")

    payload = _strip_json_payload(joined)
    obj = json.loads(payload)
    if not isinstance(obj, dict) or not isinstance(obj.get("answers"), list):
        raise ValueError("JSON response missing 'answers' list")

    by_id: dict[str, tuple[bool, float]] = {}
    for entry in obj["answers"]:
        if not isinstance(entry, dict):
            raise ValueError("answer entry is not an object")
        qid = str(entry.get("id") or "").strip()
        if qid in by_id:
            raise ValueError(f"duplicate answer id {qid!r}")
        raw_score = entry.get("score")
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            raise ValueError(f"non-numeric score for {qid!r}: {raw_score!r}")
        sc = float(raw_score)
        if not math.isfinite(sc) or not (0.0 <= sc <= 1.0):
            raise ValueError(f"score out of [0, 1] for {qid!r}: {sc}")
        raw_rel = entry.get("relevant")
        if isinstance(raw_rel, bool):
            rel = raw_rel
        elif isinstance(raw_rel, str) and raw_rel.strip().lower() in ("yes", "true", "no", "false"):
            rel = raw_rel.strip().lower() in ("yes", "true")
        else:
            raise ValueError(f"invalid relevant field for {qid!r}: {raw_rel!r}")
        by_id[qid] = (rel, round(sc, 6))

    expected_ids = [f"m_{i}" for i in range(n_cands)]
    missing = [qid for qid in expected_ids if qid not in by_id]
    extra = [qid for qid in by_id if qid not in expected_ids]
    if missing or extra:
        raise ValueError(f"answer id mismatch: missing={missing[:5]} extra={extra[:5]}")

    scores = [by_id[qid][1] for qid in expected_ids]
    relevants = [by_id[qid][0] for qid in expected_ids]
    step_ms = (step_end - step_start) if (step_start is not None and step_end is not None) else None
    return {
        "scores": scores,
        "relevants": relevants,
        "model_step_ms": step_ms,
        "tokens": tokens or {},
        "tool_calls": tool_calls,
    }


def score_task_opencode(
    task_id: str,
    brief: str,
    cands: list[dict],
    model: str,
    cache_dir: pathlib.Path,
    empty_cwd: pathlib.Path,
    timeout_s: int = 120,
    max_retries: int = 3,
) -> dict:
    """Scores one boot packet via local `opencode run --archived` with atomic outside-git cache."""
    assert_allowed_model(model)
    safe_tid = re.sub(r"[^A-Za-z0-9_.-]+", "_", task_id)
    cache_file = cache_dir / f"{safe_tid}.json"
    if cache_file.is_file():
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        if (
            cached.get("model") == model
            and cached.get("n_cands") == len(cands)
            and cached.get("tool_calls", 1) == 0
            and len(cached.get("scores", [])) == len(cands)
            and len(cached.get("relevants", [])) == len(cands)
        ):
            cached["from_cache"] = True
            return cached

    prompt = build_rerank_prompt(brief, cands)
    last_err = ""
    for attempt in range(1, max_retries + 1):
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                ["opencode", "run", "--archived", "-m", model, "--format", "json"],
                input=prompt,
                cwd=str(empty_cwd),
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if proc.returncode != 0:
                last_err = f"rc={proc.returncode}: {proc.stderr[:300].strip()}"
            else:
                parsed = parse_opencode_ndjson(proc.stdout, len(cands))
                rec = {
                    "task_id": task_id,
                    "model": model,
                    "n_cands": len(cands),
                    "prompt_chars": len(prompt),
                    "wall_ms": wall_ms,
                    "model_step_ms": parsed["model_step_ms"],
                    "tokens": parsed["tokens"],
                    "tool_calls": parsed["tool_calls"],
                    "attempts": attempt,
                    "scores": parsed["scores"],
                    "relevants": parsed["relevants"],
                }
                cache_dir.mkdir(parents=True, exist_ok=True)
                tmp = cache_dir / f".{safe_tid}.{os.getpid()}.{attempt}.tmp"
                tmp.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
                os.replace(tmp, cache_file)
                rec["from_cache"] = False
                return rec
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {exc}"
        if attempt < max_retries:
            time.sleep(min(8.0, 1.5 * attempt))

    raise RuntimeError(f"Failed scoring {task_id} after {max_retries} attempts: {last_err}")


def score_task_mock(task_id: str, pt: dict, cands: list[dict], seed: int = 17) -> dict:
    """Deterministic mock scorer for --synthetic-selftest (zero network / zero subprocess)."""
    rng = random.Random(hash((seed, task_id)))
    scores = []
    relevants = []
    for y, b2 in zip(pt["labels"], pt["b2"]):
        base = 0.78 if y == 1 else 0.18
        bump = min(0.15, b2 / 50000.0)
        sc = max(0.01, min(0.99, round(base + bump + rng.uniform(-0.12, 0.12), 2)))
        scores.append(sc)
        relevants.append(sc >= 0.50)
    return {
        "task_id": task_id,
        "model": "openai/gpt-6-luna-mock",
        "n_cands": len(cands),
        "prompt_chars": len(build_rerank_prompt("mock", cands)),
        "wall_ms": round(rng.uniform(3500.0, 6500.0), 2),
        "model_step_ms": round(rng.uniform(2200.0, 4800.0), 2),
        "tokens": {"input": 9500, "output": 320, "reasoning": 0},
        "tool_calls": 0,
        "attempts": 1,
        "scores": scores,
        "relevants": relevants,
        "from_cache": False,
    }


def compute_oof_track2_scores(prep24: list[dict]) -> tuple[dict[str, list[list[float]]], list[int]]:
    """Reproduces exact Track 2 5-fold Sprint-Grouped CV OOF scores on top-24."""
    grp24 = er.assign_sprint_groups(prep24)
    folds = er.make_group_kfolds(prep24, grp24, k=5)
    n_tasks = len(prep24)
    scores: dict[str, list[list[float]]] = {
        "baseline_a_heat": [[float(h) for h in t["heats"]] for t in prep24],
        "baseline_b1_bm25": [[float(s) for s in t["b1"]] for t in prep24],
        "baseline_b2_bm25_struct": [[float(s) for s in t["b2"]] for t in prep24],
        "baseline_b3_bm25_struct_heat": [[float(s) for s in t["b3"]] for t in prep24],
        "valence_deconf_linear_q10": [[] for _ in range(n_tasks)],
    }
    for f in sorted(set(folds)):
        tr_x: list[list[int]] = []
        tr_y: list[int] = []
        for ti, t in enumerate(prep24):
            if folds[ti] == f:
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
        for ti, t in enumerate(prep24):
            if folds[ti] == f:
                scores["valence_deconf_linear_q10"][ti] = [float(v) for v in lin_d.score_batch(t["feats"])]
    return scores, folds


def _packet_rank_norm(vals: list[float], heats: list[int]) -> list[float]:
    n = len(vals)
    if n <= 1:
        return [1.0] * n
    order = sorted(range(n), key=lambda i: (vals[i], heats[i], -i), reverse=True)
    out = [0.0] * n
    for rank, idx in enumerate(order):
        out[idx] = 1.0 - (rank / (n - 1))
    return out


def evaluate_task_subset(
    prep_list: list[dict],
    scores_by_model: dict[str, list[list[float]]],
    task_idxs: list[int],
    cand_masks: list[list[bool]] | None = None,
    k: int = 6,
    n_boot: int = 1000,
) -> dict:
    """Evaluates models + 1,000 paired bootstraps on a slice of tasks (optionally masking candidates)."""
    active_items = []
    for ti in task_idxs:
        t = prep_list[ti]
        mask = cand_masks[ti] if cand_masks is not None else [True] * len(t["labels"])
        sel = [ci for ci, keep in enumerate(mask) if keep]
        labs = [t["labels"][ci] for ci in sel]
        if len(sel) < 2 or sum(labs) == 0 or sum(labs) == len(sel):
            continue
        active_items.append((ti, sel, labs))

    per_task: dict[str, list[dict]] = {}
    summary: dict[str, dict] = {}
    for mname, mscores in scores_by_model.items():
        pt_list = []
        all_y = []
        all_s = []
        for ti, sel, labs in active_items:
            t = prep_list[ti]
            sc = [mscores[ti][ci] for ci in sel]
            hts = [t["heats"][ci] for ci in sel]
            cbytes = [t["cand_bytes"][ci] for ci in sel]
            pt_list.append(er.task_ranking_metrics(labs, sc, hts, cbytes, t["protected_bytes"], k=min(k, len(sel))))
            all_y.extend(labs)
            all_s.extend(sc)
        per_task[mname] = pt_list
        summary[mname] = er.aggregate_metrics(pt_list, all_y, all_s)

    refs = ("baseline_a_heat", "baseline_b2_bm25_struct", "valence_deconf_linear_q10")
    boot: dict[str, dict] = {}
    for cand in ("gpt6_luna", "hybrid_b2_plus_gpt6_luna", "valence_deconf_linear_q10"):
        if cand not in per_task:
            continue
        boot[cand] = {}
        for ref in refs:
            if cand == ref or ref not in per_task:
                continue
            boot[cand][f"vs_{ref}"] = {
                "macro_auc": er.paired_task_bootstrap(per_task[cand], per_task[ref], "auc", n_boot=n_boot),
                "recall_at_6": er.paired_task_bootstrap(per_task[cand], per_task[ref], "recall_at_k", n_boot=n_boot),
                "ndcg_at_6": er.paired_task_bootstrap(per_task[cand], per_task[ref], "ndcg_at_k", n_boot=n_boot),
                "mrr": er.paired_task_bootstrap(per_task[cand], per_task[ref], "mrr", n_boot=n_boot),
            }

    return {
        "n_tasks": len(active_items),
        "total_pairs": sum(len(sel) for _, sel, _ in active_items),
        "total_positives": sum(sum(labs) for _, _, labs in active_items),
        "models": summary,
        "paired_bootstrap_1000": boot,
    }


def evaluate_zero_overlap_slice(
    prep24: list[dict],
    scores_by_model: dict[str, list[list[float]]],
    pair_masks: list[list[bool]],
    slice_name: str,
    n_boot: int = 1000,
    seed: int = 42,
) -> dict:
    """Evaluates zero-lexical-overlap slice via pooled AUC (task-clustered boot), macro AUC, and full-packet R@6."""
    n_tasks = len(prep24)
    # 1) Task-level macro AUC on tasks that have >=1 pos and >=1 neg within the zero-overlap slice
    macro_block = evaluate_task_subset(
        prep24, scores_by_model, list(range(n_tasks)), cand_masks=pair_masks, k=6, n_boot=n_boot
    )

    # 2) Pooled pairs across ALL 137 tasks + full-packet top-6 survival of zero-overlap positives
    task_slice_pairs: list[tuple[list[int], dict[str, list[float]]]] = []
    task_pkt_pos_hits: dict[str, list[tuple[int, int]]] = {m: [] for m in scores_by_model}

    tot_pairs = 0
    tot_pos = 0
    tasks_with_pos = 0
    for ti, t in enumerate(prep24):
        sel = [ci for ci, keep in enumerate(pair_masks[ti]) if keep]
        labs = [t["labels"][ci] for ci in sel]
        tot_pairs += len(sel)
        npos = sum(labs)
        tot_pos += npos
        if npos > 0:
            tasks_with_pos += 1
        sc_map = {m: [scores_by_model[m][ti][ci] for ci in sel] for m in scores_by_model}
        task_slice_pairs.append((labs, sc_map))

        # Full-packet top-6 recovery of zero-overlap positives
        for mname, mscores in scores_by_model.items():
            full_sc = mscores[ti]
            order = sorted(
                range(len(full_sc)),
                key=lambda i: (full_sc[i], t["heats"][i], -i),
                reverse=True,
            )
            top6 = set(order[:6])
            hits = sum(1 for ci in sel if t["labels"][ci] == 1 and ci in top6)
            task_pkt_pos_hits[mname].append((hits, npos))

    pooled_summary = {}
    for mname in scores_by_model:
        ay = [y for labs, _ in task_slice_pairs for y in labs]
        as_ = [s for _, sm in task_slice_pairs for s in sm[mname]]
        hits_sum = sum(h for h, _ in task_pkt_pos_hits[mname])
        pos_sum = sum(p for _, p in task_pkt_pos_hits[mname])
        pooled_summary[mname] = {
            "pooled_auc": round(er.roc_auc(ay, as_) or 0.0, 4),
            "full_packet_top6_hits_on_slice_pos": hits_sum,
            "slice_pos_total": pos_sum,
            "full_packet_recall_at_6_on_slice_pos": round(hits_sum / max(1, pos_sum), 4),
        }

    # Task-clustered 1,000 paired bootstraps for pooled AUC & full-packet R@6 on slice positives
    rng = random.Random(seed)
    boot_idxs = [[rng.randrange(n_tasks) for _ in range(n_tasks)] for _ in range(n_boot)]
    pooled_boot: dict[str, dict] = {}
    refs = ("baseline_a_heat", "baseline_b2_bm25_struct", "valence_deconf_linear_q10")
    for cand in ("gpt6_luna", "hybrid_b2_plus_gpt6_luna", "valence_deconf_linear_q10"):
        if cand not in scores_by_model:
            continue
        pooled_boot[cand] = {}
        for ref in refs:
            if cand == ref or ref not in scores_by_model:
                continue
            d_auc = []
            w_auc = 0
            d_rec = []
            w_rec = 0
            for idxs in boot_idxs:
                ay = []
                sa = []
                sb = []
                ha = hb = ptot = 0
                for ti in idxs:
                    labs, sm = task_slice_pairs[ti]
                    ay.extend(labs)
                    sa.extend(sm[cand])
                    sb.extend(sm[ref])
                    h1, p1 = task_pkt_pos_hits[cand][ti]
                    h2, _ = task_pkt_pos_hits[ref][ti]
                    ha += h1
                    hb += h2
                    ptot += p1
                ua = er.roc_auc(ay, sa)
                ub = er.roc_auc(ay, sb)
                if ua is not None and ub is not None:
                    diff = ua - ub
                    d_auc.append(diff)
                    if diff > 0:
                        w_auc += 1
                if ptot > 0:
                    rdiff = (ha - hb) / ptot
                    d_rec.append(rdiff)
                    if rdiff > 0:
                        w_rec += 1
            d_auc.sort()
            d_rec.sort()
            base_d_auc = pooled_summary[cand]["pooled_auc"] - pooled_summary[ref]["pooled_auc"]
            base_d_rec = (
                pooled_summary[cand]["full_packet_recall_at_6_on_slice_pos"]
                - pooled_summary[ref]["full_packet_recall_at_6_on_slice_pos"]
            )
            pooled_boot[cand][f"vs_{ref}"] = {
                "pooled_auc": {
                    "delta": round(base_d_auc, 4),
                    "ci95_lo": round(d_auc[int(0.025 * (len(d_auc) - 1))], 4) if d_auc else 0.0,
                    "ci95_hi": round(d_auc[int(0.975 * (len(d_auc) - 1))], 4) if d_auc else 0.0,
                    "win_pct": round(100.0 * w_auc / max(1, len(d_auc)), 1),
                },
                "full_packet_recall_at_6_on_slice_pos": {
                    "delta": round(base_d_rec, 4),
                    "ci95_lo": round(d_rec[int(0.025 * (len(d_rec) - 1))], 4) if d_rec else 0.0,
                    "ci95_hi": round(d_rec[int(0.975 * (len(d_rec) - 1))], 4) if d_rec else 0.0,
                    "win_pct": round(100.0 * w_rec / max(1, len(d_rec)), 1),
                },
            }

    return {
        "slice": slice_name,
        "all_slice_pairs": tot_pairs,
        "all_slice_positives": tot_pos,
        "tasks_with_slice_positive": tasks_with_pos,
        "pooled_and_full_packet_recovery": pooled_summary,
        "pooled_task_clustered_bootstrap_1000": pooled_boot,
        "within_slice_macro_tasks_pos_and_neg": macro_block,
    }


def evaluate_yes_no_operating_points(
    prep24: list[dict],
    gpt_records: list[dict],
) -> dict:
    """Evaluates gpt-6-luna binary Yes/No flag and score thresholds (precision, recall, token savings)."""
    points: dict[str, dict] = {}
    specs: list[tuple[str, float | None]] = [
        ("yes_no_relevant_flag", None),
        ("score_ge_0.50", 0.50),
        ("score_ge_0.35", 0.35),
        ("score_ge_0.20", 0.20),
        ("score_ge_0.65", 0.65),
    ]
    for name, thr in specs:
        tp = fp = fn = tn = 0
        pkt_tok_before = 0
        pkt_tok_after = 0
        cand_tok_before = 0
        cand_tok_after = 0
        for t, rec in zip(prep24, gpt_records):
            prot_b = t["protected_bytes"]
            cb_all = sum(t["cand_bytes"])
            kept_b = 0
            for y, sc, rel, cb in zip(t["labels"], rec["scores"], rec["relevants"], t["cand_bytes"]):
                keep = rel if thr is None else (sc >= thr)
                if keep:
                    kept_b += cb
                    if y == 1:
                        tp += 1
                    else:
                        fp += 1
                else:
                    if y == 1:
                        fn += 1
                    else:
                        tn += 1
            cand_tok_before += er.est_tokens_from_bytes(cb_all)
            cand_tok_after += er.est_tokens_from_bytes(kept_b)
            pkt_tok_before += er.est_tokens_from_bytes(prot_b + cb_all)
            pkt_tok_after += er.est_tokens_from_bytes(prot_b + kept_b)
        tot = tp + fp + fn + tn
        points[name] = {
            "kept_candidates": tp + fp,
            "kept_pct": round(100.0 * (tp + fp) / max(1, tot), 1),
            "recall": round(tp / max(1, tp + fn), 4),
            "precision": round(tp / max(1, tp + fp), 4),
            "cand_tokens_saved_pct": round(100.0 * (cand_tok_before - cand_tok_after) / max(1, cand_tok_before), 1),
            "pkt_tokens_saved_pct": round(100.0 * (pkt_tok_before - pkt_tok_after) / max(1, pkt_tok_before), 1),
        }
    return points


def latency_stats(vals: list[float]) -> dict:
    if not vals:
        return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "mean_ms": 0.0}
    return {
        "count": len(vals),
        "p50_ms": round(er._pct(vals, 50), 1),
        "p95_ms": round(er._pct(vals, 95), 1),
        "p99_ms": round(er._pct(vals, 99), 1),
        "mean_ms": round(sum(vals) / len(vals), 1),
        "min_ms": round(min(vals), 1),
        "max_ms": round(max(vals), 1),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Track 2B head-to-head eval vs openai/gpt-6-luna (local opencode CLI)")
    ap.add_argument("--model", default=DEFAULT_MODEL, help="Local opencode openai/* model (ZERO OpenRouter)")
    ap.add_argument("--workers", type=int, default=5, help="Parallel opencode worker threads (4-6 recommended)")
    ap.add_argument("--cache-dir", type=pathlib.Path, default=DEFAULT_CACHE_DIR, help="Outside-git cache dir")
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT_JSON, help="Anonymized output JSON path")
    ap.add_argument("--timeout", type=int, default=120, help="Per-call opencode timeout in seconds")
    ap.add_argument("--synthetic-selftest", action="store_true", help="Offline self-test using deterministic mock scorer")
    args = ap.parse_args()

    assert_allowed_model(args.model)
    repo_root = SCRIPT_DIR.parent.parent
    if not args.synthetic_selftest:
        assert_egress_allowed(repo_root)
        tasks = er.build_real_tasks()
        mode = "real_local_opencode"
    else:
        tasks = er.build_synthetic_tasks()
        mode = "synthetic_selftest"

    task_by_id = {t["task_id"]: t for t in tasks}
    prep24, _ = er.prepare_regime(tasks, max_candidates=24)
    print(f"[track2b] mode={mode} model={args.model} top24_tasks={len(prep24)}", flush=True)

    # Compute exact Track 2 baselines + VALENCE Linear Q10 (deconf) OOF scores
    scores_by_model, _folds = compute_oof_track2_scores(prep24)

    # Order execution: all handoff_exec tasks FIRST, then remaining tasks
    handoff_idxs = [i for i, t in enumerate(prep24) if t["suite"] == "handoff_exec"]
    other_idxs = [i for i, t in enumerate(prep24) if t["suite"] != "handoff_exec"]
    print(
        f"[track2b] execution order: {len(handoff_idxs)} handoff_exec FIRST, then {len(other_idxs)} commit_diff "
        f"(workers={args.workers})",
        flush=True,
    )

    model_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", args.model)
    cache_dir = args.cache_dir / model_slug
    empty_cwd = pathlib.Path(tempfile.mkdtemp(prefix="valence_opencode_empty_"))

    gpt_records: list[dict | None] = [None] * len(prep24)
    t_run_start = time.perf_counter()

    def run_batch(batch_name: str, idxs: list[int]) -> None:
        if not idxs:
            return
        done = 0
        cached_hits = 0
        t_b0 = time.perf_counter()

        def _worker(ti: int) -> tuple[int, dict]:
            pt = prep24[ti]
            raw_t = task_by_id[pt["task_id"]]
            cands = raw_t["candidates"][:24]
            assert len(cands) == len(pt["labels"])
            assert [c["label"] for c in cands] == pt["labels"]
            assert [c["heat"] for c in cands] == pt["heats"]
            if args.synthetic_selftest:
                return ti, score_task_mock(pt["task_id"], pt, cands)
            return ti, score_task_opencode(
                pt["task_id"],
                raw_t["brief"],
                cands,
                args.model,
                cache_dir,
                empty_cwd,
                timeout_s=args.timeout,
            )

        if args.synthetic_selftest or args.workers <= 1:
            for ti in idxs:
                idx_out, rec = _worker(ti)
                gpt_records[idx_out] = rec
                done += 1
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
                futs = [ex.submit(_worker, ti) for ti in idxs]
                for fut in concurrent.futures.as_completed(futs):
                    idx_out, rec = fut.result()
                    gpt_records[idx_out] = rec
                    done += 1
                    if rec.get("from_cache"):
                        cached_hits += 1
                    if done % 10 == 0 or done == len(idxs):
                        dt = time.perf_counter() - t_b0
                        print(
                            f"[track2b:{batch_name}] {done}/{len(idxs)} done "
                            f"(cache={cached_hits}, elapsed={dt:.1f}s, last_wall={rec['wall_ms']:.0f}ms, "
                            f"step={rec['model_step_ms']}ms)",
                            flush=True,
                        )

    try:
        run_batch("handoff_exec", handoff_idxs)
        if handoff_idxs:
            # Print early checkpoint on handoff_exec immediately
            tmp_scores = {
                "baseline_a_heat": scores_by_model["baseline_a_heat"],
                "baseline_b2_bm25_struct": scores_by_model["baseline_b2_bm25_struct"],
                "valence_deconf_linear_q10": scores_by_model["valence_deconf_linear_q10"],
                "gpt6_luna": [
                    (gpt_records[i]["scores"] if gpt_records[i] else [0.0] * len(prep24[i]["labels"]))
                    for i in range(len(prep24))
                ],
            }
            h_chk = evaluate_task_subset(prep24, tmp_scores, handoff_idxs, n_boot=200)
            print("[track2b] handoff_exec checkpoint:", flush=True)
            for m in ("baseline_a_heat", "baseline_b2_bm25_struct", "valence_deconf_linear_q10", "gpt6_luna"):
                s = h_chk["models"][m]
                print(
                    f"  {m:28s} AUC={s['macro_auc']:.4f} R@6={s['recall_at_6']:.4f} "
                    f"MRR={s['mrr']:.4f} NDCG@6={s['ndcg_at_6']:.4f}",
                    flush=True,
                )

        run_batch("commit_diff", other_idxs)
    finally:
        try:
            empty_cwd.rmdir()
        except OSError:
            pass

    final_records: list[dict] = [r for r in gpt_records if r is not None]
    assert len(final_records) == len(prep24)

    scores_by_model["gpt6_luna"] = [r["scores"] for r in final_records]
    scores_by_model["hybrid_b2_plus_gpt6_luna"] = [
        [
            round(0.5 * rb2 + 0.5 * gl, 6)
            for rb2, gl in zip(
                _packet_rank_norm(scores_by_model["baseline_b2_bm25_struct"][ti], prep24[ti]["heats"]),
                final_records[ti]["scores"],
            )
        ]
        for ti in range(len(prep24))
    ]

    # Build candidate masks for Code-Grounded, BM25==0, and strict B2==0 slices within the 137 top-24 packets
    cg_masks: list[list[bool]] = []
    bm25_zero_masks: list[list[bool]] = []
    b2_zero_masks: list[list[bool]] = []
    for pt in prep24:
        raw_t = task_by_id[pt["task_id"]]
        cands = raw_t["candidates"][:24]
        cg_masks.append([bool(c.get("paths_lc") or c.get("syms_lc")) for c in cands])
        bm25_zero_masks.append([f[BM25_FULL_IDX] == 0 for f in pt["feats"]])
        b2_zero_masks.append([b2 == 0 for b2 in pt["b2"]])

    all_idxs = list(range(len(prep24)))
    res_all = evaluate_task_subset(prep24, scores_by_model, all_idxs, n_boot=1000)
    res_handoff = evaluate_task_subset(prep24, scores_by_model, handoff_idxs, n_boot=1000)
    res_commit = evaluate_task_subset(prep24, scores_by_model, other_idxs, n_boot=1000)
    res_cg = evaluate_task_subset(prep24, scores_by_model, all_idxs, cand_masks=cg_masks, n_boot=1000)
    res_bm25_zero = evaluate_zero_overlap_slice(
        prep24, scores_by_model, bm25_zero_masks, "bm25_full_q10_eq_0", n_boot=1000
    )
    res_b2_zero = evaluate_zero_overlap_slice(
        prep24, scores_by_model, b2_zero_masks, "b2_bm25_struct_eq_0", n_boot=1000
    )

    by_project: dict[str, dict] = {}
    for proj in sorted({t["project"] for t in prep24}):
        p_idxs = [i for i, t in enumerate(prep24) if t["project"] == proj]
        by_project[proj] = evaluate_task_subset(prep24, scores_by_model, p_idxs, n_boot=1000)

    wall_vals = [float(r["wall_ms"]) for r in final_records]
    step_vals = [float(r["model_step_ms"]) for r in final_records if r.get("model_step_ms") is not None]
    tok_in = [int(r.get("tokens", {}).get("input", 0)) for r in final_records]
    tok_out = [int(r.get("tokens", {}).get("output", 0)) for r in final_records]
    tok_reas = [int(r.get("tokens", {}).get("reasoning", 0)) for r in final_records]
    total_tool_calls = sum(int(r.get("tool_calls", 0)) for r in final_records)
    total_retries = sum(max(0, int(r.get("attempts", 1)) - 1) for r in final_records)

    # Anonymized per-task score log (ZERO raw brief/memory text, ZERO real paths/names/SHAs)
    cand_fields = [
        "anon_mem_id",
        "label",
        "code_grounded",
        "bm25_zero",
        "b2_zero",
        "heat",
        "b2_score",
        "valence_linear_q10",
        "gpt6_luna_score",
        "gpt6_luna_relevant",
    ]
    anon_tasks = []
    for ti, (pt, rec) in enumerate(zip(prep24, final_records)):
        raw_t = task_by_id[pt["task_id"]]
        cands = raw_t["candidates"][:24]
        suite_tag = "H" if pt["suite"] == "handoff_exec" else "C"
        anon_tasks.append(
            {
                "anon_task_id": f"{pt['project']}_{suite_tag}_{anon_id('t', pt['task_id'])}",
                "project": pt["project"],
                "suite": pt["suite"],
                "n_cands": len(cands),
                "n_pos": sum(pt["labels"]),
                "wall_ms": rec["wall_ms"],
                "model_step_ms": rec["model_step_ms"],
                "candidates": [
                    [
                        anon_id("m", c["id"]),
                        pt["labels"][ci],
                        int(cg_masks[ti][ci]),
                        int(bm25_zero_masks[ti][ci]),
                        int(b2_zero_masks[ti][ci]),
                        pt["heats"][ci],
                        pt["b2"][ci],
                        int(scores_by_model["valence_deconf_linear_q10"][ti][ci]),
                        rec["scores"][ci],
                        int(rec["relevants"][ci]),
                    ]
                    for ci, c in enumerate(cands)
                ],
            }
        )

    report = {
        "mode": mode,
        "model": args.model,
        "transport": "local_opencode_cli_archived_zero_openrouter",
        "prompt_basis": "crates/myelum-reflex/src/rerank.rs (500-char snippets, 4-level rubric, batched JSON Yes/No + 0..1 score)",
        "total_wall_seconds": round(time.perf_counter() - t_run_start, 2),
        "n_tasks": len(prep24),
        "total_pairs": sum(len(t["labels"]) for t in prep24),
        "total_positives": sum(sum(t["labels"]) for t in prep24),
        "zero_tool_calls_verified": total_tool_calls == 0,
        "total_tool_calls": total_tool_calls,
        "total_retries": total_retries,
        "latency": {
            "opencode_cli_wall": latency_stats(wall_vals),
            "opencode_model_step": latency_stats(step_vals),
            "reference_rust_linear_q10_p50_ms": 0.1653,
        },
        "tokens_summary": {
            "mean_input_tokens": round(sum(tok_in) / max(1, len(tok_in)), 1),
            "mean_output_tokens": round(sum(tok_out) / max(1, len(tok_out)), 1),
            "mean_reasoning_tokens": round(sum(tok_reas) / max(1, len(tok_reas)), 1),
        },
        "gpt6_luna_operating_points": evaluate_yes_no_operating_points(prep24, final_records),
        "top24_all": res_all,
        "handoff_exec": res_handoff,
        "commit_diff": res_commit,
        "code_grounded_within_top24": res_cg,
        "bm25_zero_slice": res_bm25_zero,
        "b2_zero_strict_slice": res_b2_zero,
        "by_project": by_project,
        "anonymized_candidate_fields": cand_fields,
        "anonymized_task_scores": anon_tasks,
    }

    if not args.synthetic_selftest:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, separators=(",", ":")) + "\n", encoding="utf-8")
        print(f"[track2b] wrote anonymized report -> {args.out}", flush=True)

    for label, blk in (
        ("TOP-24 ALL (N=137)", res_all),
        ("HANDOFF_EXEC (N=27)", res_handoff),
        ("COMMIT_DIFF (N=110)", res_commit),
        ("CODE-GROUNDED WITHIN TOP-24", res_cg),
    ):
        print(f"\n=== {label} (tasks={blk['n_tasks']}, pairs={blk['total_pairs']}, pos={blk['total_positives']}) ===")
        for m in (
            "baseline_a_heat",
            "baseline_b2_bm25_struct",
            "valence_deconf_linear_q10",
            "gpt6_luna",
            "hybrid_b2_plus_gpt6_luna",
        ):
            s = blk["models"][m]
            print(
                f"  {m:28s} MacroAUC={s['macro_auc']:.4f} PoolAUC={s['pooled_auc']:.4f} "
                f"R@6={s['recall_at_6']:.4f} MRR={s['mrr']:.4f} NDCG@6={s['ndcg_at_6']:.4f}"
            )
    for label, zblk in (
        ("BM25==0 SLICE (bm25_full_q10==0)", res_bm25_zero),
        ("STRICT B2==0 SLICE (zero lexical/subword/struct)", res_b2_zero),
    ):
        print(
            f"\n=== {label} (pairs={zblk['all_slice_pairs']}, pos={zblk['all_slice_positives']}, "
            f"macro_tasks={zblk['within_slice_macro_tasks_pos_and_neg']['n_tasks']}) ==="
        )
        for m in (
            "baseline_a_heat",
            "baseline_b2_bm25_struct",
            "valence_deconf_linear_q10",
            "gpt6_luna",
            "hybrid_b2_plus_gpt6_luna",
        ):
            p = zblk["pooled_and_full_packet_recovery"][m]
            mm = zblk["within_slice_macro_tasks_pos_and_neg"]["models"][m]
            print(
                f"  {m:28s} PoolAUC={p['pooled_auc']:.4f} MacroAUC={mm['macro_auc']:.4f} "
                f"PktR@6_on_slice_pos={p['full_packet_recall_at_6_on_slice_pos']:.4f} "
                f"({p['full_packet_top6_hits_on_slice_pos']}/{p['slice_pos_total']})"
            )
    lat = report["latency"]
    print(
        f"\n[track2b] latency: wall p50={lat['opencode_cli_wall']['p50_ms']}ms p95={lat['opencode_cli_wall']['p95_ms']}ms | "
        f"model_step p50={lat['opencode_model_step']['p50_ms']}ms p95={lat['opencode_model_step']['p95_ms']}ms | "
        f"tool_calls={total_tool_calls} retries={total_retries}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
