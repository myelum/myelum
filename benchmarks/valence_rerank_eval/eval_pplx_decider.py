#!/usr/bin/env python3
"""Track 2B/2C head-to-head eval: perplexity/pplx-decider-v1.3:free vs B2 vs openai/gpt-6-luna.

Explicitly restricted to the single free OpenRouter slug `perplexity/pplx-decider-v1.3:free`
using the exact production wire format of `crates/myelum-reflex/src/rerank.rs` + `wire.rs`
(`POST https://openrouter.ai/api/alpha/decisions`, HTTP redirects disabled, ZERO paid fallback).
Aborts immediately if any other model is requested, if OPENROUTER_API_KEY is missing,
or if the upstream response reports non-zero cost or a non-pplx-decider model.
Caches parsed numeric scores outside git (`/tmp/valence_pplx_decider_cache`) and commits
ONLY anonymized IDs, numeric scores, latencies, and aggregate statistics.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import random
import re
import sys
import time
import urllib.error
import urllib.request

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import eval_gpt6_luna as eg  # noqa: E402
import eval_rerank as er  # noqa: E402
from features import FEATURE_NAMES  # noqa: E402

ALLOWED_MODEL = "perplexity/pplx-decider-v1.3:free"
OPENROUTER_DECISIONS_URL = "https://openrouter.ai/api/alpha/decisions"
DEFAULT_CACHE_DIR = pathlib.Path("/tmp/valence_pplx_decider_cache")
DEFAULT_GPT6_CACHE_DIR = pathlib.Path("/tmp/valence_gpt6_luna_cache/openai_gpt-6-luna")
DEFAULT_OUT_JSON = SCRIPT_DIR / "results_pplx_decider.json"
MAX_MEMORY_SNIPPET_CHARS = 500
BM25_FULL_IDX = FEATURE_NAMES.index("bm25_full_q10")

RELEVANCE_RUBRIC = [
    "0: irrelevant to the task",
    "1: tangential background",
    "2: directly relevant context or constraint",
    "3: critical invariant, bug, or requirement for the task",
]

SECRET_PATTERNS = [
    re.compile(r"\bsk-or-v1-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.I),
    re.compile(r"/(?:home|Users)/[A-Za-z0-9_.-]+(?:/[^\s\"'`]+)?"),
    re.compile(r"/mnt/[A-Za-z0-9_.-]+(?:/[^\s\"'`]+)?"),
]


class DailyQuotaExhausted(RuntimeError):
    """Raised cleanly when OpenRouter :free daily quota is hit."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D102
        raise urllib.error.HTTPError(
            req.full_url, code, f"refusing HTTP redirect ({code})", headers, fp
        )


_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def assert_strict_free_model(model: str) -> None:
    if model.strip() != ALLOWED_MODEL:
        raise ValueError(
            f"ABORT: forbidden model {model!r}; ONLY {ALLOWED_MODEL!r} is permitted (ZERO paid fallback)"
        )


def load_openrouter_api_key() -> str:
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not key:
        raise RuntimeError("ABORT: OPENROUTER_API_KEY is missing or empty")
    return key


def scrub_outbound_text(text: str, api_key: str = "") -> str:
    """Defense-in-depth scrubbing of secrets, personal paths, and emails before HTTPS send."""
    s = er.scrub_text(text or "")
    if api_key:
        s = s.replace(api_key, "[REDACTED]")
    for pat in SECRET_PATTERNS:
        s = pat.sub("[REDACTED]", s)
    return s


def build_decisions_payload(brief: str, cands: list[dict], api_key: str = "") -> dict:
    """Exact wire mirror of crates/myelum-reflex/src/rerank.rs::build_rerank_request + wire.rs."""
    clean_brief = scrub_outbound_text(brief, api_key).strip()
    lines = [f"Task:\n{clean_brief}", "", "Candidate project memories:"]
    questions: dict[str, dict] = {}
    for idx, c in enumerate(cands):
        title = scrub_outbound_text(c.get("title") or "", api_key).strip()
        raw_text = scrub_outbound_text(c.get("text") or "", api_key)
        collapsed = " ".join(raw_text.split())
        if len(collapsed) > MAX_MEMORY_SNIPPET_CHARS:
            snippet = collapsed[:MAX_MEMORY_SNIPPET_CHARS] + "..."
        else:
            snippet = collapsed
        mid = c["id"]
        kind = c.get("kind") or "note"
        if title:
            lines.append(f"[m_{idx}] id={mid} kind={kind} title={title} | {snippet}")
        else:
            lines.append(f"[m_{idx}] id={mid} kind={kind} | {snippet}")
        questions[f"m_{idx}"] = {
            "type": "score",
            "instructions": (
                f"Rate how relevant memory [m_{idx}] ({mid}, {kind}) is to completing the Task above. "
                "Score overlap with the task's subsystem, language, files, or bug; "
                "score unrelated domains (e.g. website/UI notes during a database/backend task) as 0."
            ),
            "criteria": RELEVANCE_RUBRIC,
        }
    return {
        "model": ALLOWED_MODEL,
        "state": "\n".join(lines),
        "questions": questions,
    }


def parse_decisions_response(raw_bytes: bytes, n_cands: int) -> dict:
    """Validates exact OpenRouter Decisions API response and enforces zero-cost pplx-decider guard."""
    obj = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Decisions API response is not a JSON object")

    resolved_model = str(obj.get("model") or "")
    if "pplx-decider" not in resolved_model.lower():
        raise RuntimeError(
            f"ABORT: upstream resolved unexpected model {resolved_model!r} (expected pplx-decider)"
        )

    usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
    cost = usage.get("cost")
    if isinstance(cost, (int, float)) and float(cost) > 0.0:
        raise RuntimeError(f"ABORT: upstream reported non-zero cost={cost} (strictly :free only)")
    cost_details = usage.get("cost_details") if isinstance(usage.get("cost_details"), dict) else {}
    up_cost = cost_details.get("upstream_inference_cost")
    if isinstance(up_cost, (int, float)) and float(up_cost) > 0.0:
        raise RuntimeError(f"ABORT: upstream reported non-zero upstream_inference_cost={up_cost}")

    answers = obj.get("answers")
    if not isinstance(answers, dict):
        raise ValueError("Decisions API response missing 'answers' object")

    scores: list[float] = []
    confidences: list[float] = []
    for i in range(n_cands):
        qid = f"m_{i}"
        ans = answers.get(qid)
        if not isinstance(ans, dict) or ans.get("type") != "score":
            raise ValueError(f"missing or non-score answer for {qid}")
        sc = ans.get("score")
        if isinstance(sc, bool) or not isinstance(sc, (int, float)) or not math.isfinite(float(sc)):
            raise ValueError(f"invalid score for {qid}: {sc!r}")
        sc_f = float(sc)
        if not (0.0 <= sc_f <= 3.0001):
            raise ValueError(f"score out of [0, 3] for {qid}: {sc_f}")
        scores.append(round(sc_f, 6))
        conf = ans.get("confidence")
        confidences.append(round(float(conf), 6) if isinstance(conf, (int, float)) else 0.0)

    return {
        "resolved_model": resolved_model,
        "scores": scores,
        "confidences": confidences,
        "input_tokens": int(usage.get("input_tokens") or usage.get("total_input_tokens") or 0),
        "output_tokens": int(usage.get("output_tokens") or 0),
        "cost_usd": float(cost) if isinstance(cost, (int, float)) else 0.0,
    }


def score_task_pplx(
    task_id: str,
    brief: str,
    cands: list[dict],
    api_key: str,
    cache_dir: pathlib.Path,
    timeout_s: int = 45,
    max_retries: int = 5,
    pace_s: float = 0.35,
) -> dict:
    """Scores one boot packet against `perplexity/pplx-decider-v1.3:free` with atomic cache & 429 backoff."""
    safe_tid = re.sub(r"[^A-Za-z0-9_.-]+", "_", task_id)
    cache_file = cache_dir / f"{safe_tid}.json"
    if cache_file.is_file():
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        if (
            cached.get("requested_model") == ALLOWED_MODEL
            and cached.get("n_cands") == len(cands)
            and float(cached.get("cost_usd", 1.0)) == 0.0
            and len(cached.get("scores", [])) == len(cands)
        ):
            cached["from_cache"] = True
            return cached

    payload = build_decisions_payload(brief, cands, api_key)
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    last_err = ""
    consecutive_429 = 0
    for attempt in range(1, max_retries + 1):
        if pace_s > 0 and attempt == 1:
            time.sleep(pace_s)
        req = urllib.request.Request(
            OPENROUTER_DECISIONS_URL,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "User-Agent": "decide-cli/1.0",
            },
        )
        t0 = time.perf_counter()
        try:
            with _OPENER.open(req, timeout=timeout_s) as resp:
                raw = resp.read()
                http_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            parsed = parse_decisions_response(raw, len(cands))
            rec = {
                "task_id": task_id,
                "requested_model": ALLOWED_MODEL,
                "resolved_model": parsed["resolved_model"],
                "n_cands": len(cands),
                "payload_bytes": len(body),
                "http_ms": http_ms,
                "input_tokens": parsed["input_tokens"],
                "output_tokens": parsed["output_tokens"],
                "cost_usd": parsed["cost_usd"],
                "attempts": attempt,
                "scores": parsed["scores"],
                "confidences": parsed["confidences"],
            }
            cache_dir.mkdir(parents=True, exist_ok=True)
            tmp = cache_dir / f".{safe_tid}.{os.getpid()}.{attempt}.tmp"
            tmp.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, cache_file)
            rec["from_cache"] = False
            return rec
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:400]
            except Exception:  # noqa: BLE001
                pass
            err_body = scrub_outbound_text(err_body, api_key)
            if exc.code == 429:
                consecutive_429 += 1
                low_body = err_body.lower()
                if any(tok in low_body for tok in ("per-day", "daily", "free-models-per-day")):
                    raise DailyQuotaExhausted(
                        f"OpenRouter :free daily limit reached on {task_id}: {err_body[:160]}"
                    ) from exc
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                wait_s = None
                if retry_after:
                    try:
                        wait_s = max(1.0, min(65.0, float(retry_after)))
                    except ValueError:
                        wait_s = None
                if wait_s is None:
                    wait_s = min(65.0, (2.5 ** attempt) + random.uniform(0.2, 1.2))
                last_err = f"HTTP 429 (attempt {attempt}/{max_retries}, wait={wait_s:.1f}s): {err_body[:120]}"
                print(f"[pplx-eval] {task_id}: {last_err}", flush=True)
                if attempt < max_retries:
                    time.sleep(wait_s)
                    continue
                raise DailyQuotaExhausted(
                    f"Persistent HTTP 429 after {max_retries} retries on {task_id}"
                ) from exc
            if exc.code in (401, 402, 403, 404):
                raise RuntimeError(
                    f"ABORT: non-retryable HTTP {exc.code} on {task_id}: {err_body[:160]}"
                ) from exc
            last_err = f"HTTP {exc.code}: {err_body[:140]}"
            if attempt < max_retries:
                time.sleep(min(20.0, 2.0 * attempt))
        except RuntimeError:
            raise
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {scrub_outbound_text(str(exc), api_key)}"
            if attempt < max_retries:
                time.sleep(min(15.0, 1.5 * attempt))

    raise RuntimeError(f"Failed scoring {task_id} after {max_retries} attempts: {last_err}")


def score_task_mock(task_id: str, pt: dict, cands: list[dict], seed: int = 23) -> dict:
    rng = random.Random(hash((seed, task_id)))
    scores = []
    for y, b2 in zip(pt["labels"], pt["b2"]):
        base = 2.25 if y == 1 else 0.45
        bump = min(0.45, b2 / 50000.0)
        sc = max(0.01, min(2.99, round(base + bump + rng.uniform(-0.35, 0.35), 4)))
        scores.append(sc)
    return {
        "task_id": task_id,
        "requested_model": ALLOWED_MODEL,
        "resolved_model": "perplexity/pplx-decider-v1.3-mock",
        "n_cands": len(cands),
        "payload_bytes": 4096,
        "http_ms": round(rng.uniform(350.0, 900.0), 2),
        "input_tokens": 3500,
        "output_tokens": len(cands),
        "cost_usd": 0.0,
        "attempts": 1,
        "scores": scores,
        "confidences": [0.8] * len(cands),
        "from_cache": False,
    }


def load_gpt6_luna_cached_scores(prep24: list[dict], gpt6_cache_dir: pathlib.Path) -> list[list[float]] | None:
    """Loads exact cached openai/gpt-6-luna scores from Track 2B if all 137 are present."""
    out: list[list[float]] = []
    for pt in prep24:
        safe_tid = re.sub(r"[^A-Za-z0-9_.-]+", "_", pt["task_id"])
        cf = gpt6_cache_dir / f"{safe_tid}.json"
        if not cf.is_file():
            return None
        rec = json.loads(cf.read_text(encoding="utf-8"))
        sc = rec.get("scores")
        if not isinstance(sc, list) or len(sc) != len(pt["labels"]):
            return None
        out.append([float(x) for x in sc])
    return out


def evaluate_subset_with_cross_boots(
    prep_list: list[dict],
    scores_by_model: dict[str, list[list[float]]],
    task_idxs: list[int],
    cand_masks: list[list[bool]] | None = None,
    k: int = 6,
    n_boot: int = 1000,
) -> dict:
    """Evaluates all models + 1,000 paired bootstraps including pplx_decider vs B2 and vs gpt6_luna."""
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

    pairs_to_boot = [
        ("pplx_decider", "baseline_a_heat"),
        ("pplx_decider", "baseline_b2_bm25_struct"),
        ("pplx_decider", "valence_deconf_linear_q10"),
        ("pplx_decider", "gpt6_luna"),
        ("hybrid_b2_plus_pplx_decider", "baseline_b2_bm25_struct"),
        ("hybrid_b2_plus_pplx_decider", "pplx_decider"),
        ("hybrid_b2_plus_pplx_decider", "gpt6_luna"),
        ("hybrid_b2_plus_pplx_decider", "hybrid_b2_plus_gpt6_luna"),
    ]
    boot: dict[str, dict] = {}
    for cand, ref in pairs_to_boot:
        if cand not in per_task or ref not in per_task:
            continue
        boot.setdefault(cand, {})[f"vs_{ref}"] = {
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


def evaluate_zero_overlap_matched(
    prep_list: list[dict],
    scores_by_model: dict[str, list[list[float]]],
    task_idxs: list[int],
    pair_masks: list[list[bool]],
    slice_name: str,
    n_boot: int = 1000,
    seed: int = 42,
) -> dict:
    """Zero-overlap slice evaluation (pooled AUC + task-clustered 1,000 boot + full-packet top-6 rescue)."""
    macro_block = evaluate_subset_with_cross_boots(
        prep_list, scores_by_model, task_idxs, cand_masks=pair_masks, k=6, n_boot=n_boot
    )
    task_slice_pairs = []
    task_pkt_pos_hits: dict[str, list[tuple[int, int]]] = {m: [] for m in scores_by_model}
    tot_pairs = 0
    tot_pos = 0
    tasks_with_pos = 0
    for ti in task_idxs:
        t = prep_list[ti]
        sel = [ci for ci, keep in enumerate(pair_masks[ti]) if keep]
        labs = [t["labels"][ci] for ci in sel]
        tot_pairs += len(sel)
        npos = sum(labs)
        tot_pos += npos
        if npos > 0:
            tasks_with_pos += 1
        sc_map = {m: [scores_by_model[m][ti][ci] for ci in sel] for m in scores_by_model}
        task_slice_pairs.append((labs, sc_map))
        for mname, mscores in scores_by_model.items():
            full_sc = mscores[ti]
            order = sorted(range(len(full_sc)), key=lambda i: (full_sc[i], t["heats"][i], -i), reverse=True)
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

    n_sub = len(task_idxs)
    rng = random.Random(seed)
    boot_idxs = [[rng.randrange(n_sub) for _ in range(n_sub)] for _ in range(n_boot)] if n_sub else []
    pooled_boot: dict[str, dict] = {}
    for cand, ref in (
        ("pplx_decider", "baseline_a_heat"),
        ("pplx_decider", "baseline_b2_bm25_struct"),
        ("pplx_decider", "valence_deconf_linear_q10"),
        ("pplx_decider", "gpt6_luna"),
        ("hybrid_b2_plus_pplx_decider", "baseline_b2_bm25_struct"),
        ("hybrid_b2_plus_pplx_decider", "gpt6_luna"),
    ):
        if cand not in scores_by_model or ref not in scores_by_model:
            continue
        d_auc, w_auc = [], 0
        d_rec, w_rec = [], 0
        for idxs in boot_idxs:
            ay, sa, sb = [], [], []
            ha = hb = ptot = 0
            for bi in idxs:
                labs, sm = task_slice_pairs[bi]
                ay.extend(labs)
                sa.extend(sm[cand])
                sb.extend(sm[ref])
                h1, p1 = task_pkt_pos_hits[cand][bi]
                h2, _ = task_pkt_pos_hits[ref][bi]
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
        pooled_boot.setdefault(cand, {})[f"vs_{ref}"] = {
            "pooled_auc": {
                "delta": round(pooled_summary[cand]["pooled_auc"] - pooled_summary[ref]["pooled_auc"], 4),
                "ci95_lo": round(d_auc[int(0.025 * (len(d_auc) - 1))], 4) if d_auc else 0.0,
                "ci95_hi": round(d_auc[int(0.975 * (len(d_auc) - 1))], 4) if d_auc else 0.0,
                "win_pct": round(100.0 * w_auc / max(1, len(d_auc)), 1),
            },
            "full_packet_recall_at_6_on_slice_pos": {
                "delta": round(
                    pooled_summary[cand]["full_packet_recall_at_6_on_slice_pos"]
                    - pooled_summary[ref]["full_packet_recall_at_6_on_slice_pos"],
                    4,
                ),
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


def evaluate_score_thresholds(prep_list: list[dict], task_idxs: list[int], pplx_records: dict[int, dict]) -> dict:
    """Evaluates native 0..3 rerank.rs min_score operating points (0.5, 1.0, 1.5 default, 2.0)."""
    out = {}
    for thr in (0.5, 1.0, 1.5, 2.0):
        tp = fp = fn = tn = 0
        pkt_before = pkt_after = cand_before = cand_after = 0
        for ti in task_idxs:
            t = prep_list[ti]
            sc_list = pplx_records[ti]["scores"]
            prot_b = t["protected_bytes"]
            cb_all = sum(t["cand_bytes"])
            kept_b = 0
            for y, sc, cb in zip(t["labels"], sc_list, t["cand_bytes"]):
                if sc >= thr:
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
            cand_before += er.est_tokens_from_bytes(cb_all)
            cand_after += er.est_tokens_from_bytes(kept_b)
            pkt_before += er.est_tokens_from_bytes(prot_b + cb_all)
            pkt_after += er.est_tokens_from_bytes(prot_b + kept_b)
        tot = tp + fp + fn + tn
        out[f"score_ge_{thr:.1f}"] = {
            "kept_candidates": tp + fp,
            "kept_pct": round(100.0 * (tp + fp) / max(1, tot), 1),
            "recall": round(tp / max(1, tp + fn), 4),
            "precision": round(tp / max(1, tp + fp), 4),
            "cand_tokens_saved_pct": round(100.0 * (cand_before - cand_after) / max(1, cand_before), 1),
            "pkt_tokens_saved_pct": round(100.0 * (pkt_before - pkt_after) / max(1, pkt_before), 1),
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Head-to-head eval of perplexity/pplx-decider-v1.3:free")
    ap.add_argument("--model", default=ALLOWED_MODEL, help=f"Locked strictly to {ALLOWED_MODEL}")
    ap.add_argument("--cache-dir", type=pathlib.Path, default=DEFAULT_CACHE_DIR)
    ap.add_argument("--gpt6-cache-dir", type=pathlib.Path, default=DEFAULT_GPT6_CACHE_DIR)
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT_JSON)
    ap.add_argument("--pace", type=float, default=0.35, help="Gentle inter-request pacing in seconds")
    ap.add_argument("--timeout", type=int, default=45, help="Per-request HTTP timeout in seconds")
    ap.add_argument("--synthetic-selftest", action="store_true", help="Offline self-test with mock scorer")
    args = ap.parse_args()

    assert_strict_free_model(args.model)
    repo_root = SCRIPT_DIR.parent.parent
    api_key = ""
    if not args.synthetic_selftest:
        eg.assert_egress_allowed(repo_root)
        api_key = load_openrouter_api_key()
        tasks = er.build_real_tasks()
        mode = "real_openrouter_decisions_free"
    else:
        tasks = er.build_synthetic_tasks()
        mode = "synthetic_selftest"

    task_by_id = {t["task_id"]: t for t in tasks}
    prep24, _ = er.prepare_regime(tasks, max_candidates=24)
    scores_by_model, _ = eg.compute_oof_track2_scores(prep24)

    # Priority ordering: 1) ALL 27 handoff_exec; 2) ALL extra tasks with BM25==0 positive; 3) rest
    handoff_idxs = [i for i, t in enumerate(prep24) if t["suite"] == "handoff_exec"]
    bm25_pos_idxs = [
        i
        for i, t in enumerate(prep24)
        if i not in handoff_idxs
        and any(y == 1 and f[BM25_FULL_IDX] == 0 for y, f in zip(t["labels"], t["feats"]))
    ]
    rest_idxs = [i for i in range(len(prep24)) if i not in handoff_idxs and i not in bm25_pos_idxs]
    ordered_idxs = handoff_idxs + bm25_pos_idxs + rest_idxs

    print(
        f"[pplx-eval] mode={mode} model={args.model} total={len(prep24)} "
        f"(order: {len(handoff_idxs)} handoff_exec -> {len(bm25_pos_idxs)} bm25_zero_pos -> {len(rest_idxs)} rest)",
        flush=True,
    )

    pplx_records: dict[int, dict] = {}
    partial_stop_reason: str | None = None
    t_start = time.perf_counter()
    cache_hits = 0

    for step_num, ti in enumerate(ordered_idxs, start=1):
        pt = prep24[ti]
        raw_t = task_by_id[pt["task_id"]]
        cands = raw_t["candidates"][:24]
        try:
            if args.synthetic_selftest:
                rec = score_task_mock(pt["task_id"], pt, cands)
            else:
                rec = score_task_pplx(
                    pt["task_id"],
                    raw_t["brief"],
                    cands,
                    api_key,
                    args.cache_dir,
                    timeout_s=args.timeout,
                    pace_s=args.pace,
                )
            pplx_records[ti] = rec
            if rec.get("from_cache"):
                cache_hits += 1
            if step_num in (len(handoff_idxs), len(handoff_idxs) + len(bm25_pos_idxs), len(ordered_idxs)) or step_num % 15 == 0:
                dt = time.perf_counter() - t_start
                print(
                    f"[pplx-eval] {step_num}/{len(ordered_idxs)} done "
                    f"(cache={cache_hits}, elapsed={dt:.1f}s, last_http={rec['http_ms']:.0f}ms, cost={rec['cost_usd']})",
                    flush=True,
                )
        except DailyQuotaExhausted as exc:
            partial_stop_reason = str(exc)
            print(f"[pplx-eval] CLEAN STOP (daily :free limit): {partial_stop_reason}", flush=True)
            break

    completed_idxs = sorted(pplx_records.keys())
    if not completed_idxs:
        raise RuntimeError(f"Zero tasks completed before stop: {partial_stop_reason}")

    # Load gpt-6-luna cached scores for apples-to-apples comparison on completed_idxs
    gpt6_scores = None if args.synthetic_selftest else load_gpt6_luna_cached_scores(prep24, args.gpt6_cache_dir)
    if gpt6_scores is not None:
        scores_by_model["gpt6_luna"] = gpt6_scores
        scores_by_model["hybrid_b2_plus_gpt6_luna"] = [
            [
                round(0.5 * rb2 + 0.5 * gl, 6)
                for rb2, gl in zip(
                    eg._packet_rank_norm(scores_by_model["baseline_b2_bm25_struct"][ti], prep24[ti]["heats"]),
                    gpt6_scores[ti],
                )
            ]
            for ti in range(len(prep24))
        ]

    scores_by_model["pplx_decider"] = [
        (pplx_records[ti]["scores"] if ti in pplx_records else [0.0] * len(prep24[ti]["labels"]))
        for ti in range(len(prep24))
    ]
    scores_by_model["hybrid_b2_plus_pplx_decider"] = [
        [
            round(0.5 * rb2 + 0.5 * (ps / 3.0), 6)
            for rb2, ps in zip(
                eg._packet_rank_norm(scores_by_model["baseline_b2_bm25_struct"][ti], prep24[ti]["heats"]),
                scores_by_model["pplx_decider"][ti],
            )
        ]
        for ti in range(len(prep24))
    ]

    cg_masks = []
    bm25_zero_masks = []
    b2_zero_masks = []
    for pt in prep24:
        cands = task_by_id[pt["task_id"]]["candidates"][:24]
        cg_masks.append([bool(c.get("paths_lc") or c.get("syms_lc")) for c in cands])
        bm25_zero_masks.append([f[BM25_FULL_IDX] == 0 for f in pt["feats"]])
        b2_zero_masks.append([b2 == 0 for b2 in pt["b2"]])

    comp_h = [i for i in completed_idxs if prep24[i]["suite"] == "handoff_exec"]
    comp_c = [i for i in completed_idxs if prep24[i]["suite"] != "handoff_exec"]

    res_all = evaluate_subset_with_cross_boots(prep24, scores_by_model, completed_idxs, n_boot=1000)
    res_h = evaluate_subset_with_cross_boots(prep24, scores_by_model, comp_h, n_boot=1000)
    res_c = evaluate_subset_with_cross_boots(prep24, scores_by_model, comp_c, n_boot=1000)
    res_cg = evaluate_subset_with_cross_boots(prep24, scores_by_model, completed_idxs, cand_masks=cg_masks, n_boot=1000)
    res_bm25_zero = evaluate_zero_overlap_matched(
        prep24, scores_by_model, completed_idxs, bm25_zero_masks, "bm25_full_q10_eq_0", n_boot=1000
    )
    res_b2_zero = evaluate_zero_overlap_matched(
        prep24, scores_by_model, completed_idxs, b2_zero_masks, "b2_bm25_struct_eq_0", n_boot=1000
    )

    by_project = {}
    for proj in sorted({prep24[i]["project"] for i in completed_idxs}):
        p_idxs = [i for i in completed_idxs if prep24[i]["project"] == proj]
        by_project[proj] = evaluate_subset_with_cross_boots(prep24, scores_by_model, p_idxs, n_boot=1000)

    http_vals = [float(pplx_records[i]["http_ms"]) for i in completed_idxs]
    tok_in = [int(pplx_records[i].get("input_tokens", 0)) for i in completed_idxs]
    tok_out = [int(pplx_records[i].get("output_tokens", 0)) for i in completed_idxs]
    total_cost = sum(float(pplx_records[i].get("cost_usd", 0.0)) for i in completed_idxs)
    total_retries = sum(max(0, int(pplx_records[i].get("attempts", 1)) - 1) for i in completed_idxs)
    resolved_models = sorted({str(pplx_records[i].get("resolved_model") or "") for i in completed_idxs})

    cand_fields = [
        "anon_mem_id",
        "label",
        "code_grounded",
        "bm25_zero",
        "b2_zero",
        "heat",
        "b2_score",
        "valence_linear_q10",
        "pplx_decider_score_0_3",
    ]
    anon_tasks = []
    for ti in completed_idxs:
        pt = prep24[ti]
        rec = pplx_records[ti]
        cands = task_by_id[pt["task_id"]]["candidates"][:24]
        suite_tag = "H" if pt["suite"] == "handoff_exec" else "C"
        anon_tasks.append(
            {
                "anon_task_id": f"{pt['project']}_{suite_tag}_{eg.anon_id('t', pt['task_id'])}",
                "project": pt["project"],
                "suite": pt["suite"],
                "n_cands": len(cands),
                "n_pos": sum(pt["labels"]),
                "http_ms": rec["http_ms"],
                "candidates": [
                    [
                        eg.anon_id("m", c["id"]),
                        pt["labels"][ci],
                        int(cg_masks[ti][ci]),
                        int(bm25_zero_masks[ti][ci]),
                        int(b2_zero_masks[ti][ci]),
                        pt["heats"][ci],
                        pt["b2"][ci],
                        int(scores_by_model["valence_deconf_linear_q10"][ti][ci]),
                        rec["scores"][ci],
                    ]
                    for ci, c in enumerate(cands)
                ],
            }
        )

    report = {
        "mode": mode,
        "requested_model": ALLOWED_MODEL,
        "resolved_models": resolved_models,
        "transport": "openrouter_alpha_decisions_strict_free_zero_fallback",
        "total_cost_usd": round(total_cost, 6),
        "total_wall_seconds": round(time.perf_counter() - t_start, 2),
        "n_tasks_target": len(prep24),
        "n_tasks_completed": len(completed_idxs),
        "complete": len(completed_idxs) == len(prep24),
        "partial_stop_reason": partial_stop_reason,
        "total_retries": total_retries,
        "latency": {
            "openrouter_decisions_http": eg.latency_stats(http_vals),
            "reference_rust_linear_q10_p50_ms": 0.1653,
        },
        "tokens_summary": {
            "mean_input_tokens": round(sum(tok_in) / max(1, len(tok_in)), 1),
            "mean_output_tokens": round(sum(tok_out) / max(1, len(tok_out)), 1),
        },
        "pplx_operating_points": evaluate_score_thresholds(prep24, completed_idxs, pplx_records),
        "top24_completed": res_all,
        "handoff_exec": res_h,
        "commit_diff": res_c,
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
        print(f"[pplx-eval] wrote anonymized report -> {args.out}", flush=True)

    show_models = [
        m
        for m in (
            "baseline_a_heat",
            "baseline_b2_bm25_struct",
            "valence_deconf_linear_q10",
            "gpt6_luna",
            "pplx_decider",
            "hybrid_b2_plus_gpt6_luna",
            "hybrid_b2_plus_pplx_decider",
        )
        if m in res_all["models"]
    ]
    for label, blk in (
        (f"TOP-24 COMPLETED ({len(completed_idxs)}/{len(prep24)})", res_all),
        (f"HANDOFF_EXEC ({res_h['n_tasks']})", res_h),
        (f"COMMIT_DIFF ({res_c['n_tasks']})", res_c),
        (f"CODE-GROUNDED ({res_cg['n_tasks']})", res_cg),
    ):
        print(f"\n=== {label} (pairs={blk['total_pairs']}, pos={blk['total_positives']}) ===")
        for m in show_models:
            s = blk["models"][m]
            print(
                f"  {m:28s} MacroAUC={s['macro_auc']:.4f} PoolAUC={s['pooled_auc']:.4f} "
                f"R@6={s['recall_at_6']:.4f} MRR={s['mrr']:.4f} NDCG@6={s['ndcg_at_6']:.4f}"
            )
    for label, zblk in (
        ("BM25==0 SLICE", res_bm25_zero),
        ("STRICT B2==0 SLICE", res_b2_zero),
    ):
        print(
            f"\n=== {label} (pairs={zblk['all_slice_pairs']}, pos={zblk['all_slice_positives']}, "
            f"macro_tasks={zblk['within_slice_macro_tasks_pos_and_neg']['n_tasks']}) ==="
        )
        for m in show_models:
            p = zblk["pooled_and_full_packet_recovery"][m]
            mm = zblk["within_slice_macro_tasks_pos_and_neg"]["models"][m]
            print(
                f"  {m:28s} PoolAUC={p['pooled_auc']:.4f} MacroAUC={mm['macro_auc']:.4f} "
                f"PktR@6={p['full_packet_recall_at_6_on_slice_pos']:.4f} "
                f"({p['full_packet_top6_hits_on_slice_pos']}/{p['slice_pos_total']})"
            )
    lat = report["latency"]["openrouter_decisions_http"]
    print(
        f"\n[pplx-eval] latency: http p50={lat['p50_ms']}ms p95={lat['p95_ms']}ms p99={lat['p99_ms']}ms "
        f"mean={lat['mean_ms']}ms | cost=${total_cost:.6f} | retries={total_retries} | complete={report['complete']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
