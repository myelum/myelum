#!/usr/bin/env python3
"""Pure-integer Q10 feature extraction and models for VALENCE-Rerank offline evaluation.

Zero third-party dependencies, zero network calls, deterministic integer scoring at inference.
"""

from __future__ import annotations

import math
import re
from collections import Counter

Q10 = 1024
Q12 = 4096

PATH_RE = re.compile(
    r"(?:crates|src|adapters|benchmarks|docs|scripts|tests|skills|app|packages)/[A-Za-z0-9_./-]+"
)
MEMID_RE = re.compile(r"\b(?:DEC|FND|INV|BLK|DED|FIL)-[0-9a-f]{6,10}\b")
SYM_RE = re.compile(
    r"\b(?:[a-z][a-z0-9]*_[a-z0-9_]+|[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]+)\b"
)
WORD_RE = re.compile(r"[A-Za-z0-9_./-]{2,}")
CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|\d+")
TAG_RE = re.compile(r"\[tags:\s*([^\]]+)\]", re.I)
BACKTICK_RE = re.compile(r"`([^`\n]{2,80})`")

STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "have", "has", "had", "not", "but", "into", "onto", "over", "under", "all",
        "any", "can", "will", "should", "must", "only", "also", "then", "than",
        "when", "where", "what", "which", "while", "after", "before", "about",
        "been", "being", "done", "make", "made", "used", "using", "use", "run",
        "check", "keep", "just", "more", "most", "some", "such", "each", "both",
        "true", "false", "none", "null", "per", "via", "new", "old", "out", "now",
        "see", "add", "set", "get", "yet", "still", "first", "last", "next",
    }
)

FEATURE_NAMES: tuple[str, ...] = (
    "bm25_full_q10",
    "bm25_title_q10",
    "bm25_subword_q10",
    "brief_cov_q10",
    "brief_idf_cov_q10",
    "mem_cov_q10",
    "bigram_overlap_q10",
    "char4_jaccard_q10",
    "exact_mem_id_hit",
    "exact_path_hit_q10",
    "basename_hit_q10",
    "dir_prefix_hit_q10",
    "symbol_hit_q10",
    "symbol_jaccard_q10",
    "tag_hit_q10",
    "tag_idf_hit_q10",
    "bm25_z_pkt_q10",
    "subword_z_pkt_q10",
    "struct_z_pkt_q10",
    "bm25_rank_pct_q10",
    "heat_q10",
    "heat_rank_pct_q10",
    "log_age_hours_q10",
    "kind_decision",
    "kind_finding",
    "kind_blocker",
    "log_mem_tokens_q10",
    "code_density_q10",
)

# De-confounded feature indices (0..26): excludes memory-only length/code-density priors
# so the model cannot exploit label-eligibility shortcuts.
DECONFOUNDED_INDICES: tuple[int, ...] = tuple(range(26))
# Monotone non-negative match features (lexical + structural + packet-normalized match + heat)
NONNEG_MATCH_INDICES: frozenset[int] = frozenset(range(22))

NUM_FEATURES = len(FEATURE_NAMES)


def slog1p_q10(n: int) -> int:
    if n <= 0:
        return 0
    return int(round(math.log1p(n) * Q10))


def is_protected_memory(kind: str, pinned: bool, tags: set[str]) -> bool:
    """Matches crates/myelum-reflex/src/envelope.rs retention shield (D911)."""
    if pinned:
        return True
    if (kind or "").strip().lower() == "invariant":
        return True
    return any(t in ("security", "data-safety", "invariant") for t in tags)


def extract_tags(text: str) -> set[str]:
    tags: set[str] = set()
    for m in TAG_RE.finditer(text or ""):
        for raw in m.group(1).split(","):
            t = raw.strip().lower()
            if t:
                tags.add(t)
    return tags


def tokenize_words(text: str) -> list[str]:
    out: list[str] = []
    for raw in WORD_RE.findall(text or ""):
        w = raw.strip("._/-").lower()
        if len(w) >= 2 and w not in STOPWORDS:
            out.append(w)
    return out


def tokenize_subwords(text: str) -> list[str]:
    out: list[str] = []
    for raw in WORD_RE.findall(text or ""):
        for part in re.split(r"[_./-]+", raw):
            if not part:
                continue
            for sub in CAMEL_RE.findall(part):
                s = sub.lower()
                if len(s) >= 2 and s not in STOPWORDS:
                    out.append(s)
    return out


def char_ngrams(tokens: set[str], n: int = 4) -> set[str]:
    grams: set[str] = set()
    for t in tokens:
        if len(t) < n or t.isdigit():
            continue
        for i in range(len(t) - n + 1):
            grams.add(t[i : i + n])
    return grams


def extract_struct_info(text: str, extra_path: str = "", extra_sym: str = "") -> dict:
    paths = {p.rstrip(".,;:)") for p in PATH_RE.findall(text or "")}
    if extra_path:
        paths.add(extra_path.lstrip("./"))
    basenames = {p.rsplit("/", 1)[-1].lower() for p in paths if "/" in p}
    dirs = {"/".join(p.split("/")[:2]).lower() for p in paths if "/" in p}
    syms = {s for s in SYM_RE.findall(text or "") if len(s) >= 5}
    if extra_sym and len(extra_sym) >= 4:
        syms.add(extra_sym)
    backticks = len(BACKTICK_RE.findall(text or ""))
    return {
        "paths": {p.lower() for p in paths},
        "basenames": basenames,
        "dirs": dirs,
        "syms": {s.lower() for s in syms},
        "mem_ids": set(MEMID_RE.findall(text or "")),
        "backticks": backticks,
    }


def _packet_idf_q10(doc_sets: list[set[str]]) -> dict[str, int]:
    n_docs = len(doc_sets)
    df: Counter[str] = Counter()
    for ds in doc_sets:
        for tok in ds:
            df[tok] += 1
    idf: dict[str, int] = {}
    for tok, c in df.items():
        val = math.log(1.0 + (n_docs - c + 0.5) / (c + 0.5))
        idf[tok] = max(1, int(round(val * Q10)))
    return idf


def _bm25_q10(
    q_tokens: set[str],
    tf: Counter[str],
    doc_len: int,
    avg_dl: float,
    idf_q10: dict[str, int],
) -> int:
    if not q_tokens or doc_len <= 0:
        return 0
    # Integer approximation of BM25(k1=1.2, b=0.75) in Q10 scale
    norm_q10 = int(round((0.25 + 0.75 * (doc_len / max(1.0, avg_dl))) * 1229))
    total = 0
    for qt in q_tokens:
        f = tf.get(qt, 0)
        if f <= 0:
            continue
        idf = idf_q10.get(qt, Q10)
        num = f * 2253  # (k1 + 1) * 1024 = 2.2 * 1024
        den = f * Q10 + norm_q10
        total += (idf * num) // max(1, den)
    return min(total, 16 * Q10)


def extract_packet_features(
    brief: str,
    candidates: list[dict],
    as_of_ts: int,
) -> tuple[list[list[int]], list[int], list[int], list[int]]:
    """Extracts 28-dim integer Q10 feature vectors for every candidate in a boot packet.

    Returns `(features_q10, baseline_b1_bm25, baseline_b2_bm25_struct, baseline_b3_bm25_struct_heat)`.
    All IDF statistics are computed strictly inside the current packet (zero test leakage).
    """
    n = len(candidates)
    if n == 0:
        return [], [], [], []

    b_words = tokenize_words(brief)
    b_word_set = set(b_words)
    b_subs = set(tokenize_subwords(brief))
    b_bigrams = {f"{b_words[i]}_{b_words[i + 1]}" for i in range(len(b_words) - 1)}
    b_struct = extract_struct_info(brief)
    b_c4 = char_ngrams({w for w in b_word_set if len(w) >= 4})

    m_parsed = []
    full_sets: list[set[str]] = []
    title_sets: list[set[str]] = []
    sub_sets: list[set[str]] = []
    tag_sets: list[set[str]] = []

    for c in candidates:
        title = c.get("title") or ""
        text = c.get("text") or ""
        full_txt = f"{title}\n{text}"
        words = tokenize_words(full_txt)
        t_words = tokenize_words(title + " " + " ".join(c.get("tags", ())))
        subs = tokenize_subwords(full_txt)
        bigrams = {f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1)}
        st = extract_struct_info(
            full_txt,
            extra_path=c.get("evidence_path") or "",
            extra_sym=c.get("evidence_symbol") or "",
        )
        tags = set(c.get("tags") or ())
        w_set = set(words)
        full_sets.append(w_set)
        title_sets.append(set(t_words))
        sub_sets.append(set(subs))
        tag_sets.append(tags)
        m_parsed.append(
            {
                "words": words,
                "w_set": w_set,
                "tf": Counter(words),
                "t_words": t_words,
                "t_tf": Counter(t_words),
                "subs": subs,
                "s_tf": Counter(subs),
                "bigrams": bigrams,
                "struct": st,
                "tags": tags,
                "c4": char_ngrams({w for w in w_set if len(w) >= 4}),
            }
        )

    idf_full = _packet_idf_q10(full_sets)
    idf_title = _packet_idf_q10(title_sets)
    idf_sub = _packet_idf_q10(sub_sets)
    idf_tag = _packet_idf_q10(tag_sets)

    avg_dl_full = sum(len(m["words"]) for m in m_parsed) / max(1, n)
    avg_dl_title = sum(len(m["t_words"]) for m in m_parsed) / max(1, n)
    avg_dl_sub = sum(len(m["subs"]) for m in m_parsed) / max(1, n)

    b_idf_denom = sum(idf_full.get(w, Q10) for w in b_word_set) or 1

    raw_rows: list[list[int]] = []
    bm25_list: list[int] = []
    sub_bm25_list: list[int] = []
    struct_raw_list: list[int] = []
    heat_list: list[int] = []
    b1_scores: list[int] = []
    b2_scores: list[int] = []
    b3_scores: list[int] = []

    for c, mp in zip(candidates, m_parsed):
        bm25_full = _bm25_q10(b_word_set, mp["tf"], len(mp["words"]), avg_dl_full, idf_full)
        bm25_title = _bm25_q10(b_word_set, mp["t_tf"], len(mp["t_words"]), avg_dl_title, idf_title)
        bm25_sub = _bm25_q10(b_subs, mp["s_tf"], len(mp["subs"]), avg_dl_sub, idf_sub)

        shared_w = b_word_set & mp["w_set"]
        brief_cov = (len(shared_w) * Q10) // max(1, len(b_word_set))
        brief_idf_cov = (sum(idf_full.get(w, Q10) for w in shared_w) * Q10) // b_idf_denom
        mem_cov = (len(shared_w) * Q10) // max(1, len(mp["w_set"]))

        bi_hits = len(b_bigrams & mp["bigrams"])
        bigram_ov = slog1p_q10(bi_hits)

        c4_u = len(b_c4 | mp["c4"])
        char4_jac = (len(b_c4 & mp["c4"]) * Q10) // max(1, c4_u) if c4_u else 0

        st = mp["struct"]
        exact_id = Q10 if (c["id"] in b_struct["mem_ids"]) else 0
        path_hits = len(b_struct["paths"] & st["paths"])
        base_hits = len(b_struct["basenames"] & st["basenames"])
        dir_hits = len(b_struct["dirs"] & st["dirs"])
        sym_hits = len(b_struct["syms"] & st["syms"])
        sym_u = len(b_struct["syms"] | st["syms"])
        sym_jac = (sym_hits * Q10) // max(1, sym_u) if sym_u else 0

        matched_tags = {t for t in mp["tags"] if (t in b_word_set or t in b_subs)}
        tag_hits = len(matched_tags)
        tag_idf_sum = min(8 * Q10, sum(idf_tag.get(t, Q10) for t in matched_tags))

        exact_path_q10 = slog1p_q10(path_hits)
        base_q10 = slog1p_q10(base_hits)
        dir_q10 = slog1p_q10(dir_hits)
        sym_q10 = slog1p_q10(sym_hits)
        tag_q10 = slog1p_q10(tag_hits)

        struct_total = exact_id * 2 + exact_path_q10 * 2 + base_q10 + dir_q10 + sym_q10 + tag_q10

        heat_raw = int(c.get("heat", 0))
        heat_q10 = (heat_raw * Q10) // 1000
        age_hours = max(0, (as_of_ts - int(c.get("created_at", as_of_ts))) // 3600)
        log_age_q10 = slog1p_q10(age_hours)

        kind = (c.get("kind") or "").lower()
        k_dec = Q10 if kind == "decision" else 0
        k_fnd = Q10 if kind == "finding" else 0
        k_blk = Q10 if kind == "blocker" else 0

        tok_cnt = max(1, len(mp["words"]))
        log_tok_q10 = slog1p_q10(tok_cnt)
        code_toks = len(st["paths"]) + len(st["syms"]) + st["backticks"]
        code_dens_q10 = min(Q10, (code_toks * Q10) // tok_cnt)

        bm25_list.append(bm25_full)
        sub_bm25_list.append(bm25_sub)
        struct_raw_list.append(struct_total)
        heat_list.append(heat_raw)

        # Deterministic zero-ML baselines
        b1_scores.append(bm25_full)
        b2_val = bm25_full + (bm25_sub // 2) + struct_total
        b2_scores.append(b2_val)
        b3_scores.append(b2_val + heat_q10)

        raw_rows.append(
            [
                bm25_full,
                bm25_title,
                bm25_sub,
                brief_cov,
                brief_idf_cov,
                mem_cov,
                bigram_ov,
                char4_jac,
                exact_id,
                exact_path_q10,
                base_q10,
                dir_q10,
                sym_q10,
                sym_jac,
                tag_q10,
                tag_idf_sum,
                0,  # bm25_z_pkt_q10 (filled below)
                0,  # subword_z_pkt_q10
                0,  # struct_z_pkt_q10
                0,  # bm25_rank_pct_q10
                heat_q10,
                0,  # heat_rank_pct_q10
                log_age_q10,
                k_dec,
                k_fnd,
                k_blk,
                log_tok_q10,
                code_dens_q10,
            ]
        )

    max_bm25 = max(bm25_list) or 1
    max_sub = max(sub_bm25_list) or 1
    max_struct = max(struct_raw_list) or 1

    # Rank percentiles inside packet (1024 = highest, 0 = lowest)
    def rank_pcts(vals: list[int]) -> list[int]:
        if len(vals) <= 1:
            return [Q10] * len(vals)
        order = sorted(range(len(vals)), key=lambda i: vals[i])
        out = [0] * len(vals)
        denom = len(vals) - 1
        i = 0
        while i < len(vals):
            j = i + 1
            while j < len(vals) and vals[order[j]] == vals[order[i]]:
                j += 1
            avg_pos = (i + j - 1) / 2.0
            pct = int(round((avg_pos / denom) * Q10))
            for k in range(i, j):
                out[order[k]] = pct
            i = j
        return out

    bm25_rp = rank_pcts(bm25_list)
    heat_rp = rank_pcts(heat_list)

    for idx in range(n):
        row = raw_rows[idx]
        row[16] = (bm25_list[idx] * Q10) // max_bm25 if bm25_list[idx] > 0 else 0
        row[17] = (sub_bm25_list[idx] * Q10) // max_sub if sub_bm25_list[idx] > 0 else 0
        row[18] = (struct_raw_list[idx] * Q10) // max_struct if struct_raw_list[idx] > 0 else 0
        row[19] = bm25_rp[idx]
        row[21] = heat_rp[idx]

    return raw_rows, b1_scores, b2_scores, b3_scores


# ---------------------------------------------------------------------------
# Pure-Python training + pure-integer Q10 quantized inference models
# ---------------------------------------------------------------------------


def _sigmoid(z: float) -> float:
    if z >= 30.0:
        return 1.0
    if z <= -30.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-z))


def _solve_linear(a: list[list[float]], b: list[float]) -> list[float]:
    n = len(b)
    mat = [row[:] + [b[i]] for i, row in enumerate(a)]
    for col in range(n):
        piv = max(range(col, n), key=lambda r: abs(mat[r][col]))
        mat[col], mat[piv] = mat[piv], mat[col]
        denom = mat[col][col]
        if abs(denom) < 1e-12:
            continue
        inv = 1.0 / denom
        for j in range(col, n + 1):
            mat[col][j] *= inv
        for r in range(n):
            if r == col:
                continue
            fac = mat[r][col]
            if fac == 0.0:
                continue
            for j in range(col, n + 1):
                mat[r][j] -= fac * mat[col][j]
    return [mat[i][n] for i in range(n)]


class LinearQ10Model:
    """L2-regularized logistic regression quantized to pure integer i16 Q10 weights."""

    def __init__(self, weights_q10: list[int], bias_q10: int):
        self.weights_q10 = weights_q10
        self.bias_q10 = bias_q10

    @classmethod
    def fit(
        cls,
        xs: list[list[int]],
        ys: list[int],
        l2: float = 20.0,
        pos_weight: float = 1.0,
        iters: int = 12,
        active_indices: tuple[int, ...] | None = None,
        nonneg_indices: frozenset[int] | None = None,
    ) -> "LinearQ10Model":
        n = len(xs)
        d = len(xs[0])
        active = set(active_indices) if active_indices is not None else set(range(d))
        # Compute feature standardization in float during training, then fold into raw integer weights!
        means = [sum(row[j] for row in xs) / n for j in range(d)]
        stds = []
        for j in range(d):
            var = sum((row[j] - means[j]) ** 2 for row in xs) / n
            stds.append(math.sqrt(var) if var > 1e-6 else 1.0)

        act_list = sorted(active)
        m = len(act_list)
        zxs = [[(row[j] - means[j]) / stds[j] for j in act_list] for row in xs]
        w = [0.0] * (m + 1)  # last slot is intercept

        if nonneg_indices:
            # Exact cyclical 1D Newton coordinate descent (guaranteed convex descent, zero divergence)
            nonneg_local = {pos for pos, j in enumerate(act_list) if j in nonneg_indices}
            zs = [0.0] * n
            for _ in range(max(iters, 20)):
                max_delta = 0.0
                # Intercept update
                g_b = 0.0
                h_b = 1e-4
                for i in range(n):
                    wt = pos_weight if ys[i] == 1 else 1.0
                    p = _sigmoid(zs[i])
                    g_b += wt * (p - ys[i])
                    h_b += wt * max(p * (1.0 - p), 1e-6)
                db = -g_b / h_b
                if db != 0.0:
                    w[m] += db
                    for i in range(n):
                        zs[i] += db
                    max_delta = max(max_delta, abs(db))
                # Coordinate updates
                for k in range(m):
                    gk = l2 * w[k]
                    hk = l2
                    for i in range(n):
                        rk = zxs[i][k]
                        if rk == 0.0:
                            continue
                        wt = pos_weight if ys[i] == 1 else 1.0
                        p = _sigmoid(zs[i])
                        gk += wt * (p - ys[i]) * rk
                        hk += wt * max(p * (1.0 - p), 1e-6) * rk * rk
                    nw = w[k] - gk / max(hk, 1e-6)
                    if k in nonneg_local and nw < 0.0:
                        nw = 0.0
                    dk = nw - w[k]
                    if dk != 0.0:
                        w[k] = nw
                        for i in range(n):
                            zs[i] += dk * zxs[i][k]
                        max_delta = max(max_delta, abs(dk))
                if max_delta < 1e-5:
                    break
        else:
            for _ in range(iters):
                grad = [0.0] * (m + 1)
                hess = [[0.0] * (m + 1) for _ in range(m + 1)]
                for row, y in zip(zxs, ys):
                    wt = pos_weight if y == 1 else 1.0
                    z = w[m] + sum(w[k] * row[k] for k in range(m))
                    p = _sigmoid(z)
                    g = wt * (p - y)
                    h = wt * max(p * (1.0 - p), 1e-6)
                    for k in range(m):
                        rk = row[k]
                        grad[k] += g * rk
                        hrk = h * rk
                        hk = hess[k]
                        for q in range(k, m):
                            hk[q] += hrk * row[q]
                        hk[m] += hrk
                    grad[m] += g
                    hess[m][m] += h
                for k in range(m):
                    grad[k] += l2 * w[k]
                    hess[k][k] += l2
                    for q in range(k + 1, m):
                        hess[q][k] = hess[k][q]
                    hess[m][k] = hess[k][m]
                hess[m][m] += 1e-4
                step = _solve_linear(hess, grad)
                max_step = 0.0
                for k in range(m + 1):
                    w[k] -= step[k]
                    max_step = max(max_step, abs(step[k]))
                if max_step < 1e-5:
                    break

        weights_q10 = [0] * d
        bias_f = w[m]
        for pos, j in enumerate(act_list):
            slope = w[pos] / stds[j]
            bias_f -= slope * means[j]
            wq = int(round(slope * Q10 * Q10))
            wq = max(-32767, min(32767, wq))
            weights_q10[j] = wq
        bias_q10 = int(round(bias_f * Q10))
        return cls(weights_q10, bias_q10)

    def score_int(self, row: list[int]) -> int:
        """Pure-integer inference: returns Q10 logit (zero floats)."""
        acc = 0
        for w, x in zip(self.weights_q10, row):
            acc += w * x
        return (acc >> 10) + self.bias_q10

    def score_batch(self, rows: list[list[int]]) -> list[int]:
        return [self.score_int(r) for r in rows]


class OdtQ10Model:
    """Small pure-integer Oblivious Decision Tree forest (quantized i16 thresholds + Q12 leaves)."""

    def __init__(self, trees: list[tuple[list[tuple[int, int]], list[int]]], base_q12: int):
        self.trees = trees
        self.base_q12 = base_q12

    @classmethod
    def fit(
        cls,
        xs: list[list[int]],
        ys: list[int],
        n_trees: int = 24,
        depth: int = 3,
        lr: float = 0.12,
        l2: float = 15.0,
        active_indices: tuple[int, ...] | None = None,
    ) -> "OdtQ10Model":
        n = len(xs)
        d = len(xs[0])
        act_cols = list(active_indices) if active_indices is not None else list(range(d))
        pos = sum(ys)
        base_p = min(0.99, max(0.01, pos / max(1, n)))
        base_f = math.log(base_p / (1.0 - base_p))
        base_q12 = int(round(base_f * Q12))

        # Precompute candidate integer thresholds (7 quantile splits per active feature)
        cand_splits: list[tuple[int, int]] = []
        for j in act_cols:
            col = sorted({row[j] for row in xs})
            if len(col) <= 1:
                continue
            if len(col) <= 8:
                thrs = col[:-1]
            else:
                thrs = [col[(len(col) * q) // 8] for q in range(1, 8)]
            for thr in sorted(set(thrs)):
                cand_splits.append((j, thr))

        # Precompute bit/bool masks for fast pure-Python boosting
        split_bits: list[list[int]] = [
            [1 if row[j] > thr else 0 for row in xs] for j, thr in cand_splits
        ]

        preds = [base_f] * n
        trees: list[tuple[list[tuple[int, int]], list[int]]] = []

        for _ in range(n_trees):
            grads = [_sigmoid(p) - y for p, y in zip(preds, ys)]
            hess = [max(_sigmoid(p) * (1.0 - _sigmoid(p)), 1e-4) for p in preds]

            bucket = [0] * n
            chosen: list[tuple[int, int]] = []
            n_buckets = 1

            for _lvl in range(depth):
                best_gain = -1e18
                best_idx = -1
                for s_idx, bits in enumerate(split_bits):
                    g0 = [0.0] * n_buckets
                    h0 = [0.0] * n_buckets
                    g1 = [0.0] * n_buckets
                    h1 = [0.0] * n_buckets
                    for i in range(n):
                        b = bucket[i]
                        if bits[i]:
                            g1[b] += grads[i]
                            h1[b] += hess[i]
                        else:
                            g0[b] += grads[i]
                            h0[b] += hess[i]
                    gain = 0.0
                    for b in range(n_buckets):
                        gain += (g0[b] * g0[b]) / (h0[b] + l2) + (g1[b] * g1[b]) / (h1[b] + l2)
                    if gain > best_gain:
                        best_gain = gain
                        best_idx = s_idx
                if best_idx < 0:
                    chosen.append((0, 0))
                    bucket = [b << 1 for b in bucket]
                else:
                    chosen.append(cand_splits[best_idx])
                    bits = split_bits[best_idx]
                    bucket = [(b << 1) | bits[i] for i, b in enumerate(bucket)]
                n_buckets <<= 1

            # Compute quantized Newton leaf values
            g_sum = [0.0] * n_buckets
            h_sum = [0.0] * n_buckets
            for i in range(n):
                b = bucket[i]
                g_sum[b] += grads[i]
                h_sum[b] += hess[i]
            leaves_q12 = []
            for b in range(n_buckets):
                val = -lr * g_sum[b] / (h_sum[b] + l2)
                qval = max(-32767, min(32767, int(round(val * Q12))))
                leaves_q12.append(qval)
            trees.append((chosen, leaves_q12))
            for i in range(n):
                preds[i] += leaves_q12[bucket[i]] / Q12

        return cls(trees, base_q12)

    def score_int(self, row: list[int]) -> int:
        """Pure-integer inference: returns Q10 logit (zero floats)."""
        acc_q12 = self.base_q12
        for splits, leaves in self.trees:
            idx = 0
            for feat, thr in splits:
                idx = (idx << 1) | (1 if row[feat] > thr else 0)
            acc_q12 += leaves[idx]
        return acc_q12 >> 2

    def score_batch(self, rows: list[list[int]]) -> list[int]:
        return [self.score_int(r) for r in rows]
