# VALENCE x Myelum Evaluation Report (Track 1 Guard + Track 2 Offline Reflex)

Status: **Experimental branch `feat/valence-guard` (not merged to `main`, not pushed).**
Constraints verified: zero external deps in `crates/myelum-valence`, `#![forbid(unsafe_code)]`, zero `f32/f64` floats, zero HTTP/TLS crates under `--no-default-features`, zero OpenRouter/network calls, zero edits to `crates/myelum-reflex/src/rerank.rs`.

## Executive Verdict

| Track | Scope | Honest Verdict | Why |
| :--- | :--- | :--- | :--- |
| **Track 1 (`myelum guard risk`)** | Frozen VALENCE v1.0 (`Small` 51.6 KiB / `Nano` 7.6 KiB) integrated into `crates/myelum-valence` + CLI | **Worth keeping (advisory/shadow opt-in)** | Zero-shot Java weights hit **0.7889** pooled / **0.7945** right-censored AUC on `myelum` + `engram` (vs Churn `0.7587`, `nf` `0.7363`), **9/9** right-censored top-risk hits were genuinely fix-inducing, **0.0%** `high` alarms on trivial edits (`<=10` LOC, docs, tests), and **117.6 us** warm p50 per single-file edit (`2.54 us` pure inference). |
| **Track 2 (`VALENCE-Rerank`)** | Offline integer Q10 prototype in `benchmarks/valence_rerank_eval/` (`rerank.rs` untouched) | **Do NOT ship trained ML weights; consider zero-ML integer BM25+struct for offline fallback only** | Once a label-eligibility shortcut (`code_density`) is removed, trained Q10 models only edge out zero-ML `BM25 + subword + path/symbol/tag` by `+0.012..+0.019` AUC on `top-24`, lose on `handoff_exec` and full-pool `R@6`, and prune only **~11%** of candidates at `>=98%` recall in a Stage-0 cascade. By contrast, deterministic zero-ML `BM25 + struct` jumps air-gapped fallback quality from **0.5215 -> 0.7859** Macro AUC (`R@6`: `0.3365 -> 0.6899`, **54.7%** packet token savings) in **165 us** with zero weights to maintain. |
| **Track 2B (`gpt-6-luna` + `pplx-decider` head-to-head)** | Exact 137 `top-24` tasks scored live via local `opencode` (`openai/gpt-6-luna`) AND OpenRouter Decisions API (`perplexity/pplx-decider-v1.3:free`, Rook-approved `:free`-only benchmark exception, `$0.00`, 0 retries) | **`pplx-decider` (`615 ms`, `$0`) beats both `B2` and `gpt-6-luna` on focused briefs & zero-overlap, but collapses on `handoff_exec` (`0.5848` vs `B2` `0.6688`); `B2` (`0.165 ms`) is ideal offline fallback & hybrid anchor** | Overall `top-24`: `pplx-decider` hits `0.8135` Macro AUC / `0.5847` MRR (`0.8697` AUC on `commit_diff`, `0.8742` Pool AUC on `BM25==0`, `0.8218` on strict `B2==0`, `8/19` vs `0/19` rescued) in `615 ms` p50 (12x faster than `gpt-6-luna`), while `B2` beats both LLMs on `handoff_exec` (`0.6688` vs `0.6308` / `0.5848`). `Hybrid (B2 + pplx-decider)` tops Macro AUC (`0.8165`, `0.7333` R@6) and rescues `handoff_exec` back to `0.6599`. |

---

## Track 1: `myelum guard risk` (Implemented + SZZ Replay)

### 1. Implementation & Verification Summary

- **Crate:** `crates/myelum-valence` (17 product modules, max 447 LOC, 0 external deps, 0 dev deps, `#![forbid(unsafe_code)]`, 0 float ops, bounded `2 MiB` UTF-8-safe diff truncation).
- **Embedded frozen weights (verified via zero-dep FIPS 180-4 SHA-256 + lazy `OnceLock`):**
  - `small_52kb`: 51.6 KiB (`12282c4da2e75a29b43f193c82ed93b0d188cd775ea90e5894ff1272af38424e`)
  - `nano_8kb`: 7.6 KiB (`caa302e6977ed28ee5bd32b121a38c83cefbba7f368c7e22516bca3bf4b1fd8f`)
- **CLI:** `myelum guard risk --stdin [--json] [--model small|nano] [--warn-threshold 0.65] [--fail-on-high]` emitting schema `myelum.guard.risk.v1` (advisory exit `0` by default; exit `1` only with `--fail-on-high` on `"high"`).
- **Bit-exact parity:** Verified live (`VALENCE_PARITY_REQUIRED=1`) against reference `valence` release binary across 26 multi-language and edge-case diffs (Rust, Python, TS, Java, empty, binary, >2 MiB truncated) x both Small and Nano: **0 LSB difference** (`logit_q16`, `prob_q16`, `truncation_flags`).
- **Air-gap firewall:** `cargo tree -p myelum-cli --no-default-features` contains zero `ureq`/`rustls`/`reqwest`/`hyper`/`webpki` crates.

### 2. Latency (Real Commits & Single-File Edits)

Measured on the exact 310 non-merge commit diffs (`myelum` 92 + `engram` 218; median commit `28.5 KiB` / `544.5` LOC) and all 3,495 single-file diffs extracted from them (median `3.1 KiB`), via `target/release/myelum` and `crates/myelum-valence/examples/bench_diffs.rs` (3 warm passes):

| Measurement | Workload | p50 (us) | p95 (us) | p99 (us) | Mean (us) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Warm in-process Small (extract + infer)** | Single-file edit (N=3,495, p50 3.1 KiB) | **117.6** | 679.3 | 1,067.5 | 210.7 |
| **Warm in-process Nano (extract + infer)** | Single-file edit (N=3,495, p50 3.1 KiB) | **105.4** | 666.7 | 1,050.4 | 199.6 |
| Warm in-process Small inference only | Single-file edit (N=3,495) | **2.54** | 3.73 | 5.65 | 2.74 |
| Warm in-process Nano inference only | Single-file edit (N=3,495) | **0.67** | 0.84 | 0.95 | 0.69 |
| **Warm in-process Small (extract + infer)** | Full commit (N=310, p50 28.5 KiB) | **1,095.8** | 6,258.3 | 7,222.2 | 1,717.1 |
| Warm in-process Small inference only | Full commit (N=310) | **2.78** | 5.08 | 6.93 | 3.18 |
| Cold CLI `elapsed_us` Small (incl. OnceLock decode) | Full commit (N=310) | 1,177.5 | 6,001.7 | 7,406.8 | 1,786.1 |
| Cold CLI end-to-end wall Small (fork+exec+pipe+JSON) | Full commit (N=310) | **1,909.8** | 7,081.8 | 9,129.0 | 2,741.9 |

98.9% of runtime is diff tokenization/extraction; pure model inference is **2.5-2.8 us** (Small) and **0.67-0.72 us** (Nano).

### 3. Chronological SZZ Replay Accuracy & Calibration (`myelum` + `engram`)

Strictly offline chronological SZZ (`git blame -w -M -C` from subsequent fix commits excluding doc/test hunks and comment/blank lines). Zero-shot Java-trained weights evaluated directly on Rust repositories with zero recalibration:

| Split | N (pos / base rate) | Small AUC | Nano AUC | `log1p(churn)` AUC | `log1p(la)` AUC | `nf` AUC | Small PR-AUC | Small Brier (mean prob) | Small R@20%LOC (CBS+) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `myelum` all | 92 (51 / 55.4%) | **0.7946** | 0.7879 | 0.7487 | 0.7745 | 0.7724 | 0.8144 | 0.1768 (0.560) | 0.7059 |
| `engram` all | 218 (101 / 46.3%) | **0.7767** | 0.7758 | 0.7615 | 0.7702 | 0.7161 | 0.7444 | 0.1919 (0.505) | 0.5248 |
| **Pooled all** | **310 (152 / 49.0%)** | **0.7889** | 0.7876 | 0.7587 | 0.7730 | 0.7363 | 0.7645 | 0.1874 (0.521) | 0.5789 |
| **Pooled right-censored (first 90%)** | **278 (148 / 53.2%)** | **0.7945** | 0.7932 | 0.7663 | 0.7727 | 0.7461 | 0.8012 | 0.1825 (0.536) | 0.5743 |

Paired 1,000-bootstrap 95% CIs on Pooled all (N=310):
- Small vs `log1p(churn)`: **+0.0302** `[+0.0001, +0.0634]` (**97.5%** win)
- Small vs `nf`: **+0.0526** `[+0.0176, +0.0897]` (**99.8%** win)
- Small vs `log1p(la)`: **+0.0158** `[-0.0123, +0.0461]` (85.4% win; right-censored `+0.0219 [-0.0112, +0.0576]`, 89.7% win)
- Within large commits (`>50` LOC, right-censored N=245, pos=144): Small **0.7587** vs Churn `0.7220` (**+0.0367**).

Threshold sweep on Pooled right-censored (N=278, Small):
- `>= 0.50`: flags 63.3% (176), precision **70.5%**, recall **83.8%**
- `>= 0.65` (default `high`): flags 36.7% (102), precision **80.4%**, recall **55.4%** (`uncertain [0.35, 0.65)`: 38.5%, `low <0.35`: 24.8%)
- `>= 0.75`: flags 20.9% (58), precision **84.5%**, recall **33.1%**

### 4. Trivial Edit Noise Check (Pooled N=310, Small @ default 0.65)

| Commit Slice | N | `high` (>=0.65) | `uncertain` [0.35, 0.65) | `low` (<0.35) | Mean Prob |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Tiny `<=10` LOC (all) | 17 | **0 (0.0%)** | **0 (0.0%)** | 17 (100%) | 0.0579 |
| Tiny `<=10` LOC (docs/tests) | 9 | **0 (0.0%)** | **0 (0.0%)** | 9 (100%) | 0.0669 |
| Tests-only (any size) | 12 | **0 (0.0%)** | **0 (0.0%)** | 12 (100%) | 0.1091 |
| Docs-only (any size) | 22 | **0 (0.0%)** | 5 (22.7%) | 17 (77.3%) | 0.2188 |

Zero false-positive `high` alarms on tiny, docs-only, or tests-only edits. The 5 docs-only `uncertain` cases are multi-hundred-line documentation overhauls.

### 5. Top-10 Highest-Risk Commits (Human Sanity Check)

| # | Repo | SHA | Pos | RC90 | `prob_bps` | `logit_q16` | Churn | Files | SZZ Buggy (blamed by) | Subject |
| -: | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| 1 | engram | `9ba8b84c44` | 213/218 | No | 9320 | 182920 | 10405 | 52 | 0 (0) | feat(engram): ELR v2.0 WAL telemetry (A8), deterministic impact --blast |
| 2 | engram | `16591ca432` | 19/218 | Yes | 9320 | 180022 | 3951 | 35 | **1 (4)** | feat(v1.1): normalized v3 cache, ticket.patch, dry-run, lease audit... |
| 3 | engram | `1dbf8d5cb6` | 193/218 | Yes | 9320 | 179344 | 8919 | 103 | **1 (5)** | Prepare Engram 1.7.0 release candidate |
| 4 | engram | `44c80b824c` | 177/218 | Yes | 9320 | 174852 | 2246 | 37 | **1 (5)** | Release v1.6.2: stale claim pruning, pin-budget telemetry/unpin... |
| 5 | myelum | `96f95d1078` | 3/92 | Yes | 9320 | 172796 | 3634 | 30 | **1 (19)** | feat(v1.1): provider-agnostic openai-compatible backend, BYOK... |
| 6 | engram | `b06aaf1f1a` | 14/218 | Yes | 9320 | 171942 | 5626 | 37 | **1 (51)** | fix(engram): harden security, L2 freshness, leases, MCP, and storage... |
| 7 | engram | `0be20c9464` | 15/218 | Yes | 9320 | 168786 | 2445 | 29 | **1 (18)** | fix(engram): close Round 2 cross-review findings... |
| 8 | myelum | `40e4cbb326` | 14/92 | Yes | 9320 | 168579 | 8881 | 43 | **1 (54)** | feat(v1.2): native hook, AST pack ladder, unified context, SQLite perf... |
| 9 | myelum | `248a802acf` | 8/92 | Yes | 9320 | 167969 | 7141 | 42 | **1 (22)** | feat(security): enforce config trust boundary, single policy core... |
| 10 | engram | `9cba4aea24` | 31/218 | Yes | 9320 | 166900 | 2898 | 22 | **1 (3)** | Add engram remember, optional CLI request-id, status health telemetry... |

**Sanity verdict:** Every single top-10 hit is a genuinely high-blast-radius multi-subsystem feature/security/storage landing, and **9/9 (100%)** of the right-censored hits actually triggered subsequent bug fixes (3 to 54 fixes each). Item #1 (`9ba8b84c44`) is commit 213/218 (too close to HEAD to have accumulated fixes yet).

### 6. Honest Track 1 Caveats

1. **Milestone commit bias:** 86% of commits in `myelum` and `engram` are `>50` LOC (median 545 LOC). In that regime `log1p(la)` alone reaches `0.7730`, so VALENCE's edge over `log1p(la)` (`+0.0158` all / `+0.0219` RC90) is positive on both repos but does not reach 95% significance on `N=310` alone (whereas on Phase 3C `N=5,337` multi-lang it beat `log1p(la)` by `+0.0175 [+0.0066, +0.0270]` with 100% win).
2. **Upper LUT saturation:** The calibrated LUT256 clamps `prob_bps` at `9320` on massive commits (>2k LOC); `logit_q16` still differentiates them cleanly if ordering is needed.
3. **High `uncertain` share on large commits:** At the default `0.65` threshold, `38.5%` of milestone commits fall in `uncertain [0.35, 0.65)` and `36.7%` in `high`. For pre-commit or edit-time hooks, keep `MYELUM_GUARD_RISK=1` advisory (shadow) or tune `--warn-threshold 0.75` (`84.5%` precision, `20.9%` flag rate) before ever considering `--fail-on-high`.

---

## Track 2: `VALENCE-Rerank` Offline Evaluation (`benchmarks/valence_rerank_eval/`)

### 1. Dataset & Anti-Leakage Methodology

Built strictly offline and read-only from local Engram databases (`engram`, `myelum`, `navo`) and local git histories (zero OpenRouter/HTTP calls, zero raw text committed to git, all protected memories matching `crates/myelum-reflex/src/envelope.rs` retained unconditionally at 100%):

- **171 chronological tasks** (`3,190` pairs in realistic `top-24` boot packets across 137 tasks with >=1 in-packet positive; `11,726` pairs across all 171 full-pool tasks):
  - **Suite H (`handoff_exec`, 27 top-24 / 58 full):** Real pre-execution `H_t.next_steps` -> exogenous post-boot ground truth from `git diff H_t..H_{t+1}` + `H_{t+1}` touched files, completed items, and cited memory IDs.
  - **Suite C (`commit_diff`, 110 top-24 / 113 full):** Terse 1-line commit titles -> exogenous ground truth from files and code symbols modified in `git show C`.
- **Temporal & sprint isolation:** Every task at timestamp `t` only sees memories with `created_at < t - 60`, ranked initially by exact `engram` integer heat decay (`src/core/heat.rs`). Evaluated via **5-fold Sprint-Grouped CV** (48h contiguous task sprints stay in one fold) AND **Leave-One-Project-Out (LOPO)** (train on 2 repos, test zero-shot on the 3rd unseen repo).
- **Confounder audit (caught during evaluation!):** Unconstrained 28-feature training (`valence_full28_prior_diag`) assigned weight `+15,790` to `code_density_q10` because prose-only memories cannot match `git diff` file/symbol ground truth. That created an artificial `+0.05` AUC lift on commit tasks while crashing to `0.5370` AUC on `handoff_exec`. Removing memory-only prior features (`26` de-confounded monotone Q10 features) and adding a **Code-Grounded-Only** control regime (only memories containing >=1 path/symbol eligible) eliminates this shortcut cleanly.

### 2. Head-to-Head Results Across All Regimes (Strictly Out-of-Fold)

#### Regime 1: Realistic `myelum-reflex` Boot Packet (`top-24` hottest candidates, N=137 tasks, 3,190 pairs, 232 pos)

| Model (5-fold Sprint GroupCV) | Footprint | R@6 | P@6 | MRR | NDCG@6 | Macro AUC | Pool AUC | Pkt Tokens Saved@6 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline A (`heat` fallback)** | 0 B | 0.3365 | 0.0912 | 0.3060 | 0.2650 | 0.5215 | 0.4846 | 55.2% (0% passthrough) |
| **Baseline B1 (`bm25` only)** | 0 B | 0.5734 | 0.1496 | 0.4090 | 0.4068 | 0.7271 | 0.7025 | 54.7% |
| **Baseline B2 (`bm25 + subword + struct`)** | **0 B (zero ML)** | **0.6899** | **0.1788** | **0.4932** | **0.5064** | **0.7859** | **0.7414** | **54.7%** (`4,359` tok) |
| Baseline B3 (`bm25 + struct + heat`) | 0 B (zero ML) | 0.6899 | 0.1788 | 0.4902 | 0.5048 | 0.7745 | 0.7350 | 54.7% (`4,358` tok) |
| **VALENCE-Rerank Linear Q10 (deconf)** | 56 B | **0.7175** | **0.1825** | **0.5214** | **0.5283** | **0.8044** | 0.7226 | 54.5% (`4,343` tok) |
| VALENCE-Rerank ODT Q10 (deconf, 24x3) | 604 B | 0.6802 | 0.1788 | 0.4801 | 0.4920 | 0.7849 | 0.7518 | 54.5% (`4,341` tok) |
| VALENCE-Rerank Hybrid Q10 (deconf) | 660 B | 0.6964 | 0.1788 | 0.5295 | 0.5294 | 0.8007 | 0.7427 | 54.4% (`4,334` tok) |
| *Diagnostic only: Full28 (w/ code_density shortcut)* | *60 B* | *0.7467* | *0.1971* | *0.6102* | *0.5966* | *0.8365* | *0.7995* | *53.5%* |

- **Zero-shot Leave-One-Project-Out (`top-24` LOPO):** `VALENCE-Rerank Linear Q10` (`MacroAUC 0.8081`, `R@6 0.7102`, `MRR 0.5274`, `NDCG@6 0.5287`) closely tracks Group5Fold (no project overfitting), vs `B2 (BM25+struct)` (`MacroAUC 0.7859`, `R@6 0.6899`, `MRR 0.4932`, `NDCG@6 0.5064`).
- **Paired 1,000-bootstrap 95% CIs (`top-24` Group5Fold):**
  - `B2 (BM25+struct)` vs `Baseline A (heat)`: MacroAUC **+0.2644** `[+0.206, +0.320]`, R@6 **+0.3534** `[+0.268, +0.444]` (**100.0%** win across all metrics).
  - `VALENCE Linear Q10 (deconf)` vs `B2 (BM25+struct)`: MacroAUC **+0.0186** `[+0.0021, +0.0360]` (98.6% win), NDCG@6 `+0.0219 [-0.0112, +0.0553]` (90.8%), R@6 `+0.0276 [-0.0169, +0.0760]` (89.4%), MRR `+0.0282 [-0.0090, +0.0673]` (92.8%).

#### Stress Regimes (Where Trained ML Fails to Beat Zero-ML `BM25 + struct`)

| Regime | Baseline A (`heat`) | Baseline B2 (`BM25+struct`) | Baseline B3 (`+heat`) | VALENCE Linear Q10 (deconf) | VALENCE ODT Q10 (deconf) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Code-Grounded Top-24** (N=144, zero eligibility bias) | AUC 0.5485 / R@6 0.4506 | **AUC 0.7545 / R@6 0.6986** | **AUC 0.7462 / R@6 0.7038** | AUC 0.7667 / R@6 0.6843 | AUC 0.6950 / R@6 0.6030 |
| **Handoff-Only Top-24** (N=27 real SessionStart `next_steps`) | AUC 0.6356 / R@6 0.5377 | **AUC 0.6705 / R@6 0.5685** | **AUC 0.6835 / R@6 0.5685** | AUC 0.6452 / R@6 0.5117 | AUC 0.6042 / R@6 0.3435 |
| **Full Active Pool** (N=171, 11,726 pairs, 3.0% pos) | AUC 0.5689 / R@6 0.2406 | **AUC 0.7781 / R@6 0.5328** | AUC 0.7670 / R@6 0.5328 | AUC 0.7125 / R@6 0.3846 | AUC 0.7177 / R@6 0.3430 |

On Code-Grounded Top-24, `VALENCE Linear Q10` vs `B2` is statistically indistinguishable (`dAUC +0.0122 [-0.0048, +0.0279]`, `dR@6 -0.0144 [-0.0534, +0.0237]`). On both real `handoff_exec` packets and full-pool retrieval, zero-ML `BM25 + struct` beats both Linear and ODT cleanly.

### 3. Stage-0 Cascade Analysis (`>= 98%` Recall Retention Before Stage-1 LLM)

Evaluated strictly with out-of-fold packet-margin calibration (`score >= max_in_pkt - margin`, never dropping top-1) plus oracle global ceiling on `top-24` boot packets (N=137 tasks, 232 positives):

| Model | Target >=98% (CV Packet-Margin) | Target >=98% (OOF Oracle Ceiling) | Target >=95% (CV Packet-Margin) |
| :--- | :--- | :--- | :--- |
| Baseline A (`heat`) | 81.9% recall (fails calibration), 15.1% pruned | 98.3% recall, **0.9%** pruned (0.4% tok) | 81.9% recall |
| Baseline B2 (`bm25 + struct`) | 96.6% recall, 5.9% pruned (4.5% tok) | 100.0% recall, **0.0%** pruned (ties at 0) | 94.0% recall, 11.0% pruned |
| Baseline B3 (`bm25 + struct + heat`) | 96.1% recall, 5.8% pruned (4.3% tok) | 99.1% recall, **0.3%** pruned | 94.0% recall, 11.0% pruned |
| **VALENCE Linear Q10 (deconf)** | **98.3% recall, 11.2% pruned (9.5% tok)** | **98.3% recall, 12.0% pruned (17.9% tok)** | 94.8% recall, **23.0%** pruned (19.1% tok) |
| VALENCE Hybrid Q10 (deconf) | 96.1% recall, 23.2% pruned (14.7% tok) | 98.3% recall, 10.8% pruned (16.0% tok) | 92.2% recall, 33.6% pruned (21.4% tok) |

On the Code-Grounded Top-24 control split, `VALENCE Linear Q10` safely prunes only **7.3%** of candidates (`6.2%` tokens) at `98.1%` CV recall (oracle `15.4%`).

**Why Stage-0 pruning is bounded at ~7-12% for `>=98%` recall:** In real developer sessions, ~5-10% of genuinely relevant memories are semantic paraphrases with zero lexical or symbol overlap against a short task brief. Any lexical/integer pre-filter cannot aggressively prune the zero-overlap tail without dropping those ~5-10% positives.

### 4. Track 2 Compiled Pure-Rust Latency (`benchmarks/valence_rerank_eval/bench_rerank.rs`)

Measured across all 171 top-24 packets x 5 warm passes (855 packet evaluations, `#![forbid(unsafe_code)]`, zero external deps, zero floats):

| Stage (24-memory boot packet) | p50 (us) | p95 (us) | p99 (us) | Mean (us) |
| :--- | ---: | ---: | ---: | ---: |
| Packet feature extraction (28 Q10 features) | 165.18 | 511.16 | 571.54 | 245.85 |
| Linear Q10 inference (24 candidates) | **0.11** | 0.13 | 0.14 | 0.11 |
| ODT Q10 inference (24 trees x depth 3 x 24 cands) | **0.65** | 0.75 | 0.90 | 0.66 |
| **End-to-end Linear Q10 packet** | **165.30** | **511.28** | **571.70** | **245.97** |
| **End-to-end ODT Q10 packet** | **165.92** | **511.82** | **572.24** | **246.51** |

### 5. Track 2 Concrete Recommendation for `myelum-reflex`

1. **Do NOT integrate trained VALENCE ML weights into `crates/myelum-reflex/src/rerank.rs`**, and **do NOT build a Stage-0 cascade** in front of the LLM reranker for a ~10% prompt token trim.
2. **Optional follow-up (separate PR if Rook wants it):** Upgrade `rerank.rs`'s **offline / air-gapped fallback** (`DECIDE_OFFLINE=1` or `.engram/no-egress`) from passive heat passthrough (`0.5215` AUC, `0%` token savings) to a **~120-line pure-integer, zero-ML `BM25 + subword + path/dir/symbol/tag` ranker** (`0.7859` Macro AUC, `R@6` `0.3365 -> 0.6899`, **54.7%** packet token savings, **165 us/packet**, 100% protected-memory retention, zero model weights to train or drift).

---

## Track 2B: Head-to-Head vs `openai/gpt-6-luna` and `perplexity/pplx-decider-v1.3:free`

### 1. Setup, Anti-Leakage & Hygiene Controls

Evaluated on the **exact same 137 `top-24` boot packets** (`3,190` pairs, `232` exogenous positives: all `27` `handoff_exec` tasks + `110` `commit_diff` tasks) with the exact same exogenous post-boot ground truth:

- **`openai/gpt-6-luna`** (`benchmarks/valence_rerank_eval/eval_gpt6_luna.py`): Local `opencode run --archived -m openai/gpt-6-luna --format json` ONLY (zero OpenRouter, empty temporary `cwd`, **0 tool calls across 137/137 packets**, 3 JSON retries). Batched JSON prompt mirroring `rerank.rs` (`500`-char snippets, 4-level rubric, `relevant` Yes/No + continuous `score` in `[0, 1]`).
- **`perplexity/pplx-decider-v1.3:free`** (`benchmarks/valence_rerank_eval/eval_pplx_decider.py`): Explicit Rook-approved `:free`-only benchmark exception against the exact production `myelum-reflex` Decisions API endpoint (`POST https://openrouter.ai/api/alpha/decisions`, HTTP redirects disabled, locked exclusively to `perplexity/pplx-decider-v1.3:free` with zero paid fallback and runtime abort on any non-zero cost or non-`pplx-decider` model). Resolved `perplexity/pplx-decider-v1.3-20261112`, **137/137 complete**, **0 retries**, **0 rate limits**, **`$0.000000` total cost**. All text scrubbed of host paths, emails, and secret patterns before send.
- **Privacy & caching:** Per-task numeric scores cached outside git (`/tmp/valence_gpt6_luna_cache`, `/tmp/valence_pplx_decider_cache`); committed `results_gpt6_luna.json` (216 KiB) and `results_pplx_decider.json` (223 KiB) store ONLY SHA-256 anonymized IDs, numeric scores, latencies, and aggregate statistics (zero raw text, zero host paths).
- **Parity note:** All Track 2B models are evaluated jointly on the exact live `eval_rerank.py` packets (`B2` Macro AUC `0.7855` vs `0.7859` in `results.json`, a `0.0004` diff with identical `R@6 = 0.6899` and identical `137 / 3,190 / 232` counts).

### 2. Three-Way Head-to-Head Results Across Slices (1,000 Paired Bootstraps)

#### Slice A: Top-24 All (`N=137` tasks, `3,190` pairs, `232` positives)

| Model | Latency p50 / p95 | Macro AUC | Pool AUC | R@6 | MRR | NDCG@6 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline A (`heat`)** | 0 ms / 0 ms | 0.5215 | 0.4846 | 0.3365 | 0.3060 | 0.2650 |
| **Baseline B2 (`BM25 + subword + struct`, 0 B)** | **0.165 ms / 0.511 ms** | 0.7855 | 0.7413 | 0.6899 | 0.4932 | 0.5063 |
| **VALENCE Linear Q10 (deconf, 56 B OOF)** | **0.165 ms / 0.511 ms** | 0.8042 | 0.7224 | 0.7175 | 0.5214 | 0.5283 |
| **`openai/gpt-6-luna` (local `opencode`)** | 7,472 ms / 9,224 ms step (10,020 / 14,155 wall) | 0.7940 | 0.8112 | 0.7005 | 0.5668 | 0.5622 |
| **`perplexity/pplx-decider-v1.3:free` (Decisions API)** | **615.0 ms / 806.1 ms** (`$0.00`) | **0.8135** | **0.8177** | 0.7050 | **0.5847** | **0.5744** |
| *Hybrid 50/50 (`rank-norm B2 + gpt-6-luna`)* | *7,472 ms step* | *0.8138* | *0.8068* | ***0.7394*** | *0.5751* | ***0.5829*** |
| *Hybrid 50/50 (`rank-norm B2 + pplx-decider`)* | *615.0 ms* | ***0.8165*** | *0.8050* | *0.7333* | *0.5708* | *0.5789* |

Key 1,000-bootstrap 95% CIs on Top-24 All (`N=137`):
- `pplx-decider` vs `Baseline B2`: MacroAUC `+0.0281 [-0.0067, +0.0686]` (93.6% win), R@6 `+0.0151 [-0.0494, +0.1004]` (63.6%), **NDCG@6 +0.0680 `[+0.0083, +0.1357]` (98.6% win)**, **MRR +0.0915 `[+0.0292, +0.1585]` (100.0% win)**.
- `pplx-decider` vs `gpt-6-luna`: MacroAUC `+0.0196 [-0.0072, +0.0462]` (91.6% win), R@6 `+0.0045` (55.6%), NDCG@6 `+0.0122` (75.4%), MRR `+0.0179` (80.5%) at **12x lower model latency** (`615 ms` vs `7,472 ms`).
- `gpt-6-luna` vs `Baseline B2`: MacroAUC `+0.0085 [-0.0282, +0.0490]` (66.9% win), R@6 `+0.0106` (60.1%), NDCG@6 `+0.0559` (95.9%), **MRR +0.0736 `[+0.0132, +0.1369]` (99.1% win)**.
- `Hybrid (B2 + pplx-decider)` vs `Baseline B2`: **MacroAUC +0.0310 `[+0.0156, +0.0455]` (100.0% win)**, **R@6 +0.0434 `[+0.0073, +0.0800]` (99.1%)**, **NDCG@6 +0.0725 `[+0.0397, +0.1065]` (100.0%)**, **MRR +0.0776 `[+0.0306, +0.1238]` (100.0%)**.
- `Hybrid (B2 + gpt-6-luna)` vs `Baseline B2`: **MacroAUC +0.0283 `[+0.0075, +0.0477]` (99.8% win)**, **R@6 +0.0495 `[+0.0051, +0.0973]` (98.4%)**, **NDCG@6 +0.0766 `[+0.0338, +0.1183]` (100.0%)**, **MRR +0.0819 `[+0.0302, +0.1349]` (99.8%)**.

#### Slices B, C & D: `handoff_exec`, `commit_diff`, and Code-Grounded Within Top-24

| Slice | B2 (`BM25+struct`) | `openai/gpt-6-luna` | `perplexity/pplx-decider:free` | Hybrid (`B2 + gpt-6-luna`) | Hybrid (`B2 + pplx-decider`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`handoff_exec`** (`N=27`, 597 pairs, 54 pos; `heat`: AUC 0.6356 / **MRR 0.4456**) | **AUC 0.6688 / R@6 0.5685** / MRR 0.3960 / NDCG 0.3869 | AUC 0.6308 / R@6 0.5083 / MRR 0.3639 / NDCG 0.3374 | AUC 0.5848 / R@6 0.4170 / MRR 0.3553 / NDCG 0.3187 | **AUC 0.6697** / R@6 0.5451 / MRR 0.3722 / NDCG 0.3645 | AUC 0.6599 / R@6 0.5019 / MRR 0.3630 / NDCG 0.3424 |
| **`commit_diff`** (`N=110`, 2,593 pairs, 178 pos) | AUC 0.8141 / R@6 0.7197 / MRR 0.5171 / NDCG 0.5357 | AUC 0.8340 / R@6 0.7477 / MRR 0.6166 / NDCG 0.6174 | **AUC 0.8697** / R@6 0.7758 / **MRR 0.6411 / NDCG 0.6371** | AUC 0.8491 / R@6 0.7871 / MRR 0.6248 / NDCG 0.6365 | AUC 0.8549 / **R@6 0.7902** / MRR 0.6217 / NDCG 0.6369 |
| **Code-Grounded Within Top-24** (`N=133`, 2,479 pairs, 225 pos) | AUC 0.7746 / R@6 0.7545 / MRR 0.5130 / NDCG 0.5438 | AUC 0.7974 / R@6 0.7473 / MRR 0.6033 / NDCG 0.6030 | **AUC 0.8215** / R@6 0.7685 / **MRR 0.6304 / NDCG 0.6279** | AUC 0.8120 / R@6 0.7742 / MRR 0.6066 / NDCG 0.6184 | AUC 0.8143 / **R@6 0.7851** / MRR 0.6097 / NDCG 0.6249 |

Key slice bootstrap findings:
- **`commit_diff` (`N=110`, focused briefs):** `pplx-decider` decisively beats BOTH `B2` (**dAUC +0.0556 `[+0.0173, +0.0924]` 99.7%**, **dMRR +0.1240 `[+0.0474, +0.1989]` 100.0%**, **dNDCG@6 +0.1015 99.3%**) AND `gpt-6-luna` (**dAUC +0.0356 `[+0.0106, +0.0608]` 99.8% win**).
- **Code-Grounded Within Top-24 (`N=133`, zero eligibility bias):** `pplx-decider` beats `B2` significantly (**dAUC +0.0469 `[+0.0030, +0.0871]` 98.2%**, **dMRR +0.1175 `[+0.0446, +0.1821]` 99.9%**, **dNDCG@6 +0.0840 98.7%**) and edges `gpt-6-luna` (`dAUC +0.0241`, 94.5%).
- **`handoff_exec` (`N=27`, real SessionStart `next_steps`):** BOTH stateless LLM rerankers drop behind `B2` (`0.6688` AUC / `0.5685` R@6), and `pplx-decider` drops sharpest (`0.5848` AUC, `-0.0840` vs B2; `0.4170` R@6, `-15.2 pp` vs B2). Cause: `23/54` (`42.6%`) of exogenous `H_t -> H_{t+1}` positives are sprint-continuation files/symbols not explicitly named in `H_t.next_steps` (so `Baseline A (heat)` alone achieves the highest `MRR 0.4456`). Blending `Hybrid (B2 + pplx-decider)` rescues `handoff_exec` back from `0.5848 -> 0.6599` (`+0.0751` AUC, 94.7% win over `pplx-decider` alone).
- **Per-project Top-24 Macro AUC / MRR:** `engram` (`N=44`): B2 `0.7797 / 0.4615`, `gpt-6-luna` `0.7632 / 0.4765`, `pplx-decider` **`0.7837 / 0.4987`** (`R@6 0.7295`); `myelum` (`N=49`): B2 `0.8337 / 0.5683`, `gpt-6-luna` `0.8324 / 0.6061`, `pplx-decider` **`0.8690 / 0.6336`** (`Hybrid B2+pplx` **`0.8813 / 0.6901 / R@6 0.8112`**); `navo` (`N=44`): B2 `0.7375 / 0.4413`, `gpt-6-luna` `0.7820 / 0.6133`, `pplx-decider` **`0.7815 / 0.6165`**.

### 3. The Semantic Gap: `BM25 == 0` and Strict `B2 == 0` Zero-Overlap Slices

| Zero-Overlap Slice | Metric | Baseline A (`heat`) | B2 (`BM25+struct`) | Linear Q10 (OOF) | `openai/gpt-6-luna` | `perplexity/pplx-decider:free` | `pplx-decider` vs B2 (1,000-boot 95% CI) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`bm25_full_q10 == 0`** (`1,427` pairs, `39` pos, `29` macro tasks) | Pooled AUC | 0.3609 | 0.6540 | 0.6514 | 0.8134 | **0.8742** | **+0.2202 `[+0.0988, +0.3208]` (100.0% win)** |
| | Within-Slice Macro AUC | 0.4041 | 0.7220 | 0.7419 | 0.7895 | **0.8385** | **+0.1165 `[+0.0387, +0.1970]` (99.9% win)** |
| | **Full-Packet Top-6 Rescue** | 10.3% (`4/39`) | 23.1% (`9/39`) | 38.5% (`15/39`) | **69.2% (`27/39`)** | **69.2% (`27/39`)** | **+46.2 pp `[+29.7, +63.4]` (100.0% win)** |
| **Strict `B2 == 0`** (zero word/subword/path/sym/tag; `945` pairs, `19` pos = `8.2%` of all pos, `13` macro tasks) | Pooled AUC | 0.3178 | 0.5000 | 0.4672 | 0.7372 | **0.8218** | **+0.3218 `[+0.1587, +0.4185]` (100.0% win)** |
| | Within-Slice Macro AUC | 0.2843 | 0.5000 | 0.5841 | 0.6662 | **0.7361** | **+0.2361 `[+0.0917, +0.3632]` (100.0% win)** |
| | **Full-Packet Top-6 Rescue** | 10.5% (`2/19`) | **0.0% (`0/19`)** | **0.0% (`0/19`)** | **47.4% (`9/19`)** | 42.1% (`8/19`) | **+42.1 pp `[+21.4, +66.7]` (99.9% win)** |

`pplx-decider` also beats `gpt-6-luna` significantly on zero-overlap Pooled AUC:
- On `bm25_full_q10 == 0`: **+0.0608 `[+0.0214, +0.1087]` (100.0% win)**.
- On strict `B2 == 0`: **+0.0846 `[+0.0179, +0.1733]` (99.6% win)** (while `gpt-6-luna` slightly edges full-packet top-6 rescue `9/19` vs `8/19`).

### 4. Latency & Production Operating Points

| Engine | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) | Relative to Rust |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Compiled Pure-Rust `B2` / `Linear Q10` (24 cands) | **0.165** | **0.511** | **0.572** | **0.246** | 1x |
| **`perplexity/pplx-decider-v1.3:free`** (OpenRouter Decisions API, `$0`) | **615.0** | **806.1** | **1,136.5** | **662.4** | ~3,720x slower |
| `openai/gpt-6-luna` pure model turn (`step_start -> step_finish`) | 7,472.0 | 9,224.0 | 10,768.0 | 7,574.9 | ~45,200x slower |
| `openai/gpt-6-luna` end-to-end `opencode run --archived` wall | 10,019.5 | 14,154.5 | 17,317.2 | 11,017.4 | ~60,600x slower |

**Important production threshold finding for `myelum-reflex` (`pplx-decider-v1.3:free`, native `0..3` score scale):**
- `score >= 0.5`: keeps `54.5%` of candidates (`28.0%` pkt tokens saved), **92.24% recall**, `12.31%` precision.
- `score >= 1.0` (`decide rerank-engram` CLI default): keeps `26.5%` (`52.5%` pkt tokens saved), **71.98% recall**, `19.76%` precision (sweet spot).
- `score >= 1.5` (currently passed by `hook_preflight.rs`): keeps only `8.3%` (`68.8%` pkt tokens saved), **drops 65.5% of relevant memories (`34.48%` recall!)**, `30.30%` precision.
- `score >= 2.0`: keeps `3.4%` (`72.5%` pkt tokens saved), `15.09%` recall, `32.41%` precision.
- For comparison, `gpt-6-luna` binary Yes/No (`relevant == true`): keeps `23.7%` (`53.1%` pkt tokens saved), `65.95%` recall, `20.21%` precision.

### 5. Honest VALENCE v2 Semantic Target Gap & Architecture Conclusions

Track 2B with both `gpt-6-luna` and `perplexity/pplx-decider-v1.3:free` locks down the full picture cleanly:

1. **Online primary (`perplexity/pplx-decider-v1.3:free`):** D917 picked the right online engine. At `615 ms` p50 and `$0.00`, `pplx-decider` beats `openai/gpt-6-luna` on Macro AUC (`0.8135` vs `0.7940`; `0.8697` vs `0.8340` on `commit_diff`), MRR (`0.5847` vs `0.5668`), and zero-overlap Pooled AUC (`0.8742` vs `0.8134` on `BM25==0`; `0.8218` vs `0.7372` on strict `B2==0`) while running **12x faster**. Two concrete production wins popped out of this benchmark: (a) `min_score = 1.0` preserves `72%` recall vs `1.5` dropping to `34.5%`, and (b) blending `B2` with `pplx-decider` rescues `handoff_exec` (`0.5848 -> 0.6599`) and pushes overall `R@6` from `0.7050 -> 0.7333` (`Macro AUC 0.8165`).
2. **Offline / air-gapped fallback (`B2`, zero-ML pure-integer `BM25 + subword + struct`):** At `0.165 ms` and `0 B` weights, `B2` jumps offline fallback from `0.5215 -> 0.7855` Macro AUC (`R@6 0.3365 -> 0.6899`), actually **beats** both online LLMs on `handoff_exec` (`0.6688` vs `0.6308` / `0.5848`), and sits within `0.028` Macro AUC / `0.015` R@6 of `pplx-decider` overall. Shipping `B2` as the offline fallback in `myelum-reflex` is a clean no-brainer.
3. **Exact VALENCE v2 semantic target (offline local neural/dense encoder):** Tabular integer models (`Linear/ODT Q10`) cannot cross the strict `B2 == 0` wall (`0/19` rescued vs `pplx-decider 8/19` / `0.8218` Pool AUC and `gpt-6-luna 9/19` / `0.7372` Pool AUC), and trail `pplx-decider` by `-0.0915 MRR` (`0.4932` vs `0.5847`) and `-0.0556` Macro AUC on focused `commit_diff` briefs (`0.8141` vs `0.8697`). To justify shipping weights offline in VALENCE v2, a local quantized dense/cross-encoder (distilled from `pplx-decider` + fused with `B2` and `heat`) should target **`< 5 ms/packet` local CPU**, **`Macro AUC >= 0.82`**, **`MRR >= 0.58`**, and **strict `B2 == 0` full-packet `R@6 >= 0.35` (`>= 7/19`)** under strict zero-egress constraints.

---

## Reproduction Commands

```sh
# Track 1 quality gates & bit-exact parity
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
VALENCE_PARITY_REQUIRED=1 cargo nextest run
cargo deny check
cargo build --no-default-features
cargo tree -p myelum-cli --no-default-features | rg -i "ureq|rustls|reqwest|hyper|webpki" && exit 1 || true

# Track 1 SZZ replay + warm in-process Rust latency benchmark
cargo build --release -p myelum-cli
cargo build --release -p myelum-valence --example bench_diffs
python3 benchmarks/valence_guard_replay.py

# Track 2 offline VALENCE-Rerank evaluation (synthetic CI check or local read-only DBs)
python3 benchmarks/valence_rerank_eval/eval_rerank.py --synthetic-selftest
python3 benchmarks/valence_rerank_eval/eval_rerank.py

# Track 2B head-to-head vs openai/gpt-6-luna (local opencode CLI) & perplexity/pplx-decider-v1.3:free
python3 benchmarks/valence_rerank_eval/eval_gpt6_luna.py --synthetic-selftest
python3 benchmarks/valence_rerank_eval/eval_gpt6_luna.py --model openai/gpt-6-luna --workers 5
python3 benchmarks/valence_rerank_eval/eval_pplx_decider.py --synthetic-selftest
python3 benchmarks/valence_rerank_eval/eval_pplx_decider.py --pace 0.35
```
