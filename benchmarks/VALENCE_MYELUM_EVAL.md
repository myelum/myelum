# VALENCE x Myelum Evaluation Report (Track 1 Guard + Track 2 Offline Reflex)

Status: **Experimental branch `feat/valence-guard` (not merged to `main`, not pushed).**
Constraints verified: zero external deps in `crates/myelum-valence`, `#![forbid(unsafe_code)]`, zero `f32/f64` floats, zero HTTP/TLS crates under `--no-default-features`, zero OpenRouter/network calls, zero edits to `crates/myelum-reflex/src/rerank.rs`.

## Executive Verdict

| Track | Scope | Honest Verdict | Why |
| :--- | :--- | :--- | :--- |
| **Track 1 (`myelum guard risk`)** | Frozen VALENCE v1.0 (`Small` 51.6 KiB / `Nano` 7.6 KiB) integrated into `crates/myelum-valence` + CLI | **Worth keeping (advisory/shadow opt-in)** | Zero-shot Java weights hit **0.7889** pooled / **0.7945** right-censored AUC on `myelum` + `engram` (vs Churn `0.7587`, `nf` `0.7363`), **9/9** right-censored top-risk hits were genuinely fix-inducing, **0.0%** `high` alarms on trivial edits (`<=10` LOC, docs, tests), and **117.6 us** warm p50 per single-file edit (`2.54 us` pure inference). |
| **Track 2 (`VALENCE-Rerank`)** | Offline integer Q10 prototype in `benchmarks/valence_rerank_eval/` (`rerank.rs` untouched) | **Do NOT ship trained ML weights; consider zero-ML integer BM25+struct for offline fallback only** | Once a label-eligibility shortcut (`code_density`) is removed, trained Q10 models only edge out zero-ML `BM25 + subword + path/symbol/tag` by `+0.012..+0.019` AUC on `top-24`, lose on `handoff_exec` and full-pool `R@6`, and prune only **~11%** of candidates at `>=98%` recall in a Stage-0 cascade. By contrast, deterministic zero-ML `BM25 + struct` jumps air-gapped fallback quality from **0.5215 -> 0.7859** Macro AUC (`R@6`: `0.3365 -> 0.6899`, **54.7%** packet token savings) in **165 us** with zero weights to maintain. |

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
```
