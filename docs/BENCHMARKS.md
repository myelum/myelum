[myelum](../README.md) / [Documentation](README.md) / Benchmarks

# Measure the cost of a task

My local log measures how much context my agents read. The historical studies below tested specific releases. To find out whether Myelum saves you time or money, compare completed tasks on your own projects.

## Compare two runs

1. Pin the repository revision, prompt, tests, model, reasoning level and tool permissions. Run a baseline and a Myelum-assisted session from equivalent working trees. Randomize their order across repetitions.
2. Match cache conditions. Keep cold starts separate from warm sessions. Record any missing counters and unmatched runs.
3. Collect the entire session, including calls to recover omitted code, retries, tool results and output. Use [the usage meter](../adapters/meter/README.md) with a dated rate table. Keep unknown prices unpriced.
4. Apply the same independent checks to both results. Report attempts, accepted tasks, elapsed time and total cost. Divide all observed costs, including failed attempts, by the number of accepted tasks. If none pass, report that explicitly.

| Measurement | What it establishes |
| --- | --- |
| `myelum tokens` | Count of a literal input using a selected bundled tokenizer |
| `focus --stats` | Size of a local selection compared with the source |
| Provider usage | Billed input, cached input and output categories for that model |
| Matched, verified sessions | Whether the intervention helped for those tasks |

Do not sum overlapping token categories. When cached input is included in total input, subtract it before applying the uncached rate. A subscription and an equivalent API charge answer different questions.

## My December log

I took this snapshot on 17 December 2026 at 20:46 EET. I counted both sides of each comparison with `o200k_base` so I could use the same unit across agents. I didn’t run every task a second time with Myelum switched off.

| What I counted | Sessions | Reference tokens | Tokens sent | Later reads counted | Fewer tokens |
| --- | ---: | ---: | ---: | ---: | ---: |
| Codex, 14 to 17 Dec | 58 | 1,167,510 | 225,252 | 386,720 | 555,538 (47.6%) |
| Antigravity, 6 to 17 Dec | 518 | 2,497,750 | 1,780,698 | Unknown | 717,052 (28.7%) |

**Codex.** Across six projects, my counter recorded 250 entries for code reads and 11 for `resume`. For code, it uses the full file as the reference at most once per context cycle. A single request can cover several files. The counter charges the response once. The difference was 942,258 tokens (80.7%). I subtracted later reads of those files, counting overlapping passages only once per comparison. That left 555,538 tokens. The counter can only charge reads it can match to a selection.

**Antigravity.** I compared the context offered at startup with the packet the agent received. I reconstructed 473 of the 518 pairs from earlier records. I couldn’t match later reads to these packets, so the two percentages measure different things. Sessions without a pair stay out of the count.

### One day up close

On 17 December, 16 Codex entries for code reads saved 153,811 tokens after repeat reads. Two `resume` comparisons added 142 tokens. That left **153,669** fewer tokens across the 18 comparisons recorded that day.

Two Antigravity sessions with paired measurements ended that day. One started the night before. Its packet shrank from 5,163 to 4,939 tokens. The other grew from 5,272 to 5,273. Together they saved **223** tokens at startup. The day’s combined difference was **153,892** tokens, already included in the table above.

### What the difference was worth

Across the 576 sessions, the measured inputs added up to **1,272,590 fewer tokens**. Using my counter’s per-model API rates, that works out to **$5.87** if every token were uncached, **$0.61** at the input cache shares I observed per session, or **$0.29** if every token were cached.

Those are estimates. I can’t tell which omitted tokens would have hit the cache. The comparison also leaves out model output, reasoning, retries and whether the task succeeded. It can’t tell me how much my bill changed.

## Historical replay · v2.0.0

The [v2.0.0 release notes](../release-notes/2.0.0.md) describe the offline replay protocol. The split used 62 training commits and 28 held-out commits. These measures evaluate code selection and checks without a live model.

| Metric | v1.3.1 (Holdout) | v2.0.0 (Holdout) | Delta |
| --- | ---: | ---: | ---: |
| Composite `J` | 0.1704 | 0.6522 | +0.4818 |
| `impact_recall_at_10` | 0.2834 | 0.5095 | +0.2261 |
| `fault_recall_at_5` | 0.1496 | 0.7446 | +0.5950 |
| `pack_density_4k` (`fixed_4k`) | 0.2218 (0.3725) | 0.5516 (0.8080) | +0.3298 (+0.4355) |
| `antibody_catch` (FP) | 0.0000 (0/0) | 0.7500 (0/0) | +0.7500 |
| `doom_catch` (FP) | 0.0000 (0) | 1.0000 (0) | +1.0000 |
| Linux x86_64 release binary | 39.65 MB | 34.96 MB | -4.70 MB (-11.8%) |

## Reproduce the CLI measurements

The offline CLI benchmark script runs directly against this repository with `DECIDE_OFFLINE=1`, zero API keys, and zero external repositories:

```sh
cargo build --release --locked -p myelum-cli
python3 benchmarks/micro.py --bin target/release/myelum --iters 20 --warmup 2
```

---

## Historical coding study · v1.3.0

Linux x86_64 release build at `1042585`.

Machine-readable source of truth: [`benchmarks/results/v1.3.0.json`](../benchmarks/results/v1.3.0.json)

### 1. Offline CLI Latency (20 iterations, 2 warmup, `DECIDE_OFFLINE=1`)

| Command | Median | p95 | Min | v1.3.0 notes |
| --- | ---: | ---: | ---: | --- |
| `hook_match` | **0.78 ms** | 0.95 ms | 0.63 ms | Native in-process lifecycle hook |
| `ro_boot_32768` | **2.79 ms** | 3.20 ms | 2.62 ms | Strict read-only SQLite ledger open (gated `quick_check`) |
| `ro_status` | **3.59 ms** | 8.54 ms | 3.38 ms | Strict read-only status |
| `hook_preflight` | **3.60 ms** | 8.11 ms | 3.35 ms | Offline fail-closed preflight hook |
| `ro_boot_4096` | **3.66 ms** | 6.59 ms | 3.44 ms | `cl100k_base` budget-packed boot |
| `context_budget_1200` | **8.39 ms** | 9.08 ms | 7.76 ms | `has_code_skeletons_in_prelude=false` (zero duplicate target skeletons) |
| `context_budget_4000` | **8.43 ms** | 8.83 ms | 8.01 ms | `has_code_skeletons_in_prelude=false`; not like-for-like with the 12.2-13.2 ms published for v1.2.1, which predate `micro.py` |
| `preflight_offline_pack` | **8.68 ms** | 9.12 ms | 8.07 ms | Concurrent boot + blast + offline pack |

Total offline preprocessing across all 4 A/B tasks (T1-T4): **31.91 ms** (T1 3.27 ms, T2 4.74 ms, T3 7.40 ms, T4 16.50 ms; down from ~62 ms in v1.2.1).

---

### 2. Isolated 8-Model Coding A/B (T1-T4, 0% System-Prompt Confound)

#### Methodology

- **Isolated `myelum` measurement**: Both Arm A (raw files + verbose CI log) and Arm B (`myelum v1.3.0` offline `ci-slice`, `lens pack`, `context`, and read-only `memory-search`) receive the **exact same 9,407-byte system rules** (`0.0%` system-prompt confound; no extra playbooks or rules injected only into Arm B).
- **100% offline preprocessing**: Every `myelum` invocation runs with `DECIDE_OFFLINE=1` / `--offline`.
- **Single-turn, zero-tool evaluation** across 4 deterministic coding tasks (max 40.0 pts total: T1 CI failure diagnosis + live patch, T2 wire protocol security and bounds audit, T3 cross-crate verbatim path impact, T4 multi-repo architecture invariants; T5 permanently excluded).
- **Matched-pair accounting**: Prompt token deltas and API cost deltas are computed strictly across tasks where **both** Arm A and Arm B completed (`ok=true`), avoiding distortion from 0-token timeouts.

#### Results

| Model | Score A -> B (/40) | Score delta | Matched pairs | Prompt tokens (matched) | API cost A -> B (matched) | Wall A -> B |
| --- | ---: | ---: | :---: | ---: | ---: | ---: |
| Claude Sonnet 5.5 (medium) | 39.15 -> 39.15 | +0.00 | 4/4 | **-45.89%** | $0.5625 -> $0.3360 (**-40.27%**) | 37.3s -> 49.7s |
| Claude Opus 5.5 (medium) | 39.15 -> 39.15 | +0.00 | 4/4 | **-45.80%** | $1.1382 -> $0.7302 (**-35.85%**) | 49.3s -> 80.7s |
| Claude Haiku 5.5 (medium) | 39.15 -> 38.35 | -0.80 | 4/4 | **-44.79%** | $0.0329 -> $0.0233 (**-29.11%**) | 62.8s -> 81.0s |
| beam-contributor | 33.55 -> 34.35 | +0.80 | 4/4 | **-42.40%** | $0.0000 -> $0.0000 | 259.7s -> 307.9s |
| iceman-contributor-free | 35.35 -> 36.35 | +1.00 | 4/4 | **-38.62%** | $0.0000 -> $0.0000 | 188.1s -> 357.5s |
| muse-spark-1.3-contributor | 37.52 -> 37.52 | +0.00 | 4/4 | **-36.03%** | $0.0000 -> $0.0000 | 105.8s -> 211.1s |
| deepseek-v4.1-flash | 29.20 -> 28.35 | -0.85 | 3/4 | **-39.88%** | $0.0000 -> $0.0000 | 291.0s -> 359.8s |
| subq-savant-1.4-free (4.2M) | 28.35 -> 26.77 | -1.58 | 3/4 | **-39.85%** | $0.0000 -> $0.0000 | 608.1s -> 522.8s |

### Limits of the comparison

1. **Effective T4 ceiling is 9.15/10 in both arms**: no run scored higher, because the live target repo refactored `SidecarKeeper` into `SidecarConnection`, while the frozen grader still checks the legacy 0.85-point identifier. 13 of the 16 runs reached the ceiling; the others were `beam-contributor` Arm A (8.35), `subq-savant-1.4-free` Arm B (8.40) and `deepseek-v4.1-flash` Arm A (0.00: its answer could not be parsed as JSON).
2. **Timeouts on 2 OpenCode Go models**: `deepseek-v4.1-flash` hit the 300s timeout on T2 Arm B; `subq-savant-1.4-free` hit the 300s timeout on T2 in both arms.
3. **Why T2 wall time increased on Arm B despite 26% to 33% fewer prompt tokens**: Arm A received per-line numbered source files, whereas `myelum lens pack` emits block range headers (`// path:L1-L2`) without per-line numbers. For T2's line-exact security audit, models spent roughly 2x more completion/thinking tokens counting line numbers inside packed blocks (Opus 2,543 -> 6,301; Sonnet 1,537 -> 3,210; Haiku 6,258 -> 12,301). Even with that overhead, total Claude API cost still dropped **-29.1% to -40.3%**. Adding an optional `--line-numbers` flag to `myelum lens pack` is tracked for a follow-up release so line-exact audits get both input token reduction and lower completion/wall time.
