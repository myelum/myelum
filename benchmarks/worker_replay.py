"""Measure full offline CLI reads on two related, trusted source files per pair.

Usage: python3 benchmarks/worker_replay.py old new --pair a.py:foo b.py:bar
Only aggregate metrics leave the temporary workspace. No model or network calls.
"""

import argparse
import json
import math
import os
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def run(root, binary, state, runtime, warm, args, session):
    start = time.perf_counter_ns()
    proc = subprocess.run(
        [binary, "--offline", "gather", "--stats", "--session", session, *args],
        cwd=root,
        env=dict(
            os.environ,
            DECIDE_OFFLINE="1",
            MYELUM_ACCELERATE=str(int(warm)),
            XDG_RUNTIME_DIR=str(runtime),
            XDG_STATE_HOME=str(state),
        ),
        capture_output=True,
        timeout=15,
    )
    ms = (time.perf_counter_ns() - start) / 1e6
    if proc.returncode:
        raise RuntimeError(f"reader failed with code {proc.returncode}")
    stats = json.loads(proc.stderr)
    assert stats["saved"] and not stats["misses"]
    return proc.stdout, stats, ms


def metrics(values):
    def percentile(q):
        return round(sorted(values)[math.ceil(len(values) * q) - 1], 3)

    return dict(p50=round(statistics.median(values), 3), p95=percentile(.95),
                p99=percentile(.99))


def replay(pair, binaries, runs):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        src = base / "src"
        src.mkdir()
        queries = []
        for item in pair:
            name, key = item.rsplit(":", 1)
            p = Path(name)
            if not p.is_file() or p.is_symlink() or (src / p.name).exists():
                raise ValueError("use distinct, regular source files")
            (src / p.name).write_bytes(p.read_bytes())
            queries.append(f"{p.name}:{key}")

        def read(b, fresh=True):
            flags = ["--fresh"] if fresh else []
            return run(src, binaries[b], base / str(b), base, b, flags + queries, "pair")

        samples = [[], []]
        cold = []
        for i in range(runs + 1):
            values = {}
            for arm in ([0, 1] if i % 2 == 0 else [1, 0]):
                output, stats, ms = read(arm)
                values[arm] = output
                if arm:
                    assert stats["compute"]["worker"]
                    assert stats["compute"]["index_hits"] == (2 if i else 0)
                    assert stats["compute"]["parses"] == (0 if i else 2)
                if i:
                    samples[arm].append(ms)
                else:
                    cold.append(round(ms, 3))
            assert values[0] == values[1] and values[0]

        repeat = [read(i, False) for i in range(2)]
        assert repeat[0][0] == repeat[1][0]
        assert all(r[1]["sent_lines"] == 0 for r in repeat)
        a, b = map(metrics, samples)
        return dict(language=Path(pair[0].rsplit(":", 1)[0]).suffix,
                    pairs=runs, first_ms=cold, old_ms=a, new_ms=b,
                    median_ratio=round(a["p50"] / b["p50"], 2),
                    warm_index_hits=2 * runs, repeat_new_lines=0,
                    payload_tokens=stats["emitted_tokens"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--pair", action="append", nargs=2, required=True)
    parser.add_argument("--runs", type=int, default=35)
    opts = parser.parse_args()
    if not __debug__ or opts.runs < 1:
        parser.error("requires assertions and at least one pair")
    bins = [opts.old.resolve(strict=True), opts.new.resolve(strict=True)]
    print(json.dumps([replay(p, bins, opts.runs) for p in opts.pair], indent=2))


if __name__ == "__main__":
    main()
