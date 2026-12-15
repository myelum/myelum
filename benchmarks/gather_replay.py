"""Offline replay of a short read, an unchanged read and line-shifting edits.

Pass two binaries and trusted regular UTF-8 source files. Each test uses up
to the first 64 lines in an isolated folder. Only numeric results and file
extensions are reported. No provider, repository edits or usage logs.
"""

import argparse
import json
import os
import re
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def reconstruct(packet, original):
    """Expand receipt references against the original and check every boundary."""
    it = iter(packet.decode().split("\n")[:-1])
    assert next(it).startswith("@ ")
    result = []
    for line in it:
        match = re.fullmatch(r"(= )?(\d+):(\d+)(?: <- (\d+):(\d+))?", line)
        assert match
        seen, first, last, old, end = match.groups()
        start = int(first) - 1
        assert start == len(result) and start < int(last)
        if seen:
            selected = original[int(old or first) - 1:int(end or last)]
            assert len(selected) == int(last) - start
            result.extend(selected)
        else:
            assert old is None
            result.extend(next(it) for _ in range(int(last) - start))
    return result


def compare(bins, src, runs, worker):
    if src.is_symlink() or not src.is_file() or src.stat().st_size > 1024 * 1024:
        raise ValueError("use a regular source up to 1 MiB")
    original = src.read_text(encoding="utf-8").splitlines()[:64]
    if len(original) < 16:
        raise ValueError("use at least 16 source lines")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        file = root / ("sample" + src.suffix)
        base = dict(os.environ, DECIDE_OFFLINE="1", MYELUM_ACCELERATE=str(int(worker)),
                    XDG_STATE_HOME=tmp, XDG_RUNTIME_DIR=tmp, HOME=tmp)
        envs = []
        for n in range(2):
            runtime = root / str(n)
            runtime.mkdir(mode=0o700)
            envs.append(dict(base, XDG_RUNTIME_DIR=str(runtime)))

        def read(n, limit, *args):
            start = time.perf_counter_ns()
            p = subprocess.run(
                [bins[n], "--offline", "gather", f"{file.name}:1-{limit}", *args],
                cwd=root, env=envs[n], capture_output=True, timeout=15,
            )
            elapsed = (time.perf_counter_ns() - start) / 1e6
            if p.returncode:
                raise RuntimeError(f"reader failed with code {p.returncode}")
            return p.stdout, p.stderr, elapsed

        def write(lines):
            file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        write(original)
        samples = [[], []]
        for k in range(runs + 1):
            pair = {}
            for n in ([0, 1] if k % 2 == 0 else [1, 0]):
                output, _, elapsed = read(n, 16, "--no-cache")
                pair[n] = output
                if k:
                    samples[n].append(elapsed)
            assert pair[0] == pair[1] and reconstruct(pair[1], []) == original[:16]

        counts = {}
        for case, lines in [
            ("unchanged", original),
            ("insert", ["added"] + original),
            ("delete", original[1:]),
            ("middle", original[:17] + ["added"] + original[17:]),
        ]:
            write(original)
            for n in range(2):
                out, _, _ = read(n, len(original), "--session", case + str(n))
                assert reconstruct(out, []) == original
            write(lines)
            tokens = []
            for n in range(2):
                out, meta, _ = read(n, len(lines), "--session", case + str(n), "--stats")
                assert reconstruct(out, original) == lines
                stats = json.loads(meta)
                assert stats["saved"] and stats["tokenizer"] == "o200k_base"
                tokens.append(stats["emitted_tokens"])
            counts[case] = tokens
        return dict(language=src.suffix, worker=worker, pairs=runs,
                    median_ms=[round(statistics.median(v), 3) for v in samples],
                    reread_tokens=counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("sources", type=Path, nargs="+")
    parser.add_argument("--runs", type=int, default=15)
    parser.add_argument("--worker", action="store_true")
    args = parser.parse_args()
    if not __debug__ or args.runs < 1:
        parser.error("requires assertions and at least one pair")
    bins = [b.resolve(strict=True) for b in (args.old, args.new)]
    print(json.dumps([compare(bins, p, args.runs, args.worker) for p in args.sources]))


if __name__ == "__main__":
    main()
