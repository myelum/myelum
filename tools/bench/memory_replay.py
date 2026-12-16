"""Offline paired benchmark. Pass two portable release binaries, baseline first."""
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time


def replay(root, binaries, pairs, with_test):
    repo = root / "repo"
    repo.mkdir()
    env = dict(PATH=os.environ["PATH"], HOME=str(root), ENGRAM_DATA_DIR=str(root / "ledger"),
               DECIDE_OFFLINE="1", MYELUM_ACCELERATE="0", GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="admin", GIT_AUTHOR_EMAIL="admin@localhost",
               GIT_COMMITTER_NAME="admin", GIT_COMMITTER_EMAIL="admin@localhost")

    def run(*args, stdin=b""):
        return subprocess.run(args, cwd=repo, env=env, input=stdin, capture_output=True,
                              timeout=30, check=True).stdout

    def cli(index, *args):
        return run(binaries[index], "--offline", *args)

    run("git", "init", "-q", "-b", "main")
    src = repo / "lib.rs"
    src.write_bytes(b"pub fn run() {}\n")
    if with_test:
        (repo / "Cargo.toml").write_text('[package]\nname="sample"\nversion="1.0.0"\n[lib]\npath="lib.rs"\n')
        (repo / "tests").mkdir()
        (repo / "tests/check.rs").write_text("#[test] fn check() { sample::f100(0); }\n")
    run("git", "add", ".")
    run("git", "commit", "-qm", "seed")
    cli(0, "memory", "init")
    cli(0, "memory", "remember", "--kind", "invariant", "--pin", "--title", "Policy",
        "--text", "Keep outputs deterministic")
    cli(0, "memory", "handoff-save", "--summary", "Checkpoint ready", "--branch", "main",
        "--next-step", "Confirm output order", "--file", "lib.rs", "--checks-json",
        '[{"name":"build","outcome":"pass","files":["lib.rs"]}]')
    for count in (1, 256, 4096):
        src.write_text("".join(f"pub fn f{i}(value: i32) -> i32 {{ value + {i} }}\n"
                               for i in range(count)), encoding="utf-8")
        size = len(run("git", "diff", "HEAD"))
        commands = [("verify", "--json")]
        if not with_test:
            commands += [("resume", "--risk"), ("resume",)]
        for args in commands:
            elapsed = [[], []]
            oracle = cli(0, *args)
            if args[0] == "resume":
                for marker in (b"Keep outputs deterministic", b"Checkpoint ready",
                               b"Confirm output order", b"changed lib.rs", b"recheck"):
                    assert marker in oracle, marker
            else:
                data = json.loads(oracle)
                assert data["advisory"]
                assert data["plan"]["matches"] == int(with_test and count > 100)
            if pairs == 0:
                # Linux-only diagnostic. Keep allocator interposition out of timed trials.
                diag = dict(env, LD_PRELOAD="/usr/lib/libjemalloc.so.2",
                            MALLOC_CONF="tcache:false,stats_print:true,stats_print_opts:J")
                totals = []
                for binary in binaries:
                    proc = subprocess.run([binary, "--offline", *args], env=diag, cwd=repo,
                                          timeout=30, check=True, capture_output=True)
                    assert proc.stdout == oracle
                    arenas = json.loads(proc.stderr)["jemalloc"]["stats.arenas"]
                    totals.append(sum(a[k]["nrequests"] for key, a in arenas.items()
                                      if key.isdigit() for k in ("small", "large")))
                print(json.dumps(dict(diff_bytes=size, args=args, with_test=with_test,
                                      allocator_requests=totals)))
                continue
            for i in range(pairs + 2):
                for index in ((0, 1) if i % 2 == 0 else (1, 0)):
                    start = time.perf_counter_ns()
                    out = cli(index, *args)
                    ms = (time.perf_counter_ns() - start) / 1e6
                    assert out == oracle, (args, i, index)
                    if i >= 2:
                        elapsed[index].append(ms)
            med = [round(statistics.median(v), 3) for v in elapsed]
            p95 = [round(statistics.quantiles(v, n=100, method="inclusive")[94], 3)
                   for v in elapsed]
            print(json.dumps(dict(diff_bytes=size, args=args, pairs=pairs, with_test=with_test, median_ms=med,
                                  p95_ms=p95, output_bytes=len(oracle))), flush=True)


if __name__ == "__main__":
    for has_test in (False, True):
        with tempfile.TemporaryDirectory() as tmp:
            replay(Path(tmp), [str(Path(p).resolve()) for p in sys.argv[1:3]],
                   int(sys.argv[3]) if len(sys.argv) > 3 else 31, has_test)
