"""Unix only. Compare verified warm symbol reads on two portable binaries."""
from pathlib import Path
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time


def replay(root, binaries, pairs):
    source = root / "lib.rs"
    for count in (32, 1024, 4096):
        base = "".join(f"pub fn function_{i}() -> u32 {{ {i} }}\n" for i in range(count))
        source.write_text(base)
        elapsed = [[], []]
        for i in range(pairs + 2):
            for index in ((0, 1) if i % 2 == 0 else (1, 0)):
                env = dict(PATH=os.environ["PATH"], HOME=str(root), XDG_RUNTIME_DIR=str(root),
                           DECIDE_OFFLINE="1", MYELUM_ACCELERATE="1")
                cmd = [binaries[index], "--offline", "gather", "--stats", "--fresh",
                       "--session", f"replay-{index}", "lib.rs:function_0"]
                start = time.perf_counter_ns()
                run = subprocess.run(cmd, cwd=root, env=env, capture_output=True,
                                     timeout=20, check=True)
                ms = (time.perf_counter_ns() - start) / 1e6
                result = json.loads(run.stderr)
                assert result["compute"]["index_hits"] == int(i > 0), result
                assert result["compute"]["worker"]
                if not i and not index:
                    oracle = run.stdout
                assert run.stdout == oracle and b"function_0" in run.stdout
                if i >= 2:
                    elapsed[index].append(ms)
        print(json.dumps(dict(declarations=count, pairs=pairs,
                              median_ms=[round(statistics.median(v), 3) for v in elapsed],
                              p95_ms=[round(statistics.quantiles(v, n=100, method="inclusive")[94], 3)
                                      for v in elapsed])))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        replay(Path(tmp).resolve(), [str(Path(p).resolve()) for p in sys.argv[1:3]],
               int(sys.argv[3]) if len(sys.argv) > 3 else 31)
