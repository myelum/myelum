#!/usr/bin/env python3
"""Build the frozen deterministic RSI replay corpus, airtight parent snapshots, and SHA-256 manifest."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any

from suites import build_frozen_suites

ORACLE_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = ORACLE_DIR.parent.parent
SNAPSHOT_ROOT = Path(
    os.environ.get("MYELUM_RSI_SNAPSHOTS", str(WORKSPACE_ROOT.parent / "myelum-wt" / "rsi-oracle-snapshots"))
)
ENGRAM_HOME = SNAPSHOT_ROOT / "engram_home"

SOURCE_REPOS: list[tuple[str, Path, int]] = [
    ("engram", Path(os.environ.get("MYELUM_RSI_ENGRAM_REPO", str(WORKSPACE_ROOT.parent / "engram"))), 35),
    ("myelum", WORKSPACE_ROOT, 30),
    ("spinor-cpu", Path(os.environ.get("MYELUM_RSI_SPINOR_REPO", str(WORKSPACE_ROOT.parent / "spinor-cpu"))), 25),
]
FROZEN_JSON_FILES = (
    "corpus_train.json",
    "corpus_holdout.json",
    "antibody_train.json",
    "antibody_holdout.json",
    "doom_loop_train.json",
    "doom_loop_holdout.json",
    "baseline.json",
)
DECL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:unsafe\s+)?(?:async\s+)?(?:const\s+)?"
    r'(?:extern\s+(?:"[^"]*"\s+)?)?(fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b'
)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
GENERIC_SYMBOLS = frozenset(
    "new default fmt from into try_from try_into clone drop deref deref_mut "
    "as_ref as_mut eq ne cmp partial_cmp hash index index_mut next iter into_iter "
    "main tests test len is_empty".split()
)


def git_env() -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    return env


def myelum_env() -> dict[str, str]:
    ENGRAM_HOME.mkdir(parents=True, exist_ok=True)
    os.chmod(ENGRAM_HOME, 0o700)
    for sub in ("xdg_config", "xdg_data", "xdg_state"):
        (ENGRAM_HOME / sub).mkdir(parents=True, exist_ok=True)
    env = git_env()
    env.update(
        {
            "ENGRAM_DATA_DIR": str(ENGRAM_HOME),
            "ENGRAM_HOME": str(ENGRAM_HOME),
            "DECIDE_OFFLINE": "1",
            "MYELUM_OFFLINE": "1",
            "MYELUM_NO_REFLEX": "1",
            "XDG_CONFIG_HOME": str(ENGRAM_HOME / "xdg_config"),
            "XDG_DATA_HOME": str(ENGRAM_HOME / "xdg_data"),
            "XDG_STATE_HOME": str(ENGRAM_HOME / "xdg_state"),
        }
    )
    return env


def run_git(repo: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        env=git_env(),
        capture_output=True,
        text=True,
        errors="replace",
        check=check,
    )


def is_prod_rs(path: str) -> bool:
    return path.endswith(".rs") and (path.startswith("src/") or "/src/" in path)


def is_test_rs(path: str) -> bool:
    return path.endswith(".rs") and (
        path.startswith("tests/") or "/tests/" in path or path.endswith("_test.rs")
    )


def extract_symbol_spans(text: str) -> list[tuple[int, int, str]]:
    """Return 1-based (start_line, end_line, name) spans for Rust fn/struct/enum/trait items."""
    lines = text.splitlines()
    n = len(lines)
    spans: list[tuple[int, int, str]] = []
    for i, line in enumerate(lines):
        m = DECL_RE.match(line)
        if not m:
            continue
        name = m.group(2)
        if len(name) < 3 or name in GENERIC_SYMBOLS:
            continue
        depth = 0
        seen_brace = False
        end = i
        for j in range(i, n):
            code = lines[j].split("//", 1)[0]
            ended_semi = False
            for ch in code:
                if ch == "{":
                    depth += 1
                    seen_brace = True
                elif ch == "}":
                    depth -= 1
                elif ch == ";" and not seen_brace:
                    end = j
                    ended_semi = True
                    break
            if ended_semi:
                break
            end = j
            if seen_brace and depth <= 0:
                break
        spans.append((i + 1, end + 1, name))
    return spans


def extract_hunk_ranges(diff_text: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for line in diff_text.splitlines():
        m = HUNK_RE.match(line)
        if not m:
            continue
        old_start = int(m.group(1))
        old_count = int(m.group(2)) if m.group(2) is not None else 1
        ranges.append((max(1, old_start), old_start + 1) if old_count == 0 else (old_start, old_start + old_count - 1))
    return ranges


def extract_edited_symbols(repo: Path, parent: str, sha: str, path: str) -> tuple[list[str], list[str]]:
    src_proc = run_git(repo, ["show", f"{parent}:{path}"], check=False)
    if src_proc.returncode != 0:
        return [], []
    spans = extract_symbol_spans(src_proc.stdout)
    all_decl = list(dict.fromkeys(name for _, _, name in spans))
    diff_out = run_git(repo, ["diff", "--unified=0", "--no-renames", parent, sha, "--", path], check=False).stdout
    hunks = extract_hunk_ranges(diff_out)
    edited = list(dict.fromkeys(name for s, e, name in spans if any(not (e < hs or s > he) for hs, he in hunks)))
    return edited, all_decl


def mine_repo_commits(repo_name: str, repo_path: Path, cap: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Mine qualifying single-parent commits and perform strict chronological 70/30 split."""
    log_out = run_git(repo_path, ["log", "--no-merges", "--format=%H\t%P\t%ct", "HEAD"]).stdout
    qualifying: list[dict[str, Any]] = []
    for line in log_out.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        sha, parent_str, ts_str = parts
        parents = parent_str.split()
        if len(parents) != 1:
            continue
        parent, ts = parents[0], int(ts_str)
        ns_out = run_git(repo_path, ["diff", "--name-status", "--no-renames", parent, sha]).stdout
        prod_existing: list[str] = []
        touched_tests: list[str] = []
        for dline in ns_out.splitlines():
            sp = dline.split("\t")
            if len(sp) < 2:
                continue
            status, rel = sp[0], sp[1]
            if is_test_rs(rel):
                touched_tests.append(rel)
            if status in ("M", "D") and is_prod_rs(rel):
                chk = run_git(repo_path, ["cat-file", "-t", f"{parent}:{rel}"], check=False)
                if chk.returncode == 0 and chk.stdout.strip() == "blob":
                    prod_existing.append(rel)
        if not (2 <= len(prod_existing) <= 10):
            continue
        numstat = run_git(repo_path, ["diff", "--numstat", "--no-renames", parent, sha]).stdout
        diff_lines = {
            sp[2]: (0 if sp[0] == "-" else int(sp[0])) + (0 if sp[1] == "-" else int(sp[1]))
            for nline in numstat.splitlines()
            if len(sp := nline.split("\t")) >= 3
        }
        seed_file = min(prod_existing, key=lambda p: (-diff_lines.get(p, 0), p))
        qualifying.append(
            {
                "id": f"{repo_name}_{sha[:12]}",
                "repo": repo_name,
                "src_repo": str(repo_path),
                "commit_sha": sha,
                "parent_sha": parent,
                "commit_ts": ts,
                "seed_file": seed_file,
                "target_files": sorted(p for p in prod_existing if p != seed_file),
                "touched_tests": sorted(set(touched_tests)),
            }
        )

    qualifying.sort(key=lambda c: (c["commit_ts"], c["commit_sha"]))
    selected = qualifying[-cap:]
    if len(selected) < 2:
        raise RuntimeError(f"Repo {repo_name} yielded too few qualifying commits: {len(selected)}")
    n_train = int(len(selected) * 0.7)
    train, holdout = selected[:n_train], selected[n_train:]
    if train[-1]["commit_ts"] > holdout[0]["commit_ts"]:
        raise RuntimeError(f"Chronological split violated for {repo_name}")
    return train, holdout


def verify_snapshot_airtight(
    snap_dir: Path, parent_sha: str, expected_count: int, forbidden_child_shas: list[str]
) -> bool:
    if not (snap_dir / ".git").exists() or (snap_dir / ".git" / "FETCH_HEAD").exists():
        return False
    head = run_git(snap_dir, ["rev-parse", "HEAD"], check=False)
    cnt = run_git(snap_dir, ["rev-list", "--all", "--count"], check=False)
    refs = run_git(snap_dir, ["show-ref"], check=False)
    if head.returncode != 0 or head.stdout.strip() != parent_sha:
        return False
    if cnt.returncode != 0 or cnt.stdout.strip() != str(expected_count):
        return False
    if refs.returncode == 0 and refs.stdout.strip():
        return False
    return all(run_git(snap_dir, ["cat-file", "-e", c], check=False).returncode != 0 for c in forbidden_child_shas)


def materialize_snapshot(
    repo_name: str, src_repo: Path, parent_sha: str, child_shas: list[str], rebuild: bool
) -> Path:
    snap_dir = SNAPSHOT_ROOT / f"{repo_name}_{parent_sha[:12]}"
    expected = int(run_git(src_repo, ["rev-list", "--count", parent_sha]).stdout.strip())
    if not rebuild and verify_snapshot_airtight(snap_dir, parent_sha, expected, child_shas):
        return snap_dir
    if snap_dir.exists():
        shutil.rmtree(snap_dir)
    snap_dir.mkdir(parents=True, exist_ok=True)
    run_git(snap_dir, ["init", "-q"])
    run_git(snap_dir, ["fetch", "-q", "--no-tags", str(src_repo), parent_sha])
    run_git(snap_dir, ["checkout", "-q", "--detach", "FETCH_HEAD"])
    fh = snap_dir / ".git" / "FETCH_HEAD"
    if fh.exists():
        fh.unlink()
    if not verify_snapshot_airtight(snap_dir, parent_sha, expected, child_shas):
        raise RuntimeError(f"Leakage check failed for snapshot {snap_dir}")
    return snap_dir


def list_snapshot_rs_files(snap_dir: Path) -> list[str]:
    out = run_git(snap_dir, ["ls-files", "--", "*.rs"]).stdout
    return sorted(p for p in out.splitlines() if p and (snap_dir / p).is_file())


def recent_snapshot_rs_files(snap_dir: Path, exclude: set[str], limit: int) -> list[str]:
    out = run_git(snap_dir, ["log", "--name-only", "--format=", "-n", "120", "HEAD"]).stdout
    picked: list[str] = []
    seen = set(exclude)
    for line in out.splitlines():
        p = line.strip()
        if p and p not in seen and p.endswith(".rs") and (snap_dir / p).is_file():
            seen.add(p)
            picked.append(p)
            if len(picked) >= limit:
                return picked
    for p in list_snapshot_rs_files(snap_dir):
        if p not in seen:
            seen.add(p)
            picked.append(p)
            if len(picked) >= limit:
                break
    return picked


def hash_sort_paths(commit_sha: str, paths: list[str]) -> list[str]:
    return sorted(set(paths), key=lambda p: hashlib.sha256(f"{commit_sha}:{p}".encode("utf-8")).hexdigest())


def enrich_case(raw: dict[str, Any], snap_dir: Path) -> dict[str, Any]:
    """Extract edited_symbols, fault_probe, and pack_distractor_callers for one commit."""
    src_repo, parent, sha = Path(raw["src_repo"]), raw["parent_sha"], raw["commit_sha"]
    seed_file, target_files, touched_tests = raw["seed_file"], raw["target_files"], raw["touched_tests"]

    seed_edited, seed_decl = extract_edited_symbols(src_repo, parent, sha, seed_file)
    target_edited_acc: list[str] = []
    all_decl_acc: list[str] = list(seed_decl)
    for tf in target_files:
        t_ed, t_decl = extract_edited_symbols(src_repo, parent, sha, tf)
        target_edited_acc.extend(t_ed)
        all_decl_acc.extend(t_decl)
    target_edited = sorted(set(target_edited_acc))
    all_decl = list(dict.fromkeys(all_decl_acc))
    edited_symbols = sorted(set(seed_edited) | set(target_edited))
    truth_set = {seed_file, *target_files}

    pack_distractors = recent_snapshot_rs_files(snap_dir, truth_set, limit=8)
    cand_syms = edited_symbols if edited_symbols else all_decl[:16]
    caller_counts: dict[str, int] = {s: 0 for s in cand_syms}
    if cand_syms:
        pat = re.compile(r"\b(?:" + "|".join(re.escape(s) for s in cand_syms) + r")\b")
        for rel in list_snapshot_rs_files(snap_dir):
            if rel in truth_set:
                continue
            try:
                content = (snap_dir / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for sym in set(pat.findall(content)):
                caller_counts[sym] += 1

    test_hits: dict[str, int] = {}
    if touched_tests and (edited_symbols or all_decl):
        pool = sorted(set(edited_symbols) | set(all_decl))
        tpat = re.compile(r"\b(?:" + "|".join(re.escape(s) for s in pool) + r")\b")
        tdiff = run_git(src_repo, ["diff", "--unified=3", "--no-renames", parent, sha, "--", *touched_tests], check=False).stdout
        for sym in tpat.findall(tdiff):
            test_hits[sym] = test_hits.get(sym, 0) + 1

    ranked_err = [s for s, _ in sorted(test_hits.items(), key=lambda kv: (-kv[1], kv[0]))]
    ranked_err += [s for s, c in sorted(caller_counts.items(), key=lambda kv: (-kv[1], kv[0])) if c > 0]
    error_symbols = list(dict.fromkeys(ranked_err))[:4]

    fault_probe: dict[str, Any] | None = None
    if touched_tests or error_symbols:
        if not error_symbols:
            error_symbols = (edited_symbols or all_decl)[:4]
        neighbors = recent_snapshot_rs_files(snap_dir, truth_set, limit=6)
        fault_probe = {
            "error_symbols": error_symbols[:4],
            "candidate_files": hash_sort_paths(sha, [seed_file, *target_files, *neighbors]),
            "touched_test": bool(touched_tests),
        }

    return {
        "id": raw["id"],
        "repo": raw["repo"],
        "commit_sha": sha,
        "parent_sha": parent,
        "commit_ts": raw["commit_ts"],
        "snapshot_dir": snap_dir.name,
        "seed_file": seed_file,
        "target_files": target_files,
        "edited_symbols": edited_symbols,
        "seed_edited_symbols": sorted(set(seed_edited)),
        "target_edited_symbols": target_edited,
        "fault_probe": fault_probe,
        "pack_distractor_callers": pack_distractors,
    }


def index_snapshots(bin_path: Path, snap_dirs: list[Path]) -> None:
    env = myelum_env()
    for snap in snap_dirs:
        p = subprocess.run([str(bin_path), "memory", "init", "--root", str(snap)], env=env, capture_output=True, text=True, check=False)
        if p.returncode != 0:
            raise RuntimeError(f"myelum memory init failed for {snap}: {p.stderr or p.stdout}")

    def _index_one(snap: Path) -> None:
        p = subprocess.run([str(bin_path), "memory", "--root", str(snap), "index", "--all"], env=env, capture_output=True, text=True, check=False)
        if p.returncode != 0 or not json.loads(p.stdout).get("ok"):
            raise RuntimeError(f"myelum memory index failed for {snap}: {p.stderr or p.stdout}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_index_one, snap_dirs))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_oracle_manifest() -> Path:
    py_files = sorted(p.name for p in ORACLE_DIR.glob("*.py"))
    json_files = sorted(name for name in FROZEN_JSON_FILES if (ORACLE_DIR / name).is_file())
    entries = [f"{sha256_file(ORACLE_DIR / name)}  {name}" for name in [*py_files, *json_files]]
    mpath = ORACLE_DIR / "ORACLE.sha256"
    mpath.write_text("\n".join(entries) + "\n", encoding="utf-8")
    return mpath


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build frozen RSI replay oracle corpus.")
    parser.add_argument("--bin", type=Path, help="Path to compiled myelum binary.")
    parser.add_argument("--rebuild-snapshots", action="store_true", help="Force re-materialization.")
    parser.add_argument("--update-manifest", action="store_true", help="Refresh ORACLE.sha256 only.")
    args = parser.parse_args()

    if args.update_manifest:
        print(f"Updated {write_oracle_manifest()}")
        return 0
    if not args.bin or not args.bin.is_file():
        print("error: --bin must point to a compiled myelum executable", file=sys.stderr)
        return 2

    t0 = time.monotonic()
    SNAPSHOT_ROOT.mkdir(parents=True, exist_ok=True)
    all_train_raw: list[dict[str, Any]] = []
    all_holdout_raw: list[dict[str, Any]] = []
    for repo_name, repo_path, cap in SOURCE_REPOS:
        tr, ho = mine_repo_commits(repo_name, repo_path, cap)
        all_train_raw.extend(tr)
        all_holdout_raw.extend(ho)
        print(f"Mined {repo_name}: train={len(tr)} holdout={len(ho)} (total={len(tr)+len(ho)})")

    snap_jobs: dict[tuple[str, str], tuple[Path, list[str]]] = {}
    for raw in [*all_train_raw, *all_holdout_raw]:
        key = (raw["repo"], raw["parent_sha"])
        snap_jobs.setdefault(key, (Path(raw["src_repo"]), []))[1].append(raw["commit_sha"])

    print(f"Materializing {len(snap_jobs)} unique airtight parent snapshots...")
    snap_paths: dict[tuple[str, str], Path] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for key, spath in pool.map(
            lambda item: (item[0], materialize_snapshot(item[0][0], item[1][0], item[0][1], item[1][1], args.rebuild_snapshots)),
            snap_jobs.items(),
        ):
            snap_paths[key] = spath

    unique_snaps = sorted(snap_paths.values())
    print(f"Registering & indexing {len(unique_snaps)} snapshots into {ENGRAM_HOME}...")
    index_snapshots(args.bin.resolve(), unique_snaps)

    print("Extracting deterministic ground truth (symbols, fault probes, distractors)...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        train_cases = list(pool.map(lambda r: enrich_case(r, snap_paths[(r["repo"], r["parent_sha"])]), all_train_raw))
        holdout_cases = list(pool.map(lambda r: enrich_case(r, snap_paths[(r["repo"], r["parent_sha"])]), all_holdout_raw))

    write_json(ORACLE_DIR / "corpus_train.json", {"version": 1, "split": "train", "cases": train_cases})
    write_json(ORACLE_DIR / "corpus_holdout.json", {"version": 1, "split": "holdout", "cases": holdout_cases})
    for fname, items in build_frozen_suites().items():
        write_json(ORACLE_DIR / fname, {"version": 1, "split": "train" if "train" in fname else "holdout", "cases": items})

    mpath = write_oracle_manifest()
    tr_fp = sum(1 for c in train_cases if c["fault_probe"] is not None)
    ho_fp = sum(1 for c in holdout_cases if c["fault_probe"] is not None)
    print(
        f"Built oracle in {time.monotonic() - t0:.1f}s: train={len(train_cases)} (fault_probes={tr_fp}), "
        f"holdout={len(holdout_cases)} (fault_probes={ho_fp}), manifest={mpath}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
