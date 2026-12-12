#!/usr/bin/env python3
"""Portable Claude Code SessionStart ELR hook (standalone, zero vendor dependencies).

Runs read-only `engram boot`, optionally prunes noisy boot packets via `decide rerank-engram`
with D911/D912 fail-closed validation, respects `ENGRAM_RERANK_DISABLE=1`, `DECIDE_OFFLINE=1`,
and per-repo `.engram/no-egress` sentinels, exports validated `ENGRAM_SESSION` and
`ENGRAM_HARNESS=claude-code` to `CLAUDE_ENV_FILE`, and emits Claude Code
`hookSpecificOutput.additionalContext` with the concise memory verification rule.
Always fails safe (valid JSON + exit 0).
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any

DEFAULT_RERANK_MIN_HOT = 8
DEFAULT_RERANK_TOP_K = 6
TINY_DIFF_MAX_LINES = 100
TINY_DIFF_MAX_FILES = 4
TINY_DIFF_TOP_K = 4
RERANK_TIMEOUT_MS = 2500

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
MAX_STDIN_BYTES = 65536
MAX_WARNING_DETAIL_CHARS = 200
FALLBACK_SUFFIX = "; fell back to unpruned engram boot"

# Claude Code keeps a hook's `additionalContext` whole up to 10,000 UTF-16 code units. A longer
# string is saved to a file and the model only gets a 2,000 character preview, with no setting to
# raise the cap (hooks reference, "JSON output"). The whole block, wrapper included, stays under it.
MAX_CONTEXT_UNITS = 9_600
HANDOFF_SUMMARY_CHARS = 1_500
HANDOFF_STEP_CHARS = 400
MAX_NAMED_OMISSIONS = 8
MAX_NAMED_ID_CHARS = 32
VERDICT_TAG_RE = re.compile(r"`?\[(safe|owner)\b[^\]]*\]`?", re.IGNORECASE)

VERIFICATION_RULE = (
    "Verification rule: memories are leads, not live truth — verify exact file paths, "
    "line numbers, symbols, and specific test names in source (`engram outline`/`rg`) "
    "before citing; never substitute a generic test command from a memory when specific "
    "tests are needed. Keep `engram-lens` opt-in for large files, noisy build/test logs, "
    "PDFs, or HTTP probes."
)


def _is_executable_file(path: pathlib.Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _is_unified_myelum_bin(path: str) -> bool:
    base = os.path.basename(path).lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base in ("myelum", "myelum-offline")


def _resolve_override(env_var: str) -> str | None:
    override = os.environ.get(env_var, "").strip()
    if not override:
        return None
    resolved = shutil.which(override)
    if resolved:
        return resolved
    candidate = pathlib.Path(override).expanduser()
    return str(candidate) if _is_executable_file(candidate) else None


def find_bin(name: str, env_var: str | None = None) -> str | None:
    """Locate a binary via optional env override, PATH, ~/.local/bin, or ~/.cargo/bin."""
    if env_var and os.environ.get(env_var, "").strip():
        return _resolve_override(env_var)

    found = shutil.which(name)
    if found:
        return found

    home = pathlib.Path.home()
    for directory in (home / ".local" / "bin", home / ".cargo" / "bin"):
        candidate = directory / name
        if _is_executable_file(candidate):
            return str(candidate)
    return None


def find_engram_bin() -> str | None:
    """Locate `myelum` first (falling back to legacy `engram`), honoring MYELUM_BIN/ENGRAM_BIN."""
    if os.environ.get("MYELUM_BIN", "").strip():
        return _resolve_override("MYELUM_BIN")
    if os.environ.get("ENGRAM_BIN", "").strip():
        return _resolve_override("ENGRAM_BIN")
    return find_bin("myelum") or find_bin("engram")


def find_decide_bin() -> str | None:
    """Locate `myelum` first (falling back to legacy `decide`), honoring DECIDE_BIN/MYELUM_BIN."""
    if os.environ.get("DECIDE_BIN", "").strip():
        return _resolve_override("DECIDE_BIN")
    if os.environ.get("MYELUM_BIN", "").strip():
        return _resolve_override("MYELUM_BIN")
    return find_bin("myelum") or find_bin("decide")


def has_no_egress_sentinel(cwd: str) -> bool:
    """Return True if cwd or any ancestor up to the enclosing git root has `.myelum/no-egress` or `.engram/no-egress`."""
    try:
        current = pathlib.Path(cwd).expanduser().resolve()
    except OSError:
        return False
    if not current.is_dir():
        return False
    for directory in (current, *current.parents):
        if (directory / ".myelum" / "no-egress").exists() or (directory / ".engram" / "no-egress").exists():
            return True
        if (directory / ".git").exists():
            break
    return False


def _summarize_diagnostic(text: str) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= MAX_WARNING_DETAIL_CHARS:
        return collapsed
    return collapsed[:MAX_WARNING_DETAIL_CHARS] + "..."


def _emit_rerank_warning(message: str) -> None:
    print(f"[engram-elr-context] {message}", file=sys.stderr)


def _parse_env_int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _parse_stat_int(stats: dict[str, Any], key: str, default: int) -> int | None:
    val = stats.get(key)
    if val is None:
        return default
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return max(0, val)
    if isinstance(val, float) and val.is_integer():
        return max(0, int(val))
    return None


def _is_valid_engram_v1_packet(packet: Any) -> bool:
    if not isinstance(packet, dict):
        return False
    version = packet.get("v")
    if type(version) is not int or version != 1 or packet.get("ok") is not True:
        return False
    data = packet.get("data")
    if not isinstance(data, dict):
        return False
    hot = data.get("hot")
    return isinstance(hot, list) and all(isinstance(item, dict) for item in hot)


def git_dirty_context(root: str) -> tuple[list[str], int]:
    """Return (changed_files, changed_lines) for uncommitted tracked edits, best effort."""
    try:
        proc = subprocess.run(
            ["git", "-C", root, "diff", "--numstat", "HEAD"],
            capture_output=True, text=True, timeout=1.5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [], 0
    if proc.returncode != 0 or not proc.stdout.strip():
        return [], 0
    files: list[str] = []
    total_lines = 0
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        if parts[0].isdigit():
            total_lines += int(parts[0])
        if parts[1].isdigit():
            total_lines += int(parts[1])
        files.append(parts[2])
    return files, total_lines


def build_rerank_task(
    hook_input: dict[str, Any], boot_json: dict[str, Any], changed_files: list[str],
) -> str:
    """Build a concise task hint for `decide rerank-engram` from prompt, dirty files, and handoff."""
    parts: list[str] = []
    for key in ("prompt", "userPrompt", "initialPrompt"):
        val = hook_input.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip()[:400])
            break
    if changed_files:
        parts.append("Changed files: " + ", ".join(changed_files[:12]))
    handoff = boot_json.get("data", {}).get("latestHandoff")
    if isinstance(handoff, dict):
        story = handoff.get("story")
        if isinstance(story, str) and story.strip():
            parts.append("Story: " + story.strip()[:80])
        branch = handoff.get("branch")
        if isinstance(branch, str) and branch.strip() and branch.strip() not in {"main", "master", "HEAD", "dev", "develop"}:
            parts.append("Branch: " + branch.strip()[:80])
        summary = handoff.get("summary")
        if isinstance(summary, str) and summary.strip():
            parts.append("Handoff: " + summary.strip()[:240])
        next_steps = handoff.get("nextSteps")
        if isinstance(next_steps, list):
            steps_txt = "; ".join(str(s).strip() for s in next_steps[:3] if str(s).strip())
            if steps_txt:
                parts.append("Next steps: " + steps_txt[:240])
    return " | ".join(parts)[:800]


def estimate_boot_tokens(raw_json_text: str) -> int:
    try:
        parsed = json.loads(raw_json_text)
        usage = parsed.get("data", {}).get("budget", {})
        if isinstance(usage, dict) and isinstance(usage.get("usedTokens"), int):
            return usage["usedTokens"]
    except json.JSONDecodeError:
        pass
    return max(1, len(raw_json_text) // 4)


def _record_warning(raw_boot: str, meta: dict[str, Any], warning: str) -> tuple[str, dict[str, Any]]:
    _emit_rerank_warning(warning)
    meta["warning"] = warning
    return raw_boot, meta


def _parse_validated_rerank(
    stdout: str, hot_total: int,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    """Validate `decide rerank-engram` JSON under D911/D912 fail-closed rules."""
    if not stdout or not stdout.strip():
        return None, None, f"WARNING: decide rerank-engram returned empty stdout{FALLBACK_SUFFIX}"
    try:
        decoded = json.loads(stdout)
    except json.JSONDecodeError as exc:
        detail = _summarize_diagnostic(str(exc))
        return None, None, f"WARNING: decide rerank-engram emitted invalid JSON ({detail}){FALLBACK_SUFFIX}"
    if not isinstance(decoded, dict):
        return None, None, f"WARNING: decide rerank-engram emitted non-object JSON{FALLBACK_SUFFIX}"
    if decoded.get("ok") is not True:
        detail = _summarize_diagnostic(str(decoded.get("error") or "ok is not true"))
        return None, None, f"WARNING: decide rerank-engram returned non-ok response ({detail}){FALLBACK_SUFFIX}"

    raw_stats = decoded.get("stats")
    if raw_stats is not None and not isinstance(raw_stats, dict):
        return None, None, f"WARNING: decide rerank-engram returned malformed stats{FALLBACK_SUFFIX}"
    stats: dict[str, Any] = raw_stats if isinstance(raw_stats, dict) else {}

    stats_error = stats.get("error")
    has_stats_error = (isinstance(stats_error, str) and bool(stats_error.strip())) or (
        stats_error is not None and not isinstance(stats_error, str)
    )
    if (
        stats.get("offline") is True
        and isinstance(stats_error, str)
        and stats_error.strip().startswith(("egress denied", "offline mode"))
    ):
        return None, None, None
    if stats.get("fallback_used") is True or has_stats_error:
        detail = _summarize_diagnostic(str(stats_error or "fallback_used=true"))
        return None, None, f"WARNING: decide rerank-engram used fallback ({detail}){FALLBACK_SUFFIX}"

    packet = decoded.get("packet")
    if not _is_valid_engram_v1_packet(packet):
        msg = (
            "WARNING: decide rerank-engram returned an invalid packet envelope "
            f"(expected integer v == 1, ok == true, object-only data.hot list){FALLBACK_SUFFIX}"
        )
        return None, None, msg

    rerank_ms = _parse_stat_int(stats, "latency_ms", 0)
    hot_kept = _parse_stat_int(stats, "kept", len(packet["data"]["hot"]))
    hot_total_stat = _parse_stat_int(stats, "total_hot", hot_total)
    if rerank_ms is None or hot_kept is None or hot_total_stat is None:
        return None, None, f"WARNING: decide rerank-engram returned non-numeric stats{FALLBACK_SUFFIX}"

    backend = "offline_rust" if stats.get("offline") is True else str(stats.get("provider") or "openrouter")
    model_raw = stats.get("model")
    model = model_raw.strip() if isinstance(model_raw, str) and model_raw.strip() else None
    parsed_meta: dict[str, Any] = {
        "rerank_ms": rerank_ms,
        "hot_kept": hot_kept,
        "hot_total": hot_total_stat,
        "backend": backend,
        "model": model,
    }
    return packet, parsed_meta, None


def maybe_rerank_boot(
    raw_boot: str,
    boot_json: dict[str, Any],
    task_hint: str,
    decide_bin: str | None,
    *,
    cwd: str | None = None,
    tiny_diff: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Run optional `decide rerank-engram` with zero-egress guards and D911/D912 fail-closed checks."""
    hot = boot_json.get("data", {}).get("hot")
    hot_total = len(hot) if isinstance(hot, list) else 0
    meta: dict[str, Any] = {
        "reranked": False, "rerank_ms": 0,
        "hot_kept": hot_total, "hot_total": hot_total, "warning": None,
    }
    if (
        os.environ.get("ENGRAM_RERANK_DISABLE") == "1"
        or os.environ.get("DECIDE_OFFLINE") == "1"
        or os.environ.get("MYELUM_OFFLINE") == "1"
        or os.environ.get("ENGRAM_RERANK_OFFLINE") == "1"
        or os.environ.get("MYELUM_NO_REFLEX") == "1"
        or (cwd is not None and has_no_egress_sentinel(cwd))
    ):
        return raw_boot, meta

    min_hot = _parse_env_int("ENGRAM_RERANK_MIN_HOT", DEFAULT_RERANK_MIN_HOT, minimum=0)
    if not decide_bin or hot_total <= min_hot or not task_hint.strip():
        return raw_boot, meta

    default_k = TINY_DIFF_TOP_K if tiny_diff else DEFAULT_RERANK_TOP_K
    prefix = [decide_bin, "decide"] if _is_unified_myelum_bin(decide_bin) else [decide_bin]
    cmd = [
        *prefix, "rerank-engram", "--require-stored-consent", "--boot-json", "-", "--task", task_hint,
        "--top-k", str(_parse_env_int("ENGRAM_RERANK_TOP_K", default_k, minimum=1)),
        "--min-score", str(_parse_env_int("ENGRAM_RERANK_MIN_SCORE", 1, minimum=0)),
        "--timeout-ms", str(_parse_env_int("ENGRAM_RERANK_TIMEOUT_MS", RERANK_TIMEOUT_MS, minimum=100)),
        "--compact",
    ]
    run_env = dict(os.environ)
    run_env["MYELUM_HOOK_CONTEXT"] = "1"
    run_kwargs: dict[str, Any] = {
        "input": raw_boot,
        "capture_output": True,
        "text": True,
        "timeout": 4.5,
        "check": False,
        "env": run_env,
    }
    if cwd is not None:
        run_kwargs["cwd"] = cwd
        run_env["PWD"] = cwd
    try:
        proc = subprocess.run(cmd, **run_kwargs)
    except (OSError, subprocess.SubprocessError) as exc:
        detail = _summarize_diagnostic(str(exc))
        return _record_warning(raw_boot, meta, f"WARNING: decide rerank-engram failed ({detail}){FALLBACK_SUFFIX}")

    if proc.returncode != 0:
        detail = _summarize_diagnostic(proc.stderr or proc.stdout or "no diagnostic output")
        return _record_warning(
            raw_boot, meta, f"WARNING: decide rerank-engram exited {proc.returncode} ({detail}){FALLBACK_SUFFIX}",
        )
    if proc.stderr and proc.stderr.strip():
        _emit_rerank_warning(_summarize_diagnostic(proc.stderr))

    packet, parsed_stats, warning = _parse_validated_rerank(proc.stdout, hot_total)
    if warning:
        return _record_warning(raw_boot, meta, warning)
    if packet is None or parsed_stats is None:
        return raw_boot, meta

    meta.update({"reranked": True, **parsed_stats})
    return json.dumps(packet, separators=(",", ":")), meta


def utf16_len(text: str) -> int:
    """Length as Claude Code measures it (a JavaScript string length)."""
    return len(text.encode("utf-16-le", errors="surrogatepass")) // 2


def _clip_utf16(text: str, max_units: int) -> str:
    """Return the longest prefix of `text` fitting within `max_units` UTF-16 code units."""
    if max_units <= 0:
        return ""
    if utf16_len(text) <= max_units:
        return text
    units = 0
    for idx, ch in enumerate(text[:max_units]):
        units += 2 if ord(ch) > 0xFFFF else 1
        if units > max_units:
            return text[:idx]
    return text[:max_units]


def _compact_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _clip_summary(text: str) -> str:
    """Shorten a handoff summary, keeping a trailing `Full handoff: <path>` line."""
    if len(text) <= HANDOFF_SUMMARY_CHARS:
        return text
    last = text.rstrip().rsplit("\n", 1)[-1]
    tail = f"\n{last}" if last.startswith("Full handoff: ") and len(last) < HANDOFF_STEP_CHARS else ""
    return text[: HANDOFF_SUMMARY_CHARS - len(tail)] + " [...cut]" + tail


def _clip_step(text: str) -> str:
    """Shorten a next step without losing its verdict tag (`[owner]` wins over `[safe]`)."""
    if len(text) <= HANDOFF_STEP_CHARS:
        return text
    verdicts = {verdict.lower() for verdict in VERDICT_TAG_RE.findall(text)}
    tag = " [owner]" if "owner" in verdicts else " [safe]" if verdicts else ""
    return VERDICT_TAG_RE.sub("", text).strip()[:HANDOFF_STEP_CHARS] + " [...cut]" + tag


def _clip_handoff(handoff: dict[str, Any]) -> dict[str, Any]:
    clipped = dict(handoff)
    if isinstance(clipped.get("summary"), str):
        clipped["summary"] = _clip_summary(clipped["summary"])
    if isinstance(clipped.get("nextSteps"), list):
        clipped["nextSteps"] = [_clip_step(str(step)) for step in clipped["nextSteps"]]
    return clipped


def _trim_note(root: str, shown: int, total: int, missing_ids: list[str]) -> str:
    note = (
        f"Packet trimmed to fit the hook limit: {shown} of {total} hot memories shown, pinned and "
        f"invariant first. Run `engram --root {root} --read-only boot` to read what was left out."
    )
    if missing_ids:
        names = ", ".join(_clip_utf16(item, MAX_NAMED_ID_CHARS) for item in missing_ids[:MAX_NAMED_OMISSIONS])
        extra = len(missing_ids) - MAX_NAMED_OMISSIONS
        note += f" Omitted pinned or invariant: {names}{f' (+{extra} more)' if extra > 0 else ''}."
    return note


def _pack_trimmed_data(
    trimmed: dict[str, Any], data: dict[str, Any], hot: list[dict[str, Any]], packet_room: int,
) -> tuple[bool, list[str]]:
    """Admit entries whole by priority within `packet_room`; return `(fits, omitted_priority_ids)`."""
    kept = trimmed["data"]
    priority = [r for r in hot if r.get("pinned") is True] + [
        r for r in hot if r.get("pinned") is not True and r.get("kind") == "invariant"
    ]
    others = [r for r in hot if r.get("pinned") is not True and r.get("kind") != "invariant"]

    def fits() -> bool:
        return utf16_len(_compact_json(trimmed)) <= packet_room

    def append(key: str, item: Any) -> None:
        kept[key].append(item)
        if not fits():
            kept[key].pop()

    def put(key: str, value: Any) -> bool:
        kept[key] = value
        if not fits():
            del kept[key]
            return False
        return True

    for row in priority:
        append("hot", row)
    if "focus" in data:
        put("focus", data["focus"])
    for story in data["ready"] if isinstance(data.get("ready"), list) else ():
        append("ready", story)
    handoff = data.get("latestHandoff")
    if isinstance(handoff, dict) and not put("latestHandoff", _clip_handoff(handoff)):
        put("latestHandoff", {key: handoff[key] for key in ("id", "at") if key in handoff})
    for row in others:
        append("hot", row)
    return fits(), [str(row.get("id")) for row in priority if row not in kept["hot"]]


def fit_boot_packet(packet_text: str, room: int, root: str) -> tuple[str, str]:
    """Return `(note, packet)` taking at most `max(0, room)` UTF-16 units combined.

    A fitting packet is returned untouched; otherwise entries are admitted whole by priority
    (pinned, invariants, focus, ready stories, shortened handoff, other hot) as valid JSON.
    """
    if room <= 0:
        return "", ""
    if utf16_len(packet_text) <= room:
        return "", packet_text
    packet = json.loads(packet_text)
    compact = _compact_json(packet)
    if utf16_len(compact) <= room:
        return "", compact

    data = packet.get("data") if isinstance(packet, dict) else None
    if not isinstance(data, dict):
        return _clip_utf16(_trim_note(root, 0, 0, []), room), ""
    hot = [row for row in data["hot"] if isinstance(row, dict)] if isinstance(data.get("hot"), list) else []
    priority_count = sum(1 for row in hot if row.get("pinned") is True or row.get("kind") == "invariant")
    kept = {key: value for key, value in data.items() if key not in ("focus", "latestHandoff")}
    kept["hot"], kept["ready"] = [], []
    trimmed = {**packet, "data": kept, "truncated": True}
    longest_note = _trim_note(root, len(hot), len(hot), ["x" * MAX_NAMED_ID_CHARS] * priority_count)

    packet_fits, missing = _pack_trimmed_data(trimmed, data, hot, room - utf16_len(longest_note) - 1)
    note = _trim_note(root, len(kept["hot"]), len(hot), missing)
    packet_out = _compact_json(trimmed) if packet_fits else ""
    if not packet_out or utf16_len(note) + 1 + utf16_len(packet_out) > room:
        return _clip_utf16(note, room), ""
    return note, packet_out


def export_claude_session_env(payload: dict[str, Any]) -> None:
    """Write validated ENGRAM_SESSION & ENGRAM_HARNESS=claude-code to CLAUDE_ENV_FILE."""
    env_file = os.environ.get("CLAUDE_ENV_FILE", "")
    if not env_file:
        return
    path = pathlib.Path(env_file)
    if path.exists() and not path.is_file():
        return
    session_id = payload.get("session_id")
    if not isinstance(session_id, str) or not SESSION_ID_RE.match(session_id):
        return
    try:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(f"\nexport ENGRAM_SESSION={session_id}\nexport ENGRAM_HARNESS=claude-code\n")
    except OSError:
        pass


def _run_engram_boot(engram_bin: str, root: str, budget: str) -> tuple[int, str]:
    prefix = [engram_bin, "memory"] if _is_unified_myelum_bin(engram_bin) else [engram_bin]
    cmd = [*prefix, "--root", root, "--read-only", "boot", "--max-tokens", budget]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return proc.returncode, proc.stdout.strip()


def _try_auto_init(engram_bin: str, root: str) -> bool:
    if os.environ.get("ENGRAM_AUTO_INIT") != "on":
        return False
    prefix = [engram_bin, "memory"] if _is_unified_myelum_bin(engram_bin) else [engram_bin]
    try:
        proc = subprocess.run(
            [*prefix, "init", "--auto", "--root", root],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if proc.returncode != 0:
            return False
        parsed = json.loads(proc.stdout)
        return bool(parsed.get("ok") is True and isinstance(parsed.get("data"), dict) and "skipped" not in parsed["data"])
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return False


def build_claude_hook_output(
    payload: dict[str, Any], *, engram_bin: str | None = None, decide_bin: str | None = None,
) -> dict[str, Any]:
    """Produce Claude Code SessionStart JSON (`hookSpecificOutput`) or `{}`."""
    if os.environ.get("ENGRAM_CONTEXT") == "off" or os.environ.get("ENGRAM_AUTOPILOT_DISABLE") == "1":
        return {}
    engram = engram_bin or find_engram_bin()
    if not engram:
        return {}
    raw_cwd = payload.get("cwd")
    cwd = raw_cwd if isinstance(raw_cwd, str) and raw_cwd else os.getcwd()
    if not pathlib.Path(cwd).is_dir():
        return {}

    budget = str(_parse_env_int("ENGRAM_BOOT_MAX_TOKENS", 4096, minimum=256))

    rc, raw_boot = _run_engram_boot(engram, cwd, budget)
    init_note = ""
    if rc != 0 and raw_boot:
        try:
            err_code = json.loads(raw_boot).get("error", {}).get("code", "")
        except json.JSONDecodeError:
            err_code = ""
        if err_code == "unregistered_root" and _try_auto_init(engram, cwd):
            rc, raw_boot = _run_engram_boot(engram, cwd, budget)
            init_note = f" (auto-initialized `{cwd}`)"
    if rc != 0 or not raw_boot:
        return {}
    try:
        boot_json = json.loads(raw_boot)
    except json.JSONDecodeError:
        return {}
    if not isinstance(boot_json, dict) or boot_json.get("ok") is not True or not isinstance(boot_json.get("data"), dict):
        return {}

    raw_tokens = estimate_boot_tokens(raw_boot)
    changed_files, changed_lines = git_dirty_context(cwd)
    tiny_diff = 1 <= changed_lines <= TINY_DIFF_MAX_LINES and 1 <= len(changed_files) <= TINY_DIFF_MAX_FILES
    task_hint = build_rerank_task(payload, boot_json, changed_files)
    pruned_boot, rr_meta = maybe_rerank_boot(
        raw_boot, boot_json, task_hint,
        decide_bin if decide_bin is not None else find_decide_bin(),
        cwd=cwd, tiny_diff=tiny_diff,
    )
    boot_tokens = max(1, len(pruned_boot) // 4) if rr_meta["reranked"] else raw_tokens
    if rr_meta["reranked"]:
        mode_note = (
            f"reranked via `decide rerank-engram`: {rr_meta['hot_kept']}/{rr_meta['hot_total']} hot "
            f"in {rr_meta['rerank_ms']}ms, ~{boot_tokens} tok down from ~{raw_tokens} tok"
        )
    else:
        mode_note = f"generated via `engram --root {cwd} --read-only boot --max-tokens {budget}`"

    warning_line = f"{rr_meta['warning']}\n" if rr_meta.get("warning") else ""
    header = (
        f"Myelum ELR SessionStart boot packet for `{cwd}`{init_note} ({mode_note}).\n"
        f"{warning_line}{VERIFICATION_RULE}\n"
    )
    trim_note, packet_text = fit_boot_packet(pruned_boot, MAX_CONTEXT_UNITS - utf16_len(header), cwd)
    sep = "\n" if trim_note and packet_text else ""
    context_text = _clip_utf16(header + trim_note + sep + packet_text, MAX_CONTEXT_UNITS)
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": context_text}}


def main() -> int:
    try:
        raw = sys.stdin.read(MAX_STDIN_BYTES)
    except OSError:
        raw = ""
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}

    export_claude_session_env(payload)
    try:
        out = build_claude_hook_output(payload)
    except Exception as exc:  # noqa: BLE001 — fail safe for SessionStart hook
        _emit_rerank_warning(f"WARNING: unexpected hook error ({_summarize_diagnostic(str(exc))}); emitting empty context")
        out = {}
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
