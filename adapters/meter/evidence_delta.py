from __future__ import annotations

import importlib.util
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

_MAX_CHARS, _MAX_LINES, _MAX_RANGES, _MAX_PATH, _MAX_LINE = (
    512_000,
    10_000,
    1_024,
    512,
    1_000_000,
)
_RANGE_RE = re.compile(r"^([1-9][0-9]{0,6}):([1-9][0-9]{0,6})$", re.ASCII)
_GUIDANCE = (
    "Verified ranges are already supplied; use them directly without re-reading. "
    "If needed context is missing, read only the precise gaps together. "
    "Combine edits and checks when possible, never skip verification checks, "
    "and report the outcome or blockers briefly."
)


def _load_session_policy() -> Any:
    path = Path(__file__).resolve().with_name("session_policy.py")
    mod = sys.modules.get("session_policy")
    if (
        mod is not None
        and isinstance(getattr(mod, "__file__", None), str)
        and Path(mod.__file__).resolve() == path
    ):
        return mod
    spec = importlib.util.spec_from_file_location("_myelum_session_policy", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_SP = _load_session_policy()


def _audit(removed: int, kept: int, applied: int) -> dict[str, int]:
    return {"removed_lines": removed, "kept_lines": kept, "applied": applied}


def _ok_text(s: Any) -> bool:
    if type(s) is not str or "\r" in s or "\x00" in s:
        return False
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _ok_path(p: Any) -> bool:
    if not _ok_text(p) or not (0 < len(p) <= _MAX_PATH) or p != p.strip():
        return False
    if p.startswith("/") or p.endswith("/") or "\\" in p or "//" in p:
        return False
    if any(ord(c) < 32 or ord(c) == 127 for c in p):
        return False
    parts = p.split("/")
    return ":" not in parts[0] and all(seg not in ("", ".", "..") for seg in parts)


def _parse_verified(verified: Any) -> dict[tuple[str, int], str] | None:
    if not isinstance(verified, (list, tuple)) or not (
        1 <= len(verified) <= _MAX_RANGES
    ):
        return None
    vmap: dict[tuple[str, int], str] = {}
    tchars = tlines = 0
    for item in verified:
        if not isinstance(item, tuple) or len(item) != 3:
            return None
        path, start, body = item
        if (
            not _ok_path(path)
            or type(start) is not int
            or not (1 <= start <= _MAX_LINE)
            or type(body) is not str
        ):
            return None
        tchars += len(body)
        if tchars > _MAX_CHARS or not _ok_text(body):
            return None
        nlines = body.count("\n") + 1
        tlines += nlines
        if tlines > _MAX_LINES or start + nlines - 1 > _MAX_LINE:
            return None
        lines = body.split("\n")
        for off, line in enumerate(lines):
            if vmap.setdefault((path, start + off), line) != line:
                return None
    return vmap


def _parse_packet(
    packet: str,
) -> tuple[list[tuple[str, list[tuple[int, list[str]]]]], bool] | None:
    if not _ok_text(packet) or len(packet) > _MAX_CHARS:
        return None
    had_nl = packet.endswith("\n")
    lines = packet[:-1].split("\n") if had_nl else packet.split("\n")
    i, n = 0, len(lines)
    sections: list[tuple[str, list[tuple[int, list[str]]]]] = []
    seen: dict[tuple[str, int], str] = {}
    tlines = tranges = 0
    while i < n:
        if sections and lines[i] == "":
            i += 1
            if i >= n:
                return None
        if not lines[i].startswith("@ "):
            return None
        path = lines[i][2:]
        if not _ok_path(path):
            return None
        i += 1
        ranges: list[tuple[int, list[str]]] = []
        while i < n and not lines[i].startswith("@ ") and lines[i] != "":
            m = _RANGE_RE.fullmatch(lines[i])
            if m is None:
                return None
            s, e = int(m.group(1)), int(m.group(2))
            cnt = e - s + 1
            tranges, tlines = tranges + 1, tlines + cnt
            if (
                s > e
                or e > _MAX_LINE
                or i + 1 + cnt > n
                or tranges > _MAX_RANGES
                or tlines > _MAX_LINES
            ):
                return None
            chunk = lines[i + 1 : i + 1 + cnt]
            i += 1 + cnt
            for off, line in enumerate(chunk):
                if seen.setdefault((path, s + off), line) != line:
                    return None
            ranges.append((s, chunk))
        if not ranges:
            return None
        sections.append((path, ranges))
    return sections, had_nl


def compact_brief(
    packet: Any, guidance: Any, verified: Any
) -> tuple[Any, Any, dict[str, int]]:
    fb = (packet, guidance, _audit(0, 0, 0))
    if type(packet) is not str or type(guidance) is not str:
        return fb
    vmap = _parse_verified(verified)
    if vmap is None:
        return fb
    if packet == "":
        return "", _GUIDANCE, _audit(0, 0, 1)
    parsed = _parse_packet(packet)
    if parsed is None:
        return fb
    sections, had_nl = parsed
    out_lines: list[str] = []
    removed = kept = out_ranges = 0
    for path, ranges in sections:
        kept_ranges: list[tuple[int, list[str]]] = []
        for s, chunk in ranges:
            run_s, run = 0, []
            for off, line in enumerate(chunk):
                key = (path, s + off)
                if key in vmap:
                    if vmap[key] != line:
                        return fb
                    removed += 1
                    if run:
                        kept_ranges.append((run_s, run))
                        run = []
                else:
                    kept += 1
                    if not run:
                        run_s = s + off
                    run.append(line)
            if run:
                kept_ranges.append((run_s, run))
        out_ranges += len(kept_ranges)
        if out_ranges > _MAX_RANGES:
            return fb
        if kept_ranges:
            out_lines.append(f"@ {path}")
            for rs, rl in kept_ranges:
                out_lines.append(f"{rs}:{rs + len(rl) - 1}")
                out_lines.extend(rl)
    if removed == 0:
        return packet, _GUIDANCE, _audit(0, kept, 1)
    out_pkt = ("\n".join(out_lines) + ("\n" if had_nl else "")) if out_lines else ""
    return (
        fb
        if len(out_pkt) > len(packet)
        else (out_pkt, _GUIDANCE, _audit(removed, kept, 1))
    )


def select_delta(
    rows: Any,
    phase: Any,
    features: Any,
    generate: Callable[[], tuple[str, str]],
    verified: Any,
) -> tuple[dict[str, Any], str, str, dict[str, int]]:
    decision, generated = _SP.select_session(rows, phase, features, generate)
    if decision["action"] == "skip" or not (
        isinstance(generated, tuple) and len(generated) == 2
    ):
        return decision, "", "", _audit(0, 0, 0)
    pkt, guid, audit = compact_brief(generated[0], generated[1], verified)
    return decision, pkt, guid, audit
