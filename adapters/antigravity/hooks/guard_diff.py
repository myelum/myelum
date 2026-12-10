"""Unified diff synthesis (with Rust context) and bash-aware shell parser for guard.py.

Stdlib only, bounded I/O with O_NOFOLLOW, zero egress.
"""

from __future__ import annotations

import os
import pathlib
import stat
import subprocess
from typing import Any

MAX_DIFF_BYTES = 1_500_000
MAX_FILE_SCAN_BYTES = 512 * 1024
GIT_DIFF_TIMEOUT_S = 2.0

GIT_VALUE_FLAGS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
})
COMMIT_LONG_VAL_FLAGS = frozenset({
    "--message", "--file", "--reuse-message", "--reedit-message", "--fixup", "--squash",
    "--author", "--date", "--template", "--cleanup", "--trailer", "--pathspec-from-file",
})
COMMIT_SHORT_VAL_FLAGS = frozenset({"m", "F", "C", "c", "t"})
ENV_VALUE_FLAGS = frozenset({
    "-u", "--unset", "-C", "--chdir", "-S", "--split-string",
    "--block-signal", "--default-signal", "--ignore-signal",
})
SHELL_KEYWORDS = frozenset({"if", "then", "elif", "else", "do", "while", "until", "!", "{"})
SHELL_WRAPPERS = frozenset({"command", "time", "nohup"})
CHECK_BINS = frozenset({
    "cargo", "pytest", "unittest", "vitest", "jest", "ruff", "mypy", "tsc", "make", "nextest", "clippy",
})
CHECK_RUNNERS = frozenset({"npm", "pnpm", "bun", "go"})
CHECK_WRAPPERS = frozenset({"uv", "uvx", "npx"})
SCRUB_GIT_ENV = frozenset({
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
})


def read_regular_bounded(path: str | pathlib.Path, limit: int) -> bytes | None:
    """Open path with O_NOFOLLOW, verify regular file <= limit, and read bounded bytes."""
    try:
        fd = os.open(os.fspath(path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                return None
            raw = fh.read(limit + 1)
    except OSError:
        return None
    return raw if len(raw) <= limit else None


def truncate_utf8_lines(text: str, limit: int) -> str:
    """Truncate diff to <= limit UTF-8 bytes without dropping a single-line hunk body."""
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    cut = raw[:limit]
    nl = cut.rfind(b"\n")
    if nl > 0:
        prefix = cut[: nl + 1]
        last_hunk = prefix.rfind(b"\n@@ ")
        tail = prefix[last_hunk + 1 :].splitlines()[1:] if last_hunk >= 0 else prefix.splitlines()
        has_body = any(
            ln.startswith((b"+", b"-")) and not ln.startswith((b"+++ ", b"--- ")) for ln in tail
        )
        if has_body:
            return prefix.decode("utf-8", errors="ignore")
    return raw[: max(0, limit - 1)].decode("utf-8", errors="ignore") + "\n"


def _split_lines(text: str) -> list[str]:
    if not text:
        return []
    return text.replace("\r\n", "\n").removesuffix("\n").split("\n")


def _extract_chunks(
    tool_name: str, args: dict[str, Any]
) -> list[tuple[str, str, int | None]]:
    def _s(d: dict[str, Any], k: str) -> str:
        return v if isinstance((v := d.get(k)), str) else ""

    def _ln(v: Any) -> int | None:
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 1 else None

    if tool_name == "edit_file":
        items = args["Edits"] if isinstance(args.get("Edits"), list) and args["Edits"] else [args]
        return [(_s(it, "Target"), _s(it, "Replacement"), None) for it in items if isinstance(it, dict)]
    if tool_name in ("write_file", "write_to_file"):
        body = _s(args, "Content") if "Content" in args else _s(args, "CodeContent")
        return [("", body, 1)] if body else []
    if tool_name == "replace_file_content":
        return [(_s(args, "TargetContent"), _s(args, "ReplacementContent"), _ln(args.get("StartLine")))]
    if tool_name == "multi_replace_file_content" and isinstance(args.get("ReplacementChunks"), list):
        return [
            (_s(c, "TargetContent"), _s(c, "ReplacementContent"), _ln(c.get("StartLine")))
            for c in args["ReplacementChunks"]
            if isinstance(c, dict)
        ]
    return []


def _find_line_spans(
    content: str, old_t: str, new_t: str, start_hint: int | None, *, match_all: bool
) -> list[tuple[int, int, list[str], list[str]]]:
    """Map substring edit onto 0-based [start_line, end_line) spans with full line text."""
    if not old_t:
        return []
    search_from = 0
    if not match_all and start_hint and start_hint > 1:
        line_offsets = content.splitlines(keepends=True)
        hint_off = sum(len(ln) for ln in line_offsets[: max(0, start_hint - 2)])
        if content.find(old_t, hint_off) >= 0:
            search_from = hint_off
    spans: list[tuple[int, int, list[str], list[str]]] = []
    pos = content.find(old_t, search_from)
    while pos >= 0:
        line_start = content.rfind("\n", 0, pos) + 1
        end_pos = pos + len(old_t)
        trimmed_end = end_pos - 1 if old_t.endswith("\n") else end_pos
        nl_after = content.find("\n", trimmed_end)
        line_end = len(content) if nl_after < 0 else nl_after
        full_old = content[line_start:line_end]
        full_new = content[line_start:pos] + new_t + content[end_pos:line_end]
        s_idx = content[:line_start].count("\n")
        old_lines = _split_lines(full_old)
        spans.append((s_idx, s_idx + len(old_lines), old_lines, _split_lines(full_new)))
        if not match_all:
            break
        pos = content.find(old_t, end_pos)
    return spans


def _build_rust_context_diff(
    rel: str, content: str, chunks: list[tuple[str, str, int | None]], *, match_all: bool
) -> str:
    """Build line-1 contextual diff so `#[cfg(test)]` / `#[allow(...)]` scopes stay visible."""
    file_lines = _split_lines(content)
    spans: list[tuple[int, int, list[str], list[str]]] = []
    unmatched: list[tuple[str, str, int]] = []
    for old_t, new_t, start_hint in chunks:
        if found := _find_line_spans(content, old_t, new_t, start_hint, match_all=match_all):
            spans.extend(found)
        elif old_t or new_t:
            unmatched.append((old_t, new_t, start_hint or 1))
    spans.sort(key=lambda s: (s[0], s[1]))
    body, cursor, old_cnt, new_cnt = [], 0, 0, 0
    for s_idx, e_idx, old_l, new_l in spans:
        if s_idx < cursor:
            unmatched.append(("\n".join(old_l), "\n".join(new_l), s_idx + 1))
            continue
        ctx = file_lines[cursor:s_idx]
        body.extend([*(f" {ln}" for ln in ctx), *(f"-{ln}" for ln in old_l), *(f"+{ln}" for ln in new_l)])
        old_cnt, new_cnt, cursor = old_cnt + len(ctx) + len(old_l), new_cnt + len(ctx) + len(new_l), e_idx
    hunks = ["\n".join([f"@@ -1,{old_cnt} +1,{new_cnt} @@", *body])] if body else []
    for old_t, new_t, start in unmatched:
        old_l, new_l = _split_lines(old_t), _split_lines(new_t)
        if old_l or new_l:
            ctx = file_lines[: min(start - 1, len(file_lines))]
            hunks.append("\n".join([
                f"@@ -1,{len(ctx) + len(old_l)} +1,{len(ctx) + len(new_l)} @@",
                *(f" {ln}" for ln in ctx), *(f"-{ln}" for ln in old_l), *(f"+{ln}" for ln in new_l),
            ]))
    return f"--- a/{rel}\n+++ b/{rel}\n" + "\n".join(hunks) + "\n" if hunks else ""


def build_edit_diff(
    tool_name: str,
    args: dict[str, Any],
    rel: str,
    real_target: str,
    limit: int,
    *,
    post: bool = False,
    rust_context: bool = False,
) -> str:
    """Synthesize a bounded unified diff for Antigravity edit/write tools."""
    chunks = _extract_chunks(tool_name, args)
    if not chunks:
        return ""
    file_text = ""
    if real_target and tool_name not in ("write_file", "write_to_file"):
        raw = read_regular_bounded(real_target, MAX_FILE_SCAN_BYTES)
        if raw:
            file_text = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n")
    if rust_context and rel.endswith(".rs") and file_text:
        diff = _build_rust_context_diff(rel, file_text, chunks, match_all=(tool_name == "edit_file"))
        return truncate_utf8_lines(diff, limit) if diff else ""
    hunks: list[str] = []
    for old_t, new_t, start_hint in chunks:
        old_l, new_l = _split_lines(old_t), _split_lines(new_t)
        if not old_l and not new_l:
            continue
        start = start_hint or 1
        if start_hint is None and file_text:
            needles = (new_t, old_t) if post else (old_t, new_t)
            start = next((file_text[:p].count("\n") + 1 for n in needles if n and (p := file_text.find(n)) >= 0), 1)
        hunks.append("\n".join([f"@@ -{start},{len(old_l)} +{start},{len(new_l)} @@", *(f"-{x}" for x in old_l), *(f"+{x}" for x in new_l)]))
    return truncate_utf8_lines(f"--- a/{rel}\n+++ b/{rel}\n" + "\n".join(hunks) + "\n", limit) if hunks else ""


def _read_quoted(cmd: str, i: int, buf: list[str]) -> int:
    """Consume single, double, or ANSI-C $'...' quoted span starting at index i."""
    n = len(cmd)
    if cmd[i] == "$" and i + 1 < n and cmd[i + 1] == "'":
        i += 2
        while i < n and cmd[i] != "'":
            if cmd[i] == "\\" and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
            else:
                buf.append(cmd[i])
                i += 1
        return i + 1 if i < n else i
    quote = cmd[i]
    i += 1
    while i < n and cmd[i] != quote:
        if quote == '"' and cmd[i] == "\\" and i + 1 < n and cmd[i + 1] in ('"', "\\", "$", "`", "\n"):
            buf.append(cmd[i + 1])
            i += 2
        else:
            buf.append(cmd[i])
            i += 1
    return i + 1 if i < n else i


def _lex_bash_segments(cmd: str) -> list[list[str]]:
    """Split bash command into unquoted segments, preserving ANSI-C quotes and newlines."""
    segs, cur_seg, buf = [], [], []
    in_word, i, n = False, 0, len(cmd)

    def _flush(end_seg: bool = False) -> None:
        nonlocal in_word
        if in_word:
            cur_seg.append("".join(buf))
            buf.clear()
            in_word = False
        if end_seg and cur_seg:
            segs.append(list(cur_seg))
            cur_seg.clear()

    while i < n:
        ch = cmd[i]
        if ch in " \t\r":
            _flush()
            i += 1
        elif ch in ";&|()\n":
            _flush(end_seg=True)
            i += 1
        elif ch == "#" and not in_word:
            nl = cmd.find("\n", i)
            i = n if nl < 0 else nl
        elif ch in ("'", '"') or (ch == "$" and i + 1 < n and cmd[i + 1] == "'"):
            in_word = True
            i = _read_quoted(cmd, i, buf)
        elif ch == "\\" and i + 1 < n:
            if cmd[i + 1] != "\n":
                in_word = True
                buf.append(cmd[i + 1])
            i += 2
        else:
            in_word = True
            buf.append(ch)
            i += 1
    _flush(end_seg=True)
    return segs


def _is_env_assign(tok: str) -> bool:
    eq = tok.find("=")
    return eq > 0 and (tok[0].isalpha() or tok[0] == "_") and all(c.isalnum() or c == "_" for c in tok[:eq])


def _strip_cmd_prefixes(seg: list[str]) -> tuple[list[str], str]:
    """Strip shell keywords, env assignments, wrappers, and `env` flags; return (argv, chdir)."""
    i, env_chdir = 0, ""
    while i < len(seg):
        tok = seg[i]
        if tok in SHELL_KEYWORDS or tok in SHELL_WRAPPERS or _is_env_assign(tok):
            i += 1
        elif os.path.basename(tok) == "env":
            i += 1
            while i < len(seg):
                etok = seg[i]
                if etok == "--":
                    i += 1
                    break
                if etok in ("-C", "--chdir") and i + 1 < len(seg):
                    env_chdir, i = seg[i + 1], i + 2
                elif etok.startswith("--chdir="):
                    env_chdir, i = etok[8:], i + 1
                elif etok.startswith("-C") and len(etok) > 2:
                    env_chdir, i = etok[2:], i + 1
                elif etok in ENV_VALUE_FLAGS and i + 1 < len(seg):
                    i += 2
                elif etok.startswith("-") or _is_env_assign(etok):
                    i += 1
                else:
                    break
        else:
            break
    while seg and seg[-1] == "}":
        seg = seg[:-1]
    return seg[i:], env_chdir


def _parse_commit_flags(args: list[str]) -> tuple[bool, bool]:
    """Parse `git commit` options; return (is_help, commit_all)."""
    commit_all, i = False, 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in ("-h", "--help"):
            return True, False
        if tok == "--all":
            commit_all = True
            i += 1
        elif tok in COMMIT_LONG_VAL_FLAGS:
            i += 2
        elif tok.startswith("--"):
            i += 1
        elif tok.startswith("-") and len(tok) > 1:
            consumed_next = False
            for idx, ch in enumerate(tok[1:]):
                if ch == "h":
                    return True, False
                if ch == "a":
                    commit_all = True
                if ch in COMMIT_SHORT_VAL_FLAGS:
                    if idx + 1 == len(tok) - 1:
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
        else:
            i += 1
    return False, commit_all


def extract_git_commits(cmd: str, base_cwd: str) -> list[tuple[str, bool]]:
    """Extract unique (resolved_dir, commit_all) pairs for `git commit` invocations."""
    cur_dir = base_cwd
    found: dict[str, bool] = {}
    for raw_seg in _lex_bash_segments(cmd):
        seg, env_chdir = _strip_cmd_prefixes(raw_seg)
        if not seg:
            continue
        seg_dir = (
            env_chdir if os.path.isabs(env_chdir) else os.path.join(cur_dir, env_chdir)
        ) if env_chdir else cur_dir
        head = os.path.basename(seg[0])
        if head == "cd":
            if nxt := next((a for a in seg[1:] if not a.startswith("-") and a != "-"), ""):
                cur_dir = nxt if os.path.isabs(nxt) else os.path.join(seg_dir, nxt)
            continue
        if head != "git":
            continue
        target, i = seg_dir, 1
        while i < len(seg):
            tok = seg[i]
            if tok.startswith("-C") and (len(tok) > 2 or i + 1 < len(seg)):
                nxt, i = (seg[i + 1], i + 2) if tok == "-C" else (tok[2:], i + 1)
                target = nxt if os.path.isabs(nxt) else os.path.join(target, nxt)
            elif tok in GIT_VALUE_FLAGS:
                i += 2
            elif tok.startswith("-"):
                i += 1
            else:
                if tok == "commit" and target:
                    is_help, commit_all = _parse_commit_flags(seg[i + 1 :])
                    if not is_help:
                        real = os.path.realpath(target)
                        found[real] = found.get(real, False) or commit_all
                break
    return list(found.items())


def is_check_command(cmd: str) -> bool:
    """Return True if any shell segment runs a build, test, or lint command."""
    for raw_seg in _lex_bash_segments(cmd):
        seg, _ = _strip_cmd_prefixes(raw_seg)
        if not seg:
            continue
        head, rest = os.path.basename(seg[0]).lower(), seg[1:]
        if (
            head in CHECK_BINS
            or head.startswith("test-")
            or (head in CHECK_RUNNERS and "test" in rest)
            or (head.startswith("python") and any(a in ("unittest", "pytest") for a in rest))
            or (head in CHECK_WRAPPERS and any(os.path.basename(a).lower() in CHECK_BINS for a in rest))
            or (head in ("sh", "bash", "zsh") and any(os.path.basename(a).lower().startswith("test-") for a in rest))
        ):
            return True
    return False


def run_git_diff(target_dir: str, *, commit_all: bool) -> tuple[str, str]:
    """Return (bounded_diff, repo_root) for staged (or HEAD when commit_all) changes."""
    if not target_dir or not os.path.isdir(target_dir):
        return "", ""
    env = {k: v for k, v in os.environ.items() if k not in SCRUB_GIT_ENV}
    repo_root = target_dir
    try:
        top = subprocess.run(
            ["git", "-C", target_dir, "rev-parse", "--show-toplevel"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=GIT_DIFF_TIMEOUT_S, env=env, check=False,
        )
        if top.returncode == 0 and top.stdout.strip():
            repo_root = os.path.realpath(top.stdout.decode("utf-8", errors="replace").strip())
    except (OSError, subprocess.SubprocessError):
        pass
    cmd_list = (
        [["git", "-C", target_dir, "diff", "HEAD", "--unified=3"], ["git", "-C", target_dir, "diff", "--cached", "--unified=3"]]
        if commit_all
        else [["git", "-C", target_dir, "diff", "--cached", "--unified=3"]]
    )
    for cmd in cmd_list:
        try:
            proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=GIT_DIFF_TIMEOUT_S, env=env, check=False)
        except (OSError, subprocess.SubprocessError):
            return "", repo_root
        if proc.returncode == 0:
            diff = truncate_utf8_lines(proc.stdout.decode("utf-8", errors="replace"), MAX_DIFF_BYTES) if proc.stdout else ""
            return diff, repo_root
    return "", repo_root
