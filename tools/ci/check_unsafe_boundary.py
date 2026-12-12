#!/usr/bin/env python3
"""Verify Myelum unsafe-code boundary and crate lint compliance across `crates/`.

Checks performed:
1. Root and member Cargo.toml manifests parse cleanly with Python stdlib tomllib.
2. Every workspace crate under `crates/` EXCEPT `myelum-memory` enforces:
   - `[lints.rust] unsafe_code = "forbid"` (or inherited workspace lint), AND
   - `#![forbid(unsafe_code)]` in every crate root (`lib.rs` / `main.rs`).
3. `myelum-memory` enforces `unsafe_op_in_unsafe_fn = "deny"` and
   `clippy::undocumented_unsafe_blocks = "deny"`.
4. Across all `.rs` files under `crates/` (comments and string/char literals stripped):
   - Zero lint-weakening attributes targeting unsafe code (`allow`/`expect`/`warn`).
   - The `unsafe` keyword token appears ONLY inside the two permitted SQLite C-API
     files in `crates/myelum-memory/`, within their audited site caps.
"""

from __future__ import annotations

import argparse
import glob
import pathlib
import re
import sys
import tomllib
from typing import Any

MEMORY_CRATE = "myelum-memory"

PERMITTED_UNSAFE_FILES: dict[str, int] = {
    "crates/myelum-memory/src/store/sidecar_restore.rs": 1,
    "crates/myelum-memory/src/store/sqlite_deadline.rs": 4,
}

UNSAFE_KEYWORD_RE = re.compile(r"\bunsafe\b")
FORBID_UNSAFE_ATTR_RE = re.compile(
    r"#!\s*\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]"
)
UNSAFE_LINT_BYPASS_RE = re.compile(
    r"#!?\s*\[\s*(?:allow|expect|warn)\s*\([^)]*"
    r"(?:unsafe_code|unsafe_op_in_unsafe_fn|undocumented_unsafe_blocks)"
    r"[^)]*\)\s*\]"
)


def _scan_quoted_string(src: str, start: int, out: list[str]) -> int:
    """Advance past a quoted string body starting right after opening `\"`, preserving newlines."""
    i = start
    n = len(src)
    while i < n:
        if src[i] == "\\":
            if i + 2 < n and src[i + 1] == "\r" and src[i + 2] == "\n":
                out.append("\n")
                i += 3
            elif i + 1 < n and src[i + 1] == "\n":
                out.append("\n")
                i += 2
            else:
                i += 2
            continue
        if src[i] == "\n":
            out.append("\n")
            i += 1
            continue
        if src[i] == '"':
            return i + 1
        i += 1
    return i


def strip_rust_comments_and_strings(src: str) -> str:
    """Strip Rust comments and string/char literals while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(src)

    while i < n:
        c = src[i]

        # Line comment: // ...
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Nested block comment: /* ... */
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "\n":
                    out.append("\n")
                    i += 1
                elif src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue

        # Raw or prefixed strings: r#"..."#, br#"..."#, cr#"..."#, b"...", c"..."
        if c in ("r", "b", "c"):
            prev = src[i - 1] if i > 0 else " "
            if not (prev.isalnum() or prev == "_"):
                j = i + 2 if (c in ("b", "c") and i + 1 < n and src[i + 1] == "r") else (i + 1 if c == "r" else -1)
                if j != -1:
                    hashes = 0
                    while j < n and src[j] == "#":
                        hashes += 1
                        j += 1
                    if j < n and src[j] == '"':
                        end_delim = '"' + ("#" * hashes)
                        j += 1
                        while j < n:
                            if src.startswith(end_delim, j):
                                j += len(end_delim)
                                break
                            if src[j] == "\n":
                                out.append("\n")
                            j += 1
                        out.append(" ")
                        i = j
                        continue
                if c in ("b", "c") and i + 1 < n and src[i + 1] == '"':
                    i = _scan_quoted_string(src, i + 2, out)
                    out.append(" ")
                    continue

        # Normal string: "..."
        if c == '"':
            i = _scan_quoted_string(src, i + 1, out)
            out.append(" ")
            continue

        # Char or byte literal ('x', '\n', '\'', '\x1b', '\u{1F600}'), preserving lifetimes ('a).
        if c == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = i + 3
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    out.append(" ")
                    i = j + 1
                    continue
            elif i + 2 < n and src[i + 1] not in ("'", "\n") and src[i + 2] == "'":
                out.append(" ")
                i += 3
                continue

        out.append(c)
        i += 1

    return "".join(out)


def find_unsafe_tokens(src: str) -> list[tuple[int, str]]:
    """Return (1-based line number, stripped line) for every Rust `unsafe` keyword token."""
    stripped = strip_rust_comments_and_strings(src)
    hits: list[tuple[int, str]] = []
    for lineno, line in enumerate(stripped.splitlines(), 1):
        for _match in UNSAFE_KEYWORD_RE.finditer(line):
            hits.append((lineno, line.strip()))
    return hits


def find_unsafe_lint_bypasses(src: str) -> list[tuple[int, str]]:
    """Detect any #[allow/expect/warn(...unsafe...)] attributes in stripped Rust code."""
    stripped = strip_rust_comments_and_strings(src)
    hits: list[tuple[int, str]] = []
    for match in UNSAFE_LINT_BYPASS_RE.finditer(stripped):
        lineno = stripped.count("\n", 0, match.start()) + 1
        snippet = " ".join(match.group(0).split())
        hits.append((lineno, snippet))
    return hits


def has_forbid_unsafe_attr(src: str) -> bool:
    """Return True if stripped Rust code contains `#![forbid(unsafe_code)]`."""
    stripped = strip_rust_comments_and_strings(src)
    return bool(FORBID_UNSAFE_ATTR_RE.search(stripped))


def _lint_level(lints_section: dict[str, Any], key: str) -> str | None:
    value = lints_section.get(key)
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        level = value.get("level")
        if isinstance(level, str):
            return level
    return None


def _effective_lint_tables(
    manifest: dict[str, Any],
    workspace_manifest: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    lints = manifest.get("lints") or {}
    if isinstance(lints, dict) and lints.get("workspace") is True:
        ws_lints = (workspace_manifest.get("workspace") or {}).get("lints") or {}
        return (ws_lints.get("rust") or {}), (ws_lints.get("clippy") or {})
    return (lints.get("rust") or {}), (lints.get("clippy") or {})


def resolve_crate_roots(crate_dir: pathlib.Path, manifest: dict[str, Any]) -> list[pathlib.Path]:
    """Return all library and binary crate-root source files for a crate."""
    roots: list[pathlib.Path] = []
    seen: set[pathlib.Path] = set()

    def add_if_new(path: pathlib.Path) -> None:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(path)

    lib_cfg = manifest.get("lib")
    if isinstance(lib_cfg, dict) and isinstance(lib_cfg.get("path"), str):
        add_if_new(crate_dir / lib_cfg["path"])
    else:
        default_lib = crate_dir / "src" / "lib.rs"
        if default_lib.is_file():
            add_if_new(default_lib)

    bins = manifest.get("bin")
    if isinstance(bins, list) and bins:
        for bin_cfg in bins:
            if isinstance(bin_cfg, dict) and isinstance(bin_cfg.get("path"), str):
                add_if_new(crate_dir / bin_cfg["path"])
            elif isinstance(bin_cfg, dict) and isinstance(bin_cfg.get("name"), str):
                candidate = crate_dir / "src" / "bin" / f"{bin_cfg['name']}.rs"
                if candidate.is_file():
                    add_if_new(candidate)
    else:
        default_main = crate_dir / "src" / "main.rs"
        if default_main.is_file():
            add_if_new(default_main)

    bin_dir = crate_dir / "src" / "bin"
    if bin_dir.is_dir():
        for extra_bin in sorted(bin_dir.glob("*.rs")):
            add_if_new(extra_bin)

    return roots


def _discover_crate_dirs(
    repo_root: pathlib.Path,
    workspace_manifest: dict[str, Any],
) -> tuple[list[pathlib.Path], list[str]]:
    errors: list[str] = []
    member_dirs: set[pathlib.Path] = set()
    ws = workspace_manifest.get("workspace") or {}
    for pattern in ws.get("members") or []:
        matches = sorted(glob.glob(str(repo_root / pattern)))
        if not matches:
            errors.append(f"workspace member pattern matched nothing: {pattern}")
        for match in matches:
            member_path = pathlib.Path(match).resolve()
            if (member_path / "Cargo.toml").is_file():
                member_dirs.add(member_path)

    crates_root = repo_root / "crates"
    if crates_root.is_dir():
        for toml_path in sorted(crates_root.glob("*/Cargo.toml")):
            crate_dir = toml_path.parent.resolve()
            if crate_dir not in member_dirs:
                errors.append(
                    f"crate directory not listed in workspace.members: "
                    f"{crate_dir.relative_to(repo_root).as_posix()}"
                )
            member_dirs.add(crate_dir)

    return sorted(member_dirs), errors


def check_unsafe_boundary(
    repo_root: pathlib.Path,
    *,
    permitted_files: dict[str, int] | None = None,
) -> tuple[list[str], list[str]]:
    """Run crate lint compliance and whole-tree unsafe-token boundary verification."""
    allowlist = dict(PERMITTED_UNSAFE_FILES if permitted_files is None else permitted_files)
    errors: list[str] = []
    summary: list[str] = []

    root_toml = repo_root / "Cargo.toml"
    if not root_toml.is_file():
        return [f"missing workspace Cargo.toml at {root_toml}"], summary

    try:
        workspace_manifest = tomllib.loads(root_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [f"failed to parse root Cargo.toml with tomllib: {exc}"], summary

    crate_dirs, discovery_errors = _discover_crate_dirs(repo_root, workspace_manifest)
    errors.extend(discovery_errors)
    if not crate_dirs:
        return errors + ["no crates discovered under workspace/crates"], summary

    forbid_crates: list[str] = []
    forbid_roots_checked = 0

    # 1. Verify Cargo.toml lints and crate-root `#![forbid(unsafe_code)]`.
    for crate_dir in crate_dirs:
        toml_path = crate_dir / "Cargo.toml"
        rel_toml = toml_path.relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"failed to parse {rel_toml} with tomllib: {exc}")
            continue

        pkg_name = str((manifest.get("package") or {}).get("name") or crate_dir.name)
        rust_lints, clippy_lints = _effective_lint_tables(manifest, workspace_manifest)

        if pkg_name == MEMORY_CRATE:
            unsafe_op = _lint_level(rust_lints, "unsafe_op_in_unsafe_fn")
            if unsafe_op not in ("deny", "forbid"):
                errors.append(
                    f"{rel_toml}: {MEMORY_CRATE} must set [lints.rust] unsafe_op_in_unsafe_fn = 'deny' (got {unsafe_op!r})"
                )
            undoc = _lint_level(clippy_lints, "undocumented_unsafe_blocks")
            if undoc not in ("deny", "forbid"):
                errors.append(
                    f"{rel_toml}: {MEMORY_CRATE} must set [lints.clippy] undocumented_unsafe_blocks = 'deny' (got {undoc!r})"
                )
        else:
            unsafe_code_level = _lint_level(rust_lints, "unsafe_code")
            if unsafe_code_level != "forbid":
                errors.append(
                    f"{rel_toml}: crate '{pkg_name}' must set [lints.rust] unsafe_code = 'forbid' (got {unsafe_code_level!r})"
                )
            else:
                forbid_crates.append(pkg_name)

            roots = resolve_crate_roots(crate_dir, manifest)
            if not roots:
                errors.append(f"{rel_toml}: no lib/bin crate roots found for '{pkg_name}'")
            for root_file in roots:
                rel_root = root_file.relative_to(repo_root).as_posix()
                if not root_file.is_file():
                    errors.append(f"{rel_toml}: declared crate root missing: {rel_root}")
                    continue
                forbid_roots_checked += 1
                src = root_file.read_text(encoding="utf-8")
                if not has_forbid_unsafe_attr(src):
                    errors.append(
                        f"{rel_root}: missing `#![forbid(unsafe_code)]` crate-root attribute"
                    )

    # 2. Verify every allowlisted SQLite C-API file exists.
    for rel_path in sorted(allowlist):
        if not (repo_root / rel_path).is_file():
            errors.append(f"allowlisted unsafe file does not exist: {rel_path}")

    # 3. Scan every .rs file under crates/ for `unsafe` keyword tokens and lint bypasses.
    crates_root = repo_root / "crates"
    rs_files_scanned = 0
    observed_permitted: dict[str, int] = {}

    if not crates_root.is_dir():
        errors.append(f"missing crates directory: {crates_root}")
    else:
        for rs_path in sorted(crates_root.rglob("*.rs")):
            rel_parts = rs_path.relative_to(repo_root).parts
            if "target" in rel_parts:
                continue
            rs_files_scanned += 1
            rel_posix = rs_path.relative_to(repo_root).as_posix()
            src = rs_path.read_text(encoding="utf-8")

            for lineno, snippet in find_unsafe_lint_bypasses(src):
                errors.append(
                    f"{rel_posix}:{lineno}: disallowed unsafe lint bypass attribute: {snippet}"
                )

            tokens = find_unsafe_tokens(src)
            if not tokens:
                continue

            if rel_posix not in allowlist:
                for lineno, snippet in tokens:
                    errors.append(
                        f"{rel_posix}:{lineno}: unauthorized `unsafe` token outside permitted SQLite C-API boundary: {snippet}"
                    )
            else:
                observed_permitted[rel_posix] = len(tokens)
                max_sites = allowlist[rel_posix]
                if len(tokens) > max_sites:
                    lines = ", ".join(str(ln) for ln, _ in tokens)
                    errors.append(
                        f"{rel_posix}: found {len(tokens)} `unsafe` token(s) (lines {lines}), "
                        f"exceeding audited cap of {max_sites}"
                    )

    summary.append(
        f"forbid(unsafe_code) crates: {len(forbid_crates)} "
        f"({', '.join(sorted(forbid_crates))}; {forbid_roots_checked} crate roots verified)"
    )
    permitted_desc = ", ".join(
        f"{path}={observed_permitted.get(path, 0)}/{cap}"
        for path, cap in sorted(allowlist.items())
    )
    summary.append(
        f"scanned {rs_files_scanned} Rust files under crates/; permitted unsafe sites: {permitted_desc}"
    )

    return errors, summary


def default_repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Myelum #![forbid(unsafe_code)] and 2-file SQLite C-API unsafe boundary."
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=default_repo_root(),
        help="Workspace root containing Cargo.toml and crates/.",
    )
    args = parser.parse_args(argv)

    errors, summary = check_unsafe_boundary(args.repo_root.resolve())
    for line in summary:
        print(f"[unsafe-boundary] {line}")
    if errors:
        for err in errors:
            print(f"[unsafe-boundary] ERROR: {err}", file=sys.stderr)
        return 1
    print("[unsafe-boundary] PASS: unsafe boundary and forbid(unsafe_code) invariants verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
