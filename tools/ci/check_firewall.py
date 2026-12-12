#!/usr/bin/env python3
"""Verify the Myelum air-gapped (--no-default-features) dependency firewall.

Checks performed:
1. All workspace Cargo.toml manifests parse cleanly with Python stdlib tomllib.
2. `cargo tree --locked -p myelum-cli --no-default-features --edges normal`
   and full `cargo tree --locked -p myelum-cli --no-default-features` contain
   zero banned HTTP/TLS/network crates and do not include `myelum-reflex`.
3. `cargo metadata --locked --format-version 1` proves every direct `ureq`
   edge originates strictly from `myelum-reflex`, no other workspace crate
   declares banned HTTP/TLS crates, and `myelum-cli -> myelum-reflex` is optional.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import tomllib
from typing import Any

REFLEX_CRATE = "myelum-reflex"
CLI_CRATE = "myelum-cli"

BANNED_HTTP_TLS_CRATES: frozenset[str] = frozenset(
    {
        "ureq",
        "ureq-proto",
        "reqwest",
        "hyper",
        "rustls",
        "rustls-webpki",
        "rustls-pki-types",
        "webpki",
        "webpki-roots",
        "native-tls",
        "openssl",
        "openssl-sys",
        "tungstenite",
        "tokio-rustls",
        "h2",
        "http",
        "http-body",
        "httparse",
        "curl",
        "curl-sys",
    }
)

BANNED_OFFLINE_CRATES: frozenset[str] = BANNED_HTTP_TLS_CRATES | {REFLEX_CRATE}

REQUIRED_OFFLINE_WORKSPACE_CRATES: frozenset[str] = frozenset(
    {
        "myelum-cli",
        "myelum-core",
        "myelum-memory",
        "myelum-lens",
        "myelum-valence",
    }
)

UREQ_ALLOWED_OWNERS: frozenset[str] = frozenset({REFLEX_CRATE})


def parse_tree_crates(tree_output: str) -> set[str]:
    """Parse unique crate names from `cargo tree --prefix none --format '{p}'`."""
    crates: set[str] = set()
    for raw_line in tree_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        crate_name = line.split()[0]
        crates.add(crate_name)
    return crates


def check_crate_set(crates: set[str], label: str) -> list[str]:
    """Validate an offline crate set against the firewall and non-vacuous checks."""
    errors: list[str] = []
    if not crates:
        errors.append(f"{label}: empty cargo tree output")
        return errors

    leaked = sorted(crates & BANNED_OFFLINE_CRATES)
    if leaked:
        errors.append(
            f"{label}: banned offline crate(s) present: {', '.join(leaked)}"
        )

    missing_required = sorted(REQUIRED_OFFLINE_WORKSPACE_CRATES - crates)
    if missing_required:
        errors.append(
            f"{label}: expected offline workspace crate(s) missing: {', '.join(missing_required)}"
        )

    return errors


def check_metadata_firewall(metadata: dict[str, Any]) -> list[str]:
    """Verify workspace dependency boundaries from `cargo metadata`."""
    errors: list[str] = []
    packages = metadata.get("packages")
    if not isinstance(packages, list) or not packages:
        return ["cargo metadata: missing or empty packages list"]

    pkg_by_id = {pkg["id"]: pkg for pkg in packages if isinstance(pkg, dict) and "id" in pkg}
    ws_ids = set(metadata.get("workspace_members") or [])
    if not ws_ids:
        errors.append("cargo metadata: missing workspace_members")

    # 1. Check direct declared dependencies of every workspace crate.
    for pkg_id in sorted(ws_ids):
        pkg = pkg_by_id.get(pkg_id)
        if pkg is None:
            errors.append(f"cargo metadata: workspace member id not found: {pkg_id}")
            continue
        pkg_name = str(pkg.get("name", ""))
        for dep in pkg.get("dependencies") or []:
            dep_name = str(dep.get("name", ""))
            if dep_name in BANNED_HTTP_TLS_CRATES and pkg_name != REFLEX_CRATE:
                errors.append(
                    f"workspace firewall violation: crate '{pkg_name}' declares banned HTTP/TLS dep '{dep_name}'"
                )
            if dep_name == REFLEX_CRATE:
                if pkg_name != CLI_CRATE:
                    errors.append(
                        f"workspace firewall violation: crate '{pkg_name}' declares '{REFLEX_CRATE}'"
                    )
                elif not bool(dep.get("optional", False)):
                    errors.append(
                        f"workspace firewall violation: '{CLI_CRATE}' dependency on '{REFLEX_CRATE}' must be optional"
                    )

    # 2. Check resolved dependency graph so every direct `ureq` edge comes strictly from myelum-reflex.
    resolve = metadata.get("resolve")
    if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
        errors.append("cargo metadata: missing resolve.nodes graph")
        return errors

    for node in resolve["nodes"]:
        node_id = node.get("id")
        pkg = pkg_by_id.get(node_id)
        if pkg is None:
            continue
        owner_name = str(pkg.get("name", ""))
        dep_ids = node.get("dependencies") or []
        dep_names = {
            str(pkg_by_id[dep_id].get("name", ""))
            for dep_id in dep_ids
            if dep_id in pkg_by_id
        }
        if "ureq" in dep_names and owner_name not in UREQ_ALLOWED_OWNERS:
            errors.append(
                f"resolve firewall violation: direct 'ureq' edge from '{owner_name}' "
                f"(allowed only from: {', '.join(sorted(UREQ_ALLOWED_OWNERS))})"
            )

    return errors


def check_workspace_manifests_tomllib(repo_root: pathlib.Path) -> tuple[list[str], int]:
    """Ensure every Cargo.toml in the workspace parses cleanly with Python tomllib."""
    errors: list[str] = []
    checked = 0
    for manifest in sorted(repo_root.glob("**/Cargo.toml")):
        rel_parts = manifest.relative_to(repo_root).parts
        if "target" in rel_parts or ".git" in rel_parts:
            continue
        checked += 1
        try:
            tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            rel = manifest.relative_to(repo_root).as_posix()
            errors.append(f"tomllib parse failure in {rel}: {exc}")
    if checked == 0:
        errors.append(f"no Cargo.toml files found under {repo_root}")
    return errors, checked


def run_cargo_tree(
    repo_root: pathlib.Path,
    *,
    edges: str | None = None,
    target: str | None = None,
) -> str:
    """Invoke `cargo tree` without shell pipelines so failures are never hidden."""
    cmd = [
        "cargo",
        "tree",
        "--locked",
        "-p",
        CLI_CRATE,
        "--no-default-features",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ]
    if edges is not None:
        cmd.extend(["--edges", edges])
    if target is not None:
        cmd.extend(["--target", target])

    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit {proc.returncode}): {' '.join(cmd)}\n{proc.stderr.strip()}"
        )
    return proc.stdout


def run_cargo_metadata(repo_root: pathlib.Path) -> dict[str, Any]:
    """Invoke `cargo metadata --locked --format-version 1`."""
    cmd = ["cargo", "metadata", "--locked", "--format-version", "1"]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit {proc.returncode}): {' '.join(cmd)}\n{proc.stderr.strip()}"
        )
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"failed to parse cargo metadata JSON: {exc}") from exc


def run_firewall_check(
    repo_root: pathlib.Path,
    *,
    targets: list[str] | None = None,
    check_metadata: bool = True,
) -> tuple[list[str], list[str]]:
    """Run all offline dependency firewall checks and return (errors, summary_lines)."""
    errors: list[str] = []
    summary: list[str] = []

    toml_errors, toml_count = check_workspace_manifests_tomllib(repo_root)
    errors.extend(toml_errors)
    if not toml_errors:
        summary.append(f"tomllib manifests: OK ({toml_count} Cargo.toml files parsed)")

    target_list: list[str | None] = list(targets) if targets else [None]
    for target in target_list:
        target_label = target if target is not None else "host"
        for edge_label, edge_arg in (("normal", "normal"), ("full", None)):
            label = f"cargo tree ({target_label}, edges={edge_label})"
            try:
                out = run_cargo_tree(repo_root, edges=edge_arg, target=target)
            except RuntimeError as exc:
                errors.append(f"{label}: {exc}")
                continue
            crates = parse_tree_crates(out)
            check_errors = check_crate_set(crates, label)
            errors.extend(check_errors)
            if not check_errors:
                summary.append(
                    f"{label}: OK ({len(crates)} unique crates, 0 banned HTTP/TLS/reflex crates)"
                )

    if check_metadata:
        try:
            meta = run_cargo_metadata(repo_root)
        except RuntimeError as exc:
            errors.append(f"cargo metadata: {exc}")
        else:
            meta_errors = check_metadata_firewall(meta)
            errors.extend(meta_errors)
            if not meta_errors:
                summary.append(
                    "cargo metadata: OK (ureq strictly isolated to myelum-reflex; myelum-cli dep is optional)"
                )

    return errors, summary


def default_repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Myelum offline (--no-default-features) zero-HTTP dependency firewall."
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=default_repo_root(),
        help="Workspace root containing Cargo.toml (defaults to repository root).",
    )
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        help="Optional Rust target triple to verify (may be passed multiple times).",
    )
    parser.add_argument(
        "--skip-metadata",
        action="store_true",
        help="Skip workspace cargo metadata check (not recommended for CI).",
    )
    args = parser.parse_args(argv)

    errors, summary = run_firewall_check(
        args.repo_root.resolve(),
        targets=args.targets,
        check_metadata=not args.skip_metadata,
    )
    for line in summary:
        print(f"[firewall] {line}")
    if errors:
        for err in errors:
            print(f"[firewall] ERROR: {err}", file=sys.stderr)
        return 1
    print("[firewall] PASS: air-gapped dependency firewall verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
