#!/usr/bin/env python3
"""Unit tests for Myelum CI firewall, unsafe-boundary, smoke-check, and release workflow invariants."""

from __future__ import annotations

import os
import pathlib
import re
import stat
import sys
import tempfile
import tomllib
import unittest

TOOLS_CI_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TOOLS_CI_DIR.parents[1]
if str(TOOLS_CI_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_CI_DIR))

import check_firewall  # noqa: E402
import check_unsafe_boundary  # noqa: E402
import smoke_release_bin  # noqa: E402


def _write_text(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_minimal_workspace(root: pathlib.Path) -> None:
    """Create a valid minimal 2-crate workspace mimicking Myelum's unsafe boundary."""
    _write_text(
        root / "Cargo.toml",
        '[workspace]\nresolver = "2"\nmembers = ["crates/myelum-core", "crates/myelum-memory"]\n',
    )
    _write_text(
        root / "crates/myelum-core/Cargo.toml",
        '[package]\nname = "myelum-core"\nversion = "0.1.0"\nedition = "2024"\n\n'
        '[lints.rust]\nunsafe_code = "forbid"\n',
    )
    _write_text(
        root / "crates/myelum-core/src/lib.rs",
        "#![forbid(unsafe_code)]\npub fn answer() -> u32 { 42 }\n",
    )
    _write_text(
        root / "crates/myelum-memory/Cargo.toml",
        '[package]\nname = "myelum-memory"\nversion = "0.1.0"\nedition = "2024"\n\n'
        '[lints.rust]\nunsafe_op_in_unsafe_fn = "deny"\n\n'
        '[lints.clippy]\nundocumented_unsafe_blocks = "deny"\n',
    )
    _write_text(
        root / "crates/myelum-memory/src/lib.rs",
        "pub mod store;\n",
    )
    _write_text(
        root / "crates/myelum-memory/src/store/sidecar_restore.rs",
        "pub fn f() { let _ = unsafe { 1 }; }\n",
    )
    _write_text(
        root / "crates/myelum-memory/src/store/sqlite_deadline.rs",
        "unsafe extern \"C\" fn cb() { let _ = unsafe { 1 }; }\n"
        "pub fn a() { unsafe { let _ = 1; } }\n"
        "pub fn b() { unsafe { let _ = 2; } }\n",
    )


def _parse_release_matrix(workflow_text: str) -> list[dict[str, str]]:
    """Extract `strategy.matrix.include` entries from release.yml without external YAML deps."""
    lines = workflow_text.splitlines()
    entries: list[dict[str, str]] = []
    in_include = False
    include_indent = 0
    current: dict[str, str] | None = None

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if not in_include:
            if stripped == "include:":
                in_include = True
                include_indent = indent
            continue
        if indent <= include_indent:
            break
        if stripped.startswith("- "):
            if current is not None:
                entries.append(current)
            current = {}
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                current[k.strip()] = v.strip().strip("'\"")
        elif current is not None and ":" in stripped:
            k, v = stripped.split(":", 1)
            current[k.strip()] = v.strip().strip("'\"")

    if current is not None:
        entries.append(current)
    return entries


class TestFirewallScript(unittest.TestCase):
    def test_live_repo_passes_firewall_check(self) -> None:
        errors, summary = check_firewall.run_firewall_check(REPO_ROOT)
        self.assertEqual(errors, [], f"unexpected firewall errors: {errors}")
        self.assertTrue(any("cargo metadata: OK" in s for s in summary))

    def test_parse_tree_crates(self) -> None:
        sample = (
            "myelum-cli v2.0.0 (/repo/crates/myelum-cli)\n"
            "clap_derive v4.6.9 (proc-macro)\n"
            "myelum-core v2.0.0 (/repo/crates/myelum-core) (*)\n"
            "\n"
        )
        parsed = check_firewall.parse_tree_crates(sample)
        self.assertEqual(parsed, {"myelum-cli", "clap_derive", "myelum-core"})

    def test_detects_each_banned_crate_in_offline_tree(self) -> None:
        base_crates = set(check_firewall.REQUIRED_OFFLINE_WORKSPACE_CRATES) | {"clap", "serde"}
        required_banned = [
            "myelum-reflex",
            "ureq",
            "reqwest",
            "hyper",
            "rustls",
            "native-tls",
            "openssl",
            "tungstenite",
            "tokio-rustls",
            "h2",
            "http-body",
        ]
        for crate in required_banned:
            with self.subTest(leaked_crate=crate):
                errors = check_firewall.check_crate_set(base_crates | {crate}, "offline-tree")
                self.assertEqual(len(errors), 1)
                self.assertIn(crate, errors[0])

    def test_rejects_empty_or_incomplete_tree(self) -> None:
        self.assertTrue(check_firewall.check_crate_set(set(), "empty-tree"))
        missing_errors = check_firewall.check_crate_set({"myelum-cli"}, "partial-tree")
        self.assertTrue(missing_errors)
        self.assertIn("missing", missing_errors[0])

    def test_metadata_firewall_detects_leaks_and_non_optional_reflex(self) -> None:
        def make_metadata(*, cli_reflex_optional: bool = True, mem_dep: str | None = None, extra_ureq_owner: str | None = None) -> dict:
            mem_deps = []
            if mem_dep:
                mem_deps.append({"name": mem_dep, "optional": False})
            packages = [
                {"id": "ws-cli", "name": "myelum-cli", "dependencies": [{"name": "myelum-reflex", "optional": cli_reflex_optional}]},
                {"id": "ws-mem", "name": "myelum-memory", "dependencies": mem_deps},
                {"id": "ws-ref", "name": "myelum-reflex", "dependencies": [{"name": "ureq", "optional": False}]},
                {"id": "ext-ureq", "name": "ureq", "dependencies": []},
                {"id": "ext-other", "name": extra_ureq_owner or "other-crate", "dependencies": []},
            ]
            nodes = [
                {"id": "ws-cli", "dependencies": ["ws-mem", "ws-ref"]},
                {"id": "ws-mem", "dependencies": []},
                {"id": "ws-ref", "dependencies": ["ext-ureq"]},
                {"id": "ext-ureq", "dependencies": []},
                {"id": "ext-other", "dependencies": ["ext-ureq"] if extra_ureq_owner else []},
            ]
            return {
                "workspace_members": ["ws-cli", "ws-mem", "ws-ref"],
                "packages": packages,
                "resolve": {"nodes": nodes},
            }

        self.assertEqual(check_firewall.check_metadata_firewall(make_metadata()), [])
        self.assertTrue(any("must be optional" in e for e in check_firewall.check_metadata_firewall(make_metadata(cli_reflex_optional=False))))
        self.assertTrue(any("myelum-memory" in e and "reqwest" in e for e in check_firewall.check_metadata_firewall(make_metadata(mem_dep="reqwest"))))
        self.assertTrue(any("myelum-memory" in e and "myelum-reflex" in e for e in check_firewall.check_metadata_firewall(make_metadata(mem_dep="myelum-reflex"))))
        self.assertTrue(any("sneaky-dep" in e and "ureq" in e for e in check_firewall.check_metadata_firewall(make_metadata(extra_ureq_owner="sneaky-dep"))))

    def test_tomllib_manifest_check_catches_multiline_inline_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_text(
                root / "Cargo.toml",
                '[package]\nname = "bad"\nversion = "0.1.0"\n'
                '[dependencies]\ned25519-dalek = {\n  version = "2",\n  default-features = false,\n}\n',
            )
            errors, checked = check_firewall.check_workspace_manifests_tomllib(root)
            self.assertEqual(checked, 1)
            self.assertEqual(len(errors), 1)
            self.assertIn("tomllib parse failure", errors[0])


class TestUnsafeBoundaryScript(unittest.TestCase):
    def test_live_repo_passes_unsafe_boundary(self) -> None:
        errors, summary = check_unsafe_boundary.check_unsafe_boundary(REPO_ROOT)
        self.assertEqual(errors, [], f"unexpected unsafe-boundary errors: {errors}")
        self.assertTrue(any("sidecar_restore.rs=1/1" in s for s in summary), summary)
        self.assertTrue(any("sqlite_deadline.rs=4/4" in s for s in summary), summary)

    def test_lexer_ignores_comments_strings_and_preserves_line_numbers(self) -> None:
        sample = (
            "// unsafe { ignored in line comment }\n"
            "/* outer /* unsafe { nested } */ comment\n"
            "   unsafe still inside block comment */\n"
            'const A: &str = "unsafe { in normal string }";\n'
            'const B: &str = "escaped \\\n'
            'unsafe after line continuation";\n'
            'const C: &str = r#"unsafe { raw\n'
            'string }"#;\n'
            "const D: char = '\\'';\n"
            "fn borrow<'a>(x: &'a str) -> &'a str { let unsafe_name = x; unsafe_name }\n"
            "pub fn real_hit() { unsafe { } }\n"
        )
        hits = check_unsafe_boundary.find_unsafe_tokens(sample)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], 11)

    def test_minimal_workspace_passes_and_catches_injected_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _build_minimal_workspace(root)
            errors, _ = check_unsafe_boundary.check_unsafe_boundary(root)
            self.assertEqual(errors, [], f"baseline minimal workspace failed: {errors}")

            # 1. Inject unauthorized unsafe token in another file under myelum-memory.
            sneaky = root / "crates/myelum-memory/src/store/sneaky.rs"
            _write_text(sneaky, "pub fn boom() {\n    unsafe { }\n}\n")
            errors, _ = check_unsafe_boundary.check_unsafe_boundary(root)
            self.assertTrue(
                any("sneaky.rs:2" in e and "unauthorized `unsafe`" in e for e in errors),
                errors,
            )
            sneaky.unlink()

            # 2. Inject extra unsafe block into a permitted file exceeding its cap.
            sidecar = root / "crates/myelum-memory/src/store/sidecar_restore.rs"
            orig_sidecar = sidecar.read_text(encoding="utf-8")
            _write_text(sidecar, orig_sidecar + "pub fn extra() { unsafe { } }\n")
            errors, _ = check_unsafe_boundary.check_unsafe_boundary(root)
            self.assertTrue(
                any("sidecar_restore.rs" in e and "exceeding audited cap of 1" in e for e in errors),
                errors,
            )
            _write_text(sidecar, orig_sidecar)

            # 3. Inject #[allow(unsafe_code)] bypass.
            bypass = root / "crates/myelum-memory/src/store/bypass.rs"
            _write_text(bypass, "#[allow(unsafe_code)]\npub fn ok() {}\n")
            errors, _ = check_unsafe_boundary.check_unsafe_boundary(root)
            self.assertTrue(
                any("bypass.rs:1" in e and "lint bypass" in e for e in errors),
                errors,
            )
            bypass.unlink()

            # 4. Comment out #![forbid(unsafe_code)] in myelum-core/src/lib.rs.
            core_lib = root / "crates/myelum-core/src/lib.rs"
            orig_core_lib = core_lib.read_text(encoding="utf-8")
            _write_text(core_lib, "// #![forbid(unsafe_code)]\npub fn answer() -> u32 { 42 }\n")
            errors, _ = check_unsafe_boundary.check_unsafe_boundary(root)
            self.assertTrue(
                any("myelum-core/src/lib.rs" in e and "missing `#![forbid(unsafe_code)]`" in e for e in errors),
                errors,
            )
            _write_text(core_lib, orig_core_lib)

            # 5. Remove unsafe_code = "forbid" from myelum-core/Cargo.toml.
            core_toml = root / "crates/myelum-core/Cargo.toml"
            orig_core_toml = core_toml.read_text(encoding="utf-8")
            _write_text(
                core_toml,
                '[package]\nname = "myelum-core"\nversion = "0.1.0"\nedition = "2024"\n',
            )
            errors, _ = check_unsafe_boundary.check_unsafe_boundary(root)
            self.assertTrue(
                any("myelum-core/Cargo.toml" in e and "unsafe_code = 'forbid'" in e for e in errors),
                errors,
            )
            _write_text(core_toml, orig_core_toml)

            # 6. Remove undocumented_unsafe_blocks deny from myelum-memory/Cargo.toml.
            mem_toml = root / "crates/myelum-memory/Cargo.toml"
            _write_text(
                mem_toml,
                '[package]\nname = "myelum-memory"\nversion = "0.1.0"\nedition = "2024"\n'
                '[lints.rust]\nunsafe_op_in_unsafe_fn = "deny"\n',
            )
            errors, _ = check_unsafe_boundary.check_unsafe_boundary(root)
            self.assertTrue(
                any("myelum-memory/Cargo.toml" in e and "undocumented_unsafe_blocks" in e for e in errors),
                errors,
            )


class TestSmokeReleaseBinScript(unittest.TestCase):
    def _make_stub_bin(
        self,
        directory: pathlib.Path,
        name: str,
        *,
        version: str = "2.1.0",
        reflex: bool = False,
        decide_rc: int = 2,
    ) -> pathlib.Path:
        script = (
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            f"if args == ['--version']:\n"
            f"    print('myelum {version}')\n"
            "    sys.exit(0)\n"
            "if args == ['--help']:\n"
            "    print('USAGE:\\n  myelum [FLAGS]')\n"
            "    sys.exit(0)\n"
            "if args == ['doctor', '--json']:\n"
            f"    print(json.dumps({{'ok': True, 'version': '{version}', 'features': {{'reflex': {reflex!r}}}}}))\n"
            "    sys.exit(0)\n"
            "if args[:1] == ['decide']:\n"
            "    print(json.dumps({'ok': False, 'error': 'reflex feature is disabled in this air-gapped myelum build'}), file=sys.stderr)\n"
            f"    sys.exit({decide_rc})\n"
            "sys.exit(1)\n"
        )
        path = directory / name
        _write_text(path, script)
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return path

    @unittest.skipIf(os.name == "nt", "POSIX shebang stub test")
    def test_smoke_check_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            ok_offline = self._make_stub_bin(root, "myelum-offline", version="2.1.0", reflex=False, decide_rc=2)
            errors, _ = smoke_release_bin.run_smoke_check(ok_offline, flavor="offline", expected_version="2.1.0")
            self.assertEqual(errors, [], errors)

            ok_standard = self._make_stub_bin(root, "myelum", version="2.1.0", reflex=True)
            errors, _ = smoke_release_bin.run_smoke_check(ok_standard, flavor="standard", expected_version="2.1.0")
            self.assertEqual(errors, [], errors)

            # Wrong binary name for offline flavor catches missing rename step.
            errors, _ = smoke_release_bin.run_smoke_check(ok_standard, flavor="offline", expected_version="2.1.0")
            self.assertTrue(any("expected 'myelum-offline'" in e for e in errors), errors)
            self.assertTrue(any("features.reflex=True" in e for e in errors), errors)

            # Offline binary that fails to refuse `decide --help` with exit 2.
            bad_decide = self._make_stub_bin(root / "bad", "myelum-offline", version="2.1.0", reflex=False, decide_rc=0)
            errors, _ = smoke_release_bin.run_smoke_check(bad_decide, flavor="offline", expected_version="2.1.0")
            self.assertTrue(any("expected exit code 2" in e for e in errors), errors)


class TestWorkflowAndManifestInvariants(unittest.TestCase):
    def test_all_workspace_cargo_manifests_parse_with_tomllib(self) -> None:
        manifests = [
            p for p in sorted(REPO_ROOT.glob("**/Cargo.toml"))
            if "target" not in p.parts and ".git" not in p.parts
        ]
        self.assertGreaterEqual(len(manifests), 7)
        for path in manifests:
            with self.subTest(manifest=path.relative_to(REPO_ROOT).as_posix()):
                parsed = tomllib.loads(path.read_text(encoding="utf-8"))
                self.assertIsInstance(parsed, dict)

    def test_release_workflow_matrix_and_zero_collisions(self) -> None:
        rel_path = REPO_ROOT / ".github/workflows/release.yml"
        text = rel_path.read_text(encoding="utf-8")

        entries = _parse_release_matrix(text)
        self.assertEqual(len(entries), 6, f"expected 6 matrix cells (3 targets x 2 flavors), got {len(entries)}")

        expected_targets = {
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-pc-windows-msvc",
        }
        actual_targets = {e["target"] for e in entries}
        self.assertEqual(actual_targets, expected_targets)
        self.assertFalse(any("darwin" in e["target"] or "macos" in e["os"] for e in entries))

        artifact_names: set[str] = set()
        archive_names: set[str] = set()
        cache_keys: set[str] = set()
        for entry in entries:
            flavor = entry["flavor"]
            target = entry["target"]
            asset_prefix = entry["asset_prefix"]
            packaged_bin = entry["packaged_bin"]
            archive_ext = entry["archive_ext"]

            if flavor == "standard":
                self.assertEqual(packaged_bin, "myelum")
                self.assertEqual(asset_prefix, "myelum")
            elif flavor == "offline":
                self.assertEqual(packaged_bin, "myelum-offline")
                self.assertEqual(asset_prefix, "myelum-offline")
            else:
                self.fail(f"unexpected flavor: {flavor}")

            artifact = f"myelum-release-{flavor}-{target}-SHA"
            archive = f"{asset_prefix}-2.1.0-{target}.{archive_ext}"
            cache_key = f"myelum-release-{flavor}-{target}"

            self.assertNotIn(artifact, artifact_names, f"duplicate artifact name: {artifact}")
            self.assertNotIn(archive, archive_names, f"duplicate archive name: {archive}")
            self.assertNotIn(cache_key, cache_keys, f"duplicate cache key: {cache_key}")
            artifact_names.add(artifact)
            archive_names.add(archive)
            cache_keys.add(cache_key)

        self.assertEqual(len(artifact_names), 6)
        self.assertEqual(len(archive_names), 6)
        self.assertEqual(len(cache_keys), 6)

        # Ensure flavor is embedded in upload-artifact name and only ONE publish job creates a release.
        self.assertIn("name: myelum-release-${{ matrix.flavor }}-${{ matrix.target }}-${{ github.sha }}", text)
        self.assertEqual(len(re.findall(r"(?m)^\s{2}publish:\s*$", text)), 1)
        self.assertEqual(text.count("release create"), 1)
        self.assertIn("release-notes/$VERSION.md", text)
        self.assertIn("SHA256SUMS.txt", text)
        self.assertIn("tools/ci/check_firewall.py", text)
        self.assertIn("tools/ci/smoke_release_bin.py", text)

    def test_ci_workflow_wires_gates_and_pins_all_actions(self) -> None:
        ci_text = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        rel_text = (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")

        self.assertIn("python3 tools/ci/check_firewall.py", ci_text)
        self.assertIn("python3 tools/ci/check_unsafe_boundary.py", ci_text)
        self.assertIn("python3 tools/ci/smoke_release_bin.py", ci_text)
        self.assertIn("python3 -m unittest discover -s tools/ci -p 'test_*.py' -v", ci_text)
        self.assertIn("adapters/antigravity", ci_text)
        self.assertIn("adapters/claude-code", ci_text)

        uses_re = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)
        pinned_re = re.compile(r"@[0-9a-f]{40}$")
        for wf_name, content in (("ci.yml", ci_text), ("release.yml", rel_text)):
            refs = uses_re.findall(content)
            self.assertTrue(refs, f"no uses: entries found in {wf_name}")
            for ref in refs:
                self.assertRegex(ref, pinned_re, f"unpinned action in {wf_name}: {ref}")


if __name__ == "__main__":
    unittest.main()
