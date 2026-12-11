//! End-to-end conformance tests for context-aware `boot` project-tag scoping.
//!
//! Verifies that a shared multi-project memory hub:
//! 1. Always preserves pinned invariants and global/prefs/safety/untagged invariants;
//! 2. Filters out unrelated project-tagged unpinned invariants (`winvm`/`navo`, `spinor-cpu`)
//!    during a VALENCE/Colab handoff while keeping VALENCE items and global invariants hot;
//! 3. Surfaces `winvm`/`navo` or `spinor-cpu` invariants right at the top when the handoff or
//!    explicit `--focus`/`--tags` targets them;
//! 4. Preserves backwards-compatible default heat ranking when no handoff/focus exists.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration conformance tests may unwrap fixture setup"
)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

struct HubProject {
    _tmp: TempDir,
    root: PathBuf,
    data: PathBuf,
}

impl HubProject {
    fn init() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("engram-hub");
        let data = tmp.path().join("data");
        fs::create_dir_all(&root).unwrap();
        let hub = Self {
            _tmp: tmp,
            root,
            data,
        };
        hub.ok(&["init"]);
        hub
    }

    fn ok(&self, args: &[&str]) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_engram"))
            .env("ENGRAM_DATA_DIR", &self.data)
            .args(["--root", self.root.to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "CLI non-JSON ({e}) for {args:?}: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        assert_eq!(
            out.status.code(),
            Some(0),
            "command {args:?} failed: {parsed}"
        );
        parsed
    }

    fn remember(
        &self,
        kind: &str,
        id: &str,
        title_and_text: (&str, &str),
        tags: Option<&str>,
        pin: bool,
    ) {
        let mut args = vec![
            "remember",
            "--kind",
            kind,
            "--id",
            id,
            "--title",
            title_and_text.0,
            "--text",
            title_and_text.1,
        ];
        if let Some(t) = tags {
            args.extend(["--tags", t]);
        }
        if pin {
            args.push("--pin");
        }
        self.ok(&args);
    }

    fn seed_multi_project_hub(&self) {
        self.remember(
            "invariant",
            "INV-PINNED-GATE",
            (
                "Quality gate before merge",
                "Run cargo fmt, clippy, nextest, and deny before every merge.",
            ),
            None,
            true,
        );
        self.remember(
            "invariant",
            "INV-GLOBAL-PREFS",
            (
                "Lab alias and OpenRouter prefs",
                "Use Decision Models only on OpenRouter with at least $1 left.",
            ),
            Some("prefs,style"),
            false,
        );
        self.remember(
            "invariant",
            "INV-GLOBAL-JUDGE",
            (
                "Blind judge cwd=/tmp",
                "Run blind judge sessions from cwd=/tmp with no repo hints.",
            ),
            None,
            false,
        );
        self.remember(
            "invariant",
            "INV-SAFETY-SHIELD",
            (
                "Never commit secrets in winvm scripts",
                "Never print or commit credentials from winvm guest runs.",
            ),
            Some("winvm,security"),
            false,
        );
        self.remember(
            "invariant",
            "INV-WINVM-NAVO",
            (
                "Win11 VM Navo test harness",
                "Run wincheck.sh inside QEMU Win11 guest for Navo Windows UI builds.",
            ),
            Some("winvm,navo,testing"),
            false,
        );
        self.remember(
            "invariant",
            "INV-SPINOR-CPU",
            (
                "Spinor CPU kernel layout",
                "Keep AVX2 tile loops aligned to 64-byte cache lines in spinor-cpu.",
            ),
            Some("spinor-cpu,prefs,style"),
            false,
        );
        self.remember(
            "decision",
            "DEC-VALENCE-M2",
            (
                "VALENCE M2/M3 Gemma-4 Colab eval",
                "Use Gemma-4 calibration set on Colab GPU for VALENCE M2/M3 scoring.",
            ),
            Some("valence,colab"),
            false,
        );
    }
}

fn hot_ids(boot: &Value) -> Vec<&str> {
    boot["data"]["hot"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect()
}

#[test]
fn boot_with_no_handoff_or_focus_preserves_backwards_compatible_heat_order() {
    let hub = HubProject::init();
    hub.seed_multi_project_hub();

    let boot = hub.ok(&["--read-only", "boot"]);
    let ids = hot_ids(&boot);
    assert_eq!(ids[0], "INV-PINNED-GATE", "pinned invariant always first");
    for expected in [
        "INV-GLOBAL-PREFS",
        "INV-GLOBAL-JUDGE",
        "INV-SAFETY-SHIELD",
        "INV-WINVM-NAVO",
        "INV-SPINOR-CPU",
        "DEC-VALENCE-M2",
    ] {
        assert!(
            ids.contains(&expected),
            "without handoff/focus, {expected} must remain in boot: {ids:?}"
        );
    }
}

#[test]
fn boot_filters_unrelated_project_invariants_during_valence_handoff_while_keeping_global_and_pins()
{
    let hub = HubProject::init();
    hub.seed_multi_project_hub();

    // Save latest handoff 100% focused on VALENCE / M2 / M3 / Gemma-4 / Colab (mentioning CPU too,
    // which must NOT falsely trigger `spinor-cpu`).
    hub.ok(&[
        "handoff-save",
        "--summary",
        "Completed VALENCE M2/M3 Gemma-4 calibration run on Colab CPU and GPU",
        "--next-step",
        "Evaluate VALENCE M3 thresholds on Colab",
    ]);

    let boot = hub.ok(&["--read-only", "boot"]);
    let ids = hot_ids(&boot);

    // Pinned + global/prefs/untagged/safety invariants ALWAYS stay hot.
    assert_eq!(ids[0], "INV-PINNED-GATE", "{ids:?}");
    for kept in [
        "INV-GLOBAL-PREFS",
        "INV-GLOBAL-JUDGE",
        "INV-SAFETY-SHIELD",
        "DEC-VALENCE-M2",
    ] {
        assert!(
            ids.contains(&kept),
            "expected {kept} in VALENCE boot packet: {ids:?}"
        );
    }
    // Active-topic VALENCE decision surfaces immediately after pinned items.
    assert_eq!(
        ids[1], "DEC-VALENCE-M2",
        "on-topic VALENCE item should rank right after pins: {ids:?}"
    );
    // Unrelated WinVM/Navo and Spinor invariants are excluded from boot.hot.
    assert!(
        !ids.contains(&"INV-WINVM-NAVO"),
        "unrelated winvm/navo invariant leaked into VALENCE boot: {ids:?}"
    );
    assert!(
        !ids.contains(&"INV-SPINOR-CPU"),
        "unrelated spinor-cpu invariant leaked into VALENCE boot: {ids:?}"
    );
}

#[test]
fn boot_surfaces_winvm_and_spinor_invariants_at_top_when_handoff_or_focus_matches() {
    let hub = HubProject::init();
    hub.seed_multi_project_hub();

    // 1. Handoff targeting WinVM / Navo surfaces INV-WINVM-NAVO right after pinned items.
    hub.ok(&[
        "handoff-save",
        "--summary",
        "Debugging winvm.sh QEMU guest boot and Navo Windows packaging",
        "--next-step",
        "Re-run wincheck.sh in Win11 guest",
    ]);
    let winvm_boot = hub.ok(&["--read-only", "boot"]);
    let winvm_ids = hot_ids(&winvm_boot);
    assert_eq!(winvm_ids[0], "INV-PINNED-GATE", "{winvm_ids:?}");
    assert_eq!(
        winvm_ids[1], "INV-WINVM-NAVO",
        "winvm/navo invariant must surface right at top: {winvm_ids:?}"
    );
    assert!(winvm_ids.contains(&"INV-GLOBAL-PREFS"));
    assert!(winvm_ids.contains(&"INV-GLOBAL-JUDGE"));
    assert!(!winvm_ids.contains(&"INV-SPINOR-CPU"));
    assert!(!winvm_ids.contains(&"DEC-VALENCE-M2"));

    // 2. Explicit --focus / --tags targeting spinor-cpu surfaces INV-SPINOR-CPU right at top.
    let spinor_boot = hub.ok(&[
        "--read-only",
        "boot",
        "--focus",
        "Optimize Spinor AVX2 kernels",
        "--tags",
        "spinor-cpu",
    ]);
    let spinor_ids = hot_ids(&spinor_boot);
    assert_eq!(spinor_ids[0], "INV-PINNED-GATE", "{spinor_ids:?}");
    assert!(
        spinor_ids.contains(&"INV-SPINOR-CPU"),
        "spinor-cpu invariant must surface under --tags spinor-cpu: {spinor_ids:?}"
    );
    assert!(
        spinor_ids
            .iter()
            .position(|&id| id == "INV-SPINOR-CPU")
            .unwrap()
            <= 2,
        "spinor-cpu invariant must surface near top: {spinor_ids:?}"
    );
    assert!(!spinor_ids.contains(&"DEC-VALENCE-M2"));
}
