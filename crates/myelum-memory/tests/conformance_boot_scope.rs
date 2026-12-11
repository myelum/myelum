//! End-to-end conformance tests for context-aware `boot` project-tag scoping.
//!
//! Verifies that a shared multi-project memory hub:
//! 1. Always preserves pinned invariants and global/leading-prefs/safety/untagged invariants;
//! 2. Filters out unrelated project-tagged unpinned invariants (`winvm`/`navo`, `spinor-cpu`)
//!    during a neutral VALENCE handoff while recording `scopedOmitted` and keeping global heat-1000
//!    invariants ahead of lower-heat on-topic decisions;
//! 3. Demotes (rather than drops) project-tagged items when a generic handoff matches zero
//!    project namespaces;
//! 4. Surfaces `winvm`/`navo` or `spinor-cpu` invariants right at the top when the handoff or
//!    explicit `--focus`/`--tags` targets them;
//! 5. Preserves backwards-compatible default heat ranking when no handoff/focus exists.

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
        self.seed_global_invariants();
        self.seed_project_memories();
    }

    fn seed_global_invariants(&self) {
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
        // Realistic live-hub universal prefs footer with multiple non-generic secondary tags.
        self.remember(
            "invariant",
            "INV-GLOBAL-PREFS",
            (
                "Lab alias and OpenRouter prefs",
                "Use Decision Models only on OpenRouter with at least $1 left.",
            ),
            Some("prefs,style,rollover,openrouter,decision-models"),
            false,
        );
        // Realistic live-hub trailing-on-line universal prefs tag block.
        self.remember(
            "invariant",
            "INV-GLOBAL-CARBON",
            (
                "Always run Carbon via AGY",
                "Launch Carbon via agyw, never via pi-ultra API pool. [tags: prefs, carbon, agyw, pi-ultra]",
            ),
            None,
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
        // Real tag set with `global` shield: universal judge rule must survive neutral handoffs.
        self.remember(
            "invariant",
            "INV-GLOBAL-JUDGE-TAGGED",
            (
                "Universal blind judge policy",
                "Always isolate blind judge runs with zero repo context.",
            ),
            Some("global,eval,blind-judge,claude-cli"),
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
    }

    fn seed_project_memories(&self) {
        // Real tag set without `global` shield: scoped to eval/blind-judge contexts.
        self.remember(
            "invariant",
            "INV-EVAL-SCOPED",
            (
                "Eval harness blind judge scoring",
                "Score blind judge eval packets with deterministic rubric checks.",
            ),
            Some("eval,blind-judge,claude-cli"),
            false,
        );
        // Realistic live-hub trailing-on-line project tag block.
        self.remember(
            "invariant",
            "INV-WINVM-NAVO",
            (
                "Win11 VM Navo DPI harness",
                "Bounce console session to restore 96 DPI cleanly. [tags: winvm, dpi, testing, navo]",
            ),
            None,
            false,
        );
        self.remember(
            "invariant",
            "INV-SPINOR-CPU",
            (
                "Spinor CPU reporting style",
                "Report Spinor progress in plain Romanian on the 7-step scale.",
            ),
            Some("spinor-cpu,prefs,style"),
            false,
        );
        self.remember(
            "decision",
            "DEC-VALENCE-M2",
            (
                "VALENCE M2/M3 Gemma-4 calibration",
                "Use Gemma-4 calibration sweep on A100 GPU for VALENCE R6 M3.",
            ),
            Some("valence,r6,m3"),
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
        "INV-GLOBAL-CARBON",
        "INV-GLOBAL-JUDGE",
        "INV-GLOBAL-JUDGE-TAGGED",
        "INV-EVAL-SCOPED",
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
fn boot_filters_unrelated_project_invariants_under_neutral_valence_handoff_and_keeps_universal_prefs()
 {
    let hub = HubProject::init();
    hub.seed_multi_project_hub();

    // Neutral VALENCE handoff (mentions ZERO of rollover/openrouter/carbon/agyw/pi-ultra).
    hub.ok(&[
        "handoff-save",
        "--summary",
        "VALENCE R6 M3 Gemma-4 calibration sweep on A100 GPU",
    ]);

    let boot = hub.ok(&["--read-only", "boot"]);
    let ids = hot_ids(&boot);

    // Pinned + universal prefs + untagged + global-tagged + safety invariants ALWAYS survive.
    assert_eq!(ids[0], "INV-PINNED-GATE", "{ids:?}");
    for kept in [
        "INV-GLOBAL-PREFS",
        "INV-GLOBAL-CARBON",
        "INV-GLOBAL-JUDGE",
        "INV-GLOBAL-JUDGE-TAGGED",
        "INV-SAFETY-SHIELD",
        "DEC-VALENCE-M2",
    ] {
        assert!(
            ids.contains(&kept),
            "expected {kept} in neutral VALENCE boot packet: {ids:?}"
        );
    }
    // Heat-1000 global invariants MUST outrank heat-950 on-topic decision.
    let prefs_pos = ids.iter().position(|&id| id == "INV-GLOBAL-PREFS").unwrap();
    let carbon_pos = ids
        .iter()
        .position(|&id| id == "INV-GLOBAL-CARBON")
        .unwrap();
    let dec_pos = ids.iter().position(|&id| id == "DEC-VALENCE-M2").unwrap();
    assert!(
        prefs_pos < dec_pos && carbon_pos < dec_pos,
        "heat-1000 universal prefs must outrank heat-950 on-topic decision: {ids:?}"
    );
    // Unrelated project-scoped invariants (winvm/navo, spinor-cpu, eval-scoped) are dropped and traced.
    assert!(
        !ids.contains(&"INV-WINVM-NAVO"),
        "unrelated winvm/navo invariant leaked into VALENCE boot: {ids:?}"
    );
    assert!(
        !ids.contains(&"INV-SPINOR-CPU"),
        "unrelated spinor-cpu invariant leaked into VALENCE boot: {ids:?}"
    );
    assert!(
        !ids.contains(&"INV-EVAL-SCOPED"),
        "scoped eval/blind-judge invariant leaked into pure non-eval VALENCE boot: {ids:?}"
    );
    assert!(
        boot["data"]["scopedOmitted"].as_u64().unwrap_or(0) >= 3,
        "dropped project-scoped invariants must be counted in scopedOmitted: {boot}"
    );

    // When focus mentions `eval` or `blind-judge`, INV-EVAL-SCOPED is kept while unrelated projects stay dropped.
    for eval_focus in ["run eval calibration rubric", "audit blind-judge prompts"] {
        let eval_boot = hub.ok(&["--read-only", "boot", "--focus", eval_focus]);
        let eval_ids = hot_ids(&eval_boot);
        assert!(
            eval_ids.contains(&"INV-EVAL-SCOPED"),
            "eval-scoped invariant must be kept for focus {eval_focus:?}: {eval_ids:?}"
        );
        assert!(
            eval_ids.contains(&"INV-GLOBAL-JUDGE-TAGGED"),
            "global-tagged judge invariant must be kept for focus {eval_focus:?}: {eval_ids:?}"
        );
        assert!(
            !eval_ids.contains(&"INV-WINVM-NAVO") && !eval_ids.contains(&"INV-SPINOR-CPU"),
            "unrelated project invariants must stay dropped for focus {eval_focus:?}: {eval_ids:?}"
        );
    }
}

#[test]
fn low_heat_on_topic_decisions_never_evict_heat_1000_global_invariants_under_tight_budget() {
    let hub = HubProject::init();
    hub.remember(
        "invariant",
        "INV-PINNED-GATE",
        ("Gate", "Run cargo fmt, clippy, nextest, deny."),
        None,
        true,
    );
    hub.remember(
        "invariant",
        "INV-GLOBAL-PREFS",
        (
            "OpenRouter policy",
            "OpenRouter Decision Models only, keep >= $1.00 left.",
        ),
        Some("prefs,style,rollover,openrouter,decision-models"),
        false,
    );
    for i in 0..8 {
        let id = format!("DEC-VALENCE-{i:02}");
        let title = format!("VALENCE R6 sweep note {i}");
        let text = format!(
            "VALENCE R6 M3 Gemma-4 calibration sweep observation {i}: {}",
            "metrics ".repeat(35)
        );
        hub.remember("decision", &id, (&title, &text), Some("valence,r6"), false);
    }
    hub.ok(&[
        "handoff-save",
        "--summary",
        "VALENCE R6 M3 Gemma-4 calibration sweep on A100 GPU",
    ]);

    // Tight budget forces truncation among decisions, yet heat-1000 INV-GLOBAL-PREFS MUST survive.
    let boot = hub.ok(&["--read-only", "boot", "--budget", "350"]);
    let ids = hot_ids(&boot);
    assert_eq!(ids[0], "INV-PINNED-GATE", "{ids:?}");
    assert_eq!(
        ids[1], "INV-GLOBAL-PREFS",
        "heat-1000 global invariant must outrank lower-heat on-topic decisions under tight budget: {ids:?}"
    );
}

#[test]
fn generic_handoff_matching_zero_project_tags_demotes_instead_of_dropping() {
    let hub = HubProject::init();
    hub.seed_multi_project_hub();

    hub.ok(&[
        "handoff-save",
        "--summary",
        "Reviewed general workspace housekeeping and release checklist",
    ]);

    let boot = hub.ok(&["--read-only", "boot"]);
    let ids = hot_ids(&boot);
    assert!(
        boot["data"].get("scopedOmitted").is_none(),
        "generic handoff with zero matched project tags must demote, not drop: {boot}"
    );
    // All project items remain present, ranked strictly below global items.
    let prefs_pos = ids.iter().position(|&id| id == "INV-GLOBAL-PREFS").unwrap();
    let judge_pos = ids.iter().position(|&id| id == "INV-GLOBAL-JUDGE").unwrap();
    let winvm_pos = ids.iter().position(|&id| id == "INV-WINVM-NAVO").unwrap();
    let spinor_pos = ids.iter().position(|&id| id == "INV-SPINOR-CPU").unwrap();
    let val_pos = ids.iter().position(|&id| id == "DEC-VALENCE-M2").unwrap();
    assert!(
        prefs_pos < winvm_pos
            && prefs_pos < spinor_pos
            && judge_pos < winvm_pos
            && judge_pos < spinor_pos
            && judge_pos < val_pos,
        "global items must rank ahead of demoted project items: {ids:?}"
    );
}

#[test]
fn boot_surfaces_winvm_and_spinor_invariants_at_top_when_handoff_or_focus_matches() {
    let hub = HubProject::init();
    hub.seed_multi_project_hub();

    // 1. Handoff targeting WinVM / Navo surfaces INV-WINVM-NAVO right after pinned items
    // (tie-break at equal heat 1000 via is_on_topic).
    hub.ok(&[
        "handoff-save",
        "--summary",
        "Debugging winvm.sh QEMU guest boot and Navo Windows DPI harness",
        "--next-step",
        "Re-run wincheck.sh in Win11 guest",
    ]);
    let winvm_boot = hub.ok(&["--read-only", "boot"]);
    let winvm_ids = hot_ids(&winvm_boot);
    assert_eq!(winvm_ids[0], "INV-PINNED-GATE", "{winvm_ids:?}");
    assert_eq!(
        winvm_ids[1], "INV-WINVM-NAVO",
        "winvm/navo invariant must surface right at top on equal heat: {winvm_ids:?}"
    );
    assert!(winvm_ids.contains(&"INV-GLOBAL-PREFS"));
    assert!(winvm_ids.contains(&"INV-GLOBAL-CARBON"));
    assert!(winvm_ids.contains(&"INV-GLOBAL-JUDGE"));
    assert!(!winvm_ids.contains(&"INV-SPINOR-CPU"));
    assert!(!winvm_ids.contains(&"DEC-VALENCE-M2"));

    // 2. Explicit --focus / --tags targeting spinor-cpu surfaces INV-SPINOR-CPU at top.
    let spinor_boot = hub.ok(&[
        "--read-only",
        "boot",
        "--focus",
        "update the spinor-cpu report in Romanian",
        "--tags",
        "spinor-cpu",
    ]);
    let spinor_ids = hot_ids(&spinor_boot);
    assert_eq!(spinor_ids[0], "INV-PINNED-GATE", "{spinor_ids:?}");
    assert!(
        spinor_ids.contains(&"INV-SPINOR-CPU"),
        "spinor-cpu invariant must surface under --focus/--tags: {spinor_ids:?}"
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

#[test]
fn solo_repo_unmatched_focus_without_handoff_demotes_instead_of_dropping() {
    let hub = HubProject::init();
    hub.remember(
        "invariant",
        "INV-LEXER",
        (
            "Lexer empty input handling",
            "Return EOF cleanly without panicking on empty source buffers.",
        ),
        Some("lexer,parser"),
        false,
    );
    hub.remember(
        "invariant",
        "INV-UNTAGGED",
        (
            "General repo invariant",
            "Keep deterministic diagnostics across all compiler stages.",
        ),
        None,
        false,
    );

    // No handoff exists; free-text focus uses synonym "tokenizer" that does not lexically match "lexer".
    // Must demote INV-LEXER below INV-UNTAGGED rather than dropping it before semantic reranking.
    let boot = hub.ok(&[
        "--read-only",
        "boot",
        "--focus",
        "fix tokenizer crash on empty input",
    ]);
    let ids = hot_ids(&boot);
    assert!(
        ids.contains(&"INV-UNTAGGED") && ids.contains(&"INV-LEXER"),
        "unmatched free-text focus must keep both INV-UNTAGGED and INV-LEXER: {ids:?}"
    );
    let untagged_pos = ids.iter().position(|&id| id == "INV-UNTAGGED").unwrap();
    let lexer_pos = ids.iter().position(|&id| id == "INV-LEXER").unwrap();
    assert!(
        untagged_pos < lexer_pos,
        "INV-UNTAGGED must rank ahead of demoted INV-LEXER: {ids:?}"
    );
    assert_eq!(
        boot["data"]["scopedOmitted"].as_u64().unwrap_or(0),
        0,
        "unmatched free-text focus must not drop memories (scopedOmitted must be 0): {boot}"
    );
}
