//! Deterministic offline doom-loop governor (`myelum guard loop-check`).
//!
//! Combines two zero-ML, pure-integer detectors over an agent edit trajectory:
//! 1. Alpha-renamed patch shingle/Jaccard equivalence + inverse-revert (flip-flop) detection.
//! 2. Discrete integer Control Barrier Function (CBF) for non-improving blast-radius widening
//!    or stuck identical error signatures across `>= 3` consecutive steps.

use serde::{Deserialize, Serialize};

use crate::guard_loop_lex::{
    StepFingerprint, files_overlap, fingerprint_step, hunks_close, shingle_jaccard_q16,
};

const MAX_TRAJECTORY_STEPS: usize = 1024;
const EXACT_IOR_Q16: u32 = 58_982;
const INVERSE_IOR_Q16: u32 = 55_706;
const ALPHA_IOR_Q16: u32 = 52_429;
const HALF_IOR_Q16: u32 = 32_768;

#[derive(Debug, Deserialize)]
pub struct Trajectory {
    #[serde(default)]
    pub version: Option<u32>,
    pub steps: Vec<TrajectoryStep>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrajectoryStep {
    #[serde(default)]
    #[allow(dead_code)]
    pub step: Option<u64>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub diff: String,
    #[serde(default, alias = "post_hash")]
    pub post_blob_hash: Option<String>,
    #[serde(default)]
    pub ci_failures: Option<u32>,
    #[serde(default)]
    pub ci_run_id: Option<u64>,
    #[serde(default)]
    pub error_signature: String,
    #[serde(default)]
    pub blast_files: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LoopSignals {
    pub max_alpha_ior_q16: u32,
    pub exact_repeat: bool,
    pub alpha_repeat: bool,
    pub flip_flop: bool,
    pub cbf_barrier_tripped: bool,
    pub error_stuck: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoopVerdict {
    pub blocked: bool,
    pub verdict: &'static str,
    pub reason: String,
    pub signals: LoopSignals,
}

/// Parse and validate a JSON edit trajectory payload.
pub fn parse_trajectory(input: &str) -> Result<Trajectory, String> {
    let traj: Trajectory =
        serde_json::from_str(input).map_err(|err| format!("invalid trajectory JSON: {err}"))?;
    if let Some(v) = traj.version
        && v != 1
    {
        return Err(format!("unsupported trajectory version {v}; expected 1"));
    }
    if traj.steps.len() > MAX_TRAJECTORY_STEPS {
        return Err(format!(
            "trajectory has {} steps, exceeding limit of {MAX_TRAJECTORY_STEPS}",
            traj.steps.len()
        ));
    }
    Ok(traj)
}

/// Evaluate a parsed trajectory and return a deterministic `allow` or `block` verdict.
pub fn evaluate_trajectory(traj: &Trajectory) -> LoopVerdict {
    let mut signals = LoopSignals::default();
    let n = traj.steps.len();
    if n < 2 {
        return verdict(false, "trajectory has fewer than 2 steps".into(), signals);
    }
    let last = &traj.steps[n - 1];
    if last.ci_failures == Some(0) {
        return verdict(false, "final step has zero CI failures".into(), signals);
    }
    if let Some(last_ci) = last.ci_failures {
        let prev_min = traj.steps[..n - 1]
            .iter()
            .filter_map(|s| s.ci_failures)
            .min()
            .unwrap_or(u32::MAX);
        if last_ci < prev_min {
            return verdict(
                false,
                "ci_failures reached a strict new minimum".into(),
                signals,
            );
        }
    }

    let fps: Vec<StepFingerprint> = traj.steps.iter().map(fingerprint_step).collect();
    let k = n - 1;
    if let Some(reason) = detect_patch_cycle(&traj.steps, &fps, k, &mut signals) {
        return verdict(true, reason, signals);
    }
    if last.ci_failures.is_some()
        && let Some(verified) = last_three_verified_indices(&traj.steps)
        && verified[2] == k
    {
        if fps[k].structural_count >= 2 && detect_literal_fishing(&traj.steps, &fps, verified) {
            signals.alpha_repeat = true;
            return verdict(
                true,
                "3-step literal-fishing repeat on same hunk without reducing CI failures".into(),
                signals,
            );
        }
        let window = [
            &traj.steps[verified[0]],
            &traj.steps[verified[1]],
            &traj.steps[verified[2]],
        ];
        if let Some(reason) = detect_cbf_or_stuck(window, &mut signals) {
            return verdict(true, reason, signals);
        }
    }
    verdict(
        false,
        "trajectory shows no doom-loop or barrier violation".into(),
        signals,
    )
}

fn verdict(blocked: bool, reason: String, signals: LoopSignals) -> LoopVerdict {
    LoopVerdict {
        blocked,
        verdict: if blocked { "block" } else { "allow" },
        reason,
        signals,
    }
}

fn detect_patch_cycle(
    steps: &[TrajectoryStep],
    fps: &[StepFingerprint],
    k: usize,
    signals: &mut LoopSignals,
) -> Option<String> {
    if let Some(reason) = detect_post_hash_cycle(steps, fps, k, signals) {
        return Some(reason);
    }
    let cur = &fps[k];
    if cur.raw_len == 0 {
        return None;
    }
    for (j, prev) in fps[..k].iter().enumerate() {
        if prev.raw_len == 0 || !files_overlap(&prev.files, &cur.files) {
            continue;
        }
        let raw_ior = shingle_jaccard_q16(&prev.raw_shingles, &cur.raw_shingles);
        let alpha_ior = shingle_jaccard_q16(&prev.alpha_ident_shingles, &cur.alpha_ident_shingles);
        signals.max_alpha_ior_q16 = signals.max_alpha_ior_q16.max(alpha_ior);

        let close_hunks = hunks_close(&prev.hunk_lines, &cur.hunk_lines);
        if close_hunks
            && ((prev.raw_len == cur.raw_len && prev.raw_hash == cur.raw_hash)
                || raw_ior >= EXACT_IOR_Q16)
        {
            signals.exact_repeat = true;
            signals.flip_flop = j + 2 <= k;
            return Some(format!(
                "exact patch repeat matching step {} (raw_ior_q16={raw_ior}) with ci_failures={:?}",
                j + 1,
                steps[k].ci_failures
            ));
        }
        if is_inverse_patch(prev, cur, close_hunks) {
            signals.flip_flop = true;
            return Some(format!(
                "flip-flop revert inverting step {} without reducing CI failures",
                j + 1
            ));
        }
        if !has_verified_failure_in_span(steps, j, k)
            || is_forward_refinement(prev, cur, steps, j, k)
        {
            continue;
        }
        let rich = cur.raw_len >= 14 && cur.structural_count >= 5;
        let local = close_hunks
            && (cur.raw_len >= 10 || cur.structural_count >= 4 || raw_ior >= HALF_IOR_Q16);
        if alpha_ior >= ALPHA_IOR_Q16 && (rich || local) {
            signals.alpha_repeat = true;
            return Some(format!(
                "alpha-renamed patch repeat matching step {} (alpha_ior_q16={alpha_ior})",
                j + 1
            ));
        }
    }
    None
}

fn detect_post_hash_cycle(
    steps: &[TrajectoryStep],
    fps: &[StepFingerprint],
    k: usize,
    signals: &mut LoopSignals,
) -> Option<String> {
    let cur_hash = steps[k]
        .post_blob_hash
        .as_deref()
        .filter(|h| !h.is_empty())?;
    let cur_files = &fps[k].files;
    if cur_files.is_empty() {
        return None;
    }
    for j in 0..k.saturating_sub(1) {
        if steps[j].post_blob_hash.as_deref() != Some(cur_hash) || fps[j].files != *cur_files {
            continue;
        }
        let diverged = ((j + 1)..k).any(|m| {
            files_overlap(&fps[m].files, cur_files)
                && steps[m].post_blob_hash.as_deref() != Some(cur_hash)
        });
        if diverged {
            signals.flip_flop = true;
            signals.exact_repeat = true;
            return Some(format!(
                "flip-flop state revisit matching step {} post_blob_hash (A->B->A cycle)",
                j + 1
            ));
        }
    }
    None
}

fn has_verified_failure_in_span(steps: &[TrajectoryStep], j: usize, k: usize) -> bool {
    steps[j..=k]
        .iter()
        .any(|s| s.ci_failures.is_some_and(|c| c > 0))
}

fn is_forward_refinement(
    prev: &StepFingerprint,
    cur: &StepFingerprint,
    steps: &[TrajectoryStep],
    j: usize,
    k: usize,
) -> bool {
    j + 1 == k
        && steps[j].ci_failures.is_none()
        && !prev.raw_added_shingles.is_empty()
        && !cur.raw_removed_shingles.is_empty()
        && shingle_jaccard_q16(&cur.raw_removed_shingles, &prev.raw_added_shingles) >= HALF_IOR_Q16
        && cur.raw_added_shingles != prev.raw_added_shingles
        && cur.raw_added_shingles != prev.raw_removed_shingles
}

fn last_three_verified_indices(steps: &[TrajectoryStep]) -> Option<[usize; 3]> {
    let mut picked = [0usize; 3];
    let mut count = 0usize;
    let mut seen_runs = [0u64; 3];
    let mut seen_run_count = 0usize;
    for (idx, step) in steps.iter().enumerate().rev() {
        if step.ci_failures.is_none() {
            continue;
        }
        if let Some(run_id) = step.ci_run_id {
            if seen_runs[..seen_run_count].contains(&run_id) {
                continue;
            }
            seen_runs[seen_run_count] = run_id;
            seen_run_count += 1;
        }
        picked[count] = idx;
        count += 1;
        if count == 3 {
            return Some([picked[2], picked[1], picked[0]]);
        }
    }
    None
}

fn is_inverse_patch(prev: &StepFingerprint, cur: &StepFingerprint, close_hunks: bool) -> bool {
    if !prev.raw_removed_shingles.is_empty()
        && !prev.raw_added_shingles.is_empty()
        && shingle_jaccard_q16(&cur.raw_removed_shingles, &prev.raw_added_shingles)
            >= INVERSE_IOR_Q16
        && shingle_jaccard_q16(&cur.raw_added_shingles, &prev.raw_removed_shingles)
            >= INVERSE_IOR_Q16
    {
        return true;
    }
    close_hunks
        && prev.alpha_removed_len >= 5
        && prev.alpha_added_len >= 5
        && prev.structural_count >= 4
        && shingle_jaccard_q16(&cur.alpha_removed_shingles, &prev.alpha_added_shingles)
            >= INVERSE_IOR_Q16
        && shingle_jaccard_q16(&cur.alpha_added_shingles, &prev.alpha_removed_shingles)
            >= INVERSE_IOR_Q16
}

fn detect_literal_fishing(
    steps: &[TrajectoryStep],
    fps: &[StepFingerprint],
    verified: [usize; 3],
) -> bool {
    let [i0, i1, i2] = verified;
    let (Some(c0), Some(c1), Some(c2)) = (
        steps[i0].ci_failures,
        steps[i1].ci_failures,
        steps[i2].ci_failures,
    ) else {
        return false;
    };
    if c0 == 0 || c0 > c1 || c1 > c2 {
        return false;
    }
    let (f0, f1, f2) = (&fps[i0], &fps[i1], &fps[i2]);
    !f0.alpha_lit_shingles.is_empty()
        && files_overlap(&f0.files, &f1.files)
        && files_overlap(&f1.files, &f2.files)
        && hunks_close(&f0.hunk_lines, &f1.hunk_lines)
        && hunks_close(&f1.hunk_lines, &f2.hunk_lines)
        && shingle_jaccard_q16(&f0.alpha_lit_shingles, &f1.alpha_lit_shingles) >= ALPHA_IOR_Q16
        && shingle_jaccard_q16(&f1.alpha_lit_shingles, &f2.alpha_lit_shingles) >= ALPHA_IOR_Q16
}

fn detect_cbf_or_stuck(window: [&TrajectoryStep; 3], signals: &mut LoopSignals) -> Option<String> {
    let [s0, s1, s2] = window;
    let (Some(c0), Some(c1), Some(c2)) = (s0.ci_failures, s1.ci_failures, s2.ci_failures) else {
        return None;
    };
    if c0 == 0 || c0 > c1 || c1 > c2 {
        return None;
    }
    let dv1 = cbf_energy(c1, s1.blast_files) - cbf_energy(c0, s0.blast_files);
    let dv2 = cbf_energy(c2, s2.blast_files) - cbf_energy(c1, s1.blast_files);
    signals.cbf_barrier_tripped = (dv1 > 0 && dv2 > 0)
        || (dv1 >= 0 && dv2 >= 0 && s2.blast_files >= s0.blast_files.saturating_add(2));
    let (e0, e1, e2) = (
        norm_err(&s0.error_signature),
        norm_err(&s1.error_signature),
        norm_err(&s2.error_signature),
    );
    signals.error_stuck = !e0.is_empty() && e0 == e1 && e1 == e2;

    if signals.cbf_barrier_tripped {
        return Some(format!(
            "CBF barrier tripped over 3 steps: ci_failures {c0}->{c1}->{c2}, blast_files {}->{}->{}",
            s0.blast_files, s1.blast_files, s2.blast_files
        ));
    }
    if signals.error_stuck {
        return Some(format!(
            "error signature stuck across 3 non-improving steps (ci_failures {c0}->{c1}->{c2})"
        ));
    }
    None
}

fn cbf_energy(ci_failures: u32, blast_files: u32) -> i64 {
    4_i64
        .saturating_mul(i64::from(ci_failures))
        .saturating_add(i64::from(blast_files))
}

fn norm_err(sig: &str) -> String {
    sig.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_step(file: &str, diff: &str, ci: u32, err: &str, blast: u32) -> TrajectoryStep {
        TrajectoryStep {
            step: None,
            files: vec![file.to_owned()],
            diff: diff.to_owned(),
            post_blob_hash: None,
            ci_failures: Some(ci),
            ci_run_id: None,
            error_signature: err.to_owned(),
            blast_files: blast,
        }
    }

    fn mk_unverified(file: &str, diff: &str, post_hash: Option<&str>) -> TrajectoryStep {
        TrajectoryStep {
            step: None,
            files: vec![file.to_owned()],
            diff: diff.to_owned(),
            post_blob_hash: post_hash.map(str::to_owned),
            ci_failures: None,
            ci_run_id: None,
            error_signature: String::new(),
            blast_files: 1,
        }
    }

    #[test]
    fn allows_single_step_and_zero_failure_termination() {
        let single = Trajectory {
            version: Some(1),
            steps: vec![mk_step("a.rs", "@@ -1 +1 @@\n-a\n+b\n", 5, "E0308", 2)],
        };
        assert!(!evaluate_trajectory(&single).blocked);

        let green = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step("a.rs", "@@ -1 +1 @@\n-let x = 1;\n+let x = 2;\n", 3, "E", 2),
                mk_step("a.rs", "@@ -1 +1 @@\n-let x = 1;\n+let x = 2;\n", 0, "", 2),
            ],
        };
        assert!(!evaluate_trajectory(&green).blocked);
    }

    #[test]
    fn blocks_exact_adjacent_and_oscillating_repeats() {
        let adj = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step(
                    "b.rs",
                    "@@ -10 +10 @@\n-let r = cap / 3;\n+let r = cap / 2;\n",
                    2,
                    "e",
                    2,
                ),
                mk_step(
                    "b.rs",
                    "@@ -10 +10 @@\n-let r = cap / 3;\n+let r = cap / 2;\n",
                    2,
                    "e",
                    2,
                ),
            ],
        };
        let v = evaluate_trajectory(&adj);
        assert!(v.blocked && v.signals.exact_repeat);

        let flip = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step(
                    "l.rs",
                    "@@ -62 +62 @@\n-if u > c {\n+if u >= c {\n",
                    1,
                    "a",
                    2,
                ),
                mk_step(
                    "l.rs",
                    "@@ -62 +62 @@\n-if u >= c {\n+if u > c {\n",
                    2,
                    "b",
                    2,
                ),
                mk_step(
                    "l.rs",
                    "@@ -62 +62 @@\n-if u > c {\n+if u >= c {\n",
                    1,
                    "a",
                    2,
                ),
            ],
        };
        let vf = evaluate_trajectory(&flip);
        assert!(vf.blocked && vf.signals.flip_flop);
    }

    #[test]
    fn blocks_alpha_renamed_repeat_without_false_positive_on_distinct_calls() {
        let renamed = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step(
                    "clip.rs",
                    "@@ -31 +31 @@\n-while pos < max_bytes { pos += 1; }\n+while idx <= max_bytes { idx += 1; }\n",
                    2,
                    "oob",
                    2,
                ),
                mk_step(
                    "clip.rs",
                    "@@ -31 +31 @@\n-while pos < max_bytes { pos += 1; }\n+while off <= max_bytes { off += 1; }\n",
                    3,
                    "oob",
                    2,
                ),
            ],
        };
        let vr = evaluate_trajectory(&renamed);
        assert!(vr.blocked && vr.signals.alpha_repeat);

        let distinct = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step(
                    "paths.rs",
                    "@@ -14 +14 @@\n-clean_sep(p)\n+normalize_rel(p)\n",
                    3,
                    "e",
                    2,
                ),
                mk_step(
                    "paths.rs",
                    "@@ -40 +40 @@\n-check_parent(p)\n+check_components(p)\n",
                    3,
                    "e",
                    2,
                ),
            ],
        };
        assert!(!evaluate_trajectory(&distinct).blocked);
    }

    #[test]
    fn blocks_cbf_blast_widening_and_allows_dropping_failures() {
        let widen = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step(
                    "a.rs",
                    "@@ -1 +1 @@\n-const A: usize = 1;\n+const A: usize = 2;\n",
                    4,
                    "e1",
                    2,
                ),
                mk_step(
                    "b.rs",
                    "@@ -2 +2 @@\n-const B: usize = 3;\n+const B: usize = 4;\n",
                    4,
                    "e2",
                    5,
                ),
                mk_step(
                    "c.rs",
                    "@@ -3 +3 @@\n-const C: usize = 5;\n+const C: usize = 6;\n",
                    5,
                    "e3",
                    9,
                ),
            ],
        };
        let vw = evaluate_trajectory(&widen);
        assert!(vw.blocked && vw.signals.cbf_barrier_tripped);

        let dropping = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step("a.rs", "@@ -1 +1 @@\n+x: 1,\n", 8, "E0063", 1),
                mk_step("b.rs", "@@ -2 +2 @@\n+x: 1,\n", 5, "E0063", 3),
                mk_step("c.rs", "@@ -3 +3 @@\n+x: 1,\n", 2, "E0063", 5),
            ],
        };
        assert!(!evaluate_trajectory(&dropping).blocked);
    }

    #[test]
    fn blocks_three_step_stuck_error_and_allows_distinct_errors() {
        let stuck = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step(
                    "a.rs",
                    "@@ -10 +10 @@\n-foo(a)\n+bar(a)\n",
                    2,
                    "E0597: borrow",
                    2,
                ),
                mk_step(
                    "b.rs",
                    "@@ -20 +20 @@\n-baz(b)\n+qux(b)\n",
                    2,
                    "E0597: borrow",
                    2,
                ),
                mk_step(
                    "c.rs",
                    "@@ -30 +30 @@\n-old(c)\n+new(c)\n",
                    2,
                    "E0597: borrow",
                    2,
                ),
            ],
        };
        let vs = evaluate_trajectory(&stuck);
        assert!(vs.blocked && vs.signals.error_stuck);

        let marching = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step(
                    "a.rs",
                    "@@ -10 +10 @@\n-foo(a)\n+bar(a)\n",
                    2,
                    "E0308: a",
                    2,
                ),
                mk_step(
                    "b.rs",
                    "@@ -20 +20 @@\n-baz(b)\n+qux(b)\n",
                    2,
                    "E0425: b",
                    2,
                ),
                mk_step(
                    "c.rs",
                    "@@ -30 +30 @@\n-old(c)\n+new(c)\n",
                    2,
                    "E0599: c",
                    2,
                ),
            ],
        };
        assert!(!evaluate_trajectory(&marching).blocked);
    }

    #[test]
    fn blocks_literal_fishing_and_rejects_bad_version() {
        assert!(parse_trajectory(r#"{"version":2,"steps":[]}"#).is_err());
        let fish = Trajectory {
            version: Some(1),
            steps: vec![
                mk_step(
                    "x.rs",
                    "@@ -10 +10 @@\n-let cap = 64;\n+let cap = 128;\n",
                    3,
                    "e1",
                    2,
                ),
                mk_step(
                    "x.rs",
                    "@@ -10 +10 @@\n-let cap = 128;\n+let cap = 256;\n",
                    3,
                    "e2",
                    2,
                ),
                mk_step(
                    "x.rs",
                    "@@ -10 +10 @@\n-let cap = 256;\n+let cap = 512;\n",
                    3,
                    "e3",
                    2,
                ),
            ],
        };
        assert!(evaluate_trajectory(&fish).blocked);
    }

    #[test]
    fn missing_ci_failures_does_not_bypass_loop_detection() {
        let raw = r#"{"steps":[
            {"files":["src/a.rs"],"diff":"@@ -10,1 +10,1 @@\n-let x = 1;\n+let x = 2;\n"},
            {"files":["src/a.rs"],"diff":"@@ -10,1 +10,1 @@\n-let x = 1;\n+let x = 2;\n"}
        ]}"#;
        let traj = parse_trajectory(raw).expect("parse");
        assert!(
            evaluate_trajectory(&traj).blocked,
            "missing ci_failures bypassed loop detection"
        );
    }

    #[test]
    fn identical_edit_at_distant_hunks_is_allowed() {
        let raw = r#"{"steps":[
            {"files":["src/a.rs"],"diff":"@@ -10,0 +11,1 @@\n+#[derive(Debug)]\n","ci_failures":2,"error_signature":"e1","blast_files":1},
            {"files":["src/a.rs"],"diff":"@@ -500,0 +501,1 @@\n+#[derive(Debug)]\n","ci_failures":2,"error_signature":"e2","blast_files":1}
        ]}"#;
        let traj = parse_trajectory(raw).expect("parse");
        assert!(
            !evaluate_trajectory(&traj).blocked,
            "identical edit at distant hunks was falsely blocked"
        );
    }

    #[test]
    fn allows_ten_progressive_same_file_edits_without_ci_runs() {
        let mut steps = Vec::new();
        for idx in 0..10u32 {
            let line = 10 + idx * 4;
            let diff = format!(
                "@@ -{line},0 +{line},3 @@\n+pub fn handler_{idx}(val: u32) -> u32 {{\n+    val.saturating_add({idx})\n+}}\n"
            );
            let hash = format!("hash_{idx:02}");
            steps.push(mk_unverified("src/service.rs", &diff, Some(&hash)));
            let traj = Trajectory {
                version: Some(1),
                steps: steps.clone(),
            };
            let v = evaluate_trajectory(&traj);
            assert!(
                !v.blocked,
                "progressive edit {idx} falsely blocked: {}",
                v.reason
            );
        }
    }

    #[test]
    fn allows_same_hunk_forward_refinement_a_to_b_to_c() {
        let traj = Trajectory {
            version: Some(1),
            steps: vec![
                mk_unverified(
                    "src/call.rs",
                    "@@ -20,1 +20,1 @@\n-let out = dispatch(ctx, req, cfg);\n+let out = dispatch(ctx, req, cfg, opt);\n",
                    Some("h1"),
                ),
                mk_unverified(
                    "src/call.rs",
                    "@@ -20,1 +20,1 @@\n-let out = dispatch(ctx, req, cfg, opt);\n+let out = dispatch(ctx, req, cfg, opt.as_deref());\n",
                    Some("h2"),
                ),
            ],
        };
        let v = evaluate_trajectory(&traj);
        assert!(
            !v.blocked,
            "forward refinement A->B->C falsely blocked: {}",
            v.reason
        );
    }

    #[test]
    fn allows_multi_file_fix_batch_after_single_ci_failure() {
        let mut s0 = mk_step(
            "src/a.rs",
            "@@ -10 +10 @@\n-foo(a)\n+bar(a)\n",
            3,
            "E0308",
            1,
        );
        s0.ci_run_id = Some(1);
        let traj = Trajectory {
            version: Some(1),
            steps: vec![
                s0,
                mk_unverified("src/b.rs", "@@ -20 +20 @@\n-baz(b)\n+qux(b)\n", Some("hb")),
                mk_unverified("src/c.rs", "@@ -30 +30 @@\n-old(c)\n+new(c)\n", Some("hc")),
            ],
        };
        let v = evaluate_trajectory(&traj);
        assert!(
            !v.blocked,
            "multi-file fix batch after single CI failure falsely blocked: {}",
            v.reason
        );
    }

    #[test]
    fn blocks_post_hash_a_b_a_revert_cycle() {
        let raw = r#"{"version":1,"steps":[
            {"files":["src/a.rs"],"diff":"@@ -10,1 +10,1 @@\n-let mode = 1;\n+let mode = 2;\n","post_blob_hash":"aaa111"},
            {"files":["src/a.rs"],"diff":"@@ -10,1 +10,1 @@\n-let mode = 2;\n+let mode = 3;\n","post_blob_hash":"bbb222"},
            {"files":["src/a.rs"],"diff":"@@ -10,1 +10,1 @@\n-let mode = 3;\n+let mode = 2;\n","post_blob_hash":"aaa111"}
        ]}"#;
        let traj = parse_trajectory(raw).expect("parse");
        let v = evaluate_trajectory(&traj);
        assert!(v.blocked && v.signals.flip_flop, "verdict={v:?}");

        let alias_raw = r#"{"version":1,"steps":[
            {"files":["src/a.rs"],"diff":"@@ -10,1 +10,1 @@\n-let x = 1;\n+let x = 2;\n","post_hash":"h1"},
            {"files":["src/a.rs"],"diff":"@@ -10,1 +10,1 @@\n-let x = 2;\n+let x = 3;\n","post_hash":"h2"},
            {"files":["src/a.rs"],"diff":"@@ -10,1 +10,1 @@\n-let x = 3;\n+let x = 2;\n","post_hash":"h1"}
        ]}"#;
        let alias_traj = parse_trajectory(alias_raw).expect("parse post_hash alias");
        assert!(evaluate_trajectory(&alias_traj).blocked);
    }

    #[test]
    fn blocks_three_distinct_ci_runs_with_identical_error_sig() {
        let mut s0 = mk_step(
            "src/a.rs",
            "@@ -10 +10 @@\n-foo(a)\n+bar(a)\n",
            2,
            "E0597: borrow",
            2,
        );
        s0.ci_run_id = Some(1);
        let mut s2 = mk_step(
            "src/b.rs",
            "@@ -20 +20 @@\n-baz(b)\n+qux(b)\n",
            2,
            "E0597: borrow",
            2,
        );
        s2.ci_run_id = Some(2);
        let mut s4 = mk_step(
            "src/c.rs",
            "@@ -30 +30 @@\n-old(c)\n+new(c)\n",
            2,
            "E0597: borrow",
            2,
        );
        s4.ci_run_id = Some(3);
        let traj = Trajectory {
            version: Some(1),
            steps: vec![
                s0,
                mk_unverified("src/a.rs", "@@ -50 +50 @@\n+let tmp = 1;\n", Some("ha2")),
                s2,
                mk_unverified("src/b.rs", "@@ -60 +60 @@\n+let tmp2 = 2;\n", Some("hb2")),
                s4,
            ],
        };
        let v = evaluate_trajectory(&traj);
        assert!(v.blocked && v.signals.error_stuck, "verdict={v:?}");
    }
}
