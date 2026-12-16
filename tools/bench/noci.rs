//! Compile with the same portable rustc settings as the library.
#![forbid(unsafe_code)]
use myelum_noci::*;
use std::hint::black_box;
use std::mem::size_of;
use std::time::Instant;

fn median_ns<T>(reps: usize, mut f: impl FnMut() -> T) -> u128 {
    black_box(f());
    let mut samples = [0; 11];
    for ns in &mut samples {
        let start = Instant::now();
        for _ in 0..reps {
            black_box(f());
        }
        *ns = start.elapsed().as_nanos() / reps as u128;
    }
    samples.sort_unstable();
    samples[5]
}

fn main() {
    let profile = NociProfile::Small;
    let mode = TriageMode::Band(DEFAULT_WARN_THRESHOLD_BPS);
    let mut ws = Workspace::new();
    let model = embedded_model(profile).unwrap();
    println!(
        "workspace={} report={} triage_report={} weights={}",
        size_of::<Workspace>(),
        size_of::<RiskReport>(),
        size_of::<TriageReport>(),
        embedded_weight_bytes(profile).len()
    );
    for lines in [1, 256, 4096] {
        let mut diff =
            format!("--- a/lib.rs\n+++ b/lib.rs\n@@ -1 +1,{lines} @@\n-pub fn run() {{}}\n");
        for i in 0..lines {
            diff.push_str(&format!(
                "+pub fn f{i}(value: i32) -> i32 {{ value + {i} }}\n"
            ));
        }
        let bytes = diff.as_bytes();
        let mut copy = vec![0; bytes.len()];
        let n = 1_000_000_usize.div_ceil(bytes.len()).clamp(4, 500);
        let full = score_and_explain_diff(bytes, profile, 6500).unwrap().0;
        let tri = triage_unified_diff(bytes, profile, mode).unwrap().score;
        assert_eq!(full.band.as_str(), tri.band.as_str());
        let features = extract_full184_q10_with(&mut ws, &diff, profile.feature_set()).0;
        let copy_ns = median_ns(1000, || {
            black_box(&mut copy[..]).copy_from_slice(black_box(bytes))
        });
        let extract_ns = median_ns(n, || {
            extract_full184_q10_with(&mut ws, black_box(&diff), profile.feature_set())
        });
        let score_ns = median_ns(500, || {
            score_features_q10(model, black_box(&features), &[]).unwrap()
        });
        let explain_ns = median_ns(n, || {
            score_and_explain_diff(black_box(bytes), profile, 6500).unwrap()
        });
        let triage_ns = median_ns(n, || {
            triage_unified_diff(black_box(bytes), profile, mode).unwrap()
        });
        println!(
            "bytes={} trees={}/{} copy_ns={copy_ns} extract_ns={extract_ns} score_ns={score_ns} explain_ns={explain_ns} triage_ns={triage_ns}",
            bytes.len(),
            tri.trees_evaluated,
            tri.trees_total
        );
    }
}
