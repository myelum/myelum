//! Parallel thread-scoped batch scoring and exact BnB triage reusing one [`Workspace`] per worker.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::intern::Workspace;
use crate::model::CalibMode;
use crate::weights::embedded_model;
use crate::{
    DEFAULT_WARN_THRESHOLD_BPS, NociError, NociProfile, NociScore, RiskReport, TriageMode,
    TriageReport, score_raw_with, score_with, triage_with,
};

/// Lightweight online-CPU count without pulling `std::sys::thread::unix::cgroups`.
#[must_use]
pub fn default_thread_count() -> usize {
    if let Ok(s) = std::fs::read_to_string("/sys/devices/system/cpu/online") {
        let mut n = 0usize;
        for part in s.trim().split(',') {
            n += match part.split_once('-') {
                Some((a, b)) => match (a.parse::<usize>(), b.parse::<usize>()) {
                    (Ok(x), Ok(y)) if y >= x => y - x + 1,
                    _ => 0,
                },
                None => usize::from(part.parse::<usize>().is_ok()),
            };
        }
        if n > 0 {
            return n;
        }
    }
    4
}

fn run_parallel_batch<T: Send>(
    diffs: &[&[u8]],
    threads: usize,
    work: &(impl Fn(&mut Workspace, &[u8]) -> Result<T, NociError> + Sync),
) -> Result<Vec<T>, NociError> {
    let n = diffs.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    let nt = (if threads == 0 {
        default_thread_count()
    } else {
        threads
    })
    .max(1)
    .min(n);
    if nt == 1 {
        let mut ws = Workspace::new();
        let mut out = Vec::with_capacity(n);
        for &d in diffs {
            out.push(work(&mut ws, d)?);
        }
        return Ok(out);
    }
    let cursor = AtomicUsize::new(0);
    let mut chunks: Vec<Vec<(usize, Result<T, NociError>)>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(nt);
        for _ in 0..nt {
            let cur = &cursor;
            handles.push(s.spawn(move || {
                let (mut ws, mut local) = (Workspace::new(), Vec::with_capacity((n / nt) + 4));
                loop {
                    let i = cur.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    local.push((i, work(&mut ws, diffs[i])));
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| match h.join() {
                Ok(part) => part,
                Err(payload) => std::panic::resume_unwind(payload),
            })
            .collect()
    });
    let mut slots: Vec<Option<T>> = (0..n).map(|_| None).collect();
    for part in chunks.drain(..) {
        for (i, r) in part {
            slots[i] = Some(r?);
        }
    }
    Ok(slots.into_iter().flatten().collect())
}

/// Scores a batch of unified diffs in parallel, reusing one [`Workspace`] per worker thread.
pub fn score_batch(
    diffs: &[&[u8]],
    profile: NociProfile,
    calib: CalibMode,
    threads: usize,
) -> Result<Vec<RiskReport>, NociError> {
    let _ = embedded_model(profile)?;
    run_parallel_batch(diffs, threads, &|ws, d| {
        score_with(ws, d, profile, DEFAULT_WARN_THRESHOLD_BPS, calib)
    })
}

/// Scores a batch of unified diffs into raw [`NociScore`]s in parallel.
pub fn score_batch_raw(
    diffs: &[&[u8]],
    profile: NociProfile,
    calib: CalibMode,
    threads: usize,
) -> Result<Vec<NociScore>, NociError> {
    let _ = embedded_model(profile)?;
    run_parallel_batch(diffs, threads, &|ws, d| {
        score_raw_with(ws, d, profile, calib)
    })
}

/// Runs exact spread-sorted BnB triage over a batch of unified diffs in parallel.
pub fn triage_batch(
    diffs: &[&[u8]],
    profile: NociProfile,
    calib: CalibMode,
    mode: TriageMode,
    threads: usize,
) -> Result<Vec<TriageReport>, NociError> {
    let _ = embedded_model(profile)?;
    run_parallel_batch(diffs, threads, &|ws, d| {
        triage_with(ws, d, profile, calib, mode)
    })
}
