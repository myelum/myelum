//! Conservative one-hop prediction derived only from syntax of selected source.
use crate::{brief::Windows, brief_rank::Hit, compute::Decl};
use std::collections::{BTreeMap, BTreeSet};

type Key = (usize, String);
pub(super) struct Signals {
    active: bool,
    defs: BTreeMap<Key, Option<Hit>>,
    calls: BTreeSet<(Key, usize)>,
}

impl Signals {
    pub fn new(active: bool) -> Self {
        Self {
            active,
            defs: BTreeMap::new(),
            calls: BTreeSet::new(),
        }
    }

    pub fn observe(&mut self, file: usize, symbols: &[Decl], lines: usize) {
        if !self.active {
            return;
        }
        if symbols.len() + self.calls.len() + self.defs.len() > 16_384 {
            self.active = false;
            return;
        }
        for s in symbols {
            let end = s.last_line as usize;
            if s.first_line == 0 || s.first_line > s.last_line || end > lines || s.name.len() < 4 {
                continue;
            }
            let start = s.first_line as usize - 1;
            let key = (file, s.name.clone());
            if s.is_call {
                self.calls.insert((key, start));
            } else {
                let target = (end - start <= 12
                    && !matches!(
                        s.kind.as_str(),
                        "object" | "struct" | "class" | "interface" | "enum" | "trait"
                    ))
                .then_some(Hit {
                    file,
                    start,
                    end,
                    score: 200,
                });
                self.defs
                    .entry(key)
                    .and_modify(|h| *h = None)
                    .or_insert(target);
            }
        }
    }

    pub fn pick(&self, selected: &Windows) -> Option<Hit> {
        self.select(selected, 2, 1).into_iter().next()
    }

    pub fn bundle(&self, selected: &Windows) -> Vec<Hit> {
        self.select(selected, 1, 2)
    }

    fn select(&self, selected: &Windows, min_calls: usize, limit: usize) -> Vec<Hit> {
        if !self.active {
            return Vec::new();
        }
        let mut scores = BTreeMap::new();
        for (key, line) in &self.calls {
            let Some(Some(h)) = self.defs.get(key) else {
                continue;
            };
            let Some(ranges) = selected.get(&key.0) else {
                continue;
            };
            if !ranges.iter().any(|&(a, b)| a <= *line && *line < b)
                || ranges.iter().any(|&(a, b)| a < h.end && b > h.start)
            {
                continue;
            }
            *scores
                .entry((h.end - h.start, h.file, h.start))
                .or_insert(0usize) += 1;
        }
        let mut ranked: Vec<_> = scores
            .into_iter()
            .filter(|(_, count)| *count >= min_calls)
            .collect();
        // A tie should cover another selected file before a second
        // helper from the same file. Keep the primary candidate unchanged.
        let mut result = Vec::new();
        let mut first_file = None;
        for _ in 0..limit {
            let Some((i, _)) =
                ranked
                    .iter()
                    .enumerate()
                    .min_by_key(|&(_, &((size, file, start), count))| {
                        (
                            std::cmp::Reverse(count),
                            first_file == Some(file),
                            size,
                            file,
                            start,
                        )
                    })
            else {
                break;
            };
            let ((size, file, start), _) = ranked.swap_remove(i);
            result.push(Hit {
                score: if first_file.is_none() { 200 } else { 199 },
                file,
                start,
                end: start + size,
            });
            first_file = Some(file);
        }
        result
    }
}

pub(super) fn missing<'a>(
    selected: &Windows,
    lines: &[Vec<&str>],
    path: impl Fn(usize) -> &'a str,
    session: &str,
) -> Option<Vec<Hit>> {
    let mut ledger = crate::gather_cache::Ledger::open(Some(session));
    let mut known = Windows::new();
    let mut hits = Vec::new();
    for (&file, spans) in selected {
        let seen = ledger.known(path(file), &lines[file]);
        if !seen.is_empty() {
            known.insert(file, seen);
        }
        for &(start, end) in spans {
            hits.push(Hit {
                file,
                start,
                end,
                score: 200,
            });
        }
    }
    (!known.is_empty()).then(|| gaps(hits, &known))
}

// Subtract verified half-open intervals before packing. One changed
// block must not cause the other blocks of the same symbol to be resent.
pub(super) fn gaps(hits: Vec<Hit>, known: &Windows) -> Vec<Hit> {
    if known.is_empty() {
        return hits;
    }
    let mut out = Vec::new();
    for h in hits {
        let mut start = h.start;
        for &(a, b) in known.get(&h.file).into_iter().flatten() {
            if start >= h.end || a >= h.end {
                break;
            }
            if start < a {
                out.push(Hit { start, end: a, ..h });
            }
            start = start.max(b);
        }
        if start < h.end {
            out.push(Hit { start, ..h });
        }
    }
    out
}
