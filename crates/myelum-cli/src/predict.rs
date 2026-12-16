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
        if !self.active {
            return None;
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
        let (&(size, file, start), _) = scores
            .iter()
            .filter(|(_, count)| **count >= 2)
            .min_by_key(|(key, n)| (std::cmp::Reverse(**n), **key))?;
        Some(Hit {
            score: 200,
            file,
            start,
            end: start + size,
        })
    }
}
