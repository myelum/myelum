//! Local intervention policy. No model identity, client protocol or project vocabulary.
use crate::brief_rank::{Hit, Query};
use clap::ValueEnum;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum Policy {
    Auto,
    Always,
    Never,
}

impl Policy {
    pub fn preflight(self, query: &Query, task: &str, files: &[String]) -> Option<&'static str> {
        if self == Self::Never {
            return Some("disabled");
        }
        if query.empty() {
            return Some("no_identifiers");
        }
        if self == Self::Auto {
            if task.contains("<source>") || task.contains("```") || task.contains("~~~") {
                return Some("context_supplied");
            }
            if files.len() == 1 || query.specific() < 2 {
                return Some("narrow_request");
            }
        }
        None
    }
}

// A reference, a repeated spelling or a second window of the same symbol is
// not an independent reason to read another source file.
pub(super) fn unique(evidence: Vec<(String, Hit)>) -> Vec<Hit> {
    let mut by_symbol = BTreeMap::new();
    for (key, h) in evidence {
        by_symbol
            .entry(key)
            .and_modify(|previous| {
                if *previous != Some(h) {
                    *previous = None;
                }
            })
            .or_insert(Some(h));
    }
    by_symbol.into_values().flatten().collect()
}

pub(super) fn distinct(hits: &[Hit]) -> usize {
    hits.iter().map(|h| h.file).collect::<BTreeSet<_>>().len()
}
