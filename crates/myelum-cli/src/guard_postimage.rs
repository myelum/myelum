//! Recover Rust test scopes omitted by a diff. The evidence must agree with
//! every supplied context and addition at its exact post-image line number.
use crate::{
    guard_antibodies::{AntibodyHit, ScanLine, ScanUnit},
    guard_lexer::{mark_cfg_test_lines, strip_rust_lines},
};
use engram::source::paths::{RootHandle, read_confined_file};
use std::path::Path;

pub(crate) struct Postimage {
    root: Option<RootHandle>,
    remaining: usize,
    attempts: usize,
}

fn production_only(rule: &str) -> bool {
    matches!(
        rule,
        "store_unwrap" | "unconfined_fs_read" | "ureq_firewall_breach"
    )
}

impl Postimage {
    pub(crate) fn new(root: Option<&Path>) -> Self {
        let root = root.and_then(|path| {
            let path = path.canonicalize().ok()?;
            let id = engram::store::path_fs_identity(&path).ok()?;
            RootHandle::open(path, &id).ok()
        });
        Self {
            root,
            remaining: 8 * 1024 * 1024,
            attempts: 128,
        }
    }

    pub(crate) fn check(&mut self, unit: &ScanUnit, hits: &mut Vec<AntibodyHit>) {
        if !unit.is_diff
            || !unit.path.ends_with(".rs")
            || self.attempts == 0
            || self.remaining == 0
            || !hits.iter().any(|h| production_only(h.rule))
        {
            return;
        }
        let Some(root) = &self.root else { return };
        self.attempts -= 1;
        let Ok(file) = read_confined_file(root, &unit.path, true, None) else {
            return;
        };
        let size = file.bytes.len();
        let allowed = size <= self.remaining && size <= 512 * 1024;
        self.remaining = self.remaining.saturating_sub(size);
        if !allowed {
            return;
        }
        let Ok(text) = std::str::from_utf8(&file.bytes) else {
            return;
        };
        if !text.contains("cfg") || !text.contains("test") {
            return;
        }
        let live: Vec<_> = text
            .lines()
            .enumerate()
            .map(|(i, raw)| ScanLine {
                line_no: i + 1,
                raw: raw.to_owned(),
                is_added: false,
            })
            .collect();
        if !hunk_matches_live(&unit.lines, &live) {
            return;
        }
        let flags = mark_cfg_test_lines(&strip_rust_lines(&live));
        hits.retain(|h| {
            !production_only(h.rule)
                || !flags
                    .get(h.line.saturating_sub(1))
                    .copied()
                    .unwrap_or(false)
        });
    }
}
fn hunk_matches_live(hunk: &[ScanLine], live: &[ScanLine]) -> bool {
    !hunk.is_empty()
        && hunk
            .iter()
            .all(|l| l.line_no >= 1 && live.get(l.line_no - 1).is_some_and(|d| d.raw == l.raw))
}
