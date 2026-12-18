//! One local task packet. Only complete, delivered sections earn receipts.
//! A NUL in receipt keys separates metadata from every possible source path.
use crate::{
    brief,
    brief_policy::Policy,
    compute,
    engine_memory::{self, MemoryCommit},
    gather_cache::Ledger,
    resume, verify, verify_plan,
};
use myelum_core::tokens::Tokenizer;
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct Engine {
    memory: String,
    memory_commit: Option<MemoryCommit>,
    checks: String,
    scope: BTreeSet<String>,
    has_source_scope: bool,
    changes: Option<verify::Changes>,
    ledger: Ledger,
    pub reused: usize,
}

const CHECKS: &str = "\0engine/checks";

impl Engine {
    pub fn prepare(
        policy: Policy,
        task: &str,
        session: Option<&str>,
        codec: Tokenizer,
        limit: &mut usize,
        supplied: bool,
    ) -> Result<Option<Self>, String> {
        if policy == Policy::Never
            || task.trim().is_empty()
            || crate::brief_policy::has_context(task)
        {
            return Ok(None);
        }
        let engine = Self::start(session, codec, *limit, supplied)?;
        *limit = engine.source_budget(codec, *limit);
        Ok(Some(engine))
    }

    pub fn target(&mut self, path: &str) {
        self.has_source_scope = true;
        self.scope.insert(path.into());
    }

    pub fn relevant(&self, path: &str) -> bool {
        self.scope.contains(path)
    }

    pub fn git_files(&self) -> Option<&BTreeSet<String>> {
        self.changes.as_ref().map(|c| &c.files)
    }

    pub(crate) fn start_boot_supplied(
        session: Option<&str>,
        codec: Tokenizer,
        limit: usize,
    ) -> Result<Self, String> {
        Self::start(session, codec, limit, true)
    }

    fn start(
        session: Option<&str>,
        codec: Tokenizer,
        limit: usize,
        supplied: bool,
    ) -> Result<Self, String> {
        let cwd = crate::brief::active_cwd().map_err(|_| "working directory unavailable")?;
        if myelum_core::private_fs::check_no_auto_brief(&cwd) {
            return Err("automatic context disabled".into());
        }
        let ledger = Ledger::open(session);
        let recall = resume::for_engine_structured(supplied, |root, handoff_val| {
            engine_memory::handoff_changed_in_ledger(&ledger, root, session, handoff_val)
        })?;
        let prepared =
            engine_memory::prepare_memory(&recall, session, &ledger, codec, (limit / 2).min(800));
        let mut scope = recall.drift;
        let mut changes = verify::changes().ok();
        if let Some(git) = &mut changes {
            scope.append(&mut git.changed);
        }
        Ok(Self {
            memory: prepared.text,
            memory_commit: prepared.commit,
            scope,
            changes,
            ledger,
            reused: usize::from(prepared.reused_all),
            ..Self::default()
        })
    }

    fn delta(&mut self, key: &str, text: String) -> String {
        if text.is_empty() || !brief::eligible(&text) || text.contains("</source>") {
            return String::new();
        }
        if self.ledger.matches_metadata(key, &text) {
            self.reused += 1;
            return String::new();
        }
        text
    }

    fn source_budget(&self, codec: Tokenizer, limit: usize) -> usize {
        let memory = compute::count(codec, &self.memory);
        limit.saturating_sub(memory + (limit / 6).min(240)).max(32)
    }

    pub fn finish(
        &mut self,
        paths: impl Iterator<Item = String>,
        text: &mut String,
        codec: Tokenizer,
        limit: usize,
    ) -> Result<(), String> {
        let selected: Vec<String> = paths.collect();
        let source_scope_empty = !self.has_source_scope && selected.is_empty();
        let mut scope = std::mem::take(&mut self.scope);
        scope.extend(selected);
        if let Some(mut changes) = self.changes.take() {
            changes.files.retain(|p| brief::safe(p));
            if !scope.is_empty() {
                let band =
                    verify::tracked_risk_for(changes.has_head, Some(changes.has_tracked_diff))
                        .unwrap_or("unavailable");
                let checks = preview(
                    &scope,
                    &changes.files,
                    changes.new.len(),
                    band,
                    source_scope_empty,
                );
                self.checks = self.delta(CHECKS, checks);
            }
        } else if !scope.is_empty() || !self.memory.is_empty() {
            self.checks = self.delta(
                CHECKS,
                "@ [checks]\nNOCI advisory and test plan unavailable\n".into(),
            );
        }
        // Recount the joined bytes, including boundaries. Never clip a source block.
        let fits = |memory: &str, checks: &str| {
            let packet = format!("{memory}{checks}{text}");
            compute::check_budget(codec, &packet, limit, false)
                .ok()
                .map(|_| packet)
        };
        let packet = fits(&self.memory, &self.checks)
            .or_else(|| {
                self.checks.clear();
                fits(&self.memory, "")
            })
            .or_else(|| {
                self.memory.clear();
                self.memory_commit = None;
                fits("", "")
            })
            .ok_or("packet exceeds budget")?;
        *text = packet;
        Ok(())
    }

    pub fn stats(&self) -> serde_json::Value {
        serde_json::json!({
            "memory_emitted": !self.memory.is_empty(),
            "checks_emitted": !self.checks.is_empty(),
            "lens_hints":self.checks.lines().filter(|line|line.starts_with("Lens ")).count(),
        })
    }

    pub fn receipts(mut self) -> Option<Ledger> {
        if self.memory.is_empty() && self.checks.is_empty() {
            return None;
        }
        if !self.memory.is_empty()
            && let Some(commit) = self.memory_commit.take()
        {
            commit.record(&mut self.ledger);
        }
        if !self.checks.is_empty() {
            self.ledger.remember_metadata(CHECKS, &self.checks);
        }
        Some(self.ledger)
    }
}

fn preview(
    scope: &BTreeSet<String>,
    files: &BTreeSet<String>,
    new: usize,
    band: &str,
    source_scope_empty: bool,
) -> String {
    let mut hints = Vec::new();
    let mut attempts = 0;
    let plan = verify_plan::plan_with(scope, files, |path, body| {
        if attempts >= 3 || hints.len() >= 2 || body.len() > 256 * 1024 || !brief::eligible(body) {
            return;
        }
        attempts += 1;
        let Ok(decls) = compute::declarations(path, body, true) else {
            return;
        };
        let valid = |s: &String| {
            s.len() <= 64
                && !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        let mut names: Vec<_> = decls
            .into_iter()
            .filter(|d| !d.is_call)
            .map(|d| d.name)
            .filter(valid)
            .collect();
        names.sort_by_key(|s| !s.to_lowercase().contains("test"));
        if let Some(name) = names.first() {
            hints.push(format!("Lens {path}:{name}\n"));
        }
    });
    if source_scope_empty && band == "no_tracked_diff" && plan.commands.is_empty() {
        return String::new();
    }
    let clean_rust =
        band == "no_tracked_diff" && new == 0 && scope.iter().any(|p| p.ends_with(".rs"));
    let partial = clean_rust
        || band == "unavailable"
        || plan.limited
        || plan.skipped > 0
        || plan.uncovered > 0
        || plan.commands.is_empty();
    let mut out = format!(
        "@ [checks]\nNOCI advisory {band} (tracked only, {new} untracked)\nverify plan only: {} targets, {} commands, {} uncovered{}\n",
        scope.len(),
        plan.commands.len(),
        plan.uncovered,
        if clean_rust {
            format!(", partial. {}", verify::CLEAN_RUST_NOTE)
        } else if partial {
            ", partial. Use full suite".into()
        } else {
            String::new()
        }
    );
    for cmd in plan.commands.iter().take(2) {
        let line = cmd.join(" ");
        if line.len() <= 200 {
            out.push_str(&format!("suggested {line}\n"));
        }
    }
    for hint in hints {
        out.push_str(&hint);
    }
    out
}
