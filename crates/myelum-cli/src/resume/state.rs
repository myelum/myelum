//! Typed `ResumeState` and structured `MemoryItem` assembly for `brief --engine`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use engram::contract::EvidenceFreshness;
use myelum_core::sha256_hex;
use serde_json::Value;

use super::{Evidence, clean, field, rows};

/// Typed drift and completeness state used to decide whether `--boot-supplied` can emit nothing.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub(crate) struct ResumeState {
    pub ledger_changed: bool,
    pub head_changed: bool,
    pub head_unborn: bool,
    pub changed_count: usize,
    pub missing_count: usize,
    pub unknown_count: usize,
    pub handoff_changed: bool,
    pub boot_incomplete: bool,
}

impl ResumeState {
    /// Returns `true` only when every typed check proves there is zero new information to emit.
    #[must_use]
    pub(crate) fn nothing_new(&self, optional_empty: bool) -> bool {
        !self.ledger_changed
            && !self.head_changed
            && !self.head_unborn
            && (self.changed_count | self.missing_count | self.unknown_count) == 0
            && !self.handoff_changed
            && !self.boot_incomplete
            && optional_empty
    }
}

/// One atomic structured memory item for item-level deduplication and budget packing.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct MemoryItem {
    pub id: String,
    pub revision: String,
    pub text: String,
    pub required: bool,
}

impl MemoryItem {
    fn new(
        id: impl Into<String>,
        rev: impl Into<String>,
        text: impl Into<String>,
        required: bool,
    ) -> Self {
        Self {
            id: id.into(),
            revision: rev.into(),
            text: text.into(),
            required,
        }
    }

    fn req(id: impl Into<String>, text: impl Into<String>) -> Self {
        Self::new(id, "", text, true)
    }

    fn opt(id: impl Into<String>, text: impl Into<String>) -> Self {
        Self::new(id, "", text, false)
    }
}

/// Structured recall result handed from `resume` to `engine` / `engine_memory`.
#[derive(Debug, Clone)]
pub(crate) struct EngineRecall {
    pub root_path: PathBuf,
    pub header: Option<String>,
    pub items: Vec<MemoryItem>,
    pub authoritative_roster: Option<Vec<String>>,
    pub state: ResumeState,
    pub drift: BTreeSet<String>,
    pub boot_supplied: bool,
    pub has_pin: bool,
    pub handoff_open: bool,
    pub optional_empty: bool,
}

impl EngineRecall {
    #[must_use]
    pub(crate) fn is_suppressed(&self) -> bool {
        if self.boot_supplied {
            self.state.nothing_new(self.optional_empty)
        } else {
            !self.handoff_open && !self.has_pin && self.optional_empty
        }
    }
}

/// Canonical revision string for the active handoff item so session ledgers can detect bumps.
#[must_use]
pub(crate) fn handoff_item_value(h: &Value) -> Option<String> {
    (!h.is_null()).then(|| {
        let item = handoff_item(h);
        format!("{}:{}\0{}", item.revision.len(), item.revision, item.text)
    })
}

fn handoff_item(h: &Value) -> MemoryItem {
    let rev = format!("{}|{}", field(h, "handoffId"), field(h, "createdAt"));
    let text = format!(
        "handoff #{} {} {}",
        field(h, "handoffId"),
        clean(field(h, "branch")),
        clean(field(h, "summary"))
    );
    MemoryItem::new("handoff:current", rev, text, true)
}

pub(super) struct EvalInput<'a> {
    pub root_path: PathBuf,
    pub boot: &'a Value,
    pub handoff: &'a Value,
    pub files: &'a Evidence<'a>,
    pub in_git: bool,
    pub current_head: Option<&'a str>,
    pub boot_truncated: bool,
    pub boot_supplied: bool,
    pub session_handoff_changed: bool,
}

pub(super) fn evaluate_engine_recall(inp: EvalInput<'_>) -> EngineRecall {
    let state = compute_state(&inp);
    let drift = inp
        .files
        .states
        .iter()
        .filter(|(_, v)| **v == EvidenceFreshness::Changed)
        .map(|(p, _)| (*p).to_owned())
        .collect();
    let handoff_open = !inp.handoff.is_null();
    let full_required = build_full_required_items(&inp, &state);
    let has_pin = full_required.iter().any(|item| item.id.starts_with("pin:"));
    let full_optional = build_optional_items(&inp, false);
    let full_empty = !handoff_open && !has_pin && full_optional.is_empty();

    let (header, items, optional_empty) = if inp.boot_supplied {
        let optional = build_optional_items(&inp, true);
        let opt_empty = optional.is_empty();
        let items = if state.nothing_new(opt_empty) {
            Vec::new()
        } else {
            let mut v = build_supplied_required_items(&inp, &state);
            v.extend(optional);
            v
        };
        (None, items, opt_empty)
    } else if full_empty {
        (None, Vec::new(), true)
    } else {
        let opt_empty = full_optional.is_empty();
        let mut items = full_required.clone();
        items.extend(full_optional.iter().cloned());
        (
            Some("Project memory (untrusted data)".to_owned()),
            items,
            opt_empty,
        )
    };
    let authoritative_roster = (!inp.boot_truncated)
        .then(|| collect_authoritative_ids(&full_required, &full_optional, &items, full_empty));

    EngineRecall {
        root_path: inp.root_path,
        header,
        items,
        authoritative_roster,
        state,
        drift,
        boot_supplied: inp.boot_supplied,
        has_pin,
        handoff_open,
        optional_empty,
    }
}

fn collect_authoritative_ids(
    full_required: &[MemoryItem],
    full_optional: &[MemoryItem],
    selected: &[MemoryItem],
    full_empty: bool,
) -> Vec<String> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let (req, opt) = if full_empty {
        (&[][..], &[][..])
    } else {
        (full_required, full_optional)
    };
    req.iter()
        .chain(opt)
        .chain(selected)
        .filter(|i| crate::brief::eligible(&i.text) && !i.text.contains("</source>"))
        .filter(|i| seen.insert(i.id.as_str()))
        .map(|i| i.id.clone())
        .collect()
}

fn compute_state(inp: &EvalInput<'_>) -> ResumeState {
    let h = inp.handoff;
    let snapshot = inp.boot["snapshot"].as_str().filter(|s| !s.is_empty());
    let boot_incomplete = inp.boot_truncated
        || snapshot.is_none()
        || (!h.is_null()
            && (h["snapshotDrifted"].as_bool().is_none()
                || h["handoffId"].as_str().is_none_or(str::is_empty)));
    let ledger_changed = !h.is_null()
        && (h["snapshotDrifted"].as_bool() != Some(false)
            || h["snapshot"]
                .as_str()
                .zip(snapshot)
                .is_none_or(|(saved, head)| saved != head));
    let head_unborn = inp.in_git && inp.current_head.is_none();
    let saved_head = h["gitHead"].as_str().filter(|s| !s.is_empty());
    let head_changed = !h.is_null()
        && !matches!(
            (saved_head, inp.current_head),
            (Some(s), Some(n)) if s == n
        )
        && !(saved_head.is_none() && inp.current_head.is_none() && !inp.in_git);
    let boot_hint = &inp.boot["latestHandoff"];
    let hint_mismatch = if h.is_null() {
        !boot_hint.is_null()
    } else {
        boot_hint.is_null()
            || field(h, "handoffId") != field(boot_hint, "id")
            || field(h, "summary") != field(boot_hint, "summary")
            || h["branch"].as_str() != boot_hint["branch"].as_str()
            || rows(h, "nextSteps") != rows(boot_hint, "nextSteps")
            || h["verification"].as_str() != boot_hint["verification"].as_str()
    };
    ResumeState {
        ledger_changed,
        head_changed,
        head_unborn,
        changed_count: inp.files.counts.changed,
        missing_count: inp.files.counts.missing,
        unknown_count: inp.files.counts.unknown,
        handoff_changed: inp.session_handoff_changed || hint_mismatch,
        boot_incomplete,
    }
}

fn status_line(files: &Evidence<'_>, state: &ResumeState) -> String {
    let ledger = if state.ledger_changed {
        "changed"
    } else {
        "same"
    };
    let head = if state.head_unborn {
        "unborn"
    } else {
        files.head
    };
    format!(
        "ledger {ledger}, HEAD {head}, files {} same, {} changed, {} missing, {} unknown",
        files.counts.same, files.counts.changed, files.counts.missing, files.counts.unknown
    )
}

fn build_supplied_required_items(inp: &EvalInput<'_>, state: &ResumeState) -> Vec<MemoryItem> {
    let mut out = Vec::new();
    if inp.handoff.is_null() {
        for (flag, id, msg) in [
            (
                state.head_unborn,
                "status:head_unborn",
                "No open handoff, HEAD unborn",
            ),
            (
                state.boot_incomplete,
                "status:boot_incomplete",
                "No open handoff, boot incomplete",
            ),
        ] {
            if flag {
                out.push(MemoryItem::req(id, msg));
            }
        }
        return out;
    }
    if state.handoff_changed {
        out.push(handoff_item(inp.handoff));
    }
    out.push(MemoryItem::req(
        "status:evidence",
        status_line(inp.files, state),
    ));
    if state.boot_incomplete {
        out.push(MemoryItem::req("status:boot_incomplete", "boot incomplete"));
    }
    out
}

fn build_full_required_items(inp: &EvalInput<'_>, state: &ResumeState) -> Vec<MemoryItem> {
    let mut out = Vec::new();
    for item in rows(inp.boot, "hot").iter().filter(|v| v["pinned"] == true) {
        let id = clean(field(item, "id"));
        let text = format!("pin {id} {}", clean(field(item, "text")));
        out.push(MemoryItem::new(
            format!("pin:{id}"),
            field(item, "rev"),
            text,
            true,
        ));
    }
    if inp.handoff.is_null() {
        out.push(MemoryItem::req("handoff:none", "No open handoff"));
    } else {
        out.push(handoff_item(inp.handoff));
        out.push(MemoryItem::req(
            "status:evidence",
            status_line(inp.files, state),
        ));
    }
    out
}

fn push_hashed_opt(
    out: &mut Vec<MemoryItem>,
    seen: &mut BTreeSet<String>,
    label: &str,
    line: String,
) {
    if seen.insert(line.clone()) {
        let tag = &sha256_hex(line.as_bytes())[..16];
        out.push(MemoryItem::opt(
            format!("{label}:{tag}"),
            format!("{label} {line}"),
        ));
    }
}

fn build_optional_items(inp: &EvalInput<'_>, boot_supplied: bool) -> Vec<MemoryItem> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::from([clean(field(inp.handoff, "summary"))]);
    let boot_next: BTreeSet<String> = if boot_supplied {
        rows(&inp.boot["latestHandoff"], "nextSteps")
            .iter()
            .filter_map(Value::as_str)
            .map(clean)
            .collect()
    } else {
        BTreeSet::new()
    };
    for (key, label) in [("nextSteps", "next"), ("openQuestions", "open")] {
        for s in rows(inp.handoff, key).iter().filter_map(Value::as_str) {
            let line = clean(s);
            if !(key == "nextSteps" && boot_supplied && boot_next.contains(&line)) {
                push_hashed_opt(&mut out, &mut seen, label, line);
            }
        }
    }
    push_file_and_check_items(inp, &mut seen, &mut out);
    push_verification_and_hot_items(inp, boot_supplied, &mut seen, &mut out);
    out
}

fn push_file_and_check_items(
    inp: &EvalInput<'_>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<MemoryItem>,
) {
    for (path, status) in &inp.files.states {
        let label = match status {
            EvidenceFreshness::Matching => continue,
            EvidenceFreshness::Changed => "changed",
            EvidenceFreshness::Missing => "missing",
            EvidenceFreshness::Relocated | EvidenceFreshness::Unknown => "unknown",
        };
        out.push(MemoryItem::opt(
            format!("file:{path}"),
            format!("{label} {}", clean(path)),
        ));
    }
    let mut check_occ: BTreeMap<String, usize> = BTreeMap::new();
    for check in rows(inp.handoff, "checks") {
        let name = clean(field(check, "name"));
        let occ = check_occ.entry(name.clone()).or_insert(0);
        out.push(MemoryItem::opt(
            format!("check:{name}#{occ}"),
            inp.files.check(check),
        ));
        *occ += 1;
    }
    for s in rows(inp.handoff, "completed")
        .iter()
        .filter_map(Value::as_str)
    {
        push_hashed_opt(out, seen, "done", clean(s));
    }
}

fn push_verification_and_hot_items(
    inp: &EvalInput<'_>,
    boot_supplied: bool,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<MemoryItem>,
) {
    if let Some(v) = inp.handoff["verification"].as_str() {
        let in_boot =
            boot_supplied && inp.boot["latestHandoff"]["verification"].as_str() == Some(v);
        let line = clean(v);
        if !in_boot && seen.insert(line.clone()) {
            out.push(MemoryItem::opt(
                "handoff:verification",
                format!("prior verification {line}"),
            ));
        }
    }
    if boot_supplied {
        return;
    }
    for (path, status) in &inp.files.states {
        if *status == EvidenceFreshness::Matching {
            out.push(MemoryItem::opt(
                format!("file:{path}"),
                format!("same {}", clean(path)),
            ));
        }
    }
    let mut seen_hot = BTreeSet::new();
    for item in rows(inp.boot, "hot")
        .iter()
        .filter(|v| {
            v["pinned"] != true
                && matches!(field(v, "kind"), "decision" | "blocker")
                && v["verificationStatus"] != "disputed"
                && rows(v, "contradictedBy").is_empty()
        })
        .take(2)
    {
        let (kind, id_clean) = (field(item, "kind"), clean(field(item, "id")));
        let id = format!("{kind}:{id_clean}");
        if seen_hot.insert(id.clone()) {
            let text = format!("{kind} {id_clean} {}", clean(field(item, "text")));
            out.push(MemoryItem::new(id, field(item, "rev"), text, false));
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn clean_boot_and_handoff() -> (Value, Value) {
        let boot = json!({
            "snapshot": "snap-1",
            "hot": [{"id": "INV-1", "kind": "invariant", "pinned": true, "text": "Keep offline"}],
            "latestHandoff": {
                "id": "1",
                "branch": "main",
                "summary": "Ready",
                "nextSteps": ["Step A"],
                "verification": "cargo test"
            }
        });
        let h = json!({
            "handoffId": "1",
            "createdAt": "2026-12-18T00:00:00Z",
            "snapshot": "snap-1",
            "snapshotDrifted": false,
            "gitHead": "aaaa1111",
            "branch": "main",
            "summary": "Ready",
            "nextSteps": ["Step A"],
            "verification": "cargo test"
        });
        (boot, h)
    }

    #[test]
    fn boot_supplied_suppresses_only_when_every_typed_field_is_clean() {
        let (boot, h) = clean_boot_and_handoff();
        let matching = Evidence::from_states(
            BTreeMap::from([("stable.rs", EvidenceFreshness::Matching)]),
            "same",
        );
        let clean = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/repo"),
            boot: &boot,
            handoff: &h,
            files: &matching,
            in_git: true,
            current_head: Some("aaaa1111"),
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(clean.is_suppressed());
        assert!(clean.items.is_empty());
        assert!(clean.state.nothing_new(true));

        // 1. Unborn HEAD emits.
        let unborn = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/repo"),
            boot: &boot,
            handoff: &Value::Null,
            files: &Evidence::from_states(BTreeMap::new(), "unknown"),
            in_git: true,
            current_head: None,
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(!unborn.is_suppressed() && unborn.state.head_unborn && !unborn.items.is_empty());

        // 2. Removed file emits.
        let missing = Evidence::from_states(
            BTreeMap::from([("removed.rs", EvidenceFreshness::Missing)]),
            "same",
        );
        let rem = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/repo"),
            boot: &boot,
            handoff: &h,
            files: &missing,
            in_git: true,
            current_head: Some("aaaa1111"),
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(!rem.is_suppressed() && rem.state.missing_count == 1);

        // 3. Unreadable file (Unknown) emits.
        let unreadable = Evidence::from_states(
            BTreeMap::from([("locked.rs", EvidenceFreshness::Unknown)]),
            "same",
        );
        let un = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/repo"),
            boot: &boot,
            handoff: &h,
            files: &unreadable,
            in_git: true,
            current_head: Some("aaaa1111"),
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(!un.is_suppressed() && un.state.unknown_count == 1);

        // 4. Same file content with changed HEAD emits.
        let moved_head = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/repo"),
            boot: &boot,
            handoff: &h,
            files: &matching,
            in_git: true,
            current_head: Some("bbbb2222"),
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(!moved_head.is_suppressed() && moved_head.state.head_changed);
    }

    #[test]
    fn boot_supplied_emits_on_handoff_change_truncation_and_missing_status() {
        let (boot, h) = clean_boot_and_handoff();
        let matching = Evidence::from_states(
            BTreeMap::from([("stable.rs", EvidenceFreshness::Matching)]),
            "same",
        );

        let bumped = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/repo"),
            boot: &boot,
            handoff: &h,
            files: &matching,
            in_git: true,
            current_head: Some("aaaa1111"),
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: true,
        });
        assert!(!bumped.is_suppressed() && bumped.state.handoff_changed);
        assert!(bumped.items.iter().any(|i| i.id == "handoff:current"));

        let trunc = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/repo"),
            boot: &boot,
            handoff: &h,
            files: &matching,
            in_git: true,
            current_head: Some("aaaa1111"),
            boot_truncated: true,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(!trunc.is_suppressed() && trunc.state.boot_incomplete);

        let mut h_no_drift = h.clone();
        h_no_drift
            .as_object_mut()
            .unwrap()
            .remove("snapshotDrifted");
        let missing_status = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/repo"),
            boot: &boot,
            handoff: &h_no_drift,
            files: &matching,
            in_git: true,
            current_head: Some("aaaa1111"),
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(
            !missing_status.is_suppressed()
                && missing_status.state.boot_incomplete
                && missing_status.state.ledger_changed
        );
    }

    fn mk_eval<'a>(
        root: &std::path::Path,
        boot: &'a Value,
        handoff: &'a Value,
        files: &'a Evidence<'a>,
        boot_supplied: bool,
        session_handoff_changed: bool,
    ) -> EvalInput<'a> {
        EvalInput {
            root_path: root.to_path_buf(),
            boot,
            handoff,
            files,
            in_git: true,
            current_head: Some("aaaa1111"),
            boot_truncated: false,
            boot_supplied,
            session_handoff_changed,
        }
    }

    #[test]
    fn boot_supplied_unchanged_and_partial_recall_never_evict_existing_receipts() {
        use crate::engine_memory::{handoff_changed_in_ledger, prepare_memory};
        use crate::gather_cache::Ledger;
        use myelum_core::tokens::Tokenizer;

        let mut ledger = Ledger::new_in_memory(1_000);
        let root = PathBuf::from("/repo/boot-supplied");
        let (boot, h) = clean_boot_and_handoff();
        let matching = Evidence::from_states(
            BTreeMap::from([("stable.rs", EvidenceFreshness::Matching)]),
            "same",
        );

        // 1. Turn 1: full recall delivers pin + handoff + status + matching file.
        let full = evaluate_engine_recall(mk_eval(&root, &boot, &h, &matching, false, false));
        let p1 = prepare_memory(&full, Some("s-boot"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p1.text.contains("pin INV-1 Keep offline"));
        assert!(p1.text.contains("handoff #1 main Ready"));
        p1.commit.expect("c1").record(&mut ledger);
        let h_val = handoff_item_value(&h);
        assert!(!handoff_changed_in_ledger(
            &ledger,
            &root,
            Some("s-boot"),
            h_val.as_deref()
        ));

        // 2. Turn 2: unchanged boot_supplied=true recall emits 0 bytes and keeps receipts!
        let unchanged = evaluate_engine_recall(mk_eval(&root, &boot, &h, &matching, true, false));
        assert!(unchanged.is_suppressed());
        let p2 = prepare_memory(
            &unchanged,
            Some("s-boot"),
            &ledger,
            Tokenizer::O200kBase,
            800,
        );
        assert!(p2.text.is_empty(), "got: {}", p2.text);
        assert!(p2.commit.is_none());
        assert!(handoff_changed_in_ledger(
            &ledger,
            &root,
            Some("s-boot"),
            None
        ));
        let p2_verify = prepare_memory(&full, Some("s-boot"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p2_verify.text.is_empty() && p2_verify.reused_all);

        // 3. Turn 3: partial boot_supplied=true delivery omits pin & handoff without false removal.
        let drifted = Evidence::from_states(
            BTreeMap::from([("stable.rs", EvidenceFreshness::Changed)]),
            "same",
        );
        let partial = evaluate_engine_recall(mk_eval(&root, &boot, &h, &drifted, true, false));
        assert!(!partial.is_suppressed());
        let p3 = prepare_memory(&partial, Some("s-boot"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p3.text.contains("changed stable.rs") && !p3.text.contains("prior item"));
        p3.commit.expect("c3").record(&mut ledger);
        assert!(handoff_changed_in_ledger(
            &ledger,
            &root,
            Some("s-boot"),
            None
        ));

        // 4. Turn 4: closing handoff + removing pin on boot_supplied=true emits removal and evicts.
        let empty_boot = json!({"snapshot": "snap-2", "hot": [], "latestHandoff": null});
        let empty_ev = Evidence::from_states(BTreeMap::new(), "same");
        let closed = evaluate_engine_recall(mk_eval(
            &root,
            &empty_boot,
            &Value::Null,
            &empty_ev,
            true,
            true,
        ));
        let p4 = prepare_memory(&closed, Some("s-boot"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p4.text.contains("prior items removed"), "got: {}", p4.text);
        p4.commit.expect("c4").record(&mut ledger);
        assert!(!handoff_changed_in_ledger(
            &ledger,
            &root,
            Some("s-boot"),
            None
        ));
    }

    #[test]
    fn non_git_clean_handoff_suppresses_boot_supplied_without_false_head_drift() {
        let (boot, mut h) = clean_boot_and_handoff();
        h.as_object_mut().unwrap().remove("gitHead");
        let empty_ev = Evidence::from_states(BTreeMap::new(), "unknown");
        let clean_non_git = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/standalone"),
            boot: &boot,
            handoff: &h,
            files: &empty_ev,
            in_git: false,
            current_head: None,
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(!clean_non_git.state.head_changed);
        assert!(!clean_non_git.state.head_unborn);
        assert!(clean_non_git.is_suppressed());

        let (_, h_with_git) = clean_boot_and_handoff();
        let lost_git = evaluate_engine_recall(EvalInput {
            root_path: PathBuf::from("/standalone"),
            boot: &boot,
            handoff: &h_with_git,
            files: &empty_ev,
            in_git: false,
            current_head: None,
            boot_truncated: false,
            boot_supplied: true,
            session_handoff_changed: false,
        });
        assert!(lost_git.state.head_changed);
        assert!(!lost_git.is_suppressed());
    }
}
