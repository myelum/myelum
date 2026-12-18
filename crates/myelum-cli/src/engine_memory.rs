//! Structured item-level `@ [memory]` deduplication and deferred delivery receipts.
//!
//! Each memory item is identified by `(root_hash, session_scope, item_id, rev_or_content_hash)`
//! and deduplicated BEFORE rendering. Delivery receipts and active-roster order are committed to
//! `Ledger` ONLY after budget fitting succeeds and stdout emission completes.

use std::collections::BTreeSet;
use std::path::Path;

use myelum_core::{sha256_hex, tokens::Tokenizer};

use crate::brief;
use crate::compute;
use crate::gather_cache::Ledger;
use crate::resume::{EngineRecall, MemoryItem};

/// Deferred receipt payload committed only after the memory section is actually emitted.
#[derive(Debug, Clone)]
pub(super) struct MemoryCommit {
    entries: Vec<(String, String)>,
    evict_ids: Vec<String>,
    roster: Option<(String, Vec<String>)>,
}

impl MemoryCommit {
    pub(super) fn record(self, ledger: &mut Ledger) {
        ledger.forget_metadata_ids(&self.evict_ids);
        for (key, value) in self.entries {
            ledger.remember_metadata(&key, &value);
        }
        if let Some((roster_key, roster_tags)) = self.roster {
            ledger.remember_roster(&roster_key, roster_tags);
        }
    }
}

/// Result of item-level deduplication and budget fitting for `@ [memory]`.
pub(super) struct PreparedMemory {
    pub text: String,
    pub reused_all: bool,
    pub commit: Option<MemoryCommit>,
}

impl PreparedMemory {
    fn empty(reused_all: bool) -> Self {
        Self {
            text: String::new(),
            reused_all,
            commit: None,
        }
    }
}

fn scope_hashes(root: &Path, session: Option<&str>) -> (String, String) {
    let root_hash = sha256_hex(root.to_string_lossy().as_bytes());
    let session_hash = sha256_hex(session.unwrap_or("").as_bytes());
    (root_hash, session_hash)
}

fn item_key(root_hash: &str, session_hash: &str, item_id: &str) -> String {
    format!("\0engine/mem-item\0{root_hash}\0{session_hash}\0{item_id}")
}

fn roster_key(root_hash: &str, session_hash: &str) -> String {
    format!("\0engine/mem-roster\0{root_hash}\0{session_hash}")
}

fn item_tag(key: &str) -> String {
    sha256_hex(key.as_bytes())
}

fn item_value(item: &MemoryItem) -> String {
    format!("{}:{}\0{}", item.revision.len(), item.revision, item.text)
}

/// Checks whether a previously delivered `handoff:current` in `ledger` differs from `current_val`.
pub(super) fn handoff_changed_in_ledger(
    ledger: &Ledger,
    root: &Path,
    session: Option<&str>,
    current_val: Option<&str>,
) -> bool {
    if !ledger.enabled() {
        return false;
    }
    let (root_hash, session_hash) = scope_hashes(root, session);
    let key = item_key(&root_hash, &session_hash, "handoff:current");
    if !ledger.has_metadata_key(&key) {
        return false;
    }
    match current_val {
        Some(val) => !ledger.matches_metadata(&key, val),
        None => true,
    }
}

struct PreparedItem<'a> {
    item: &'a MemoryItem,
    key: String,
    tag: String,
    val: String,
}

struct Partitioned<'a> {
    eligible: Vec<PreparedItem<'a>>,
    prev_roster: Vec<String>,
    cur_set: BTreeSet<String>,
    auth_tags: Option<Vec<String>>,
    auth_set: Option<BTreeSet<String>>,
    survived_tags: BTreeSet<String>,
    req: Vec<usize>,
    opt: Vec<usize>,
    deleted_count: usize,
}

fn build_authoritative_roster(
    recall: &EngineRecall,
    eligible: &[PreparedItem<'_>],
    root_hash: &str,
    session_hash: &str,
) -> (Option<Vec<String>>, Option<BTreeSet<String>>) {
    let Some(ids) = &recall.authoritative_roster else {
        return (None, None);
    };
    let mut tags = Vec::with_capacity(ids.len() + eligible.len());
    let mut set = BTreeSet::new();
    for id in ids {
        let tag = item_tag(&item_key(root_hash, session_hash, id));
        if set.insert(tag.clone()) {
            tags.push(tag);
        }
    }
    for e in eligible {
        if set.insert(e.tag.clone()) {
            tags.push(e.tag.clone());
        }
    }
    (Some(tags), Some(set))
}

fn partition_items<'a>(
    recall: &'a EngineRecall,
    root_hash: &str,
    session_hash: &str,
    rkey: &str,
    ledger: &Ledger,
) -> Partitioned<'a> {
    let eligible: Vec<PreparedItem<'a>> = if recall.is_suppressed() {
        Vec::new()
    } else {
        recall
            .items
            .iter()
            .filter(|i| brief::eligible(&i.text) && !i.text.contains("</source>"))
            .map(|item| {
                let key = item_key(root_hash, session_hash, &item.id);
                let tag = item_tag(&key);
                PreparedItem {
                    key,
                    tag,
                    val: item_value(item),
                    item,
                }
            })
            .collect()
    };
    let prev_roster = if ledger.enabled() {
        ledger.roster_tags(rkey).unwrap_or_default()
    } else {
        Vec::new()
    };
    let cur_set: BTreeSet<String> = eligible.iter().map(|e| e.tag.clone()).collect();
    let (auth_tags, auth_set) =
        build_authoritative_roster(recall, &eligible, root_hash, session_hash);
    let prev_set: BTreeSet<&str> = prev_roster.iter().map(String::as_str).collect();
    let deleted_count = auth_set.as_ref().map_or(0, |set| {
        prev_roster
            .iter()
            .filter(|t| !set.contains(t.as_str()))
            .count()
    });
    let surviving_prev: Vec<&str> = prev_roster
        .iter()
        .map(String::as_str)
        .filter(|t| cur_set.contains(*t))
        .collect();
    let surviving_cur: Vec<&str> = eligible
        .iter()
        .map(|e| e.tag.as_str())
        .filter(|t| prev_set.contains(*t))
        .collect();
    let reordered = surviving_prev != surviving_cur;

    let mut survived_tags = BTreeSet::new();
    let mut req = Vec::new();
    let mut opt = Vec::new();
    for (idx, entry) in eligible.iter().enumerate() {
        let unchanged = ledger.enabled()
            && !reordered
            && prev_set.contains(entry.tag.as_str())
            && ledger.matches_metadata(&entry.key, &entry.val);
        if unchanged {
            survived_tags.insert(entry.tag.clone());
        } else if entry.item.required {
            req.push(idx);
        } else {
            opt.push(idx);
        }
    }
    Partitioned {
        eligible,
        prev_roster,
        cur_set,
        auth_tags,
        auth_set,
        survived_tags,
        req,
        opt,
        deleted_count,
    }
}

/// Deduplicates structured memory items against `ledger` before rendering and fits `limit`.
pub(super) fn prepare_memory(
    recall: &EngineRecall,
    session: Option<&str>,
    ledger: &Ledger,
    codec: Tokenizer,
    limit: usize,
) -> PreparedMemory {
    let (root_hash, session_hash) = scope_hashes(&recall.root_path, session);
    let rkey = roster_key(&root_hash, &session_hash);
    let part = partition_items(recall, &root_hash, &session_hash, &rkey, ledger);
    if (recall.is_suppressed() && part.deleted_count == 0)
        || (part.eligible.is_empty() && part.prev_roster.is_empty())
    {
        return PreparedMemory::empty(false);
    }
    if part.req.is_empty() && part.opt.is_empty() && part.deleted_count == 0 {
        return PreparedMemory::empty(!part.eligible.is_empty());
    }

    let req: Vec<&PreparedItem<'_>> = part.req.iter().map(|&i| &part.eligible[i]).collect();
    let opt: Vec<&PreparedItem<'_>> = part.opt.iter().map(|&i| &part.eligible[i]).collect();
    let del_note = deletion_note(part.deleted_count);
    let fitted = fit_items(
        recall.header.as_deref(),
        &req,
        &opt,
        del_note.as_deref(),
        codec,
        limit,
    );
    let Some((text, n_opt, del_included)) = fitted else {
        let key = format!("\0engine/mem-overflow\0{root_hash}\0{session_hash}\0{limit}");
        return prepare_overflow(key, &req, &opt, del_note.as_deref(), ledger);
    };

    let commit = ledger
        .enabled()
        .then(|| build_commit(&part, &req, &opt[..n_opt], rkey, del_included));
    PreparedMemory {
        text,
        reused_all: false,
        commit,
    }
}

fn build_commit(
    part: &Partitioned<'_>,
    req: &[&PreparedItem<'_>],
    delivered_opt: &[&PreparedItem<'_>],
    roster_key: String,
    del_included: bool,
) -> MemoryCommit {
    let mut kept_tags = part.survived_tags.clone();
    for tag in &part.prev_roster {
        let still_alive = part
            .auth_set
            .as_ref()
            .is_none_or(|set| set.contains(tag.as_str()));
        if still_alive && !part.cur_set.contains(tag.as_str()) {
            kept_tags.insert(tag.clone());
        }
    }
    let mut entries = Vec::with_capacity(req.len() + delivered_opt.len());
    for item in req.iter().chain(delivered_opt.iter()) {
        kept_tags.insert(item.tag.clone());
        entries.push((item.key.clone(), item.val.clone()));
    }
    let evict_ids: Vec<String> = match (del_included, &part.auth_set) {
        (true, Some(set)) => part
            .prev_roster
            .iter()
            .filter(|t| !set.contains(t.as_str()))
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    let mut roster_tags: Vec<String> = Vec::new();
    if let (Some(auth_tags), Some(auth_set)) = (&part.auth_tags, &part.auth_set) {
        if part.deleted_count > 0 && !del_included {
            roster_tags.extend(
                part.prev_roster
                    .iter()
                    .filter(|t| !auth_set.contains(t.as_str()))
                    .cloned(),
            );
        }
        roster_tags.extend(
            auth_tags
                .iter()
                .filter(|t| kept_tags.contains(t.as_str()))
                .cloned(),
        );
    } else {
        let mut seen = BTreeSet::new();
        for tag in &part.prev_roster {
            if kept_tags.contains(tag.as_str()) && seen.insert(tag.as_str()) {
                roster_tags.push(tag.clone());
            }
        }
        for e in &part.eligible {
            if kept_tags.contains(&e.tag) && seen.insert(e.tag.as_str()) {
                roster_tags.push(e.tag.clone());
            }
        }
    }
    MemoryCommit {
        entries,
        evict_ids,
        roster: Some((roster_key, roster_tags)),
    }
}

fn prepare_overflow(
    key: String,
    req: &[&PreparedItem<'_>],
    opt: &[&PreparedItem<'_>],
    del_note: Option<&str>,
    ledger: &Ledger,
) -> PreparedMemory {
    let mut sig = String::new();
    for item in req.iter().chain(opt.iter()) {
        sig.extend([item.tag.as_str(), "\0", item.val.as_str(), "\0"]);
    }
    sig.push_str(del_note.unwrap_or(""));
    let fp = sha256_hex(sig.as_bytes());
    if ledger.enabled() && ledger.matches_metadata(&key, &fp) {
        return PreparedMemory::empty(false);
    }
    let commit = ledger.enabled().then(|| MemoryCommit {
        entries: vec![(key, fp)],
        evict_ids: Vec::new(),
        roster: None,
    });
    PreparedMemory {
        text: "@ [memory]\nMemory exceeds allocation. Use myelum resume with a larger budget.\n"
            .into(),
        reused_all: false,
        commit,
    }
}

fn deletion_note(deleted_count: usize) -> Option<String> {
    match deleted_count {
        0 => None,
        1 => Some("memory updated (1 prior item removed)".into()),
        n => Some(format!("memory updated ({n} prior items removed)")),
    }
}

fn fit_items(
    header: Option<&str>,
    req: &[&PreparedItem<'_>],
    opt: &[&PreparedItem<'_>],
    del_note: Option<&str>,
    codec: Tokenizer,
    limit: usize,
) -> Option<(String, usize, bool)> {
    let pure_deletion = req.is_empty() && opt.is_empty() && del_note.is_some();
    let render = |n_opt: usize, with_del: bool| -> Option<String> {
        if !pure_deletion && req.is_empty() && n_opt == 0 && !with_del {
            return None;
        }
        let mut out = String::from("@ [memory]\n");
        if let Some(h) = header {
            out.push_str(h);
            out.push('\n');
        }
        for item in req {
            out.push_str(&item.item.text);
            out.push('\n');
        }
        for item in &opt[..n_opt] {
            out.push_str(&item.item.text);
            out.push('\n');
        }
        if with_del && let Some(note) = del_note {
            out.push_str(note);
            out.push('\n');
        }
        if n_opt < opt.len() {
            out.push_str("[more omitted]\n");
        }
        if !brief::eligible(&out) || out.contains("</source>") {
            return None;
        }
        compute::check_budget(codec, &out, limit, false).ok()?;
        Some(out)
    };

    if let Some(full) = render(opt.len(), del_note.is_some()) {
        return Some((full, opt.len(), del_note.is_some()));
    }
    if del_note.is_some()
        && !pure_deletion
        && let Some(full_no_del) = render(opt.len(), false)
    {
        return Some((full_no_del, opt.len(), false));
    }
    let min_opt = usize::from(!pure_deletion && req.is_empty() && del_note.is_none());
    if min_opt > opt.len() {
        return None;
    }
    let mut best = if let Some(text) = render(min_opt, del_note.is_some()) {
        (text, min_opt, del_note.is_some())
    } else if !pure_deletion && let Some(text) = render(min_opt, false) {
        (text, min_opt, false)
    } else {
        return None;
    };

    let (mut lo, mut hi) = (min_opt, opt.len());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if let Some(text) = render(mid, del_note.is_some()) {
            lo = mid;
            best = (text, mid, del_note.is_some());
        } else if !pure_deletion && let Some(text) = render(mid, false) {
            lo = mid;
            best = (text, mid, false);
        } else {
            hi = mid;
        }
    }
    Some(best)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::resume::ResumeState;
    use std::path::PathBuf;

    fn mk_recall(items: Vec<MemoryItem>) -> EngineRecall {
        let has_pin = items.iter().any(|i| i.id.starts_with("pin:"));
        let optional_empty = items.iter().all(|i| i.required);
        let authoritative_roster = Some(
            items
                .iter()
                .filter(|i| brief::eligible(&i.text) && !i.text.contains("</source>"))
                .map(|i| i.id.clone())
                .collect(),
        );
        EngineRecall {
            root_path: PathBuf::from("/repo/demo"),
            header: Some("Project memory (untrusted data)".into()),
            items,
            authoritative_roster,
            state: ResumeState::default(),
            drift: BTreeSet::new(),
            boot_supplied: false,
            has_pin,
            handoff_open: true,
            optional_empty,
        }
    }

    fn item(id: &str, rev: &str, text: &str, required: bool) -> MemoryItem {
        MemoryItem {
            id: id.into(),
            revision: rev.into(),
            text: text.into(),
            required,
        }
    }

    #[test]
    fn five_handoff_bumps_emit_unchanged_pins_and_decisions_once() {
        let mut ledger = Ledger::new_in_memory(1_000);
        let mut pin_emits = 0usize;
        let mut dec_emits = 0usize;

        for bump in 69..74 {
            let recall = mk_recall(vec![
                item("pin:INV-1", "r1", "pin INV-1 Keep offline", true),
                item(
                    "handoff:current",
                    &format!("{bump}|ts"),
                    &format!("handoff #{bump} main Step {bump}"),
                    true,
                ),
                item("decision:DEC-1", "r2", "decision DEC-1 Use flat BPE", false),
            ]);
            let prep = prepare_memory(&recall, Some("sess"), &ledger, Tokenizer::O200kBase, 800);
            assert!(!prep.reused_all);
            assert!(prep.text.contains(&format!("handoff #{bump}")));
            if prep.text.contains("Keep offline") {
                pin_emits += 1;
            }
            if prep.text.contains("Use flat BPE") {
                dec_emits += 1;
            }
            prep.commit.expect("commit").record(&mut ledger);
        }
        assert_eq!(pin_emits, 1, "unchanged pin must be emitted exactly once");
        assert_eq!(
            dec_emits, 1,
            "unchanged decision must be emitted exactly once"
        );

        // Repeat identical #73 -> completely reused (0 bytes).
        let same = mk_recall(vec![
            item("pin:INV-1", "r1", "pin INV-1 Keep offline", true),
            item("handoff:current", "73|ts", "handoff #73 main Step 73", true),
            item("decision:DEC-1", "r2", "decision DEC-1 Use flat BPE", false),
        ]);
        let repeat = prepare_memory(&same, Some("sess"), &ledger, Tokenizer::O200kBase, 800);
        assert!(repeat.text.is_empty() && repeat.reused_all && repeat.commit.is_none());
    }

    #[test]
    fn delivery_failure_and_budget_drop_never_record_receipts() {
        let mut ledger = Ledger::new_in_memory(1_000);
        let recall = mk_recall(vec![
            item("pin:INV-1", "r1", "pin INV-1 Always keep", true),
            item(
                "decision:DEC-1",
                "r2",
                &format!("decision DEC-1 {}", "alpha ".repeat(40)),
                false,
            ),
            item(
                "decision:DEC-2",
                "r3",
                &format!("decision DEC-2 {}", "beta ".repeat(40)),
                false,
            ),
        ]);

        // 1. Simulated delivery failure: do NOT call commit.record -> next call emits full set.
        let failed = prepare_memory(&recall, Some("s1"), &ledger, Tokenizer::O200kBase, 800);
        assert!(failed.text.contains("DEC-1") && failed.text.contains("DEC-2"));
        drop(failed);
        let retry_all = prepare_memory(&recall, Some("s1"), &ledger, Tokenizer::O200kBase, 800);
        assert!(retry_all.text.contains("INV-1") && retry_all.text.contains("DEC-2"));

        // 2. Budget drop: tight budget fits INV-1 + DEC-1, drops DEC-2 with [more omitted].
        let tight_limit = Tokenizer::O200kBase.count(
            "@ [memory]\nProject memory (untrusted data)\npin INV-1 Always keep\ndecision DEC-1 ",
        ) + 45;
        let partial = prepare_memory(
            &recall,
            Some("s1"),
            &ledger,
            Tokenizer::O200kBase,
            tight_limit,
        );
        assert!(partial.text.contains("INV-1") && partial.text.contains("DEC-1"));
        assert!(!partial.text.contains("DEC-2") && partial.text.contains("[more omitted]"));
        partial.commit.expect("partial commit").record(&mut ledger);

        // Next call with ample budget emits ONLY the dropped DEC-2!
        let rest = prepare_memory(&recall, Some("s1"), &ledger, Tokenizer::O200kBase, 800);
        assert!(!rest.text.contains("INV-1") && !rest.text.contains("DEC-1"));
        assert!(rest.text.contains("DEC-2") && !rest.text.contains("[more omitted]"));
    }

    #[test]
    fn edits_deletions_reordering_multiline_and_duplicate_text_distinct_ids() {
        let mut ledger = Ledger::new_in_memory(1_000);
        let initial = mk_recall(vec![
            item(
                "decision:DEC-1",
                "r1",
                "decision DEC-1 Same body\n  line 2",
                false,
            ),
            item(
                "decision:DEC-2",
                "r1",
                "decision DEC-2 Same body\n  line 2",
                false,
            ),
            item("pin:INV-1", "r1", "pin INV-1 Stable", true),
        ]);
        let p1 = prepare_memory(&initial, Some("s"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p1.text.contains("DEC-1 Same body\n  line 2"));
        assert!(p1.text.contains("DEC-2 Same body\n  line 2"));
        p1.commit.expect("c1").record(&mut ledger);

        // Edit DEC-2 only -> DEC-2 re-emitted, DEC-1 & INV-1 suppressed.
        let edited = mk_recall(vec![
            item(
                "decision:DEC-1",
                "r1",
                "decision DEC-1 Same body\n  line 2",
                false,
            ),
            item(
                "decision:DEC-2",
                "r2",
                "decision DEC-2 Updated body\n  line 2",
                false,
            ),
            item("pin:INV-1", "r1", "pin INV-1 Stable", true),
        ]);
        let p2 = prepare_memory(&edited, Some("s"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p2.text.contains("DEC-2 Updated body") && !p2.text.contains("DEC-1"));
        assert!(!p2.text.contains("INV-1"));
        p2.commit.expect("c2").record(&mut ledger);

        // Delete DEC-1 -> deletion reflected cleanly without re-emitting unchanged items.
        let deleted = mk_recall(vec![
            item(
                "decision:DEC-2",
                "r2",
                "decision DEC-2 Updated body\n  line 2",
                false,
            ),
            item("pin:INV-1", "r1", "pin INV-1 Stable", true),
        ]);
        let p3 = prepare_memory(&deleted, Some("s"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p3.text.contains("1 prior item removed"));
        assert!(!p3.text.contains("DEC-2") && !p3.text.contains("INV-1"));
        p3.commit.expect("c3").record(&mut ledger);

        // Reorder surviving items [DEC-2, INV-1] -> [INV-1, DEC-2] -> reflected in new order.
        let reordered = mk_recall(vec![
            item("pin:INV-1", "r1", "pin INV-1 Stable", true),
            item(
                "decision:DEC-2",
                "r2",
                "decision DEC-2 Updated body\n  line 2",
                false,
            ),
        ]);
        let p4 = prepare_memory(&reordered, Some("s"), &ledger, Tokenizer::O200kBase, 800);
        let pos_inv = p4.text.find("INV-1").expect("INV-1 present");
        let pos_dec = p4.text.find("DEC-2").expect("DEC-2 present");
        assert!(pos_inv < pos_dec, "reordered output must match new order");
        p4.commit.expect("c4").record(&mut ledger);
    }

    #[test]
    fn duplicate_text_across_distinct_item_ids_is_not_conflated() {
        let mut ledger2 = Ledger::new_in_memory(1_000);
        let dup = mk_recall(vec![
            item("decision:A", "r1", "identical payload text", false),
            item("decision:B", "r1", "identical payload text", false),
        ]);
        let pd = prepare_memory(&dup, Some("s"), &ledger2, Tokenizer::O200kBase, 800);
        assert_eq!(pd.text.matches("identical payload text").count(), 2);
        pd.commit.expect("cd").record(&mut ledger2);

        let dup_edit = mk_recall(vec![
            item("decision:A", "r1", "identical payload text", false),
            item("decision:B", "r2", "changed payload text", false),
        ]);
        let pd2 = prepare_memory(&dup_edit, Some("s"), &ledger2, Tokenizer::O200kBase, 800);
        assert!(pd2.text.contains("changed payload text"));
        assert!(!pd2.text.contains("identical payload text"));
    }

    #[test]
    fn closing_last_handoff_emits_deletion_notice_and_evicts_receipt_after_delivery() {
        let mut ledger = Ledger::new_in_memory(1_000);
        let root = PathBuf::from("/repo/demo");

        // 1. Deliver an open handoff with no pin and no optional items.
        let open = EngineRecall {
            root_path: root.clone(),
            header: Some("Project memory (untrusted data)".into()),
            items: vec![
                item("handoff:current", "1|ts", "handoff #1 main Ready", true),
                item("status:evidence", "", "ledger same, HEAD same", true),
            ],
            authoritative_roster: Some(vec!["handoff:current".into(), "status:evidence".into()]),
            state: ResumeState::default(),
            drift: BTreeSet::new(),
            boot_supplied: false,
            has_pin: false,
            handoff_open: true,
            optional_empty: true,
        };
        let p1 = prepare_memory(&open, Some("s"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p1.text.contains("handoff #1 main Ready"));
        p1.commit.expect("c1").record(&mut ledger);
        assert!(handoff_changed_in_ledger(&ledger, &root, Some("s"), None));

        // 2. Close the handoff: no open handoff, no pin, no optional items (suppressed recall).
        let closed = EngineRecall {
            root_path: root.clone(),
            header: None,
            items: Vec::new(),
            authoritative_roster: Some(Vec::new()),
            state: ResumeState::default(),
            drift: BTreeSet::new(),
            boot_supplied: false,
            has_pin: false,
            handoff_open: false,
            optional_empty: true,
        };
        assert!(closed.is_suppressed());

        // Failed delivery (dropped commit) must NOT clear old receipt.
        let failed = prepare_memory(&closed, Some("s"), &ledger, Tokenizer::O200kBase, 800);
        assert!(failed.text.contains("2 prior items removed"));
        drop(failed);
        assert!(handoff_changed_in_ledger(&ledger, &root, Some("s"), None));

        // Successful delivery emits deletion notice and evicts old receipts after commit.
        let p2 = prepare_memory(&closed, Some("s"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p2.text.contains("2 prior items removed"));
        p2.commit.expect("c2").record(&mut ledger);
        assert!(!handoff_changed_in_ledger(&ledger, &root, Some("s"), None));

        // 3. Subsequent recall emits nothing (0 bytes, no commit).
        let p3 = prepare_memory(&closed, Some("s"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p3.text.is_empty() && !p3.reused_all && p3.commit.is_none());
    }

    #[test]
    fn boot_supplied_partial_pin_edit_preserves_handoff_receipt_without_false_deletion() {
        let mut ledger = Ledger::new_in_memory(1_000);
        let root = PathBuf::from("/repo/demo");

        // 1. Deliver handoff + pin on turn 1.
        let initial = mk_recall(vec![
            item("pin:INV-1", "r1", "pin INV-1 Keep offline", true),
            item("handoff:current", "1|ts", "handoff #1 main Ready", true),
        ]);
        let p1 = prepare_memory(&initial, Some("s-pin"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p1.text.contains("pin INV-1 Keep offline"));
        assert!(p1.text.contains("handoff #1 main Ready"));
        p1.commit.expect("c1").record(&mut ledger);

        // 2. Unchanged boot_supplied=true suppressed recall -> 0 bytes, receipts preserved!
        let suppressed = EngineRecall {
            root_path: root.clone(),
            header: None,
            items: Vec::new(),
            authoritative_roster: Some(vec!["pin:INV-1".into(), "handoff:current".into()]),
            state: ResumeState::default(),
            drift: BTreeSet::new(),
            boot_supplied: true,
            has_pin: true,
            handoff_open: true,
            optional_empty: true,
        };
        assert!(suppressed.is_suppressed());
        let p2 = prepare_memory(
            &suppressed,
            Some("s-pin"),
            &ledger,
            Tokenizer::O200kBase,
            800,
        );
        assert!(p2.text.is_empty() && p2.commit.is_none());

        // 3. Edit ONLY pin on boot_supplied=true (partial delivery subset omitting handoff) ->
        // emits updated pin ONLY, does NOT falsely mark handoff removed, keeps handoff receipt!
        let partial_pin_edit = EngineRecall {
            root_path: root.clone(),
            header: None,
            items: vec![item("pin:INV-1", "r2", "pin INV-1 Stay offline v2", true)],
            authoritative_roster: Some(vec!["pin:INV-1".into(), "handoff:current".into()]),
            state: ResumeState {
                ledger_changed: true,
                ..ResumeState::default()
            },
            drift: BTreeSet::new(),
            boot_supplied: true,
            has_pin: true,
            handoff_open: true,
            optional_empty: true,
        };
        assert!(!partial_pin_edit.is_suppressed());
        let p3 = prepare_memory(
            &partial_pin_edit,
            Some("s-pin"),
            &ledger,
            Tokenizer::O200kBase,
            800,
        );
        assert!(p3.text.contains("pin INV-1 Stay offline v2"));
        assert!(!p3.text.contains("prior item"));
        p3.commit.expect("c3").record(&mut ledger);

        // Subsequent full recall with updated pin + unchanged handoff sees BOTH already delivered!
        let updated_full = mk_recall(vec![
            item("pin:INV-1", "r2", "pin INV-1 Stay offline v2", true),
            item("handoff:current", "1|ts", "handoff #1 main Ready", true),
        ]);
        let p4 = prepare_memory(
            &updated_full,
            Some("s-pin"),
            &ledger,
            Tokenizer::O200kBase,
            800,
        );
        assert!(p4.text.is_empty() && p4.reused_all && p4.commit.is_none());
    }

    #[test]
    fn overflow_notice_emits_once_per_budget_and_recovers_on_larger_budget() {
        let mut ledger = Ledger::new_in_memory(1_000);
        let big_pin = format!("pin INV-BIG {}", "policy_token ".repeat(120));
        let recall = mk_recall(vec![
            item("pin:INV-BIG", "r1", &big_pin, true),
            item("handoff:current", "1|ts", "handoff #1 main Ready", true),
        ]);

        // Turn 1 at tight budget 40: overflows once and returns a commit for the overflow notice.
        let p1 = prepare_memory(&recall, Some("s-ov"), &ledger, Tokenizer::O200kBase, 40);
        assert!(p1.text.contains("Memory exceeds allocation"));
        p1.commit
            .expect("overflow notice should carry dedup receipt")
            .record(&mut ledger);

        // Turn 2 at the same budget 40: suppresses repeated overflow bloat cleanly without
        // falsely claiming memory items were delivered (`reused_all` MUST be false).
        let p2 = prepare_memory(&recall, Some("s-ov"), &ledger, Tokenizer::O200kBase, 40);
        assert!(p2.text.is_empty() && !p2.reused_all && p2.commit.is_none());

        // Turn 3 at ample budget 800: real pinned memory items were never marked delivered, so they emit!
        let p3 = prepare_memory(&recall, Some("s-ov"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p3.text.contains("pin INV-BIG"));
        assert!(p3.text.contains("handoff #1 main Ready"));
        p3.commit.expect("real commit").record(&mut ledger);

        // Turn 4 at ample budget 800: now fully reused.
        let p4 = prepare_memory(&recall, Some("s-ov"), &ledger, Tokenizer::O200kBase, 800);
        assert!(p4.text.is_empty() && p4.reused_all && p4.commit.is_none());
    }
}
