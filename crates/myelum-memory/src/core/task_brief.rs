//! RT5/RT7: pure packing of the task brief and the zero-arg brief under the boot budget, and the
//! Markdown view of a packed page.

use std::fmt::Write as _;

use serde_json::Value;

use crate::contract::{
    DirtyBriefData, DomainError, EffectiveBudget, EnvelopeOk, ErrorCode, ErrorDetails, MatchReason,
    TaskBriefData, WIRE_VERSION, encode_envelope_with_lf, fits, retry_hint,
};
use crate::core::markdown::neutralise_active_markdown;

/// Memories and symbols (task brief) or files (zero-arg brief) that budget trimming never drops.
const KEPT_ROWS: usize = 3;

/// Which reads behind a task brief answered from their relaxed retry.
#[derive(Debug, Clone, Copy, Default)]
pub struct RelaxedReads {
    /// The symbol hits come from the retry.
    pub symbols: bool,
    /// The memory search hits come from the retry.
    pub search: bool,
}

/// Encodes a task brief inside `budget`, dropping in order: bodies, graphs, commits (oldest first),
/// machine quirks, memories past the third, symbols past the third. `omitted` records each drop but
/// those of commits and quirks, which it has no field for. Fails with `budget_too_small` when what
/// is left still does not fit. `truncated` is set for any omission, and when `incomplete` says a
/// read stopped early and rows may be missing. `relaxed` is set here, from `reads` and the rows
/// still on the page.
pub fn pack_task_brief(
    mut data: TaskBriefData,
    incomplete: bool,
    reads: RelaxedReads,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    let mut truncated = incomplete || !data.omitted.is_empty();
    loop {
        // A row the file links too keeps that reason, so only `search` rows can be loose.
        let mut shown = data.memories.iter();
        data.relaxed =
            reads.symbols || (reads.search && shown.any(|m| m.reason == MatchReason::Search));
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            truncated,
            data: &data,
        };
        let (encoded, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "task brief encode failed"))?;
        if fits(meas, budget) {
            return Ok(encoded);
        }
        if !drop_next(&mut data) {
            let needed = retry_hint(meas);
            return Err(DomainError::new(
                ErrorCode::BudgetTooSmall,
                "task brief payload exceeds budget",
            )
            .with_details(ErrorDetails {
                needed_tokens: Some(needed.tokens),
                needed_bytes: Some(needed.bytes),
                ..ErrorDetails::default()
            }));
        }
        truncated = true;
    }
}

/// Drops the next least valuable part; false when only the floor is left.
fn drop_next(data: &mut TaskBriefData) -> bool {
    if data.symbols.iter().any(|s| s.body.is_some()) {
        for symbol in &mut data.symbols {
            symbol.body = None;
            symbol.body_truncated = false;
        }
        data.omitted.bodies = true;
    } else if data.symbols.iter().any(|s| s.graph.is_some()) {
        for symbol in &mut data.symbols {
            symbol.graph = None;
        }
        data.omitted.graph = true;
    } else if data.commits.pop().is_some() || data.quirks.pop().is_some() {
        // Newest-first and best-first lists, so the last row goes. `truncated` alone records it.
    } else if data.memories.len() > KEPT_ROWS {
        data.memories.pop();
        data.omitted.memories = data.omitted.memories.saturating_add(1);
    } else if data.symbols.len() > KEPT_ROWS {
        data.symbols.pop();
        data.omitted.symbols = data.omitted.symbols.saturating_add(1);
    } else {
        return false;
    }
    true
}

/// Encodes a zero-arg brief inside `budget`, dropping in order: outline names, the handoff's next
/// steps and verification, machine quirks, memories past each file's first, listed paths, the
/// handoff, files past the third. Fails with `budget_too_small` when what is left still does not fit. `truncated` is
/// set for any drop, and when `incomplete` says rows may already be missing.
pub fn pack_dirty_brief(
    mut data: DirtyBriefData,
    incomplete: bool,
    budget: EffectiveBudget,
) -> Result<String, DomainError> {
    let mut truncated = incomplete;
    loop {
        let env = EnvelopeOk {
            v: WIRE_VERSION,
            ok: true,
            truncated,
            data: &data,
        };
        let (encoded, meas) = encode_envelope_with_lf(&env)
            .map_err(|_| DomainError::new(ErrorCode::InternalError, "dirty brief encode failed"))?;
        if fits(meas, budget) {
            return Ok(encoded);
        }
        if !drop_next_dirty(&mut data) {
            let needed = retry_hint(meas);
            return Err(DomainError::new(
                ErrorCode::BudgetTooSmall,
                "dirty brief payload exceeds budget",
            )
            .with_details(ErrorDetails {
                needed_tokens: Some(needed.tokens),
                needed_bytes: Some(needed.bytes),
                ..ErrorDetails::default()
            }));
        }
        truncated = true;
    }
}

/// Drops the next least valuable part of a zero-arg brief; false when only the floor is left.
fn drop_next_dirty(data: &mut DirtyBriefData) -> bool {
    if data.files.iter().any(|f| !f.symbols.is_empty()) {
        for file in &mut data.files {
            file.symbols.clear();
        }
        return true;
    }
    if let Some(handoff) = &mut data.latest_handoff
        && (!handoff.next_steps.is_empty() || handoff.verification.is_some())
    {
        handoff.next_steps.clear();
        handoff.verification = None;
        return true;
    }
    if data.quirks.pop().is_some() {
        return true;
    }
    if let Some(file) = data.files.iter_mut().rev().find(|f| f.memories.len() > 1) {
        return file.memories.pop().is_some();
    }
    let lists = [&mut data.untracked, &mut data.deleted, &mut data.modified];
    if let Some(list) = lists.into_iter().find(|list| !list.is_empty()) {
        return list.pop().is_some();
    }
    if data.latest_handoff.take().is_some() {
        return true;
    }
    data.files.len() > KEPT_ROWS && data.files.pop().is_some()
}

/// Renders a packed task-brief envelope as compact Markdown (`brief --format md`). Test commands are
/// printed, never run. The last section says when rows were left out or a source was not read.
#[must_use]
pub fn render_task_brief_markdown(envelope: &Value) -> String {
    let data = &envelope["data"];
    let mut out = String::new();
    push_inert_line(&mut out, &format!("# Brief: {}", text(data, "task")));
    if data["relaxed"] == true {
        out.push_str("\nIncludes loose matches: some results match only part of the task.\n");
    }
    push_section(&mut out, "Symbols", rows(data, "symbols"), push_symbol);
    push_section(&mut out, "Memories", rows(data, "memories"), push_memory);
    push_test(&mut out, &data["test"]);
    push_section(
        &mut out,
        "Recent Commits",
        rows(data, "commits"),
        |out, c| {
            let (id, time) = (text(c, "id"), text(c, "time"));
            push_inert_line(out, &format!("- {id} {time}: {}", text(c, "summary")));
        },
    );
    push_quirks(&mut out, data);
    if envelope["truncated"] == true {
        push_truncation(&mut out, &data["omitted"]);
    }
    out
}

/// Renders a packed zero-arg brief envelope as compact Markdown (`brief --format md` with neither
/// story nor task).
#[must_use]
pub fn render_dirty_brief_markdown(envelope: &Value) -> String {
    let data = &envelope["data"];
    let mut out = "# Brief: working tree\n".to_owned();
    if data["clean"] == true {
        let _ = writeln!(out, "\nClean tree. Next: {}", text(data, "hint"));
    }
    if let Some(branch) = data["branch"].as_str() {
        push_inert_line(&mut out, &format!("\nBranch: {branch}"));
    }
    for (key, title) in [
        ("modified", "Modified"),
        ("deleted", "Deleted"),
        ("untracked", "Untracked"),
    ] {
        push_section(&mut out, title, rows(data, key), |out, path| {
            push_inert_line(out, &format!("- {}", path.as_str().unwrap_or_default()));
        });
    }
    push_section(&mut out, "Files", rows(data, "files"), push_dirty_file);
    push_handoff(&mut out, &data["latestHandoff"]);
    push_quirks(&mut out, data);
    if envelope["truncated"] == true {
        out.push_str("\n## Truncated\n- rows were left out or not read\n");
    }
    out
}

/// The machine quirks of a live brief, or why they could not be read.
fn push_quirks(out: &mut String, data: &Value) {
    push_section(out, "Machine Quirks", rows(data, "quirks"), |out, q| {
        let line = format!("- [{}] {}", text(q, "id"), indented(text(q, "text")));
        let _ = writeln!(out, "{}", neutralise_active_markdown(&line));
    });
    if let Some(error) = data["quirksError"].as_str() {
        let _ = writeln!(out, "\nMachine quirks unavailable: {error}");
    }
}

fn push_dirty_file(out: &mut String, file: &Value) {
    push_inert_line(out, &format!("### {}", text(file, "path")));
    let names: Vec<&str> = rows(file, "symbols")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !names.is_empty() {
        push_inert_line(out, &format!("- Symbols: {}", names.join(", ")));
    }
    for memory in rows(file, "memories") {
        push_memory(out, memory);
    }
}

fn push_handoff(out: &mut String, handoff: &Value) {
    if handoff.is_null() {
        return;
    }
    let start = out.len();
    let _ = writeln!(
        out,
        "\n## Latest Handoff\n- {}: {}",
        text(handoff, "at"),
        indented(text(handoff, "summary"))
    );
    for step in rows(handoff, "nextSteps") {
        let _ = writeln!(
            out,
            "- Next: {}",
            indented(step.as_str().unwrap_or_default())
        );
    }
    if let Some(verification) = handoff["verification"].as_str() {
        let _ = writeln!(out, "- Verification: {}", indented(verification));
    }
    neutralise_from(out, start);
}

/// Defuses images and raw HTML in the stored text that `out` gained from `start` on.
fn neutralise_from(out: &mut String, start: usize) {
    let added = out.split_off(start);
    out.push_str(&neutralise_active_markdown(&added));
}

/// Appends a single heading/item line carrying caller, source, or Git text, with active Markdown
/// defused and carriage returns stripped so filenames cannot overwrite terminal-rendered headings.
fn push_inert_line(out: &mut String, line: &str) {
    let cleaned = neutralise_active_markdown(line);
    if cleaned.contains('\r') {
        out.extend(cleaned.chars().filter(|&c| c != '\r'));
    } else {
        out.push_str(&cleaned);
    }
    out.push('\n');
}

fn text<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap_or_default()
}

fn rows<'a>(row: &'a Value, key: &str) -> &'a [Value] {
    row[key].as_array().map_or(&[], Vec::as_slice)
}

/// Keeps the later lines of a multi-line value inside its list item.
fn indented(value: &str) -> String {
    value.trim_end().replace('\n', "\n  ")
}

fn push_section(out: &mut String, title: &str, items: &[Value], push: fn(&mut String, &Value)) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n## {title}");
    for item in items {
        push(out, item);
    }
}

fn push_symbol(out: &mut String, symbol: &Value) {
    let heading = format!(
        "### {} ({}) {}:{}-{}",
        text(symbol, "name"),
        text(symbol, "kind"),
        text(symbol, "path"),
        symbol["firstLine"],
        symbol["lastLine"],
    );
    push_inert_line(out, &heading);
    push_inert_line(out, &format!("`{}`", text(symbol, "signature")));
    for (key, label) in [
        ("callers", "Callers"),
        ("siblings", "Siblings"),
        ("tests", "Tests"),
    ] {
        let found: Vec<String> = rows(&symbol["graph"], key).iter().map(location).collect();
        if !found.is_empty() {
            push_inert_line(out, &format!("- {label}: {}", found.join(", ")));
        }
    }
    if let Some(body) = symbol["body"].as_str() {
        push_fenced(out, body);
    }
    if symbol["bodyTruncated"] == true {
        let _ = writeln!(out, "(body clipped)");
    }
    if symbol["bodyRedacted"] == true {
        let _ = writeln!(out, "(body withheld by secret screening)");
    }
}

/// `name (path:line)`; the parts a row does not carry are left out.
fn location(row: &Value) -> String {
    match (row["name"].as_str(), row["path"].as_str()) {
        (Some(name), Some(path)) => format!("{name} ({path}:{})", row["line"]),
        (name, path) => name.or(path).unwrap_or_default().to_owned(),
    }
}

/// A code block whose fence is longer than any backtick run inside the source.
fn push_fenced(out: &mut String, body: &str) {
    let longest = body.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    let _ = writeln!(out, "{fence}\n{}\n{fence}", body.trim_end_matches('\n'));
}

fn push_memory(out: &mut String, memory: &Value) {
    let start = out.len();
    let _ = write!(
        out,
        "- [{}] {}, {}",
        text(memory, "id"),
        text(memory, "kind"),
        text(memory, "reason"),
    );
    if let Some(status) = memory["status"].as_str() {
        let _ = write!(out, ", {status}");
    }
    out.push_str(": ");
    if let Some(title) = memory["title"].as_str() {
        let _ = write!(out, "{title}: ");
    }
    let _ = writeln!(out, "{}", indented(text(memory, "text")));
    neutralise_from(out, start);
}

fn push_test(out: &mut String, test: &Value) {
    if test.is_null() {
        return;
    }
    let _ = writeln!(out, "\n## Test");
    let found = location(test);
    if !found.is_empty() {
        push_inert_line(out, &format!("- {found}"));
    }
    for command in rows(test, "commands") {
        let _ = writeln!(out, "- `{}`", command.as_str().unwrap_or_default());
    }
}

fn push_truncation(out: &mut String, omitted: &Value) {
    let _ = writeln!(out, "\n## Truncated");
    for (key, label) in [("bodies", "source bodies"), ("graph", "symbol graphs")] {
        if omitted[key] == true {
            let _ = writeln!(out, "- {label} left out");
        }
    }
    for key in ["memories", "symbols"] {
        if let Some(count) = omitted[key].as_u64() {
            let _ = writeln!(out, "- {key} left out: {count}");
        }
    }
    if omitted.is_null() {
        let _ = writeln!(out, "- a source was not fully read; rows may be missing");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test fixtures")]
mod tests {
    use proptest::prelude::*;
    use serde_json::{Value, json};

    use super::{RelaxedReads, pack_dirty_brief, pack_task_brief, render_task_brief_markdown};
    use crate::contract::{
        BootHandoffHint, CommitFactItem, DirtyBriefData, DirtyFileItem, EffectiveBudget, ErrorCode,
        GraphNeighbor, HandoffTier, MIN_BUDGET_BYTES, MIN_BUDGET_TOKENS, MatchItem, MatchReason,
        MemoryKind, PredicateStatus, QuirkItem, SymbolGraph, SymbolHit, TaskBriefData,
        TaskBriefOmitted, TaskBriefTest,
    };

    const ROOMY: EffectiveBudget = EffectiveBudget {
        tokens: 32_768,
        bytes: 262_144,
    };

    fn symbol(n: usize) -> SymbolHit {
        SymbolHit {
            path: format!("src/{n}.rs"),
            blob: "b".repeat(40),
            kind: "fn".to_owned(),
            name: format!("symbol_{n}"),
            signature: format!("pub fn symbol_{n}()"),
            first_line: 1,
            last_line: 9,
            enclosing_symbol: None,
            graph: Some(SymbolGraph::default()),
            body: Some("x".repeat(200)),
            body_truncated: true,
            body_redacted: false,
        }
    }

    fn memory(n: usize) -> MatchItem {
        MatchItem {
            id: format!("M-{n}"),
            rev: "r".repeat(64),
            kind: MemoryKind::Finding,
            title: None,
            text: format!("memory {n}"),
            reason: MatchReason::Search,
            status: None,
        }
    }

    fn brief(symbols: usize, memories: usize) -> TaskBriefData {
        TaskBriefData {
            task: "task".to_owned(),
            relaxed: false,
            symbols: (0..symbols).map(symbol).collect(),
            memories: (0..memories).map(memory).collect(),
            test: None,
            commits: Vec::new(),
            quirks: Vec::new(),
            quirks_error: None,
            omitted: TaskBriefOmitted::default(),
        }
    }

    /// `omitted`, the memory count and the symbol count of one page.
    fn shape(env: &Value) -> (Value, usize, usize) {
        let data = &env["data"];
        let count = |key: &str| data[key].as_array().map_or(0, Vec::len);
        (data["omitted"].clone(), count("memories"), count("symbols"))
    }

    #[test]
    fn budget_drops_bodies_then_graphs_then_memories_then_symbols() {
        let mut budget = ROOMY;
        let mut seen = Vec::new();
        // Each round allows one byte less than the last page, forcing exactly the next drop.
        let floor = loop {
            match pack_task_brief(brief(5, 5), false, RelaxedReads::default(), budget) {
                Ok(page) => {
                    let env: Value = serde_json::from_str(&page).unwrap();
                    assert_eq!(env["truncated"], !seen.is_empty(), "{env}");
                    seen.push(shape(&env));
                    budget.bytes = page.len() - 1;
                }
                Err(err) => break err,
            }
        };

        let body = json!({"bodies": true});
        let graph = json!({"bodies": true, "graph": true});
        let omitted = |memories: u32, symbols: u32| {
            let mut value = graph.clone();
            value["memories"] = json!(memories);
            if symbols > 0 {
                value["symbols"] = json!(symbols);
            }
            value
        };
        let expected = [
            (Value::Null, 5, 5),
            (body, 5, 5),
            (graph.clone(), 5, 5),
            (omitted(1, 0), 4, 5),
            (omitted(2, 0), 3, 5),
            (omitted(2, 1), 3, 4),
            (omitted(2, 2), 3, 3),
        ];
        assert_eq!(seen, expected);
        assert_eq!(floor.code, ErrorCode::BudgetTooSmall);
        let needed = floor.details.and_then(|d| d.needed_bytes).unwrap();
        assert_eq!(needed, budget.bytes + 1);
    }

    #[test]
    fn a_search_row_the_budget_drops_takes_the_relaxed_mark_with_it() {
        let mut data = brief(0, 4);
        for linked in &mut data.memories[..3] {
            linked.reason = MatchReason::Anchor;
        }
        let reads = RelaxedReads {
            symbols: false,
            search: true,
        };
        let full = pack_task_brief(data.clone(), false, reads, ROOMY).unwrap();
        assert!(full.contains("\"relaxed\":true"), "{full}");
        let bytes = full.len() - 1;
        let tight = EffectiveBudget { bytes, ..ROOMY };
        let cut = pack_task_brief(data, false, reads, tight).unwrap();
        assert!(!cut.contains("\"relaxed\""), "{cut}");
    }

    #[test]
    fn an_incomplete_read_marks_the_page_truncated() {
        let page = pack_task_brief(brief(1, 1), true, RelaxedReads::default(), ROOMY).unwrap();
        let env: Value = serde_json::from_str(&page).unwrap();
        assert_eq!(env["truncated"], true);
        assert!(env["data"].get("omitted").is_none(), "{env}");
    }

    /// The Markdown of a page packed by the real packer, so field names cannot drift.
    fn markdown(data: TaskBriefData, incomplete: bool) -> String {
        let page = pack_task_brief(data, incomplete, RelaxedReads::default(), ROOMY).unwrap();
        render_task_brief_markdown(&serde_json::from_str(&page).unwrap())
    }

    #[test]
    fn markdown_shows_every_part_of_a_page() {
        let mut data = brief(1, 1);
        let neighbor = GraphNeighbor {
            name: "near".to_owned(),
            path: "src/near.rs".to_owned(),
            line: 7,
            kind: None,
        };
        data.symbols[0].graph = Some(SymbolGraph {
            callers: vec![neighbor.clone()],
            siblings: vec![neighbor.clone()],
            tests: vec![neighbor],
        });
        data.symbols[0].body = Some("/// ```\nfn symbol_0() {}\n".to_owned());
        data.symbols[0].body_redacted = true;
        data.memories[0].title = Some("Title".to_owned());
        data.memories[0].status = Some(PredicateStatus::Violated);
        data.memories[0].text = "first\n## not a heading".to_owned();
        data.test = Some(TaskBriefTest {
            name: None,
            path: None,
            line: None,
            commands: vec!["cargo test".to_owned()],
        });
        data.commits = vec![CommitFactItem {
            id: "abc1234".to_owned(),
            summary: "fix size".to_owned(),
            time: "2026-12-01T00:00:00Z".to_owned(),
            paths: Vec::new(),
            truncated: false,
        }];
        data.quirks = vec![QuirkItem {
            id: "Q-1".to_owned(),
            text: "quote globs".to_owned(),
            tags: Vec::new(),
            added_at: "2026-12-01T00:00:00Z".to_owned(),
        }];
        data.quirks_error = Some("unreadable".to_owned());
        data.omitted = TaskBriefOmitted {
            bodies: true,
            graph: true,
            memories: 2,
            symbols: 1,
        };

        let expected = "# Brief: task\n\
            \n## Symbols\n\
            ### symbol_0 (fn) src/0.rs:1-9\n\
            `pub fn symbol_0()`\n\
            - Callers: near (src/near.rs:7)\n\
            - Siblings: near (src/near.rs:7)\n\
            - Tests: near (src/near.rs:7)\n\
            ````\n/// ```\nfn symbol_0() {}\n````\n\
            (body clipped)\n\
            (body withheld by secret screening)\n\
            \n## Memories\n\
            - [M-0] finding, search, violated: Title: first\n  ## not a heading\n\
            \n## Test\n\
            - `cargo test`\n\
            \n## Recent Commits\n\
            - abc1234 2026-12-01T00:00:00Z: fix size\n\
            \n## Machine Quirks\n\
            - [Q-1] quote globs\n\
            \nMachine quirks unavailable: unreadable\n\
            \n## Truncated\n\
            - source bodies left out\n\
            - symbol graphs left out\n\
            - memories left out: 2\n\
            - symbols left out: 1\n";
        assert_eq!(markdown(data, false), expected);
    }

    #[test]
    fn markdown_says_when_a_source_was_not_read() {
        assert_eq!(markdown(brief(0, 0), false), "# Brief: task\n");
        assert_eq!(
            markdown(brief(0, 0), true),
            "# Brief: task\n\n## Truncated\n- a source was not fully read; rows may be missing\n"
        );
    }

    fn dirty(files: usize) -> DirtyBriefData {
        let file = |n: usize| DirtyFileItem {
            path: format!("src/{n}.rs"),
            memories: vec![memory(n * 10), memory(n * 10 + 1)],
            symbols: vec![format!("symbol_{n}")],
        };
        DirtyBriefData {
            branch: Some("work".to_owned()),
            modified: vec!["src/0.rs".to_owned()],
            untracked: vec!["src/1.rs".to_owned()],
            files: (0..files).map(file).collect(),
            latest_handoff: Some(BootHandoffHint {
                id: "1".to_owned(),
                at: "2026-11-30T00:00:00Z".to_owned(),
                story: None,
                branch: None,
                summary: "summary ".repeat(20),
                next_steps: vec!["next step ".repeat(10)],
                verification: None,
                tier: HandoffTier::Rich,
            }),
            ..DirtyBriefData::default()
        }
    }

    /// Names, handoff next steps, memories, listed paths, handoff present and files of one page.
    fn dirty_shape(env: &Value) -> [usize; 6] {
        let data = &env["data"];
        let len = |v: &Value| v.as_array().map_or(0, Vec::len);
        let per_file = |key: &str| {
            let files = data["files"].as_array().unwrap();
            files.iter().map(|f| len(&f[key])).sum()
        };
        [
            per_file("symbols"),
            len(&data["latestHandoff"]["nextSteps"]),
            per_file("memories"),
            len(&data["modified"]) + len(&data["untracked"]),
            usize::from(data.get("latestHandoff").is_some()),
            len(&data["files"]),
        ]
    }

    #[test]
    fn dirty_budget_drops_names_first_and_keeps_three_files() {
        let mut budget = ROOMY;
        let mut seen = Vec::new();
        let floor = loop {
            match pack_dirty_brief(dirty(4), false, budget) {
                Ok(page) => {
                    let env: Value = serde_json::from_str(&page).unwrap();
                    assert_eq!(env["truncated"], !seen.is_empty(), "{env}");
                    seen.push(dirty_shape(&env));
                    budget.bytes = page.len() - 1;
                }
                Err(err) => break err,
            }
        };

        let expected = [
            [4, 1, 8, 2, 1, 4],
            [0, 1, 8, 2, 1, 4],
            [0, 0, 8, 2, 1, 4],
            [0, 0, 7, 2, 1, 4],
            [0, 0, 6, 2, 1, 4],
            [0, 0, 5, 2, 1, 4],
            [0, 0, 4, 2, 1, 4],
            [0, 0, 4, 1, 1, 4],
            [0, 0, 4, 0, 1, 4],
            [0, 0, 4, 0, 0, 4],
            [0, 0, 3, 0, 0, 3],
        ];
        assert_eq!(seen, expected);
        assert_eq!(floor.code, ErrorCode::BudgetTooSmall);
        let needed = floor.details.and_then(|d| d.needed_bytes).unwrap();
        assert_eq!(needed, budget.bytes + 1);
    }

    proptest! {
        #[test]
        fn proptest_task_brief_retry_hints_are_wire_legal(
            symbols in 0usize..6,
            memories in 0usize..6,
            tokens in 1usize..400,
            bytes in 1usize..1_600,
        ) {
            let budget = EffectiveBudget { tokens, bytes };
            if let Err(err) = pack_task_brief(
                brief(symbols, memories),
                false,
                RelaxedReads::default(),
                budget,
            ) {
                prop_assert_eq!(err.code, ErrorCode::BudgetTooSmall);
                let details = err.details.unwrap();
                let (needed_tokens, needed_bytes) =
                    (details.needed_tokens.unwrap(), details.needed_bytes.unwrap());
                prop_assert!(needed_tokens >= MIN_BUDGET_TOKENS, "{details:?}");
                prop_assert!(needed_bytes >= MIN_BUDGET_BYTES, "{details:?}");
                let retry = pack_task_brief(
                    brief(symbols, memories),
                    false,
                    RelaxedReads::default(),
                    EffectiveBudget { tokens: needed_tokens, bytes: needed_bytes },
                );
                prop_assert!(retry.is_ok(), "retry failed: {retry:?}");
            }
        }

        #[test]
        fn proptest_dirty_brief_retry_hints_are_wire_legal(
            files in 0usize..6,
            tokens in 1usize..400,
            bytes in 1usize..1_600,
        ) {
            let budget = EffectiveBudget { tokens, bytes };
            if let Err(err) = pack_dirty_brief(dirty(files), false, budget) {
                prop_assert_eq!(err.code, ErrorCode::BudgetTooSmall);
                let details = err.details.unwrap();
                let (needed_tokens, needed_bytes) =
                    (details.needed_tokens.unwrap(), details.needed_bytes.unwrap());
                prop_assert!(needed_tokens >= MIN_BUDGET_TOKENS, "{details:?}");
                prop_assert!(needed_bytes >= MIN_BUDGET_BYTES, "{details:?}");
                let retry = pack_dirty_brief(
                    dirty(files),
                    false,
                    EffectiveBudget { tokens: needed_tokens, bytes: needed_bytes },
                );
                prop_assert!(retry.is_ok(), "retry failed: {retry:?}");
            }
        }
    }
}
