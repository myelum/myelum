//! Antigravity conversation lineage classification (`main`, `cli`, `subagent`) from local
//! metadata (`brain/*/.system_generated/subagents/<id>.json` link files + strictly read-only
//! `conversation_summaries.db`). Zero network RPCs; strict positive-main gate for rollover.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde_json::Value;

use crate::hooks::common::home_dir;

pub(crate) const CLI_SOURCE: &str = "CORTEX_TRAJECTORY_SOURCE_CLI";
pub(crate) const CLI_DATA_DIR_NAME: &str = "antigravity-cli";
pub(crate) const INTERACTIVE_MAIN_SOURCES: &[&str] = &[
    "",
    "CORTEX_TRAJECTORY_SOURCE_IDE",
    "CORTEX_TRAJECTORY_SOURCE_GUI",
    "CORTEX_TRAJECTORY_SOURCE_INTERACTIVE",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineageKind {
    Main,
    Cli,
    Subagent,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lineage {
    pub kind: LineageKind,
    pub parent_id: String,
    pub role: String,
    pub title: String,
}

/// Return `<data>` for `<data>/brain/<id>/.system_generated/logs/transcript.jsonl`.
pub(crate) fn data_dir_of(transcript_path: &Path) -> Option<PathBuf> {
    let brain = transcript_path.parent()?.parent()?.parent()?.parent()?;
    if brain.file_name().and_then(|n| n.to_str()) == Some("brain") {
        brain.parent().map(Path::to_path_buf)
    } else {
        None
    }
}

pub(crate) fn default_ag_data_dir() -> PathBuf {
    home_dir().join(".gemini/antigravity")
}

pub(crate) fn is_cli_data_dir(data_dir: &Path) -> bool {
    data_dir.file_name().and_then(|n| n.to_str()) == Some(CLI_DATA_DIR_NAME)
}

/// Strict positive-main lineage gate for context-guard rollover:
/// returns `true` ONLY when local metadata positively identifies `conv_id` as a top-level
/// interactive UI `main` conversation. Skips `antigravity-cli`, subagents, unknown IDs,
/// and missing/unreadable databases fail-closed.
pub(crate) fn is_top_level_interactive(conv_id: &str, transcript_path: &Path) -> bool {
    let data_dir = data_dir_of(transcript_path).unwrap_or_else(default_ag_data_dir);
    if is_cli_data_dir(&data_dir)
        || transcript_path
            .ancestors()
            .any(|a| a.file_name().and_then(|n| n.to_str()) == Some(CLI_DATA_DIR_NAME))
    {
        return false;
    }
    matches!(
        lookup_one(&data_dir, conv_id),
        Some(Lineage {
            kind: LineageKind::Main,
            ..
        })
    )
}

/// Fast single-ID lineage lookup using read-only `conversation_summaries.db` plus subagent
/// link file verification (link files always override DB classification).
pub(crate) fn lookup_one(data_dir: &Path, conv_id: &str) -> Option<Lineage> {
    if conv_id.is_empty()
        || conv_id.contains('/')
        || conv_id.contains('\\')
        || conv_id == "."
        || conv_id == ".."
    {
        return None;
    }

    let known = query_summary_db(data_dir, conv_id);
    if let Some((parent_id, role)) = find_subagent_link(data_dir, conv_id, known.as_ref()) {
        let (base_role, base_title) = match known {
            Some(k) => (k.role, k.title),
            None => (String::new(), String::new()),
        };
        return Some(Lineage {
            kind: LineageKind::Subagent,
            parent_id,
            role: if role.is_empty() { base_role } else { role },
            title: base_title,
        });
    }
    known
}

struct SummaryRow {
    parent: String,
    source: String,
    title: Option<String>,
    preview: Option<String>,
    agent_name: String,
    nesting_depth: i64,
}

fn query_summary_db(data_dir: &Path, conv_id: &str) -> Option<Lineage> {
    let db_path = data_dir.join("conversation_summaries.db");
    if !db_path.is_file() {
        return None;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&db_path, flags).ok()?;
    let _ = conn.busy_timeout(Duration::from_millis(1000));
    let mut stmt = conn
        .prepare(
            "SELECT parent_conversation_id, source, title, preview, agent_name, nesting_depth \
             FROM conversation_summaries WHERE conversation_id = ?1",
        )
        .ok()?;
    let row = match stmt.query_row([conv_id], |r| {
        Ok(SummaryRow {
            parent: r.get(0)?,
            source: r.get(1)?,
            title: r.get(2)?,
            preview: r.get(3)?,
            agent_name: r.get(4)?,
            nesting_depth: r.get(5)?,
        })
    }) {
        Ok(row) => row,
        Err(rusqlite::Error::QueryReturnedNoRows) => return None,
        Err(_) => {
            return Some(Lineage {
                kind: LineageKind::Unknown,
                parent_id: String::new(),
                role: String::new(),
                title: String::new(),
            });
        }
    };
    let title_raw = row
        .title
        .filter(|s| !s.is_empty())
        .or(row.preview)
        .unwrap_or_default();
    let title = title_raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let kind = if row.nesting_depth < 0 {
        LineageKind::Unknown
    } else if !row.parent.is_empty() || row.nesting_depth > 0 || !row.agent_name.is_empty() {
        LineageKind::Subagent
    } else if row.source == CLI_SOURCE {
        LineageKind::Cli
    } else if INTERACTIVE_MAIN_SOURCES.contains(&row.source.as_str()) {
        LineageKind::Main
    } else {
        LineageKind::Unknown
    };
    Some(Lineage {
        kind,
        parent_id: row.parent,
        role: row.agent_name,
        title,
    })
}

fn find_subagent_link(
    data_dir: &Path,
    conv_id: &str,
    known: Option<&Lineage>,
) -> Option<(String, String)> {
    let filename = format!("{conv_id}.json");
    if let Some(parent) = known
        .map(|k| k.parent_id.as_str())
        .filter(|p| !p.is_empty())
    {
        let direct = data_dir
            .join("brain")
            .join(parent)
            .join(".system_generated/subagents")
            .join(&filename);
        if direct.is_file()
            && let Some(parsed) = parse_link_file(&direct, parent)
        {
            return Some(parsed);
        }
    }
    let brain_dir = data_dir.join("brain");
    let entries = fs::read_dir(&brain_dir).ok()?;
    for entry in entries.flatten() {
        let parent_name = entry.file_name();
        let Some(parent_str) = parent_name.to_str() else {
            continue;
        };
        let cand = entry
            .path()
            .join(".system_generated/subagents")
            .join(&filename);
        if cand.is_file()
            && let Some(parsed) = parse_link_file(&cand, parent_str)
        {
            return Some(parsed);
        }
    }
    None
}

fn parse_link_file(path: &Path, parent_id: &str) -> Option<(String, String)> {
    let raw = fs::read_to_string(path).ok()?;
    let record: Value = serde_json::from_str(&raw).ok()?;
    let role = record
        .get("subagentDescriptor")
        .and_then(Value::as_object)
        .and_then(|d| {
            d.get("role")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| d.get("typeName").and_then(Value::as_str))
        })
        .unwrap_or("")
        .to_owned();
    Some((parent_id.to_owned(), role))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn seed_db(dir: &Path) -> Connection {
        let conn = Connection::open(dir.join("conversation_summaries.db")).expect("open db");
        conn.execute_batch(
            "CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                parent_conversation_id TEXT,
                source,
                title TEXT,
                preview TEXT,
                agent_name TEXT,
                nesting_depth INTEGER
            );",
        )
        .expect("schema");
        conn
    }

    #[test]
    fn strict_positive_main_lineage_classification() {
        let td = TempDir::new().expect("tempdir");
        let conn = seed_db(td.path());
        conn.execute_batch(
            "INSERT INTO conversation_summaries VALUES
                ('main-empty', '', '', 'Main IDE', '', '', 0),
                ('main-ide', '', 'CORTEX_TRAJECTORY_SOURCE_IDE', 'IDE', '', '', 0),
                ('cli-one', '', 'CORTEX_TRAJECTORY_SOURCE_CLI', 'CLI', '', '', 0),
                ('cron-unknown', '', 'CORTEX_TRAJECTORY_SOURCE_CRON', 'Cron', '', '', 0),
                ('null-source', '', NULL, 'NullSrc', '', '', 0),
                ('int-source', '', 12345, 'IntSrc', '', '', 0),
                ('null-parent', NULL, '', 'NullParent', '', '', 0),
                ('depth-sub', '', '', 'Nested', '', '', 1),
                ('named-sub', '', '', 'NamedAgent', '', 'reviewer', 0),
                ('neg-depth', '', '', 'CorruptDepth', '', '', -1);",
        )
        .expect("insert");

        let kind_of = |id: &str| lookup_one(td.path(), id).map(|l| l.kind);
        assert_eq!(kind_of("main-empty"), Some(LineageKind::Main));
        assert_eq!(kind_of("main-ide"), Some(LineageKind::Main));
        assert_eq!(kind_of("cli-one"), Some(LineageKind::Cli));
        assert_eq!(kind_of("cron-unknown"), Some(LineageKind::Unknown));
        assert_eq!(kind_of("null-source"), Some(LineageKind::Unknown));
        assert_eq!(kind_of("int-source"), Some(LineageKind::Unknown));
        assert_eq!(kind_of("null-parent"), Some(LineageKind::Unknown));
        assert_eq!(kind_of("depth-sub"), Some(LineageKind::Subagent));
        assert_eq!(kind_of("named-sub"), Some(LineageKind::Subagent));
        assert_eq!(kind_of("neg-depth"), Some(LineageKind::Unknown));
        assert_eq!(kind_of("missing-id"), None);

        let tp = |id: &str| {
            td.path().join(format!(
                "brain/{id}/.system_generated/logs/transcript.jsonl"
            ))
        };
        assert!(is_top_level_interactive("main-empty", &tp("main-empty")));
        assert!(is_top_level_interactive("main-ide", &tp("main-ide")));
        for non_main in [
            "cli-one",
            "cron-unknown",
            "null-source",
            "int-source",
            "null-parent",
            "depth-sub",
            "named-sub",
            "neg-depth",
            "missing-id",
        ] {
            assert!(
                !is_top_level_interactive(non_main, &tp(non_main)),
                "must suppress rollover for {non_main}"
            );
        }
    }
}
