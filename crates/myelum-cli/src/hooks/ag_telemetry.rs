//! Incremental byte-offset Antigravity transcript telemetry scanner (`Stop` hook).
//!
//! Tracks exact per-model token totals, `NumberedReads` repeated-read tokens (metered in-process
//! with `Tokenizer::Gemma4.resolve_or_fallback()`), `meter` pricing, local lineage, and
//! `Engram telemetry:` footers; persists atomic `0600` state in `<state>/<safe_id>.telemetry.json`
//! and appends JSONL records to `~/.local/share/engram-autopilot/telemetry.jsonl`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

use myelum_core::tokens::Tokenizer;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::hooks::ag_lineage::{LineageKind, data_dir_of, lookup_one};
use crate::hooks::ag_reads::NumberedReads;
use crate::hooks::ag_telemetry_record::build_telemetry_record;
use crate::hooks::common::{
    append_private_line, atomic_write_private, autopilot_state_dir, sanitize_id,
    telemetry_jsonl_path,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TelemetryStats {
    #[serde(default)]
    pub by_model: BTreeMap<String, [u64; 3]>,
    #[serde(default = "default_true")]
    pub usage_complete: bool,
    #[serde(default)]
    pub read_hashes: Vec<String>,
    #[serde(default)]
    pub read_skips: u64,
    #[serde(default)]
    pub read_tokens: u64,
    #[serde(default)]
    pub turns: u64,
    #[serde(default)]
    pub tool_calls: u64,
    #[serde(default)]
    pub compactions: u64,
    #[serde(default)]
    pub total_input_tokens: u64,
    #[serde(default)]
    pub total_cache_read_tokens: u64,
    #[serde(default)]
    pub total_output_tokens: u64,
    #[serde(default)]
    pub peak_context_tokens: u64,
    #[serde(default)]
    pub last_context_tokens: u64,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for TelemetryStats {
    fn default() -> Self {
        Self {
            by_model: BTreeMap::new(),
            usage_complete: true,
            read_hashes: Vec::new(),
            read_skips: 0,
            read_tokens: 0,
            turns: 0,
            tool_calls: 0,
            compactions: 0,
            total_input_tokens: 0,
            total_cache_read_tokens: 0,
            total_output_tokens: 0,
            peak_context_tokens: 0,
            last_context_tokens: 0,
            model: String::new(),
            verdict: None,
            note: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistedState {
    #[serde(default)]
    sig: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    inode: u64,
    stats: TelemetryStats,
}

/// Record incremental transcript telemetry on Antigravity `Stop`.
pub(crate) fn record_stop(payload: &Value) {
    let conv_id = payload
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let transcript_raw = payload
        .get("transcriptPath")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if conv_id.is_empty() || transcript_raw.is_empty() {
        return;
    }
    let safe_id = sanitize_id(conv_id);
    if safe_id.is_empty() {
        return;
    }
    let sdir = autopilot_state_dir();
    let canon_sdir = sdir.canonicalize().ok();
    let state_fname = format!("{safe_id}.telemetry.json");
    let prev_state: Option<PersistedState> = canon_sdir
        .as_deref()
        .and_then(|root| {
            let path = sdir.join(&state_fname).canonicalize().ok()?;
            path.starts_with(root)
                .then(|| fs::read_to_string(&path).ok())
                .flatten()
        })
        .and_then(|raw| serde_json::from_str(&raw).ok());

    let transcript_path = Path::new(transcript_raw);
    let codec = Tokenizer::Gemma4.resolve_or_fallback();
    let (stats, new_offset, inode) =
        aggregate_incremental(transcript_path, prev_state.as_ref(), codec);
    if stats.turns == 0 {
        return;
    }

    let sig = format!(
        "{inode}:{new_offset}:{}:{}:{}",
        stats.turns,
        stats.total_output_tokens,
        stats.verdict.as_deref().unwrap_or("None")
    );
    if prev_state.as_ref().is_some_and(|p| p.sig == sig) {
        return;
    }

    let boot_meta: Value = canon_sdir
        .as_deref()
        .and_then(|root| {
            let path = sdir
                .join(format!("{safe_id}.boot.json"))
                .canonicalize()
                .ok()?;
            path.starts_with(root)
                .then(|| fs::read_to_string(&path).ok())
                .flatten()
        })
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    let (is_subagent, parent_id) = classify_local(conv_id, transcript_path);
    let record = build_telemetry_record(
        conv_id,
        payload,
        &stats,
        &boot_meta,
        is_subagent,
        &parent_id,
    );
    if let Ok(line) = serde_json::to_string(&record) {
        let _ = append_private_line(&telemetry_jsonl_path(), &line);
    }
    let persisted = PersistedState {
        sig,
        offset: new_offset,
        inode,
        stats,
    };
    if let Ok(bytes) = serde_json::to_vec(&persisted) {
        let _ = atomic_write_private(&sdir, &state_fname, &bytes);
        let _ = myelum_core::state_prune::prune_opportunistic(&sdir);
    }
}

fn classify_local(conv_id: &str, transcript_path: &Path) -> (bool, String) {
    let Some(data_dir) = data_dir_of(transcript_path) else {
        return (false, String::new());
    };
    match lookup_one(&data_dir, conv_id) {
        Some(entry) => (entry.kind == LineageKind::Subagent, entry.parent_id),
        None => (false, String::new()),
    }
}

/// Incrementally scan only newly appended bytes of `transcript_path`.
pub(crate) fn aggregate_incremental(
    transcript_path: &Path,
    prev_state: Option<&PersistedState>,
    codec: Tokenizer,
) -> (TelemetryStats, u64, u64) {
    let Ok(meta) = fs::metadata(transcript_path) else {
        return (TelemetryStats::default(), 0, 0);
    };
    if !meta.is_file() {
        return (TelemetryStats::default(), 0, 0);
    }
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let inode = 0u64;
    let size = meta.len();

    let (mut stats, start_offset) = match prev_state {
        Some(prev) if prev.inode == inode && prev.offset <= size => {
            (prev.stats.clone(), prev.offset)
        }
        _ => (TelemetryStats::default(), 0),
    };
    if start_offset == size {
        return (stats, start_offset, inode);
    }

    let Ok(mut file) = File::open(transcript_path) else {
        return (stats, start_offset, inode);
    };
    if start_offset > 0 && file.seek(SeekFrom::Start(start_offset)).is_err() {
        return (stats, start_offset, inode);
    }

    let mut reads = NumberedReads::new(&stats.read_hashes, codec);
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut new_offset = start_offset;
    loop {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        if buf.ends_with(b"\n") || serde_json::from_str::<Value>(&line).is_ok() {
            consume_line(&line, &mut stats, &mut reads);
            new_offset = new_offset.saturating_add(n as u64);
        } else {
            // Incomplete trailing line: stop before it so next flush parses cleanly.
            break;
        }
    }
    stats.read_hashes = reads.into_hashes();
    (stats, new_offset, inode)
}

fn consume_line(line: &str, stats: &mut TelemetryStats, reads: &mut NumberedReads) {
    if !line.contains("\"PLANNER_RESPONSE\"")
        && !line.contains("\"CHECKPOINT\"")
        && !line.contains("\"GENERIC\"")
    {
        return;
    }
    let Ok(entry) = serde_json::from_str::<Value>(line) else {
        return;
    };
    let Some(obj) = entry.as_object() else {
        return;
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("CHECKPOINT") => {
            stats.compactions += 1;
            reads.clear();
        }
        Some("GENERIC") if obj.get("source").and_then(Value::as_str) == Some("MODEL") => {
            stats.tool_calls += 1;
            reads.observe(obj, &mut stats.read_skips, &mut stats.read_tokens);
        }
        Some("PLANNER_RESPONSE") => consume_planner_response(obj, stats),
        _ => {}
    }
}

fn consume_planner_response(obj: &serde_json::Map<String, Value>, stats: &mut TelemetryStats) {
    stats.turns += 1;
    let inp_opt = obj.get("input_tokens").and_then(Value::as_u64);
    let cache_opt = obj.get("cache_read_tokens").and_then(Value::as_u64);
    let out_opt = obj.get("output_tokens").and_then(Value::as_u64);
    if inp_opt.is_none() || cache_opt.is_none() || out_opt.is_none() {
        stats.usage_complete = false;
    }
    let inp = inp_opt.unwrap_or(0);
    let cached = cache_opt.unwrap_or(0);
    let out = out_opt.unwrap_or(0);
    let ctx = inp.saturating_add(cached);
    stats.total_input_tokens = stats.total_input_tokens.saturating_add(inp);
    stats.total_cache_read_tokens = stats.total_cache_read_tokens.saturating_add(cached);
    stats.total_output_tokens = stats.total_output_tokens.saturating_add(out);
    stats.last_context_tokens = ctx;
    stats.peak_context_tokens = stats.peak_context_tokens.max(ctx);

    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    if !model.is_empty() {
        stats.model = model.to_owned();
    }
    let counts = stats.by_model.entry(model.to_owned()).or_insert([0, 0, 0]);
    counts[0] = counts[0].saturating_add(inp);
    counts[1] = counts[1].saturating_add(cached);
    counts[2] = counts[2].saturating_add(out);

    for field in ["content", "response", "text", "modified_response"] {
        if let Some(val) = obj.get(field).and_then(Value::as_str)
            && let Some((verdict, note)) = parse_telemetry_footer(val)
        {
            stats.verdict = Some(verdict);
            stats.note = Some(note);
        }
    }
}

/// Parse `Engram telemetry: tokens|calls=... | verdict=(helped|neutral|hindered) | note=...`.
fn parse_telemetry_footer(text: &str) -> Option<(String, String)> {
    let lower = text.to_ascii_lowercase();
    let idx = lower.find("engram telemetry:")?;
    let tail = &text[idx + "engram telemetry:".len()..];
    let line = tail.lines().next().unwrap_or(tail);
    let mut parts = line.split('|');
    let first = parts.next()?.trim().to_ascii_lowercase();
    if !first.starts_with("tokens=") && !first.starts_with("calls=") {
        return None;
    }
    let second = parts.next()?.trim();
    let v_raw = second
        .split_once('=')
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("verdict"))?
        .1
        .trim()
        .to_ascii_lowercase();
    if !matches!(v_raw.as_str(), "helped" | "neutral" | "hindered") {
        return None;
    }
    let rest_idx = line
        .find("note=")
        .or_else(|| line.to_ascii_lowercase().find("note="))?;
    let note: String = line[rest_idx + 5..].trim().chars().take(240).collect();
    if note.is_empty() {
        return None;
    }
    Some((v_raw, note))
}
