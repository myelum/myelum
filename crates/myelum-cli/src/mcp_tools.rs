//! Host-registered read-only MCP handlers (`engram_gather`, `engram_brief`) for `myelum mcp`.
//!
//! Zero subprocesses, zero repository writes, and zero `reads-v1` disk writes: repeat-read
//! receipts live in a bounded in-memory LRU cache keyed by `(canonical_root, session)`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use engram::contract::CanonicalValue;
use engram::source::paths::{RootHandle, read_confined_file};
use engram::source::policy::is_excluded_relative_path;
use engram::transport::mcp::{HostToolCall, HostToolOutcome, HostTools, register_host_tools};
use engram::transport::mcp_roots::relativize_confined_abs_path;
use myelum_core::detect_secret;

use crate::brief::in_process::{McpBriefRequest, run_mcp_brief, scope_root};
use crate::gather::{self, Args as GatherArgs, Packet};
use crate::gather_cache::{Ledger, Seen};
use crate::resume::run_mcp_resume;

const MAX_MEM_SESSIONS: usize = 16;
const MAX_SLICE_LINES: usize = 250;
const LOG_SLICE_TIMEOUT: Duration = Duration::from_secs(5);
const WHOLE_FILE_SPEC: &str = "1-1048576";

type MemLedgerMap = Vec<((PathBuf, String), Vec<Seen>)>;

static MEM_LEDGERS: OnceLock<Mutex<MemLedgerMap>> = OnceLock::new();

fn mem_ledgers() -> &'static Mutex<MemLedgerMap> {
    MEM_LEDGERS.get_or_init(|| Mutex::new(Vec::new()))
}

fn load_mem_seen(root: &Path, session: Option<&str>) -> Vec<Seen> {
    let Some(sess) = session else {
        return Vec::new();
    };
    let Ok(mut map) = mem_ledgers().lock() else {
        return Vec::new();
    };
    let Some(pos) = map.iter().position(|((r, s), _)| r == root && s == sess) else {
        return Vec::new();
    };
    let entry = map.remove(pos);
    let cloned = entry.1.clone();
    map.push(entry);
    cloned
}

fn store_mem_seen(root: &Path, session: Option<&str>, seen: Vec<Seen>) {
    let Some(sess) = session else {
        return;
    };
    let Ok(mut map) = mem_ledgers().lock() else {
        return;
    };
    if let Some(pos) = map.iter().position(|((r, s), _)| r == root && s == sess) {
        map.remove(pos);
    }
    if map.len() >= MAX_MEM_SESSIONS {
        map.remove(0);
    }
    map.push(((root.to_path_buf(), sess.to_owned()), seen));
}

/// Registers `engram_gather` and `engram_brief` into `engram`'s stdio MCP transport.
pub(crate) fn register_cli_mcp_tools() {
    register_host_tools(HostTools {
        gather: handle_gather,
        brief: handle_brief,
    });
}

fn handle_gather(call: HostToolCall) -> HostToolOutcome {
    let targets = match get_string_list(&call.args, "targets") {
        Ok(t) => t,
        Err(msg) => return HostToolOutcome::InvalidParams(msg),
    };
    if get_bool(&call.args, "log") {
        return handle_gather_log(&call, &targets);
    }
    handle_gather_slices(&call, &targets)
}

fn handle_gather_slices(call: &HostToolCall, targets: &[String]) -> HostToolOutcome {
    let mut selectors = Vec::with_capacity(targets.len());
    for (idx, raw) in targets.iter().enumerate() {
        match normalize_gather_target(&call.root_path, raw, idx + 1) {
            Ok(sel) => selectors.push(sel),
            Err(outcome) => return outcome,
        }
    }
    let fresh = get_bool(&call.args, "fresh");
    let no_cache = get_bool(&call.args, "no_cache");
    let suffix = get_bool(&call.args, "suffix");
    let context = get_u64(&call.args, "context").unwrap_or(0) as usize;
    let session = get_str(&call.args, "session").filter(|_| !no_cache);

    let initial_seen = load_mem_seen(&call.root_path, session);
    let mut ledger = Ledger::open_memory(initial_seen);
    let args = GatherArgs {
        selectors,
        suffix,
        session: session.map(str::to_owned),
        fresh,
        no_cache,
        batch: true,
        context,
        budget: call.budget_tokens,
        tokenizer: Some(call.tokenizer),
        stats: false,
    };

    let res = scope_root(&call.root_path, || {
        call.tokenizer.scope(|| {
            crate::compute::enable(false);
            let paths = args.suffix.then(gather::source_paths).transpose()?;
            let groups = gather::groups(&args.selectors, paths.as_deref())?;
            let mut packet = Packet::default();
            for group in &groups {
                packet.append(group, group.path, &args, &mut ledger)?;
            }
            if packet.text.is_empty() {
                return Err(packet.misses.join("\n"));
            }
            for miss in &packet.misses {
                packet.text.push_str(miss);
                packet.text.push('\n');
            }
            if detect_secret(&packet.text).is_some() {
                return Err("selection blocked by secret screening".to_owned());
            }
            if packet.text.len() > call.budget_bytes {
                return Err(
                    "selection exceeds budget.bytes; narrow targets or raise budget".into(),
                );
            }
            let _ = crate::compute::check_budget(
                call.tokenizer,
                &packet.text,
                call.budget_tokens,
                false,
            )?;
            Ok(packet.text)
        })
    });
    match res {
        Ok(text) => {
            if session.is_some() {
                store_mem_seen(&call.root_path, session, ledger.into_seen());
            }
            HostToolOutcome::Ok(text)
        }
        Err(msg) => HostToolOutcome::ToolError(msg),
    }
}

fn handle_gather_log(call: &HostToolCall, targets: &[String]) -> HostToolOutcome {
    let mut rel_targets = Vec::with_capacity(targets.len());
    for (idx, raw) in targets.iter().enumerate() {
        match normalize_plain_path(&call.root_path, raw, idx + 1) {
            Ok(rel) => rel_targets.push(rel),
            Err(outcome) => return outcome,
        }
    }
    let identity = match engram::store::path_fs_identity(&call.root_path) {
        Ok(id) => id,
        Err(_) => return HostToolOutcome::ToolError("cannot verify project root".to_owned()),
    };
    let root = match RootHandle::open(call.root_path.clone(), &identity) {
        Ok(r) => r,
        Err(_) => return HostToolOutcome::ToolError("cannot open project root".to_owned()),
    };
    let per_target_bytes =
        (call.budget_bytes.min(call.budget_tokens.saturating_mul(4)) / rel_targets.len()).max(256);
    let deadline = Instant::now() + LOG_SLICE_TIMEOUT;
    let mut lines = Vec::with_capacity(rel_targets.len());
    let mut total_bytes = 0usize;
    for rel in &rel_targets {
        let read = match read_confined_file(&root, rel, false, None) {
            Ok(r) => r,
            Err(reason) => {
                return HostToolOutcome::ToolError(format!(
                    "cannot read confined log file ({reason:?})"
                ));
            }
        };
        let sliced = match engram_lens::ci_slice_bytes_in_process(
            &read.bytes,
            MAX_SLICE_LINES,
            per_target_bytes,
            deadline,
        ) {
            Ok(s) => s.trim_end_matches('\n').to_owned(),
            Err(err) => {
                return HostToolOutcome::ToolError(format!("log slicing failed: {err}"));
            }
        };
        if detect_secret(&sliced).is_some() {
            return HostToolOutcome::ToolError("log slice blocked by secret screening".to_owned());
        }
        total_bytes = total_bytes
            .saturating_add(sliced.len())
            .saturating_add(usize::from(!lines.is_empty()));
        if total_bytes > call.budget_bytes {
            return HostToolOutcome::ToolError(
                "log slice output exceeds budget.bytes; request fewer targets".to_owned(),
            );
        }
        lines.push(sliced);
    }
    let joined = lines.join("\n");
    if let Err(msg) = call
        .tokenizer
        .scope(|| crate::compute::check_budget(call.tokenizer, &joined, call.budget_tokens, false))
    {
        return HostToolOutcome::ToolError(msg);
    }
    HostToolOutcome::Ok(joined)
}

fn handle_brief(call: HostToolCall) -> HostToolOutcome {
    let resume = get_bool(&call.args, "resume");
    let queries = match get_opt_string_list(&call.args, "queries") {
        Ok(q) => q,
        Err(msg) => return HostToolOutcome::InvalidParams(msg),
    };
    if resume {
        let focus = (!queries.is_empty()).then(|| queries.join(" "));
        return match run_mcp_resume(
            &call.root_path,
            focus,
            call.budget_tokens,
            call.budget_bytes,
            call.tokenizer,
        ) {
            Ok(text) => HostToolOutcome::Ok(text),
            Err(msg) => HostToolOutcome::ToolError(msg),
        };
    }
    if queries.is_empty() {
        return HostToolOutcome::InvalidParams(
            "queries must be non-empty when resume=false".into(),
        );
    }
    let task = queries.join(" ");
    let always = get_str(&call.args, "policy") == Some("always");
    let session = get_str(&call.args, "session");
    let seen = load_mem_seen(&call.root_path, session);
    let req = McpBriefRequest {
        root: &call.root_path,
        task: &task,
        always,
        has_session: session.is_some(),
        budget: call.budget_tokens,
        max_bytes: call.budget_bytes,
        codec: call.tokenizer,
    };
    match run_mcp_brief(req, seen) {
        Ok((text, updated)) => {
            if let Some(next_seen) = updated {
                store_mem_seen(&call.root_path, session, next_seen);
            }
            HostToolOutcome::Ok(text)
        }
        Err(msg) => HostToolOutcome::ToolError(msg),
    }
}

fn normalize_gather_target(root: &Path, raw: &str, id: usize) -> Result<String, HostToolOutcome> {
    if raw.starts_with(':') {
        if id == 1 {
            return Err(HostToolOutcome::InvalidParams(
                "first selection requires a path".to_owned(),
            ));
        }
        if raw.len() == 1 {
            return Err(HostToolOutcome::InvalidParams(format!(
                "empty selector in target {id}"
            )));
        }
        return Ok(raw.to_owned());
    }
    let (file_part, opt_spec) = match raw.split_once(':') {
        Some((p, s)) => (p, Some(s)),
        None => (raw, None),
    };
    if let Some(spec) = opt_spec
        && spec.is_empty()
    {
        return Err(HostToolOutcome::InvalidParams(format!(
            "empty selector in target {id}"
        )));
    }
    let rel = normalize_plain_path(root, file_part, id)?;
    Ok(format!("{rel}:{}", opt_spec.unwrap_or(WHOLE_FILE_SPEC)))
}

fn normalize_plain_path(root: &Path, raw: &str, id: usize) -> Result<String, HostToolOutcome> {
    if Path::new(raw).is_absolute() {
        return relativize_confined_abs_path(root, raw)
            .map_err(|msg| HostToolOutcome::InvalidParams(msg.to_owned()));
    }
    let rel = raw.strip_prefix("./").unwrap_or(raw);
    if rel.is_empty()
        || rel.len() > 512
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains(':')
        || rel.split('/').any(|seg| matches!(seg, "" | "." | ".."))
        || is_excluded_relative_path(rel)
    {
        return Err(HostToolOutcome::ToolError(format!(
            "invalid or excluded path in target {id}"
        )));
    }
    Ok(rel.to_owned())
}

fn get_bool(map: &BTreeMap<String, CanonicalValue>, key: &str) -> bool {
    matches!(map.get(key), Some(CanonicalValue::Bool(true)))
}

fn get_str<'a>(map: &'a BTreeMap<String, CanonicalValue>, key: &str) -> Option<&'a str> {
    match map.get(key) {
        Some(CanonicalValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn get_u64(map: &BTreeMap<String, CanonicalValue>, key: &str) -> Option<u64> {
    match map.get(key) {
        Some(CanonicalValue::Int(n)) => u64::try_from(*n).ok(),
        _ => None,
    }
}

fn get_string_list(
    map: &BTreeMap<String, CanonicalValue>,
    key: &str,
) -> Result<Vec<String>, String> {
    let list = get_opt_string_list(map, key)?;
    if list.is_empty() {
        return Err(format!("{key} must be a non-empty array of strings"));
    }
    Ok(list)
}

fn get_opt_string_list(
    map: &BTreeMap<String, CanonicalValue>,
    key: &str,
) -> Result<Vec<String>, String> {
    let Some(val) = map.get(key) else {
        return Ok(Vec::new());
    };
    let CanonicalValue::Array(items) = val else {
        return Err(format!("{key} must be an array of strings"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CanonicalValue::String(s) = item else {
            return Err(format!("{key} items must be strings"));
        };
        out.push(s.clone());
    }
    Ok(out)
}
