//! Batched `impact --blast` over one already-open read-only dispatcher: splitting oversized or
//! failing batches, merging their results, and redacting paths that fail secret screening.

use std::collections::{BTreeSet, VecDeque};

use engram::app::AppDispatcher;
use engram::contract::{
    ImpactArgs, MAX_BUDGET_BYTES, MAX_BUDGET_TOKENS, MAX_IMPACT_PATHS, OperationV1, RequestBudget,
    WIRE_VERSION,
};
use myelum_core::{detect_secret, scrub_home_paths};
use serde_json::{Value, json};

use crate::context::dispatch_on;

/// Dispatch `impact --blast` in batches of at most `MAX_IMPACT_PATHS` on one already-open
/// dispatcher using the server ceiling budget. Multi-path batches that return `truncated: true`,
/// `budget_too_small`, or `invalid_input` are split in half and retried so valid sibling paths
/// keep full blast coverage while unrecoverable paths are isolated in `data.failed`.
pub fn dispatch_impact_batched(dispatcher: &mut AppDispatcher, impact_paths: &[String]) -> Value {
    let budget = RequestBudget {
        tokens: Some(MAX_BUDGET_TOKENS),
        bytes: Some(MAX_BUDGET_BYTES),
    };
    dispatch_impact_with_budget(dispatcher, impact_paths, budget)
}

#[derive(Default)]
struct ImpactMerge {
    first_ok: Option<Value>,
    first_err: Option<Value>,
    items: Vec<Value>,
    unknown: Vec<Value>,
    seen_unknown: BTreeSet<String>,
    failed: Vec<Value>,
    seen_failed: BTreeSet<String>,
    truncated: bool,
}

impl ImpactMerge {
    fn absorb_ok(&mut self, resp: Value, resp_truncated: bool) {
        self.truncated |= resp_truncated;
        if let Some(items) = resp.pointer("/data/items").and_then(Value::as_array) {
            self.items.extend(items.iter().cloned());
        }
        extend_unique_unknowns(&resp, &mut self.seen_unknown, &mut self.unknown);
        if self.first_ok.is_none() {
            self.first_ok = Some(resp);
        }
    }

    fn absorb_failure(&mut self, chunk: &[String], resp: Value) {
        record_failed_chunk(chunk, &resp, &mut self.seen_failed, &mut self.failed);
        self.truncated = true;
        if self.first_err.is_none() {
            self.first_err = Some(resp);
        }
    }

    fn finish(self) -> Value {
        let Some(mut merged) = self.first_ok else {
            let mut err = self.first_err.unwrap_or_else(|| {
                json!({
                    "v": WIRE_VERSION,
                    "ok": false,
                    "error": { "code": "internal_error", "message": "impact dispatch produced no result" }
                })
            });
            attach_failed_details(&mut err, self.failed);
            return err;
        };
        if let Some(data) = merged.get_mut("data").and_then(Value::as_object_mut) {
            data.insert("items".to_owned(), Value::Array(self.items));
            if self.unknown.is_empty() {
                data.remove("unknown");
            } else {
                data.insert("unknown".to_owned(), Value::Array(self.unknown));
            }
            if self.failed.is_empty() {
                data.remove("failed");
            } else {
                data.insert("failed".to_owned(), Value::Array(self.failed));
            }
        }
        if let Some(obj) = merged.as_object_mut() {
            obj.insert(
                "truncated".to_owned(),
                Value::Bool(self.truncated || !self.seen_failed.is_empty()),
            );
        }
        merged
    }
}

fn dispatch_impact_with_budget(
    dispatcher: &mut AppDispatcher,
    impact_paths: &[String],
    budget: RequestBudget,
) -> Value {
    if impact_paths.is_empty() {
        return dispatch_on(
            dispatcher,
            OperationV1::Impact(ImpactArgs {
                paths: Vec::new(),
                blast: true,
                reverse: false,
                error_symbols: Vec::new(),
            }),
            budget,
        );
    }
    let mut queue: VecDeque<&[String]> = impact_paths.chunks(MAX_IMPACT_PATHS).collect();
    let mut merge = ImpactMerge::default();

    while let Some(chunk) = queue.pop_front() {
        let resp = dispatch_on(
            dispatcher,
            OperationV1::Impact(ImpactArgs {
                paths: chunk.to_vec(),
                blast: true,
                reverse: false,
                error_symbols: Vec::new(),
            }),
            budget.clone(),
        );
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let resp_truncated = resp
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if resp_truncated && split_chunk(chunk, &mut queue) {
                continue;
            }
            merge.absorb_ok(resp, resp_truncated);
            continue;
        }
        let err_code = resp.pointer("/error/code").and_then(Value::as_str);
        if matches!(
            err_code,
            Some("budget_too_small" | "invalid_input" | "secret_blocked")
        ) && split_chunk(chunk, &mut queue)
        {
            continue;
        }
        merge.absorb_failure(chunk, resp);
    }

    merge.finish()
}

fn attach_failed_details(err: &mut Value, failed: Vec<Value>) {
    if failed.is_empty() {
        return;
    }
    let Some(err_obj) = err.get_mut("error").and_then(Value::as_object_mut) else {
        return;
    };
    let details = err_obj
        .entry("details".to_owned())
        .or_insert_with(|| json!({}));
    if let Some(details_obj) = details.as_object_mut() {
        details_obj.insert("failed".to_owned(), Value::Array(failed));
    }
}

fn split_chunk<'a>(chunk: &'a [String], queue: &mut VecDeque<&'a [String]>) -> bool {
    if chunk.len() <= 1 {
        return false;
    }
    let mid = chunk.len() / 2;
    queue.push_front(&chunk[mid..]);
    queue.push_front(&chunk[..mid]);
    true
}

fn record_failed_chunk(
    chunk: &[String],
    resp: &Value,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<Value>,
) {
    let code = resp
        .pointer("/error/code")
        .and_then(Value::as_str)
        .unwrap_or("internal_error");
    let raw_msg = resp
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("impact request failed");
    let message = if detect_secret(raw_msg).is_some() {
        "path rejected by secret screening".to_owned()
    } else {
        scrub_home_paths(raw_msg)
    };
    for path in chunk {
        let is_secret = code == "secret_blocked" || detect_secret(path).is_some();
        if is_secret {
            out.push(json!({
                "path": "<redacted:secret_blocked>",
                "code": code,
                "message": message,
            }));
            continue;
        }
        let safe_path = scrub_home_paths(path);
        if seen.insert(safe_path.clone()) {
            out.push(json!({
                "path": safe_path,
                "code": code,
                "message": message,
            }));
        }
    }
}

fn extend_unique_unknowns(resp: &Value, seen: &mut BTreeSet<String>, out: &mut Vec<Value>) {
    let Some(unknowns) = resp.pointer("/data/unknown").and_then(Value::as_array) else {
        return;
    };
    for entry in unknowns {
        if entry.as_str().is_none_or(|s| seen.insert(s.to_owned())) {
            out.push(entry.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use engram::app::SystemClock;

    use super::*;

    #[test]
    fn batched_impact_splits_budget_failures_and_merges_later_unknowns() {
        use engram::app::Capabilities;
        use engram::store::ledger::LedgerStore;
        use engram::store::{build_project_paths, compute_project_key, compute_root_id};

        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(repo.join("src")).expect("mkdir src");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 data_dir");
        }
        let long_seg = "long_module_segment_".repeat(5);
        std::fs::create_dir_all(repo.join("src").join(&long_seg)).expect("mkdir long");

        let mut paths = Vec::new();
        for idx in 0..34 {
            let rel = format!("src/{long_seg}/file_{idx:02}.rs");
            std::fs::write(
                repo.join(&rel),
                format!("pub fn f_{idx}() -> usize {{ {idx} }}\n"),
            )
            .expect("write long file");
            paths.push(rel);
        }
        // Entry #35 (in batch 2) is a live outward-pointing symlink (`data.unknown` in memory).
        #[cfg(unix)]
        let _outside = {
            let outside = tempfile::tempdir().expect("outside tempdir");
            let ext = outside.path().join("outside.rs");
            std::fs::write(&ext, "pub fn ext() {}\n").expect("write outside");
            std::os::unix::fs::symlink(&ext, repo.join("src/escape_batch_two.rs"))
                .expect("symlink outside");
            paths.push("src/escape_batch_two.rs".to_owned());
            outside
        };

        let canon_repo = repo.canonicalize().expect("canon repo");
        let key = compute_project_key(None, &canon_repo);
        let root_id = compute_root_id(&canon_repo);
        let project_paths = build_project_paths(data_dir, key, root_id, canon_repo);
        LedgerStore::init_or_register_root(&project_paths, 1_795_700_000).expect("init ledger");
        let mut dispatcher = AppDispatcher::open(
            project_paths,
            Capabilities::read_only(),
            Arc::new(SystemClock),
        )
        .expect("open dispatcher");

        // Tight budget forces `budget_too_small` on full 32-path first batch AND later batch;
        // halving recovers every valid item and preserves `data.unknown` from batch 2.
        let tight_budget = RequestBudget {
            tokens: Some(400),
            bytes: Some(2_400),
        };
        let resp = dispatch_impact_with_budget(&mut dispatcher, &paths, tight_budget);
        assert_eq!(resp["ok"], true, "{resp}");
        let items = resp
            .pointer("/data/items")
            .and_then(Value::as_array)
            .expect("items array");
        assert_eq!(items.len(), 34, "{resp}");
        #[cfg(unix)]
        {
            let unknowns: Vec<&str> = resp
                .pointer("/data/unknown")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            assert_eq!(unknowns, ["src/escape_batch_two.rs"], "{resp}");
        }
    }

    fn open_caller_fixture() -> (tempfile::TempDir, AppDispatcher) {
        use engram::app::Capabilities;
        use engram::store::ledger::LedgerStore;
        use engram::store::{build_project_paths, compute_project_key, compute_root_id};

        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(repo.join("src")).expect("mkdir src");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 data_dir");
        }
        std::fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");
        std::fs::write(repo.join("src/a.rs"), "pub fn alpha_fn() -> u32 { 1 }\n").expect("a.rs");
        std::fs::write(repo.join("src/b.rs"), "pub fn beta_fn() -> u32 { 2 }\n").expect("b.rs");
        for idx in 0..8 {
            std::fs::write(
                repo.join(format!("src/call_a_{idx}.rs")),
                format!("pub fn ca_{idx}() -> u32 {{ crate::a::alpha_fn() }}\n"),
            )
            .expect("call_a");
            std::fs::write(
                repo.join(format!("src/call_b_{idx}.rs")),
                format!("pub fn cb_{idx}() -> u32 {{ crate::b::beta_fn() }}\n"),
            )
            .expect("call_b");
        }
        let canon_repo = repo.canonicalize().expect("canon repo");
        let key = compute_project_key(None, &canon_repo);
        let root_id = compute_root_id(&canon_repo);
        let project_paths = build_project_paths(data_dir, key, root_id, canon_repo);
        LedgerStore::init_or_register_root(&project_paths, 1_795_700_000).expect("init ledger");
        let mut rw = AppDispatcher::open(
            project_paths.clone(),
            Capabilities::full(),
            Arc::new(SystemClock),
        )
        .expect("open rw dispatcher");
        let indexed = dispatch_on(
            &mut rw,
            OperationV1::Index(engram::contract::IndexArgs {
                path: None,
                cursor: None,
                all: true,
            }),
            RequestBudget {
                tokens: Some(MAX_BUDGET_TOKENS),
                bytes: Some(MAX_BUDGET_BYTES),
            },
        );
        assert_eq!(indexed["ok"], true, "{indexed}");
        drop(rw);
        let dispatcher = AppDispatcher::open(
            project_paths,
            Capabilities::read_only(),
            Arc::new(SystemClock),
        )
        .expect("open dispatcher");
        (dir, dispatcher)
    }

    #[test]
    fn batched_impact_splits_truncated_multi_path_responses_and_recovers_callers() {
        let (_dir, mut dispatcher) = open_caller_fixture();
        let pair = vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()];
        let full_pair = dispatch_on(
            &mut dispatcher,
            OperationV1::Impact(ImpactArgs {
                paths: pair.clone(),
                blast: true,
                reverse: false,
                error_symbols: Vec::new(),
            }),
            RequestBudget {
                tokens: Some(MAX_BUDGET_TOKENS),
                bytes: Some(MAX_BUDGET_BYTES),
            },
        );
        assert_eq!(full_pair["ok"], true, "{full_pair}");
        assert_eq!(full_pair["truncated"], false, "{full_pair}");
        let full_bytes = serde_json::to_string(&full_pair).expect("ser").len();
        // Slightly below full 2-item size forces `pack_impact_envelope` to trim callers and
        // return `ok: true, truncated: true` while leaving ample room for each 1-path split.
        let trunc_budget = RequestBudget {
            tokens: Some(MAX_BUDGET_TOKENS),
            bytes: Some(full_bytes - 200),
        };
        let raw_combined = dispatch_on(
            &mut dispatcher,
            OperationV1::Impact(ImpactArgs {
                paths: pair.clone(),
                blast: true,
                reverse: false,
                error_symbols: Vec::new(),
            }),
            trunc_budget.clone(),
        );
        assert_eq!(raw_combined["ok"], true, "{raw_combined}");
        assert_eq!(
            raw_combined["truncated"], true,
            "combined request must truncate to exercise retry split: {raw_combined}"
        );

        let recovered = dispatch_impact_with_budget(&mut dispatcher, &pair, trunc_budget);
        assert_eq!(recovered["ok"], true, "{recovered}");
        assert_eq!(recovered["truncated"], false, "{recovered}");
        let items = recovered["data"]["items"].as_array().expect("items");
        assert_eq!(items.len(), 2, "{recovered}");
        for item in items {
            assert_eq!(
                item["callers"].as_array().map(Vec::len),
                Some(8),
                "{recovered}"
            );
        }
    }

    #[test]
    fn batched_impact_isolates_invalid_paths_into_data_failed() {
        let (_dir, mut dispatcher) = open_caller_fixture();
        let mixed = vec![
            "src/bad:path".to_owned(),
            "src/a.rs".to_owned(),
            "src/b.rs".to_owned(),
        ];
        let partial = dispatch_impact_batched(&mut dispatcher, &mixed);
        assert_eq!(partial["ok"], true, "{partial}");
        assert_eq!(partial["truncated"], true, "{partial}");
        let ok_paths: Vec<&str> = partial["data"]["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter_map(|i| i["path"].as_str())
            .collect();
        assert_eq!(ok_paths, ["src/a.rs", "src/b.rs"], "{partial}");
        let failed = partial["data"]["failed"].as_array().expect("failed");
        assert_eq!(failed.len(), 1, "{partial}");
        assert_eq!(failed[0]["path"], "src/bad:path");
        assert_eq!(failed[0]["code"], "invalid_input");
    }

    #[test]
    fn batched_impact_isolates_secret_paths_redacts_them_and_keeps_all_failed_diagnostics() {
        let (_dir, mut dispatcher) = open_caller_fixture();
        let secret = "ghp_0123456789abcdef0123456789abcdef0123";
        let secret_path = format!("src/{secret}.rs");

        // Mixed secret + valid siblings: valid siblings succeed and secret is never echoed.
        let mixed = vec![
            secret_path.clone(),
            "src/a.rs".to_owned(),
            "src/b.rs".to_owned(),
        ];
        let partial = dispatch_impact_batched(&mut dispatcher, &mixed);
        assert_eq!(partial["ok"], true, "{partial}");
        assert_eq!(partial["truncated"], true, "{partial}");
        assert!(!partial.to_string().contains(secret), "{partial}");
        let ok_paths: Vec<&str> = partial["data"]["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter_map(|i| i["path"].as_str())
            .collect();
        assert_eq!(ok_paths, ["src/a.rs", "src/b.rs"], "{partial}");
        let failed = partial["data"]["failed"].as_array().expect("failed");
        assert_eq!(failed.len(), 1, "{partial}");
        assert_eq!(failed[0]["path"], "<redacted:secret_blocked>");
        assert_eq!(failed[0]["code"], "secret_blocked");

        // All-failed batch preserves per-path diagnostics under `error.details.failed` and
        // redacts secret-bearing paths.
        let all_bad = vec!["src/bad:1".to_owned(), secret_path, "src/bad:2".to_owned()];
        let err = dispatch_impact_batched(&mut dispatcher, &all_bad);
        assert_eq!(err["ok"], false, "{err}");
        assert!(!err.to_string().contains(secret), "{err}");
        let details_failed = err
            .pointer("/error/details/failed")
            .and_then(Value::as_array)
            .expect("error.details.failed");
        assert_eq!(details_failed.len(), 3, "{err}");
        assert_eq!(details_failed[0]["path"], "src/bad:1");
        assert_eq!(details_failed[0]["code"], "invalid_input");
        assert_eq!(details_failed[1]["path"], "<redacted:secret_blocked>");
        assert_eq!(details_failed[1]["code"], "secret_blocked");
        assert_eq!(details_failed[2]["path"], "src/bad:2");
        assert_eq!(details_failed[2]["code"], "invalid_input");
    }
}
