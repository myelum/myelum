//! Bounded, secret-free, snapshot-keyed disk cache for `rerank_engram`.
//!
//! Stores ONLY deterministic candidate index selections, numeric scores, and closed-enum
//! provider tags (never raw task text, prompt snippets, memory prose, or untrusted provider
//! model strings) keyed by a domain-separated SHA-256 hash of route mode, exact `min_score`
//! IEEE-754 bits, Engram snapshot, canonical candidate payloads, and exact task bytes.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use myelum_core::Sha256;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::Client;
use crate::config::{Provider, is_truthy_flag};
use crate::rerank_cache_fs::{load_entry, store_entry};

/// Environment variable disabling persistent rerank caching when truthy (or non-UTF-8).
pub const MYELUM_RERANK_NO_CACHE_ENV: &str = "MYELUM_RERANK_NO_CACHE";

/// Maximum number of cached rerank entries retained on disk before oldest-first eviction.
pub const MAX_CACHE_ENTRIES: usize = 256;

const CACHE_SCHEMA_VERSION: u8 = 1;
const CACHE_KEY_DOMAIN: &[u8] = b"myelum-rerank-cache-v2";

/// Minimal on-disk cache record containing only index selections, scores, and closed-enum provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct CachedRerankEntry {
    pub(crate) v: u8,
    pub(crate) candidate_count: usize,
    pub(crate) kept: Vec<(usize, f64)>,
    pub(crate) dropped: Vec<(usize, f64)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) provider: Option<Provider>,
}

impl CachedRerankEntry {
    pub(crate) fn new(
        candidate_count: usize,
        kept: &[(usize, f64)],
        dropped: &[(usize, f64)],
        provider: Option<Provider>,
    ) -> Self {
        Self {
            v: CACHE_SCHEMA_VERSION,
            candidate_count,
            kept: kept.to_vec(),
            dropped: dropped.to_vec(),
            provider,
        }
    }

    #[cfg_attr(not(any(unix, test)), allow(dead_code))]
    pub(crate) fn is_valid_for(&self, candidate_count: usize) -> bool {
        if self.v != CACHE_SCHEMA_VERSION
            || self.candidate_count != candidate_count
            || self.kept.len().saturating_add(self.dropped.len()) != candidate_count
        {
            return false;
        }
        let mut seen = vec![false; candidate_count];
        for &(idx, score) in self.kept.iter().chain(self.dropped.iter()) {
            if idx >= candidate_count || !score.is_finite() || seen[idx] {
                return false;
            }
            seen[idx] = true;
        }
        true
    }
}

/// Inputs hashed into a deterministic 64-hex SHA-256 rerank cache key.
pub(crate) struct CacheKeyInput<'a> {
    pub(crate) route_scope: &'a str,
    pub(crate) top_k: usize,
    pub(crate) min_score: f64,
    pub(crate) snapshot: &'a str,
    pub(crate) candidates: &'a [Value],
    pub(crate) task_bytes: &'a [u8],
}

/// Resolved `(dir, key)` cache location for a single rerank invocation.
pub(crate) struct CacheSlot {
    dir: PathBuf,
    key: String,
}

impl CacheSlot {
    pub(crate) fn for_scope(
        no_cache: bool,
        explicit_dir: Option<&Path>,
        input: &CacheKeyInput<'_>,
    ) -> Option<Self> {
        if input.candidates.is_empty() || is_cache_disabled(no_cache) {
            return None;
        }
        let dir = resolve_cache_dir(explicit_dir)?;
        Some(Self {
            dir,
            key: compute_cache_key(input),
        })
    }

    pub(crate) fn for_remote(
        client: &Client,
        provider: Provider,
        resolved_model: &str,
        opts: &crate::rerank::WorkflowOptions,
        input: &CacheKeyInput<'_>,
    ) -> Option<Self> {
        if input.candidates.is_empty() || is_cache_disabled(opts.no_cache) {
            return None;
        }
        let target_url = client.validated_target_url(provider).ok()?;
        client.egress_permit().allows_url(&target_url).ok()?;
        let dir = resolve_cache_dir(opts.cache_dir.as_deref())?;
        let scope = format!(
            "remote:{provider}:{target_url}:{resolved_model}:{:?}",
            client.egress_permit()
        );
        let key = compute_cache_key(&CacheKeyInput {
            route_scope: &scope,
            ..*input
        });
        Some(Self { dir, key })
    }

    pub(crate) fn load(&self, candidate_count: usize) -> Option<CachedRerankEntry> {
        load_entry(&self.dir, &self.key, candidate_count)
    }

    pub(crate) fn store(
        &self,
        candidate_count: usize,
        kept: &[(usize, f64)],
        dropped: &[(usize, f64)],
        provider: Option<Provider>,
    ) {
        let entry = CachedRerankEntry::new(candidate_count, kept, dropped, provider);
        store_entry(&self.dir, &self.key, &entry);
    }
}

pub(crate) fn is_cache_disabled(no_cache_flag: bool) -> bool {
    no_cache_flag || is_no_cache_os_env(|name| std::env::var_os(name))
}

fn is_no_cache_os_env<F: Fn(&str) -> Option<OsString>>(env_lookup: F) -> bool {
    env_lookup(MYELUM_RERANK_NO_CACHE_ENV)
        .is_some_and(|raw| raw.to_str().is_none_or(is_truthy_flag))
}

pub(crate) fn resolve_cache_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    resolve_cache_dir_with_os(explicit, |name| std::env::var_os(name))
}

fn resolve_cache_dir_with_os<F: Fn(&str) -> Option<OsString>>(
    explicit: Option<&Path>,
    env_lookup: F,
) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(dir.to_path_buf());
    }
    if let Some(xdg) = env_lookup("XDG_STATE_HOME").map(PathBuf::from)
        && !xdg.as_os_str().is_empty()
        && xdg.is_absolute()
    {
        return Some(xdg.join("myelum").join("rerank-cache"));
    }
    let home = PathBuf::from(env_lookup("HOME").or_else(|| env_lookup("USERPROFILE"))?);
    if home.as_os_str().is_empty() || !home.is_absolute() {
        return None;
    }
    Some(home.join(".local/state/myelum/rerank-cache"))
}

/// Compute the deterministic SHA-256 cache key using exact `min_score` bits and exact task bytes.
pub(crate) fn compute_cache_key(input: &CacheKeyInput<'_>) -> String {
    let candidates_hash = hash_candidates(input.candidates);
    let mut task_hasher = Sha256::new();
    task_hasher.update_len_prefixed(input.task_bytes);
    let task_hash = task_hasher.finalize();
    let min_score_bits = if input.min_score == 0.0 {
        0.0_f64.to_bits()
    } else {
        input.min_score.to_bits()
    };

    let mut hasher = Sha256::new();
    hasher.update_len_prefixed(CACHE_KEY_DOMAIN);
    hasher.update_len_prefixed(input.route_scope.as_bytes());
    hasher.update_u64(u64::try_from(input.top_k).unwrap_or(u64::MAX));
    hasher.update_u64(min_score_bits);
    hasher.update_len_prefixed(input.snapshot.as_bytes());
    hasher.update_len_prefixed(&candidates_hash);
    hasher.update_len_prefixed(&task_hash);
    hasher.finish_hex()
}

fn hash_candidates(candidates: &[Value]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update_u64(u64::try_from(candidates.len()).unwrap_or(u64::MAX));
    for item in candidates {
        hash_canonical_value(&mut hasher, item);
    }
    hasher.finalize()
}

fn hash_canonical_value(hasher: &mut Sha256, value: &Value) {
    match value {
        Value::Null => hasher.update_u8(0),
        Value::Bool(b) => {
            hasher.update_u8(1);
            hasher.update_u8(u8::from(*b));
        }
        Value::Number(n) => {
            hasher.update_u8(2);
            hasher.update_len_prefixed(n.to_string().as_bytes());
        }
        Value::String(s) => {
            hasher.update_u8(3);
            hasher.update_len_prefixed(s.as_bytes());
        }
        Value::Array(arr) => {
            hasher.update_u8(4);
            hasher.update_u64(u64::try_from(arr.len()).unwrap_or(u64::MAX));
            for elem in arr {
                hash_canonical_value(hasher, elem);
            }
        }
        Value::Object(map) => {
            hasher.update_u8(5);
            hasher.update_u64(u64::try_from(map.len()).unwrap_or(u64::MAX));
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            for (k, v) in entries {
                hasher.update_len_prefixed(k.as_bytes());
                hash_canonical_value(hasher, v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn exact_min_score_bits_and_exact_task_bytes_produce_distinct_keys() {
        let c1 = vec![json!({"id": "M1", "heat": 500, "text": "alpha"})];
        let c2 = vec![json!({"text": "alpha", "heat": 500, "id": "M1"})];

        let k1 = compute_cache_key(&CacheKeyInput {
            route_scope: "local:offline-bm25-struct",
            top_k: 6,
            min_score: 1.0001,
            snapshot: "snap-1",
            candidates: &c1,
            task_bytes: b"a b",
        });
        let k_same = compute_cache_key(&CacheKeyInput {
            route_scope: "local:offline-bm25-struct",
            top_k: 6,
            min_score: 1.0001,
            snapshot: "snap-1",
            candidates: &c2,
            task_bytes: b"a b",
        });
        assert_eq!(k1, k_same);

        let k_fine = compute_cache_key(&CacheKeyInput {
            route_scope: "local:offline-bm25-struct",
            top_k: 6,
            min_score: 1.0004,
            snapshot: "snap-1",
            candidates: &c1,
            task_bytes: b"a b",
        });
        let k_ws = compute_cache_key(&CacheKeyInput {
            route_scope: "local:offline-bm25-struct",
            top_k: 6,
            min_score: 1.0001,
            snapshot: "snap-1",
            candidates: &c1,
            task_bytes: b"a  b",
        });
        let k_nl = compute_cache_key(&CacheKeyInput {
            route_scope: "local:offline-bm25-struct",
            top_k: 6,
            min_score: 1.0001,
            snapshot: "snap-1",
            candidates: &c1,
            task_bytes: b"a\nb",
        });
        assert_ne!(k1, k_fine);
        assert_ne!(k1, k_ws);
        assert_ne!(k1, k_nl);
    }

    #[test]
    fn cached_entry_validation_checks_schema_bounds_and_duplicates() {
        let valid = CachedRerankEntry::new(2, &[(0, 1.5)], &[(1, 0.2)], None);
        assert!(valid.is_valid_for(2));
        assert!(!valid.is_valid_for(3));
        let dup = CachedRerankEntry::new(2, &[(0, 1.5)], &[(0, 0.2)], None);
        assert!(!dup.is_valid_for(2));
        let nan = CachedRerankEntry::new(1, &[(0, f64::NAN)], &[], None);
        assert!(!nan.is_valid_for(1));
    }
}
