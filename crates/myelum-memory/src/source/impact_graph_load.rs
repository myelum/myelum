//! Bounded read-only compact symbol/call graph loader for Q16 directed heat-kernel ranking.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::core::impact_heat::CompactFileGraph;
use crate::source::SourceEngine;
use crate::source::cursors::{fast_stat_matches, verify_live_blob};
use crate::source::impact_blast::LiveFileBlastInfo;
use crate::source::parser::PARSER_VERSION;
use crate::store::cache::WorktreeCache;

/// Row bounds when loading the repo-wide file/symbol/call graph from `cache.db`.
const MAX_GRAPH_FILES: usize = 4_096;
const MAX_GRAPH_DECLS: usize = 65_536;
const MAX_GRAPH_CALLS: usize = 131_072;
/// Bounded live-blob fallback reads when a non-target file's stat differs from `cache.db`.
const MAX_GRAPH_BLOB_FALLBACKS: usize = 64;

impl SourceEngine {
    pub(super) fn load_verified_compact_graph(
        &self,
        cache: &WorktreeCache,
        live_targets: &[(String, Option<&LiveFileBlastInfo>)],
        extra_query_hashes: &[u64],
        deadline: Instant,
    ) -> (Option<CompactFileGraph>, bool) {
        if Instant::now() >= deadline {
            return (None, true);
        }
        let live_blobs: BTreeMap<&str, Option<&str>> = live_targets
            .iter()
            .map(|(p, info)| (p.as_str(), info.map(|i| i.blob_id.as_str())))
            .collect();
        let (mut blob_fallbacks, mut deadline_hit) = (0_usize, false);
        let loaded = cache.load_compact_file_graph(
            extra_query_hashes,
            MAX_GRAPH_FILES,
            MAX_GRAPH_DECLS,
            MAX_GRAPH_CALLS,
            |meta| {
                if deadline_hit || Instant::now() >= deadline {
                    deadline_hit = true;
                    return false;
                }
                if meta.state != "ok" || meta.parser_version != PARSER_VERSION {
                    return false;
                }
                if let Some(live) = live_blobs.get(meta.path_key) {
                    return *live == Some(meta.blob_id);
                }
                if fast_stat_matches(&self.root, meta) {
                    return true;
                }
                if blob_fallbacks >= MAX_GRAPH_BLOB_FALLBACKS {
                    return false;
                }
                blob_fallbacks += 1;
                verify_live_blob(&self.root, &self.git, meta.path_key)
                    .ok()
                    .as_deref()
                    == Some(meta.blob_id)
            },
        );
        match loaded {
            Ok(res) => (Some(res.graph), res.truncated || deadline_hit),
            Err(_) => (None, true),
        }
    }
}
