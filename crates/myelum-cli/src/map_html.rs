//! Self-contained offline HTML emitter (`< 60 KiB`) for `myelum map --html` (`Pilon 4`).
//!
//! Emits deterministic, XSS-escaped, zero-external-URL HTML embedding compact interned
//! repository topology, Poincare `D^2` coordinates, Tarjan SCC altitudes, LBVH summary
//! boxes, git commit snapshots, and the offline WebGL2 renderer.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::map_layout::MapLayout;
use crate::map_lbvh::LbvhNode;
use crate::map_scan::RepoScan;
use crate::map_webgl_js::MAP_WEBGL_JS;

/// Hard HTML byte cap (60 KiB = 61,440 bytes).
pub(crate) const MAX_HTML_BYTES: usize = 60 * 1024;
/// Maximum top-level LBVH wireframe boxes serialized into the HTML payload.
const MAX_HTML_BVH_BOXES: usize = 31;

/// Render a deterministic, strictly self-contained offline WebGL2 HTML map `< 60 KiB`.
pub(crate) fn render_map_html(repo_label: &str, scan: &RepoScan, layout: &MapLayout) -> String {
    let max_edges_attempts = [layout.edges.len(), 600, 300, 120, 40];
    let max_snaps_attempts = [scan.snapshots.len(), 8, 4, 0];

    for &snap_cap in &max_snaps_attempts {
        for &edge_cap in &max_edges_attempts {
            let payload = build_compact_payload(repo_label, scan, layout, edge_cap, snap_cap);
            let html = assemble_html(repo_label, &payload);
            if html.len() < MAX_HTML_BYTES {
                return html;
            }
        }
    }

    // Ultra-large / long-path repo fallback: shrink node/edge caps until strictly < 60 KiB.
    for (node_cap, edge_cap) in [(220, 240), (140, 140), (80, 80), (40, 40), (16, 16), (0, 0)] {
        let minimal = build_minimal_payload(repo_label, scan, layout, node_cap, edge_cap);
        let html = assemble_html(repo_label, &minimal);
        if html.len() < MAX_HTML_BYTES {
            return html;
        }
    }
    let empty = build_minimal_payload(repo_label, scan, layout, 0, 0);
    assemble_html(repo_label, &empty)
}

fn build_compact_payload(
    repo_label: &str,
    scan: &RepoScan,
    layout: &MapLayout,
    edge_cap: usize,
    snap_cap: usize,
) -> String {
    let (dirs, dir_idx) = intern_strings(scan.files.iter().map(|f| f.dir_path.as_str()));
    let (crates, crate_idx) = intern_strings(scan.files.iter().map(|f| f.crate_name.as_str()));

    let nodes: Vec<Value> = scan
        .files
        .iter()
        .zip(&layout.nodes)
        .map(|(f, ln)| {
            let file_name = f.rel_path.rsplit('/').next().unwrap_or(&f.rel_path);
            let d_i = dir_idx.get(f.dir_path.as_str()).copied().unwrap_or(0);
            let c_i = crate_idx.get(f.crate_name.as_str()).copied().unwrap_or(0);
            json!([
                d_i,
                file_name,
                c_i,
                ln.x_q15,
                ln.y_q15,
                ln.z_q15,
                ln.heat_u16,
                f.loc,
                ln.scc_id,
                ln.scc_size,
                ln.scar_flags,
                f.churn_commits
            ])
        })
        .collect();

    let edges = select_html_edges(layout, edge_cap);
    let snapshots: Vec<Value> = scan
        .snapshots
        .iter()
        .take(snap_cap)
        .map(|s| json!([s.hash, s.subject, s.touched]))
        .collect();
    let bvh = select_top_bvh_boxes(&layout.lbvh, MAX_HTML_BVH_BOXES);

    let data = json!({
        "meta": {
            "repo": repo_label,
            "files": scan.files.len(),
            "edges": layout.edges.len(),
            "sccs": layout.scc_count,
            "cycleSccs": layout.cycle_scc_count,
            "upwardEdges": layout.upward_edge_count,
            "lbvhNodes": layout.lbvh.len(),
            "lbvhNodeBytes": std::mem::size_of::<LbvhNode>()
        },
        "dirs": dirs,
        "crates": crates,
        "nodes": nodes,
        "edges": edges,
        "snapshots": snapshots,
        "bvh": bvh
    });
    escape_json_for_script(&data.to_string())
}

fn build_minimal_payload(
    repo_label: &str,
    scan: &RepoScan,
    layout: &MapLayout,
    node_cap: usize,
    edge_cap: usize,
) -> String {
    let mut ranked: Vec<usize> = (0..scan.files.len()).collect();
    ranked.sort_by(|&a, &b| {
        layout.nodes[b]
            .scar_flags
            .cmp(&layout.nodes[a].scar_flags)
            .then_with(|| layout.nodes[b].heat_u16.cmp(&layout.nodes[a].heat_u16))
            .then_with(|| a.cmp(&b))
    });
    ranked.truncate(node_cap);
    ranked.sort_unstable();

    let remap: BTreeMap<u32, u32> = ranked
        .iter()
        .enumerate()
        .filter_map(|(new_i, &old_i)| {
            Some((u32::try_from(old_i).ok()?, u32::try_from(new_i).ok()?))
        })
        .collect();
    let (dirs, dir_idx) = intern_strings(ranked.iter().map(|&i| scan.files[i].dir_path.as_str()));
    let (crates, crate_idx) =
        intern_strings(ranked.iter().map(|&i| scan.files[i].crate_name.as_str()));

    let nodes: Vec<Value> = ranked
        .iter()
        .map(|&i| {
            let (f, ln) = (&scan.files[i], &layout.nodes[i]);
            let name = f.rel_path.rsplit('/').next().unwrap_or(&f.rel_path);
            json!([
                dir_idx.get(f.dir_path.as_str()).copied().unwrap_or(0),
                name,
                crate_idx.get(f.crate_name.as_str()).copied().unwrap_or(0),
                ln.x_q15,
                ln.y_q15,
                ln.z_q15,
                ln.heat_u16,
                f.loc,
                ln.scc_id,
                ln.scc_size,
                ln.scar_flags,
                f.churn_commits
            ])
        })
        .collect();

    let edges: Vec<Value> = layout
        .edges
        .iter()
        .filter_map(|e| {
            let s = remap.get(&e.src)?;
            let d = remap.get(&e.dst)?;
            Some(json!([s, d, u8::from(e.is_upward)]))
        })
        .take(edge_cap)
        .collect();

    let data = json!({
        "meta": {
            "repo": repo_label,
            "files": scan.files.len(),
            "edges": layout.edges.len(),
            "sccs": layout.scc_count,
            "cycleSccs": layout.cycle_scc_count,
            "upwardEdges": layout.upward_edge_count,
            "lbvhNodes": layout.lbvh.len(),
            "lbvhNodeBytes": std::mem::size_of::<LbvhNode>()
        },
        "dirs": dirs,
        "crates": crates,
        "nodes": nodes,
        "edges": edges,
        "snapshots": [],
        "bvh": select_top_bvh_boxes(&layout.lbvh, 15)
    });
    escape_json_for_script(&data.to_string())
}

fn select_html_edges(layout: &MapLayout, cap: usize) -> Vec<Value> {
    let mut chosen: Vec<&crate::map_layout::LayoutEdge> = layout.edges.iter().collect();
    if chosen.len() > cap {
        // Always prioritize upward Delta z > 0 dependency inversions first, then high-heat edges.
        chosen.sort_by(|a, b| {
            b.is_upward
                .cmp(&a.is_upward)
                .then_with(|| {
                    let ha = layout.nodes[a.src as usize].heat_u16;
                    let hb = layout.nodes[b.src as usize].heat_u16;
                    hb.cmp(&ha)
                })
                .then_with(|| a.src.cmp(&b.src))
                .then_with(|| a.dst.cmp(&b.dst))
        });
        chosen.truncate(cap);
        chosen.sort_by_key(|e| (e.src, e.dst));
    }
    chosen
        .into_iter()
        .map(|e| json!([e.src, e.dst, u8::from(e.is_upward)]))
        .collect()
}

fn select_top_bvh_boxes(lbvh: &[LbvhNode], limit: usize) -> Vec<Value> {
    if lbvh.is_empty() || limit == 0 {
        return Vec::new();
    }
    // BFS over top internal LBVH levels for clean hierarchical wireframe overlays.
    let mut out = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(0usize);
    while let Some(idx) = queue.pop_front() {
        if out.len() >= limit {
            break;
        }
        let Some(node) = lbvh.get(idx) else {
            continue;
        };
        if node.flags == 0 {
            out.push(json!([
                node.min_q15[0],
                node.min_q15[1],
                node.min_q15[2],
                node.max_q15[0],
                node.max_q15[1],
                node.max_q15[2]
            ]));
            queue.push_back(node.left as usize);
            queue.push_back(node.right as usize);
        }
    }
    out
}

fn intern_strings<'a>(
    iter: impl Iterator<Item = &'a str>,
) -> (Vec<String>, BTreeMap<&'a str, u32>) {
    let mut set = std::collections::BTreeSet::new();
    for s in iter {
        set.insert(s);
    }
    let mut list = Vec::with_capacity(set.len());
    let mut map = BTreeMap::new();
    for (i, s) in set.into_iter().enumerate() {
        let idx = u32::try_from(i).unwrap_or(u32::MAX);
        map.insert(s, idx);
        list.push(s.to_owned());
    }
    (list, map)
}

fn escape_json_for_script(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 32);
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

fn escape_html_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn assemble_html(repo_label: &str, escaped_json: &str) -> String {
    let title = escape_html_text(repo_label);
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>myelum 3D map - {title}</title><style>{MAP_CSS}</style></head><body><canvas id="c"></canvas><div class="hud tl"><div class="hdr">myelum 3D map - {title}</div><div id="stats" class="sub"></div><input id="q" class="inp" type="search" placeholder="Filter file or crate..."><div class="row"><label><input id="t-heat" type="checkbox" checked> Blast Heat</label><label><input id="t-scar" type="checkbox" checked> Scars</label><label><input id="t-up" type="checkbox"> Upward dz&gt;0</label><label><input id="t-bvh" type="checkbox"> LBVH</label><button id="btn-rst" type="button">Reset</button></div><div class="sl"><input id="snap" type="range" min="0" max="0" value="0"><div id="snap-lbl" class="sub"></div></div></div><div id="insp" class="hud br"></div><div class="hud bl leg"><span><i class="dot h"></i>Blast Heat</span><span><i class="dot r"></i>Upward dz&gt;0</span><span><i class="dot s"></i>Scar/Stale Halo</span></div><script id="m-data" type="application/json">{escaped_json}</script><script>{MAP_WEBGL_JS}</script></body></html>"#
    )
}

const MAP_CSS: &str = "\
*{box-sizing:border-box}html,body{margin:0;width:100%;height:100%;overflow:hidden;background:#0b0f17;color:#d9e4f2;font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}\
#c{position:fixed;inset:0;width:100%;height:100%;display:block;cursor:grab}#c:active{cursor:grabbing}\
.hud{position:fixed;background:rgba(13,19,30,.86);border:1px solid rgba(92,132,184,.28);border-radius:8px;padding:10px 12px;backdrop-filter:blur(6px);transition:opacity .25s ease}\
.tl{top:12px;left:12px;width:332px;max-width:calc(100vw - 24px)}.br{right:12px;bottom:12px;width:348px;max-width:calc(100vw - 24px);max-height:46vh;overflow:auto}\
.bl{left:12px;bottom:12px;display:flex;gap:12px;align-items:center;padding:6px 10px}\
.hdr{font-weight:700;color:#8ad4ff;margin-bottom:3px}.sub{color:#8ea3bd;font-size:11px;margin-bottom:6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\
.inp{width:100%;padding:5px 8px;margin-bottom:7px;background:#121b2b;border:1px solid #2b3f5e;border-radius:5px;color:#e4eefb;font:inherit}\
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:7px}.row label{display:flex;gap:4px;align-items:center;cursor:pointer;color:#c2d4ea}\
button{margin-left:auto;padding:3px 8px;background:#18263d;border:1px solid #355078;border-radius:4px;color:#cfe4ff;font:inherit;cursor:pointer}\
.sl input{width:100%;accent-color:#53b4ff}.ititle{font-weight:700;color:#ffe08a;margin-bottom:6px;word-break:break-all}\
.kv{display:flex;justify-content:space-between;gap:8px;margin:2px 0}.k{color:#7f95b2}.v{color:#d9e4f2;text-align:right}.ok{color:#6de0a3}.warn{color:#f5bf56}.bad{color:#ff5b69}\
.elist{margin-top:6px;padding-top:6px;border-top:1px solid rgba(92,132,184,.22)}.ei{font-size:11px;color:#9eb5d1;word-break:break-all;margin:2px 0}.hint{color:#8ea3bd}\
.leg span{display:inline-flex;align-items:center;gap:5px;color:#a7bdd6;font-size:11px}.dot{width:8px;height:8px;border-radius:50%;display:inline-block}\
.dot.h{background:#ff944d}.dot.r{background:#ff4d5a}.dot.s{background:#f5bf56}\
@media(prefers-reduced-motion:reduce){.hud{transition:none}}";
