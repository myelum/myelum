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
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>myelum 3D map - {title}</title><style>{MAP_CSS}</style></head><body><canvas id="c"></canvas><div id="lbls" class="lbls"></div><div class="hud tl"><div class="top"><span class="hdr">myelum 3D map</span><span id="stats" class="stat-pill"></span></div><input id="q" class="inp" type="search" placeholder="Filter files or crates..."><div class="row"><button id="t-heat" class="tog on-c" type="button">Heat</button><button id="t-scar" class="tog on-g" type="button">Scars</button><button id="t-up" class="tog" type="button">Upward dz&gt;0</button><button id="t-bvh" class="tog" type="button">LBVH</button><button id="t-lbl" class="tog on-c" type="button">Labels</button><button id="btn-rst" class="tog rst" type="button">Reset</button></div><div class="sl"><input id="snap" type="range" min="0" max="0" value="0"><span id="snap-lbl" class="snap-txt"></span></div></div><div id="insp" class="hud br"></div><div class="hud bl leg"><span><i class="dot h"></i>Blast Heat</span><span><i class="dot u"></i>Upward dz&gt;0</span><span><i class="dot s"></i>Scar Halo</span><span><i class="dot y"></i>Cycle SCC</span></div><script id="m-data" type="application/json">{escaped_json}</script><script>{MAP_WEBGL_JS}</script></body></html>"#
    )
}

const MAP_CSS: &str = "\
*{box-sizing:border-box}html,body{margin:0;width:100%;height:100%;overflow:hidden;\
background:radial-gradient(ellipse 70% 60% at 54% 52%,#0f1c31 0%,#080d18 58%,#050810 100%);\
color:#dce7f5;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}\
#c{position:fixed;inset:0;width:100%;height:100%;display:block;cursor:grab}#c:active{cursor:grabbing}\
.lbls{position:fixed;inset:0;pointer-events:none;overflow:hidden}\
.clbl{position:fixed;transform:translate(-50%,-50%);padding:2px 8px;border-radius:6px;\
background:rgba(9,15,27,.82);border:1px solid rgba(114,168,226,.28);color:#cfe2f7;\
font-size:11px;white-space:nowrap;pointer-events:auto;cursor:pointer;backdrop-filter:blur(6px);\
transition:border-color .18s ease,color .18s ease}\
.clbl:hover,.clbl.act{border-color:rgba(56,189,248,.85);color:#fff}\
.hud{position:fixed;background:rgba(11,17,29,.82);border:1px solid rgba(118,162,216,.22);\
border-radius:12px;padding:12px 14px;backdrop-filter:blur(12px);\
box-shadow:0 12px 32px rgba(2,6,14,.55);transition:opacity .2s ease}\
.tl{top:16px;left:16px;width:404px;max-width:calc(100vw - 32px)}\
.br{right:16px;bottom:16px;width:364px;max-width:calc(100vw - 32px);max-height:46vh;overflow:auto}\
.bl{left:16px;bottom:16px;display:flex;gap:14px;align-items:center;padding:8px 14px;border-radius:10px}\
.top{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px}\
.hdr{font-size:14px;font-weight:700;color:#f1f6fc;letter-spacing:.2px;white-space:nowrap}\
.stat-pill{padding:3px 9px;border-radius:999px;background:rgba(28,44,68,.65);\
border:1px solid rgba(118,162,216,.22);color:#9eb6d4;font-size:10.5px;white-space:nowrap}\
.inp{width:100%;padding:7px 10px;margin-bottom:9px;background:rgba(15,23,38,.9);\
border:1px solid rgba(84,116,160,.36);border-radius:8px;color:#eaf2fc;font:inherit;outline:none}\
.inp:focus{border-color:rgba(56,189,248,.7)}\
.row{display:flex;flex-wrap:nowrap;gap:5px;align-items:center;margin-bottom:10px}\
.tog{padding:4px 7.5px;border-radius:999px;background:rgba(20,30,48,.75);\
border:1px solid rgba(102,134,176,.28);color:#9db2cc;font:10.5px/1.2 inherit;white-space:nowrap;cursor:pointer;\
transition:border-color .15s ease,color .15s ease,background .15s ease}\
.tog:hover{border-color:rgba(148,186,232,.55);color:#e2edf8}\
.on-c{background:rgba(14,76,104,.48);border-color:rgba(56,189,248,.78);color:#b8ebff}\
.on-g{background:rgba(92,68,18,.45);border-color:rgba(245,191,86,.78);color:#fde6a6}\
.on-a{background:rgba(118,54,14,.52);border-color:rgba(251,146,60,.85);color:#ffd2a6}\
.on-t{background:rgba(14,82,76,.48);border-color:rgba(45,212,191,.8);color:#b2f7ec}\
.rst{margin-left:auto}\
.sl{display:flex;align-items:center;gap:10px}.sl input{flex:1;accent-color:#38bdf8;cursor:pointer}\
.snap-txt{color:#8fa6c2;font-size:11px;max-width:128px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;text-align:right}\
.ititle{display:flex;align-items:center;gap:7px;font-weight:700;color:#f3f7fc;margin-bottom:8px;font-size:11.5px;overflow-wrap:anywhere}\
.kv{display:flex;justify-content:space-between;gap:10px;margin:3px 0}\
.k{color:#7d95b3}.v{color:#dde8f6;text-align:right}.ok{color:#5eead4}.warn{color:#fbbf24}.bad{color:#fb923c}\
.elist{margin-top:8px;padding-top:7px;border-top:1px solid rgba(118,162,216,.18)}\
.ei{font-size:10.5px;color:#9ab2ce;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin:2px 0}.hint{color:#8ea6c2;font-size:11px}\
.leg span{display:inline-flex;align-items:center;gap:6px;color:#b2c6de;font-size:11px;white-space:nowrap}\
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}\
.dot.h{background:#ff6448;box-shadow:0 0 6px #ff6448}.dot.u{background:#fb923c;box-shadow:0 0 6px #fb923c}\
.dot.s{border:1.5px solid #fbbf24;background:rgba(251,191,36,.15);box-shadow:0 0 5px rgba(251,191,36,.6)}\
.dot.y{border:1.5px solid #60a5fa;background:rgba(96,165,250,.28);box-shadow:0 0 5px rgba(96,165,250,.7)}\
@media(prefers-reduced-motion:reduce){.hud,.tog,.clbl{transition:none}}";
