//! Deterministic fixed-point integer Q15 Poincare `D^2` geometry and layout assembly (`myelum map`).

use std::collections::BTreeMap;

use crate::map_lbvh::{LbvhNode, build_morton_lbvh, morton_3d_q15};
use crate::map_scan::{RawEdge, RepoScan, SCAR_CYCLE, SCAR_UPWARD_DEP, ScannedFile};
use crate::map_topo::{compute_altitudes, compute_blast_heat, tarjan_scc};

const Q15: i64 = 32_768;
const MAX_DISK_R: i64 = 32_600;
/// Gentle hyperbolic radial steps so crates distribute evenly around `r ~ 0.45..0.84`
/// instead of crushing onto the unit-circle boundary.
const RADIAL_STEPS_Q15: [i32; 5] = [13_600, 10_400, 7_200, 5_000, 3_600];

/// Quarter-wave sine lookup table in Q15 (`sin(i * pi / 128) * 32767` for `i in 0..=64`).
const SIN_Q15_65: [i16; 65] = [
    0, 804, 1608, 2410, 3212, 4011, 4808, 5602, 6393, 7179, 7962, 8739, 9512, 10278, 11039, 11793,
    12539, 13279, 14010, 14732, 15446, 16151, 16846, 17530, 18204, 18868, 19519, 20159, 20787,
    21403, 22005, 22594, 23170, 23731, 24279, 24811, 25329, 25832, 26319, 26790, 27245, 27683,
    28105, 28510, 28898, 29268, 29621, 29956, 30273, 30571, 30852, 31113, 31356, 31580, 31785,
    31971, 32137, 32285, 32412, 32521, 32609, 32678, 32728, 32757, 32767,
];

/// Positioned 3D node on the Poincare disk `D^2` x topological altitude `z`.
#[derive(Debug, Clone)]
pub(crate) struct LayoutNode {
    pub(crate) id: u32,
    pub(crate) x_q15: i16,
    pub(crate) y_q15: i16,
    pub(crate) z_q15: i16,
    pub(crate) scc_id: u32,
    pub(crate) scc_size: u32,
    pub(crate) heat_u16: u16,
    pub(crate) morton: u32,
    pub(crate) in_deg: u16,
    pub(crate) out_deg: u16,
    pub(crate) scar_flags: u8,
}

/// Directed edge annotated with `Delta z` and upward dependency inversion flag.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LayoutEdge {
    pub(crate) src: u32,
    pub(crate) dst: u32,
    pub(crate) delta_z: i32,
    pub(crate) is_upward: bool,
    pub(crate) in_cycle: bool,
}

/// Complete computed spatial + topological + LBVH layout.
#[derive(Debug, Clone)]
pub(crate) struct MapLayout {
    pub(crate) nodes: Vec<LayoutNode>,
    pub(crate) edges: Vec<LayoutEdge>,
    pub(crate) lbvh: Vec<LbvhNode>,
    pub(crate) scc_count: u32,
    pub(crate) cycle_scc_count: u32,
    pub(crate) upward_edge_count: u32,
    pub(crate) max_altitude_rank: u32,
}

/// Compute deterministic Poincare `D^2` layout, Tarjan SCC altitude, blast heat, and LBVH.
pub(crate) fn compute_layout(scan: &RepoScan) -> MapLayout {
    let n = scan.files.len();
    let xy = compute_poincare_xy(&scan.files);
    let (adj, rev_adj) = build_adjacency(n, &scan.edges);
    let (scc_of, scc_sizes) = tarjan_scc(n, &adj);
    let (z_q15, max_rank) = compute_altitudes(&scan.files, &adj, &rev_adj, &scc_of, &scc_sizes);
    let heat = compute_blast_heat(&scan.files, &adj, &rev_adj, &scc_of, &scc_sizes);

    let mut edges = Vec::with_capacity(scan.edges.len());
    let mut upward_nodes = vec![false; n];
    let mut upward_edge_count = 0u32;
    for e in &scan.edges {
        let (u, v) = (e.src as usize, e.dst as usize);
        let dz = i32::from(z_q15[v]) - i32::from(z_q15[u]);
        let is_upward = dz > 0;
        let in_cycle = scc_of[u] == scc_of[v] && scc_sizes[scc_of[u] as usize] > 1;
        if is_upward {
            upward_edge_count = upward_edge_count.saturating_add(1);
            upward_nodes[u] = true;
            upward_nodes[v] = true;
        }
        edges.push(LayoutEdge {
            src: e.src,
            dst: e.dst,
            delta_z: dz,
            is_upward,
            in_cycle,
        });
    }

    let mut nodes = Vec::with_capacity(n);
    for i in 0..n {
        let scc_id = scc_of[i];
        let scc_size = scc_sizes[scc_id as usize];
        let mut flags = scan.files[i].scar_flags;
        if scc_size > 1 {
            flags |= SCAR_CYCLE;
        }
        if upward_nodes[i] {
            flags |= SCAR_UPWARD_DEP;
        }
        let (x, y) = xy[i];
        let z = z_q15[i];
        nodes.push(LayoutNode {
            id: u32::try_from(i).unwrap_or(u32::MAX),
            x_q15: x,
            y_q15: y,
            z_q15: z,
            scc_id,
            scc_size,
            heat_u16: heat[i],
            morton: morton_3d_q15(x, y, z),
            in_deg: u16::try_from(rev_adj[i].len()).unwrap_or(u16::MAX),
            out_deg: u16::try_from(adj[i].len()).unwrap_or(u16::MAX),
            scar_flags: flags,
        });
    }

    let lbvh = build_morton_lbvh(&nodes);
    let cycle_scc_count = u32::try_from(scc_sizes.iter().filter(|&&s| s > 1).count()).unwrap_or(0);
    MapLayout {
        nodes,
        edges,
        lbvh,
        scc_count: u32::try_from(scc_sizes.len()).unwrap_or(0),
        cycle_scc_count,
        upward_edge_count,
        max_altitude_rank: max_rank,
    }
}

fn build_adjacency(n: usize, edges: &[RawEdge]) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let mut adj = vec![Vec::new(); n];
    let mut rev = vec![Vec::new(); n];
    for e in edges {
        let (u, v) = (e.src as usize, e.dst as usize);
        if u < n && v < n && u != v {
            adj[u].push(v);
            rev[v].push(u);
        }
    }
    (adj, rev)
}

#[derive(Default)]
struct DirNode {
    children: BTreeMap<String, DirNode>,
    file_indices: Vec<usize>,
}

#[derive(Clone, Copy)]
struct DiskSector {
    center: (i32, i32),
    depth: usize,
    start: u32,
    span: u32,
}

fn is_workspace_container(seg: &str) -> bool {
    matches!(
        seg,
        "crates" | "packages" | "libs" | "apps" | "modules" | "services" | "workspaces"
    )
}

/// Normalize directory path into architectural sectors so workspace containers (`crates/`,
/// `packages/`, ...) and `src/` wrappers do not collapse an entire repository into one sliver.
fn layout_segments(dir_path: &str) -> Vec<&str> {
    let raw: Vec<&str> = dir_path.split('/').filter(|s| !s.is_empty()).collect();
    if raw.is_empty() {
        return raw;
    }
    let start = usize::from(raw.len() > 1 && is_workspace_container(raw[0]));
    let mut out = Vec::with_capacity(raw.len().saturating_sub(start));
    for &seg in &raw[start..] {
        if seg == "src" {
            continue;
        }
        out.push(seg);
    }
    out
}

fn compute_poincare_xy(files: &[ScannedFile]) -> Vec<(i16, i16)> {
    let mut root = DirNode::default();
    for (idx, file) in files.iter().enumerate() {
        let mut cur = &mut root;
        for seg in layout_segments(&file.dir_path) {
            cur = cur.children.entry(seg.to_owned()).or_default();
        }
        cur.file_indices.push(idx);
    }

    let mut coords = vec![(0i16, 0i16); files.len()];
    let initial = DiskSector {
        center: (0, 0),
        depth: 0,
        start: 0,
        span: 65_536,
    };
    place_dir_node(&root, files, initial, &mut coords);
    coords
}

fn place_dir_node(
    dir: &DirNode,
    files: &[ScannedFile],
    sector: DiskSector,
    coords: &mut [(i16, i16)],
) {
    place_files_around_center(
        &dir.file_indices,
        files,
        sector.center,
        sector.depth,
        coords,
    );
    let child_count = dir.children.len();
    if child_count == 0 {
        return;
    }
    let step_r = RADIAL_STEPS_Q15[sector.depth.min(RADIAL_STEPS_Q15.len() - 1)];
    let fan_span = if sector.depth == 1 && child_count >= 3 {
        sector.span.clamp(18_500, 26_000)
    } else {
        sector.span
    };
    let fan_start = if fan_span > sector.span {
        let half_extra = (fan_span - sector.span) / 2;
        sector.start.wrapping_sub(half_extra) & 0xFFFF
    } else {
        sector.start
    };
    let wedge = (fan_span / (child_count as u32)).max(1);
    for (k, child) in dir.children.values().enumerate() {
        let sub_start = fan_start.wrapping_add(wedge.saturating_mul(k as u32)) & 0xFFFF;
        let mid_angle = (sub_start.wrapping_add(wedge / 2) & 0xFFFF) as u16;
        let child_sector = DiskSector {
            center: mobius_add(sector.center, polar_q15(step_r, mid_angle)),
            depth: sector.depth + 1,
            start: sub_start,
            span: wedge,
        };
        place_dir_node(child, files, child_sector, coords);
    }
}

fn place_files_around_center(
    file_indices: &[usize],
    files: &[ScannedFile],
    center: (i32, i32),
    depth: usize,
    coords: &mut [(i16, i16)],
) {
    if file_indices.is_empty() {
        return;
    }
    let base_r = match depth {
        0 => 4_800i32,
        1 => 4_200i32,
        _ => 3_000i32,
    };
    let mut placed: Vec<(u16, i32, usize)> = file_indices
        .iter()
        .map(|&idx| {
            let h = fnv1a_32(files[idx].rel_path.as_bytes());
            let angle = (h & 0xFFFF) as u16;
            let ring = ((h >> 16) % 4) as i32;
            (angle, base_r + ring * 1_200, idx)
        })
        .collect();
    placed.sort_by_key(|&(angle, _, idx)| (angle, idx));

    let min_sep = (46_000u32 / (placed.len().max(1) as u32)).clamp(512, 3_600) as u16;
    for i in 1..placed.len() {
        let prev = placed[i - 1].0;
        if placed[i].0.wrapping_sub(prev) < min_sep {
            placed[i].0 = prev.wrapping_add(min_sep);
        }
    }

    for (angle, r, idx) in placed {
        let (x, y) = mobius_add(center, polar_q15(r, angle));
        coords[idx] = (clamp_i16(x), clamp_i16(y));
    }
}

/// Exact integer Q15 Mobius translation on the Poincare disk: `M_c(w) = (w + c) / (1 + conj(c) w)`.
pub(crate) fn mobius_add(c: (i32, i32), w: (i32, i32)) -> (i32, i32) {
    let (cx, cy) = (i128::from(c.0), i128::from(c.1));
    let (wx, wy) = (i128::from(w.0), i128::from(w.1));
    let s = i128::from(Q15);

    let num_re = (wx + cx) * s;
    let num_im = (wy + cy) * s;
    let den_re = s * s + cx * wx + cy * wy;
    let den_im = cx * wy - cy * wx;
    let den_n2 = den_re * den_re + den_im * den_im;
    if den_n2 == 0 {
        return c;
    }
    let rx = ((num_re * den_re + num_im * den_im) * s / den_n2) as i64;
    let ry = ((num_im * den_re - num_re * den_im) * s / den_n2) as i64;
    clamp_to_disk(rx, ry)
}

fn clamp_to_disk(x: i64, y: i64) -> (i32, i32) {
    let r2 = x.saturating_mul(x).saturating_add(y.saturating_mul(y));
    if r2 <= MAX_DISK_R * MAX_DISK_R {
        return (x as i32, y as i32);
    }
    let r = isqrt_i64(r2).max(1);
    (((x * MAX_DISK_R) / r) as i32, ((y * MAX_DISK_R) / r) as i32)
}

fn polar_q15(radius: i32, angle: u16) -> (i32, i32) {
    let r = i64::from(radius);
    (
        ((r * i64::from(cos_q15(angle))) / Q15) as i32,
        ((r * i64::from(sin_q15(angle))) / Q15) as i32,
    )
}

fn sin_q15(angle: u16) -> i32 {
    let quad = angle >> 14;
    let pos = usize::from(angle & 0x3FFF);
    let q_pos = if quad == 1 || quad == 3 {
        16_384 - pos
    } else {
        pos
    };
    let idx = q_pos >> 8;
    let frac = (q_pos & 0xFF) as i32;
    let a = i32::from(SIN_Q15_65[idx.min(64)]);
    let b = i32::from(SIN_Q15_65[(idx + 1).min(64)]);
    let mag = a + (((b - a) * frac) >> 8);
    if quad >= 2 { -mag } else { mag }
}

fn cos_q15(angle: u16) -> i32 {
    sin_q15(angle.wrapping_add(16_384))
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn clamp_i16(v: i32) -> i16 {
    i16::try_from(v.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or(0)
}

fn isqrt_i64(n: i64) -> i64 {
    if n <= 0 {
        return 0;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}
