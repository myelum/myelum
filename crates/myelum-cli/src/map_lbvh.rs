//! 32-byte/node Morton 3D Linear Bounding Volume Hierarchy (`LbvhNode`) for `myelum map`.

use crate::map_layout::LayoutNode;

/// Fixed-size 32-byte Morton 3D Linear Bounding Volume Hierarchy node.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbvhNode {
    pub min_q15: [i16; 3],
    /// `1` = leaf node (`left` holds file index, `right == u32::MAX`), `0` = internal node.
    pub flags: u16,
    pub max_q15: [i16; 3],
    pub prim_count: u16,
    pub left: u32,
    pub right: u32,
    pub parent: u32,
    pub morton: u32,
}

const _: () = assert!(std::mem::size_of::<LbvhNode>() == 32);

/// 30-bit Z-order Morton code over 10-bit quantized `(x_q15, y_q15, z_q15)`.
pub(crate) fn morton_3d_q15(x: i16, y: i16, z: i16) -> u32 {
    let qx = ((i32::from(x) + 32_768) >> 6).clamp(0, 1_023) as u32;
    let qy = ((i32::from(y) + 32_768) >> 6).clamp(0, 1_023) as u32;
    let qz = (i32::from(z).max(0) >> 5).clamp(0, 1_023) as u32;
    expand_bits_10(qx) | (expand_bits_10(qy) << 1) | (expand_bits_10(qz) << 2)
}

fn expand_bits_10(v: u32) -> u32 {
    let mut x = v & 0x3FF;
    x = (x | (x << 16)) & 0x0300_00FF;
    x = (x | (x << 8)) & 0x0300_F00F;
    x = (x | (x << 4)) & 0x030C_30C3;
    x = (x | (x << 2)) & 0x0924_9249;
    x
}

/// Build a flat deterministic 32B/node Morton 3D LBVH over `nodes`.
pub(crate) fn build_morton_lbvh(nodes: &[LayoutNode]) -> Vec<LbvhNode> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let mut order: Vec<(u32, usize)> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.morton, i))
        .collect();
    order.sort_unstable();

    let mut out = Vec::with_capacity(nodes.len().saturating_mul(2).saturating_sub(1));
    build_lbvh_range(&order, nodes, u32::MAX, &mut out);
    out
}

fn build_lbvh_range(
    order: &[(u32, usize)],
    nodes: &[LayoutNode],
    parent: u32,
    out: &mut Vec<LbvhNode>,
) -> u32 {
    let my_idx = u32::try_from(out.len()).unwrap_or(u32::MAX);
    if order.len() == 1 {
        let (morton, node_idx) = order[0];
        let n = &nodes[node_idx];
        let p = [n.x_q15, n.y_q15, n.z_q15];
        out.push(LbvhNode {
            min_q15: p,
            flags: 1,
            max_q15: p,
            prim_count: 1,
            left: n.id,
            right: u32::MAX,
            parent,
            morton,
        });
        return my_idx;
    }

    out.push(LbvhNode {
        min_q15: [i16::MAX; 3],
        flags: 0,
        max_q15: [i16::MIN; 3],
        prim_count: u16::try_from(order.len()).unwrap_or(u16::MAX),
        left: 0,
        right: 0,
        parent,
        morton: order[0].0,
    });

    let split = find_morton_split(order);
    let left_idx = build_lbvh_range(&order[..split], nodes, my_idx, out);
    let right_idx = build_lbvh_range(&order[split..], nodes, my_idx, out);
    let (l, r) = (out[left_idx as usize], out[right_idx as usize]);
    let node = &mut out[my_idx as usize];
    node.left = left_idx;
    node.right = right_idx;
    node.min_q15 = [
        l.min_q15[0].min(r.min_q15[0]),
        l.min_q15[1].min(r.min_q15[1]),
        l.min_q15[2].min(r.min_q15[2]),
    ];
    node.max_q15 = [
        l.max_q15[0].max(r.max_q15[0]),
        l.max_q15[1].max(r.max_q15[1]),
        l.max_q15[2].max(r.max_q15[2]),
    ];
    my_idx
}

fn find_morton_split(order: &[(u32, usize)]) -> usize {
    let first = order[0].0;
    let last = order[order.len() - 1].0;
    if first == last {
        return order.len() / 2;
    }
    let common = (first ^ last).leading_zeros();
    let mut split = 0usize;
    let mut step = order.len() - 1;
    while step > 1 {
        step = step.div_ceil(2);
        let cand = split + step;
        if cand < order.len() - 1 && (first ^ order[cand].0).leading_zeros() > common {
            split = cand;
        }
    }
    (split + 1).clamp(1, order.len() - 1)
}

/// Deterministic AABB spatial query over the LBVH returning sorted matching file node IDs.
#[cfg(test)]
pub(crate) fn query_lbvh_aabb(lbvh: &[LbvhNode], min: [i16; 3], max: [i16; 3]) -> Vec<u32> {
    if lbvh.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut stack = vec![0usize];
    while let Some(idx) = stack.pop() {
        let Some(node) = lbvh.get(idx) else {
            continue;
        };
        if !aabb_overlaps(node.min_q15, node.max_q15, min, max) {
            continue;
        }
        if node.flags == 1 {
            hits.push(node.left);
        } else {
            stack.push(node.left as usize);
            stack.push(node.right as usize);
        }
    }
    hits.sort_unstable();
    hits
}

#[cfg(test)]
fn aabb_overlaps(a_min: [i16; 3], a_max: [i16; 3], b_min: [i16; 3], b_max: [i16; 3]) -> bool {
    a_min[0] <= b_max[0]
        && a_max[0] >= b_min[0]
        && a_min[1] <= b_max[1]
        && a_max[1] >= b_min[1]
        && a_min[2] <= b_max[2]
        && a_max[2] >= b_min[2]
}
