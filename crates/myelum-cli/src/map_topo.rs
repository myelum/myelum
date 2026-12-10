//! Tarjan SCC condensation, architectural altitude `z`, and Q16 blast-heat diffusion (`myelum map`).

use std::collections::BTreeSet;

use crate::map_scan::ScannedFile;

struct TarjanState {
    index: u32,
    disc: Vec<u32>,
    low: Vec<u32>,
    on_stack: Vec<bool>,
    stack: Vec<usize>,
    sccs: Vec<Vec<usize>>,
}

impl TarjanState {
    fn new(n: usize) -> Self {
        Self {
            index: 0,
            disc: vec![u32::MAX; n],
            low: vec![0; n],
            on_stack: vec![false; n],
            stack: Vec::new(),
            sccs: Vec::new(),
        }
    }

    fn visit_from(&mut self, start: usize, adj: &[Vec<usize>]) {
        let mut dfs = vec![(start, 0usize)];
        self.push_node(start);

        while let Some((v, next_e)) = dfs.last_mut() {
            let v_val = *v;
            if *next_e < adj[v_val].len() {
                let w = adj[v_val][*next_e];
                *next_e += 1;
                self.step_edge(v_val, w, &mut dfs);
                continue;
            }
            dfs.pop();
            if let Some(&(parent, _)) = dfs.last() {
                self.low[parent] = self.low[parent].min(self.low[v_val]);
            }
            if self.low[v_val] == self.disc[v_val] {
                self.pop_scc(v_val);
            }
        }
    }

    fn step_edge(&mut self, v: usize, w: usize, dfs: &mut Vec<(usize, usize)>) {
        if self.disc[w] == u32::MAX {
            self.push_node(w);
            dfs.push((w, 0));
        } else if self.on_stack[w] {
            self.low[v] = self.low[v].min(self.disc[w]);
        }
    }

    fn push_node(&mut self, v: usize) {
        self.disc[v] = self.index;
        self.low[v] = self.index;
        self.index += 1;
        self.on_stack[v] = true;
        self.stack.push(v);
    }

    fn pop_scc(&mut self, root: usize) {
        let mut comp = Vec::new();
        while let Some(w) = self.stack.pop() {
            self.on_stack[w] = false;
            comp.push(w);
            if w == root {
                break;
            }
        }
        comp.sort_unstable();
        self.sccs.push(comp);
    }
}

/// Iterative Tarjan SCC returning `(scc_id_per_node, scc_sizes)` with canonical deterministic IDs.
pub(crate) fn tarjan_scc(n: usize, adj: &[Vec<usize>]) -> (Vec<u32>, Vec<u32>) {
    let mut state = TarjanState::new(n);
    for start in 0..n {
        if state.disc[start] == u32::MAX {
            state.visit_from(start, adj);
        }
    }
    state
        .sccs
        .sort_by_key(|c| c.first().copied().unwrap_or(usize::MAX));
    let mut scc_of = vec![0u32; n];
    let mut sizes = Vec::with_capacity(state.sccs.len());
    for (id, comp) in state.sccs.iter().enumerate() {
        let id_u32 = u32::try_from(id).unwrap_or(u32::MAX);
        sizes.push(u32::try_from(comp.len()).unwrap_or(u32::MAX));
        for &node in comp {
            scc_of[node] = id_u32;
        }
    }
    (scc_of, sizes)
}

/// Compute Q15 topological altitudes `z_q15` from Tarjan SCC DAG ranks and architectural bands.
pub(crate) fn compute_altitudes(
    files: &[ScannedFile],
    adj: &[Vec<usize>],
    rev_adj: &[Vec<usize>],
    scc_of: &[u32],
    scc_sizes: &[u32],
) -> (Vec<i16>, u32) {
    let (n, scc_n) = (files.len(), scc_sizes.len());
    if n == 0 {
        return (Vec::new(), 0);
    }
    let (dag_out, dag_in) = build_scc_dag(adj, scc_of, scc_n);
    let dag_rank = compute_dag_ranks(&dag_out, &dag_in);
    let band = compute_effective_layer_bands(files, scc_of, &dag_out, &dag_rank);
    let intra_rank = compute_intra_scc_ranks(files, rev_adj, scc_of, scc_n);

    let max_dag = dag_rank.iter().copied().max().unwrap_or(0).max(1);
    let raw_z: Vec<u64> = scc_of
        .iter()
        .zip(intra_rank.iter())
        .map(|(&sid_u32, &intra)| {
            let sid = sid_u32 as usize;
            u64::from(band[sid])
                .saturating_mul(u64::from(max_dag + 1) * 16)
                .saturating_add(u64::from(dag_rank[sid]).saturating_mul(16))
                .saturating_add(u64::from(intra).min(15))
        })
        .collect();

    let max_z = raw_z.iter().copied().max().unwrap_or(1).max(1);
    let z_q15 = raw_z
        .into_iter()
        .map(|z| {
            let scaled = (z.saturating_mul(30_000) / max_z).min(30_000) as i32;
            i16::try_from(scaled).unwrap_or(0)
        })
        .collect();
    (z_q15, max_dag)
}

fn compute_intra_scc_ranks(
    files: &[ScannedFile],
    rev_adj: &[Vec<usize>],
    scc_of: &[u32],
    scc_n: usize,
) -> Vec<u32> {
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); scc_n];
    for (i, &sid) in scc_of.iter().enumerate() {
        members[sid as usize].push(i);
    }
    let mut intra = vec![0u32; files.len()];
    for comp in &mut members {
        if comp.len() <= 1 {
            continue;
        }
        comp.sort_by(|&a, &b| {
            files[a]
                .arch_layer
                .cmp(&files[b].arch_layer)
                .then_with(|| rev_adj[a].len().cmp(&rev_adj[b].len()))
                .then_with(|| files[a].rel_path.cmp(&files[b].rel_path))
        });
        for (pos, &node) in comp.iter().enumerate() {
            intra[node] = u32::try_from(pos).unwrap_or(0);
        }
    }
    intra
}

fn build_scc_dag(
    adj: &[Vec<usize>],
    scc_of: &[u32],
    scc_n: usize,
) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let mut dag_sets = vec![BTreeSet::new(); scc_n];
    for (u, nbrs) in adj.iter().enumerate() {
        let su = scc_of[u] as usize;
        for &v in nbrs {
            let sv = scc_of[v] as usize;
            if su != sv {
                dag_sets[su].insert(sv);
            }
        }
    }
    let mut dag_out = vec![Vec::new(); scc_n];
    let mut dag_in = vec![Vec::new(); scc_n];
    for (su, targets) in dag_sets.into_iter().enumerate() {
        for sv in targets {
            dag_out[su].push(sv);
            dag_in[sv].push(su);
        }
    }
    (dag_out, dag_in)
}

fn compute_dag_ranks(dag_out: &[Vec<usize>], dag_in: &[Vec<usize>]) -> Vec<u32> {
    let m = dag_out.len();
    let mut rem_out: Vec<usize> = dag_out.iter().map(Vec::len).collect();
    let mut rank = vec![0u32; m];
    let mut queue: Vec<usize> = (0..m).filter(|&i| rem_out[i] == 0).collect();
    let mut head = 0usize;
    while head < queue.len() {
        let v = queue[head];
        head += 1;
        for &u in &dag_in[v] {
            rank[u] = rank[u].max(rank[v].saturating_add(1));
            rem_out[u] = rem_out[u].saturating_sub(1);
            if rem_out[u] == 0 {
                queue.push(u);
            }
        }
    }
    rank
}

fn compute_effective_layer_bands(
    files: &[ScannedFile],
    scc_of: &[u32],
    dag_out: &[Vec<usize>],
    dag_rank: &[u32],
) -> Vec<u8> {
    let m = dag_out.len();
    let mut explicit: Vec<Option<u8>> = vec![None; m];
    for (i, f) in files.iter().enumerate() {
        let sid = scc_of[i] as usize;
        if let Some(layer) = f.arch_layer {
            explicit[sid] = Some(explicit[sid].map_or(layer, |cur| cur.min(layer)));
        }
    }
    let mut order: Vec<usize> = (0..m).collect();
    order.sort_by_key(|&sid| (dag_rank[sid], sid));

    let mut band = vec![0u8; m];
    for sid in order {
        band[sid] = explicit[sid]
            .unwrap_or_else(|| dag_out[sid].iter().map(|&dep| band[dep]).max().unwrap_or(0));
    }
    band
}

/// Pure integer 4-step blast-heat diffusion over import fan-in, git churn, and scars.
pub(crate) fn compute_blast_heat(
    files: &[ScannedFile],
    adj: &[Vec<usize>],
    rev_adj: &[Vec<usize>],
    scc_of: &[u32],
    scc_sizes: &[u32],
) -> Vec<u16> {
    let n = files.len();
    let mut heat: Vec<u32> = (0..n)
        .map(|i| {
            let f = &files[i];
            let cycle_bonus = if scc_sizes[scc_of[i] as usize] > 1 {
                6_000
            } else {
                0
            };
            (rev_adj[i].len() as u32)
                .saturating_mul(2_200)
                .saturating_add(u32::from(f.churn_commits).saturating_mul(1_600))
                .saturating_add(u32::from(f.antibody_hits).saturating_mul(8_000))
                .saturating_add(cycle_bonus)
                .min(48_000)
        })
        .collect();

    for _ in 0..4 {
        let mut next = heat.clone();
        for ((neighbors, &hu), dst) in adj.iter().zip(heat.iter()).zip(next.iter_mut()) {
            if neighbors.is_empty() {
                continue;
            }
            let sum: u32 = neighbors
                .iter()
                .map(|&v| heat[v])
                .fold(0u32, u32::saturating_add);
            *dst = ((hu * 3 + sum / (neighbors.len() as u32)) / 4).min(65_535);
        }
        heat = next;
    }

    let peak = heat.iter().copied().max().unwrap_or(1).max(1);
    heat.into_iter()
        .map(|h| {
            u16::try_from((u64::from(h) * 65_535 / u64::from(peak)).min(65_535)).unwrap_or(u16::MAX)
        })
        .collect()
}
