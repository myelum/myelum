//! Strongly connected components of a link graph. Boot uses them to find supersede cycles, whose
//! members name no winner among themselves.

/// Labels each node with its component: two nodes share a label only when each reaches the other.
/// `edges[n]` lists the targets of node `n`. Kosaraju's two passes keep explicit stacks, so a chain
/// of any length cannot overflow the call stack.
pub(crate) fn strong_components(edges: &[Vec<usize>]) -> Vec<usize> {
    let mut reverse = vec![Vec::new(); edges.len()];
    for (source, targets) in edges.iter().enumerate() {
        for &target in targets {
            reverse[target].push(source);
        }
    }
    let unassigned = edges.len();
    let mut component = vec![unassigned; edges.len()];
    let mut stack = Vec::new();
    for root in finish_order(edges).into_iter().rev() {
        stack.push(root);
        while let Some(node) = stack.pop() {
            if component[node] == unassigned {
                component[node] = root;
                stack.extend_from_slice(&reverse[node]);
            }
        }
    }
    component
}

/// Nodes in the order a depth-first walk leaves them.
fn finish_order(edges: &[Vec<usize>]) -> Vec<usize> {
    let mut order = Vec::with_capacity(edges.len());
    let mut seen = vec![false; edges.len()];
    let mut stack = Vec::new();
    for root in 0..edges.len() {
        // The flag marks the second visit, after everything the node reaches is done.
        stack.push((root, false));
        while let Some((node, leaving)) = stack.pop() {
            if leaving {
                order.push(node);
            } else if !std::mem::replace(&mut seen[node], true) {
                stack.push((node, true));
                stack.extend(edges[node].iter().map(|&target| (target, false)));
            }
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::strong_components;

    #[test]
    fn only_mutually_reachable_nodes_share_a_component() {
        // Ring 0-1-2 with a tail to 3, pair 4-5 pointing into the ring, 6 pointing at the pair.
        let edges = [
            vec![1],
            vec![2],
            vec![0, 3],
            vec![],
            vec![5, 0],
            vec![4],
            vec![4],
        ];
        let c = strong_components(&edges);
        for a in 0..edges.len() {
            for b in 0..edges.len() {
                let same_group = [0, 0, 0, 1, 2, 2, 3][a] == [0, 0, 0, 1, 2, 2, 3][b];
                assert_eq!(c[a] == c[b], same_group, "{a} and {b}: {c:?}");
            }
        }
    }

    #[test]
    fn a_very_long_ring_is_one_component() {
        let len = 200_000;
        let ring: Vec<Vec<usize>> = (0..len).map(|i| vec![(i + 1) % len]).collect();
        let c = strong_components(&ring);
        assert!(c.iter().all(|&label| label == c[0]));
    }
}
