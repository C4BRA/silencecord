use std::collections::{HashMap, HashSet};

use crate::types::DagMessage;

/// Hybrid Logical Clock combining physical wall-clock ms with a monotonic counter
/// so concurrent offline messages always order deterministically across all peers.
#[derive(Clone, Debug, Default)]
pub struct HybridLogicalClock {
    last_ms: u64,
    counter: u16,
}

impl HybridLogicalClock {
    pub fn new(now_ms: u64) -> Self {
        Self {
            last_ms: now_ms,
            counter: 0,
        }
    }

    pub fn tick_local(&mut self, wall_ms: u64) -> (u64, u16) {
        if wall_ms > self.last_ms {
            self.last_ms = wall_ms;
            self.counter = 0;
        } else {
            self.counter = self.counter.saturating_add(1);
        }
        (self.last_ms, self.counter)
    }

    pub fn observe_remote(&mut self, wall_ms: u64, remote_ms: u64, remote_counter: u16) {
        let max_ms = wall_ms.max(self.last_ms).max(remote_ms);
        if max_ms == self.last_ms && max_ms == remote_ms {
            self.counter = self.counter.max(remote_counter).saturating_add(1);
        } else if max_ms == self.last_ms {
            self.counter = self.counter.saturating_add(1);
        } else if max_ms == remote_ms {
            self.counter = remote_counter.saturating_add(1);
        } else {
            self.counter = 0;
        }
        self.last_ms = max_ms;
    }
}

/// Orders Causal DAG messages deterministically across every group member.
/// Respects causal parent edges when parents are present and breaks ties using
/// `(hlc_ms, hlc_counter, msg_id)`.
pub fn order_dag_messages(msgs: &[DagMessage]) -> Vec<DagMessage> {
    if msgs.is_empty() {
        return Vec::new();
    }

    let mut by_id: HashMap<[u8; 32], &DagMessage> = HashMap::with_capacity(msgs.len());
    for m in msgs {
        by_id.insert(m.msg_id, m);
    }

    // Kahn's topological sort with deterministic HLC tie-breaking.
    let mut indegree: HashMap<[u8; 32], usize> = HashMap::with_capacity(by_id.len());
    let mut children: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
    for (&id, &m) in &by_id {
        let mut count = 0usize;
        let mut seen_parents = HashSet::new();
        for p in &m.parents {
            if by_id.contains_key(p) && *p != id && seen_parents.insert(*p) {
                children.entry(*p).or_default().push(id);
                count += 1;
            }
        }
        indegree.insert(id, count);
    }

    let mut ready: Vec<[u8; 32]> = indegree
        .iter()
        .filter_map(|(&id, &deg)| if deg == 0 { Some(id) } else { None })
        .collect();

    let mut ordered = Vec::with_capacity(by_id.len());
    while !ready.is_empty() {
        ready.sort_by(|a, b| {
            let ma = by_id[a];
            let mb = by_id[b];
            (ma.hlc_ms, ma.hlc_counter, ma.msg_id).cmp(&(mb.hlc_ms, mb.hlc_counter, mb.msg_id))
        });
        let next_id = ready.remove(0);
        if let Some(&msg) = by_id.get(&next_id) {
            ordered.push(msg.clone());
        }
        if let Some(ch) = children.remove(&next_id) {
            for cid in ch {
                if let Some(deg) = indegree.get_mut(&cid) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.push(cid);
                    }
                }
            }
        }
    }

    // Defensive fallback in case of unexpected cyclic input: append remaining sorted by HLC.
    if ordered.len() < by_id.len() {
        let placed: HashSet<[u8; 32]> = ordered.iter().map(|m| m.msg_id).collect();
        let mut rest: Vec<&DagMessage> = by_id
            .values()
            .copied()
            .filter(|m| !placed.contains(&m.msg_id))
            .collect();
        rest.sort_by_key(|m| (m.hlc_ms, m.hlc_counter, m.msg_id));
        for m in rest {
            ordered.push(m.clone());
        }
    }

    ordered
}
