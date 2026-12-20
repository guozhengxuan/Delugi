//! Bounded, per-process wall-clock timing for the native benchmark observers.
//! Compiled by path in isolated upstream crates, with no dependency on a
//! serializer or a runtime. No event IDs, timestamps or secrets cross hosts.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::convert::TryFrom;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

const BUCKETS: usize = 496;

// Zero to seven ns are exact. From eight ns, keep eight bins per power of two.
// The final bin includes u64::MAX. Matching reader in scripts/role_summary.py.
fn bucket(ns: u64) -> usize {
    if ns < 8 {
        return ns as usize;
    }
    let shift = ns.ilog2() - 3;
    shift as usize * 8 + (ns >> shift) as usize
}

#[derive(Debug, Clone)]
struct Histogram {
    count: u64,
    total: u64,
    min: u64,
    max: u64,
    bins: [u64; BUCKETS],
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            count: 0,
            total: 0,
            min: u64::MAX,
            max: 0,
            bins: [0; BUCKETS],
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Timings(BTreeMap<&'static str, Histogram>);

impl Timings {
    /// Stop the clock before acquiring the metrics lock.
    pub fn record(&mut self, label: &'static str, elapsed: Duration) {
        let ns = u64::try_from(elapsed.as_nanos()).expect("operation duration exceeds u64");
        let row = self.0.entry(label).or_default();
        row.count += 1;
        row.total = row
            .total
            .checked_add(ns)
            .expect("operation timing overflow");
        row.min = row.min.min(ns);
        row.max = row.max.max(ns);
        row.bins[bucket(ns)] += 1;
    }

    /// Each nonempty series encodes [count, sum_ns, min_ns, max_ns, (bin, count)*].
    pub fn snapshot(&self) -> BTreeMap<String, Vec<u64>> {
        self.0
            .iter()
            .map(|(label, h)| {
                let mut values = vec![h.count, h.total, h.min, h.max];
                for (i, &n) in h.bins.iter().enumerate() {
                    if n != 0 {
                        values.extend([i as u64, n]);
                    }
                }
                (label.to_string(), values)
            })
            .collect()
    }
}

// Only for adapters with a single trial and validator in each process.
static STATS: LazyLock<Mutex<Timings>> = LazyLock::new(Mutex::default);

pub fn record(label: &'static str, elapsed: Duration) {
    STATS.lock().unwrap().record(label, elapsed);
}

pub fn snapshot() -> BTreeMap<String, Vec<u64>> {
    STATS.lock().unwrap().snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_observer_includes_zero_and_power_of_two_boundaries() {
        let mut h = Timings::default();
        assert!(h.snapshot().is_empty());
        for ns in [0, 7, 8, 15, 16, 17, 31, 32] {
            h.record("proposal_verify", Duration::from_nanos(ns));
        }
        assert_eq!(
            h.snapshot()["proposal_verify"],
            [8, 126, 0, 32, 0, 1, 7, 1, 8, 1, 15, 1, 16, 2, 23, 1, 24, 1]
        );
        assert_eq!(bucket(u64::MAX), BUCKETS - 1);
    }
}
