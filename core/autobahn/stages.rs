//! Process-local timing only. No observations are sent to another validator.
//! A primary may accept several views before it receives a valid, potentially
//! delayed commit. Match the full slot/view/lane statement of that commit.
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

type Digest = [u8; 32];
type Times = (Option<u64>, u64);

#[derive(Default)]
struct Trace {
    batches: HashMap<Digest, u64>,
    proposals: HashMap<u64, HashMap<Digest, u64>>,
    decisions: HashMap<u64, Times>,
}

impl Trace {
    fn prepare(&mut self, slot: u64, cut: Digest, at: u64) {
        self.proposals
            .entry(slot)
            .or_default()
            .entry(cut)
            .or_insert(at);
    }

    fn commit(&mut self, slot: u64, cut: Digest, at: u64) {
        let proposal = self
            .proposals
            .remove(&slot)
            .and_then(|p| p.get(&cut).copied());
        self.decisions.entry(slot).or_insert((proposal, at));
    }
}

static TRACE: LazyLock<Mutex<Trace>> = LazyLock::new(Default::default);

pub fn sealed(digest: Digest, at: u64) {
    TRACE.lock().unwrap().batches.entry(digest).or_insert(at);
}

pub fn take_seal(digest: &[u8]) -> Option<u64> {
    TRACE.lock().unwrap().batches.remove(digest)
}

pub fn prepared(slot: u64, cut: Digest, at: u64) {
    TRACE.lock().unwrap().prepare(slot, cut, at);
}

pub fn committed(slot: u64, cut: Digest, at: u64) {
    TRACE.lock().unwrap().commit(slot, cut, at);
}

pub fn take_slot(slot: u64) -> (Option<u64>, Option<u64>) {
    match TRACE.lock().unwrap().decisions.remove(&slot) {
        Some((proposal, commit)) => (proposal, Some(commit)),
        None => (None, None),
    }
}

pub fn json_us(at: Option<u64>) -> String {
    at.map_or_else(|| "null".into(), |time| time.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_late_commit_and_reject_other_cuts() {
        let mut t = Trace::default();
        t.prepare(4, [1; 32], 100);
        t.prepare(4, [1; 32], 101);
        t.prepare(4, [2; 32], 200);
        t.prepare(5, [3; 32], 210);
        t.commit(5, [4; 32], 250);
        t.commit(4, [1; 32], 300);
        assert_eq!(t.decisions[&4], (Some(100), 300));
        assert_eq!(t.decisions[&5], (None, 250));
        assert!(t.proposals.is_empty());
    }

    #[test]
    fn observations_are_consumed_once() {
        sealed([5; 32], 100);
        assert_eq!(take_seal(&[6; 32]), None);
        assert_eq!(take_seal(&[5; 32]), Some(100));
        assert_eq!(take_seal(&[5; 32]), None);
        prepared(6, [3; 32], 200);
        committed(6, [3; 32], 300);
        assert_eq!(take_slot(6), (Some(200), Some(300)));
        assert_eq!(take_slot(6), (None, None));
    }
}
