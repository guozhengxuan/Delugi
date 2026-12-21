//! Recover only the descriptor of an already classified commit. The channel
//! authenticates each endpoint. The leader signature and both hashes identify
//! the exact committed bytes independently of the responding peer.
use super::*;

#[derive(Default)]
pub(super) struct Repair {
    pending: BTreeMap<u64, Digest>,
    queued: Vec<(u64, Digest)>,
    // A correct replica votes at most once per round. Allocate a slot only
    // after matching an actual local vote and an authenticated committee peer.
    served: BTreeSet<(u64, Id)>,
    requested: u64,
    accepted: u64,
}

impl Repair {
    pub(super) fn resolve(&mut self, r: u64, d: Digest) {
        if self.pending.get(&r) == Some(&d) {
            self.pending.remove(&r);
        }
    }
}

impl Replica {
    pub(super) fn queue_missing_descriptors(&mut self, suffix: &BTreeMap<u64, Status>) {
        for (&round, &status) in suffix {
            let Status::Commit(digest) = status else {
                continue;
            };
            if self.values.contains_key(&(round, digest)) {
                continue;
            }
            let repair = &mut self.descriptor_repair;
            if let std::collections::btree_map::Entry::Vacant(entry) = repair.pending.entry(round) {
                entry.insert(digest);
                repair.queued.push((round, digest));
            }
        }
    }

    pub(crate) fn take_descriptor_requests(&mut self) -> Vec<(u64, Digest)> {
        let repair = &mut self.descriptor_repair;
        let mut requests = std::mem::take(&mut repair.queued);
        requests.retain(|(r, d)| repair.pending.get(r) == Some(d));
        repair.requested += requests.len() as u64;
        if let Some(trace) = &self.causal {
            for &(r, d) in &requests {
                trace.mark("descriptor_requested", r, json!({"digest": d}));
            }
        }
        requests
    }

    pub(crate) fn serve_descriptor(
        &mut self,
        from: Id,
        round: u64,
        digest: Digest,
    ) -> Option<(Signed<Header>, Vec<u8>)> {
        if !self.committee.compact_vote()
            || from == self.id
            || self.slots.get(&round)?.voted() != Some(digest)
        {
            return None;
        }
        let p = self.proposals.get(&(round, digest))?;
        self.descriptor_repair
            .served
            .insert((round, from))
            .then(|| (p.header.clone(), p.value.clone()))
    }

    pub(crate) fn receive_descriptor(
        &mut self,
        now: u64,
        from: Id,
        header: Signed<Header>,
        value: Vec<u8>,
    ) -> Result<Vec<Effect>, String> {
        let round = header.body.round;
        let Some(&digest) = self.descriptor_repair.pending.get(&round) else {
            // Includes redundant replies and races with a late full proposal.
            return Ok(Vec::new());
        };
        self.committee.validate_input_size(&value, &[])?;
        self.committee.verify_header(&header)?;
        if wire::proposal_digest(&header.body) != digest
            || self.committee.hash(&value) != header.body.value_hash
        {
            return Err("descriptor does not match the committed proposal".into());
        }
        self.set_time(now)?;
        // No proposal validation, history import, vote or witness credit.
        self.retain_checked_header(round, digest, header, Some(value));
        self.descriptor_repair.accepted += 1;
        if let Some(trace) = &self.causal {
            trace.mark(
                "descriptor_accepted",
                round,
                json!({"digest":digest,"peer":from}),
            );
        }
        self.settle()
    }

    pub(crate) fn record_descriptor_repair(&self, snapshot: &mut Value) {
        if self.committee.compact_vote() {
            let repair = &self.descriptor_repair;
            snapshot["compact_vote"] = json!(true);
            snapshot["descriptor_repair"] = json!({
                "requests": repair.requested,
                "replies": repair.served.len(),
                "accepted": repair.accepted,
                "pending": repair.pending.len(),
            });
        }
    }
}
