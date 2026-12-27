//! Simple-IT §5, p. 14. A lane's local certificate is distinct from
//! eligibility for a proposal (2f+1 in the original specialization)
//! or a consensus vote (f+1). Our n=50 extension selects at n-f=34.
use crate::aggregators::VoteAggregator;
use crate::error::{DagError, DagResult};
use crate::messages::{Certificate, Cut, Proposal, Vote};
use crate::primary::Height;
use config::{Committee, Stake};
use crypto::{Digest, PublicKey};
use std::collections::BTreeMap;

#[derive(Default)]
struct Lane {
    selected: Proposal,
    // One ballot per height. Each authenticated author gets one choice
    // at that height. The ballot keeps separate counts for distinct hashes.
    ballots: BTreeMap<Height, VoteAggregator>,
}

pub(crate) struct BatchVotes {
    lanes: BTreeMap<PublicKey, Lane>,
    select: Stake,
    support: Stake,
    depth: Height,
    // Only identifiers of already validated, parent-linked proposals.
    // Never hold copies of tips or payloads while waiting for late votes.
    waiting: BTreeMap<u64, Digest>,
}

impl BatchVotes {
    pub(crate) fn new(committee: &Committee, depth: Height) -> Self {
        let f = committee.f_num;
        assert!(committee.size() as u64 > 3 * u64::from(f));
        assert!(committee.authorities.values().all(|a| a.stake == 1));
        Self {
            lanes: committee
                .authorities
                .keys()
                .map(|k| (*k, Lane::default()))
                .collect(),
            select: if committee.size() == 50 {
                committee.quorum_threshold()
            } else {
                2 * f + 1
            },
            support: f + 1,
            depth: depth.max(1),
            waiting: BTreeMap::new(),
        }
    }

    /// Called only after channel authentication and Vote::verify. The native
    /// certificate advance, cut selection and voting gates are independent.
    pub(crate) fn record(
        &mut self,
        vote: &Vote,
        committee: &Committee,
        own: PublicKey,
    ) -> DagResult<(Option<Certificate>, bool)> {
        let lane = self
            .lanes
            .get_mut(&vote.origin)
            .ok_or(DagError::UnknownAuthority(vote.origin))?;
        let h = vote.height;
        ensure!(
            h > 0 && vote.id != Digest::default(),
            DagError::InvalidHeaderId
        );
        ensure!(
            committee.stake(&vote.author) > 0,
            DagError::UnknownAuthority(vote.author)
        );
        // Untrusted high votes cannot evict evidence or cause arbitrary growth.
        // Only a quorum-backed lane advance moves the window, not a cut round.
        if h < lane.selected.height.saturating_sub(self.depth) {
            return Ok((None, false));
        }
        ensure!(
            h <= lane.selected.height.saturating_add(self.depth),
            DagError::UnexpectedVote(vote.id.clone())
        );
        let ballot = lane.ballots.entry(h).or_insert_with(VoteAggregator::new);
        let certificate = ballot.append(vote, committee, vote.origin != own)?;
        let count = ballot.weight_for(&vote.id);
        if count == self.select && h > lane.selected.height {
            lane.selected = Proposal {
                height: h,
                header_digest: vote.id.clone(),
            };
            let floor = h.saturating_sub(self.depth);
            while lane
                .ballots
                .first_key_value()
                .is_some_and(|(&k, _)| k < floor)
            {
                lane.ballots.pop_first();
            }
        }
        Ok((
            certificate,
            count == self.support && !self.waiting.is_empty(),
        ))
    }

    pub(crate) fn current_cut(&self) -> Cut {
        self.lanes
            .iter()
            .map(|(origin, lane)| (*origin, lane.selected.clone()))
            .collect()
    }

    pub(crate) fn check_cut(&self, tips: &Cut) -> DagResult<()> {
        ensure!(self.lanes.keys().eq(tips.keys()), DagError::InvalidHeaderId);
        ensure!(
            tips.values()
                .all(|t| (t.height == 0) == (t.header_digest == Digest::default())),
            DagError::InvalidHeaderId
        );
        Ok(())
    }

    fn supported(&self, tips: &Cut) -> bool {
        tips.iter().all(|(origin, tip)| {
            tip.height == 0
                || self.lanes[origin]
                    .ballots
                    .get(&tip.height)
                    .is_some_and(|v| v.weight_for(&tip.header_digest) >= self.support)
        })
    }

    /// Parent and committee checks have already run. Recheck *every* lane
    /// after wake-up. Stale or pruned counts never become positive evidence.
    pub(crate) fn ready_or_defer(
        &mut self,
        current: u64,
        round: u64,
        id: &Digest,
        tips: &Cut,
    ) -> bool {
        if round < current || round > current.saturating_add(self.depth) {
            return false;
        }
        if self.supported(tips) {
            self.waiting.remove(&round);
            return true;
        }
        self.waiting.entry(round).or_insert_with(|| id.clone());
        false
    }

    pub(crate) fn pending(&self) -> Vec<(u64, Digest)> {
        self.waiting
            .iter()
            .map(|(&r, id)| (r, id.clone()))
            .collect()
    }

    pub(crate) fn close(&mut self, round: u64, current: u64) {
        self.waiting.remove(&round);
        while self
            .waiting
            .first_key_value()
            .is_some_and(|(&k, _)| k < current)
        {
            self.waiting.pop_first();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::{Authority, ConsensusAddresses, PrimaryAddresses};

    fn key(i: u32) -> PublicKey {
        PublicKey([i as u8 + 1; 32])
    }

    fn committee(n: u32) -> Committee {
        let mut members = BTreeMap::new();
        for i in 0..n {
            members.insert(
                key(i),
                Authority {
                    node_id: Some(i as usize),
                    stake: 1,
                    consensus: ConsensusAddresses {
                        consensus_to_consensus: "127.0.0.1:19000".parse().unwrap(),
                    },
                    primary: PrimaryAddresses {
                        primary_to_primary: "127.0.0.1:19001".parse().unwrap(),
                        worker_to_primary: "127.0.0.1:19002".parse().unwrap(),
                    },
                    workers: Default::default(),
                },
            );
        }
        Committee::new(members, (n - 1) / 3)
    }

    fn vote(origin: u32, height: Height, byte: u8, author: u32) -> Vote {
        let header = crate::messages::Header {
            author: key(origin),
            height,
            id: Digest([byte; 32]),
            ..Default::default()
        };
        futures::executor::block_on(Vote::new(&header, &key(author)))
    }

    #[test]
    fn leader_and_follower_thresholds_are_independent_of_native_certificates() {
        for (n, select, support) in [(4, 3, 2), (6, 3, 2), (10, 7, 4), (20, 13, 7), (50, 34, 17)] {
            let c = committee(n);
            for own in [key(0), key(1)] {
                let mut votes = BatchVotes::new(&c, 8);
                let mut proposed = votes.current_cut();
                proposed.insert(
                    key(0),
                    Proposal {
                        height: 1,
                        header_digest: Digest([5; 32]),
                    },
                );
                let mut cert_count = 0;
                for i in 0..n {
                    let (cert, _) = votes.record(&vote(0, 1, 5, i), &c, own).unwrap();
                    let threshold = if own == key(0) {
                        c.quorum_threshold()
                    } else {
                        c.block_threshold()
                    };
                    assert_eq!(cert.is_some(), i + 1 == threshold);
                    cert_count += usize::from(cert.is_some());
                    assert_eq!(votes.supported(&proposed), i + 1 >= support);
                    assert_eq!(votes.current_cut()[&key(0)].height == 1, i + 1 >= select);
                }
                assert_eq!(cert_count, 1);
            }
        }
    }

    #[test]
    fn exact_votes_wake_only_when_all_lanes_are_supported() {
        let c = committee(4);
        let mut votes = BatchVotes::new(&c, 8);
        let mut cut = votes.current_cut();
        assert!(votes.supported(&cut));
        for p in [0, 1] {
            cut.insert(
                key(p),
                Proposal {
                    height: 1,
                    header_digest: Digest([5; 32]),
                },
            );
        }
        let id = Digest([7; 32]);
        assert!(!votes.ready_or_defer(1, 1, &id, &cut));
        votes.record(&vote(0, 1, 5, 0), &c, key(3)).unwrap();
        for v in [
            vote(0, 1, 5, 0),
            vote(0, 1, 6, 0),
            vote(9, 1, 5, 0),
            vote(0, 1, 5, 9),
            vote(0, 0, 5, 0),
        ] {
            assert!(votes.record(&v, &c, key(3)).is_err());
        }
        for v in [vote(0, 2, 5, 1), vote(0, 1, 6, 1), vote(1, 1, 5, 1)] {
            assert!(!votes.record(&v, &c, key(3)).unwrap().1);
        }
        assert!(votes.record(&vote(0, 1, 5, 2), &c, key(3)).unwrap().1);
        assert!(!votes.ready_or_defer(1, 1, &id, &cut));
        assert_eq!(votes.pending(), vec![(1, id.clone())]);
        assert!(votes.record(&vote(1, 1, 5, 2), &c, key(3)).unwrap().1);
        assert!(votes.ready_or_defer(1, 1, &id, &cut));
        assert!(votes.pending().is_empty());
    }

    #[test]
    fn monotone_selection_pruning_and_timeout_do_not_invent_votes() {
        let c = committee(4);
        let mut votes = BatchVotes::new(&c, 2);
        let mut malformed = votes.current_cut();
        malformed.get_mut(&key(0)).unwrap().header_digest = Digest([3; 32]);
        assert!(votes.check_cut(&malformed).is_err());
        malformed.remove(&key(0));
        assert!(votes.check_cut(&malformed).is_err());
        for h in [2, 1, 3, 4, 5, 6] {
            for i in 0..3 {
                votes.record(&vote(0, h, h as u8, i), &c, key(0)).unwrap();
            }
            assert_eq!(votes.current_cut()[&key(0)].height, h.max(2));
        }
        assert!(votes.record(&vote(0, u64::MAX, 1, 0), &c, key(0)).is_err());
        assert_eq!(votes.lanes[&key(0)].ballots.len(), 3);
        let mut old = votes.current_cut();
        old.insert(
            key(0),
            Proposal {
                height: 1,
                header_digest: Digest([1; 32]),
            },
        );
        assert!(!votes.supported(&old));
        for round in 1..20 {
            assert!(!votes.ready_or_defer(1, round, &Digest([7; 32]), &old));
        }
        assert_eq!(votes.pending().len(), 3);
        votes.close(2, 2);
        assert_eq!(votes.pending().len(), 1);
        votes.close(3, 4);
        assert!(votes.pending().is_empty());
        assert!(!votes.ready_or_defer(4, 1, &Digest([7; 32]), &votes.current_cut()));
    }
}
