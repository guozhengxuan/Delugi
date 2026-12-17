use std::collections::{HashMap, HashSet};

pub(crate) enum TicketEvent {
    AcceptedPrepare { slot: u64, view: u64 },
    Committed { slot: u64 },
}

#[derive(Default)]
pub(crate) struct FirstViewTickets {
    votes: HashMap<u64, HashSet<u64>>,
    confirmed: HashMap<u64, u64>,
    // Timeout closes voting immediately, even while the TC is still forming.
    // The closed view may continue collecting TIMEOUTs and accept a valid COMMIT.
    closed_through: HashMap<u64, u64>,
}

impl FirstViewTickets {
    pub(crate) fn open(&self, slot: u64, view: u64, current: u64, committed: bool) -> bool {
        view == current && !committed && !self.closed(slot, view)
    }

    pub(crate) fn closed(&self, slot: u64, view: u64) -> bool {
        view <= self.closed_through.get(&slot).copied().unwrap_or(0)
    }

    pub(crate) fn close(&mut self, slot: u64, view: u64) -> bool {
        let last = self.closed_through.entry(slot).or_default();
        if view <= *last {
            return false;
        }
        *last = view;
        true
    }

    pub(crate) fn can_prepare(&self, slot: u64, view: u64) -> bool {
        !self.has_voted(slot, view) && !self.has_confirmed(slot, view)
    }

    pub(crate) fn has_confirmed(&self, slot: u64, view: u64) -> bool {
        self.confirmed.get(&slot).is_some_and(|last| *last >= view)
    }

    pub(crate) fn confirm(&mut self, slot: u64, view: u64) {
        self.confirmed.insert(slot, view);
    }

    pub(crate) fn has_voted(&self, slot: u64, view: u64) -> bool {
        self.votes
            .get(&slot)
            .map_or(false, |views| views.contains(&view))
    }

    // Both local and remote PREPAREs enter here once their payloads are available.
    // For COMMIT, the caller has already installed the verified certificate.
    pub(crate) fn observe<C>(
        &mut self,
        event: TicketEvent,
        k: u64,
        views: &HashMap<u64, u64>,
        commits: &HashMap<u64, C>,
        timers: &mut HashSet<(u64, u64)>,
    ) -> [Option<u64>; 2] {
        let candidates = match event {
            TicketEvent::AcceptedPrepare { slot, view } => {
                self.votes.entry(slot).or_default().insert(view);
                [Some(slot + 1), None]
            }
            TicketEvent::Committed { slot } => {
                self.closed_through.remove(&slot);
                self.confirmed.remove(&slot);
                self.votes.remove(&slot);
                // COMMIT(s) supplies the s+k window ticket and proves PREPARE(s) for s+1.
                [Some(slot + k), (k > 1).then(|| slot + 1)]
            }
        };
        candidates.map(|candidate| {
            let slot = candidate?;
            let predecessor = slot - 1;
            let ready = self.open(
                slot,
                1,
                views.get(&slot).copied().unwrap_or(1),
                commits.contains_key(&slot),
            ) && (self.votes.contains_key(&predecessor)
                || commits.contains_key(&predecessor))
                && (slot <= k || commits.contains_key(&(slot - k)));
            (ready && timers.insert((slot, 1))).then_some(slot)
        })
    }
}

// Autobahn §5.3 and Appendix A.1. A fast decision is represented in any
// subsequent TC by at least f+1 matching cuts, possibly at different views.
// The supported view is the highest floor met by enough distinct reporters.
// A PrepareQC at the same view takes priority. The caller has authenticated
// the TC and checked unique signers before extracting these candidates.
pub(crate) fn recovery_winner<K: Ord + Clone>(
    mut reports: Vec<(u64, K, u32)>,
    certified: Option<(u64, K)>,
    validity: u32,
) -> Option<K> {
    use std::collections::BTreeMap;
    reports.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut support = BTreeMap::new();
    for (view, cut, weight) in reports {
        if certified
            .as_ref()
            .is_some_and(|(qc_view, _)| *qc_view >= view)
        {
            break;
        }
        let count = support.entry(cut.clone()).or_insert(0u32);
        *count += weight;
        if *count >= validity {
            return Some(cut);
        }
    }
    certified.map(|(_, cut)| cut)
}

#[cfg(test)]
mod tests {
    use super::TicketEvent::{AcceptedPrepare, Committed};
    use super::*;

    #[derive(Default)]
    struct Replica {
        tickets: FirstViewTickets,
        views: HashMap<u64, u64>,
        commits: HashMap<u64, ()>,
        timers: HashSet<(u64, u64)>,
    }

    impl Replica {
        fn observe(&mut self, event: TicketEvent, k: u64) -> Vec<u64> {
            if let Committed { slot } = &event {
                self.commits.insert(*slot, ());
            }
            self.tickets
                .observe(event, k, &self.views, &self.commits, &mut self.timers)
                .iter()
                .flatten()
                .copied()
                .collect()
        }
    }

    #[test]
    fn timeout_closes_local_and_deferred_voting_before_a_tc_forms() {
        for slot in [2028, 2135] {
            let mut tickets = FirstViewTickets::default();
            assert!(tickets.open(slot, 1, 1, false));
            assert!(tickets.close(slot, 1));
            assert!(!tickets.close(slot, 1));
            // Delayed proposal, synchronization completion and fast timer.
            assert!(!tickets.open(slot, 1, 1, false));
            assert!(!tickets.open(slot, 1, 2, false));
            assert!(!tickets.open(slot, 2, 1, false));
            assert!(tickets.open(slot, 2, 2, false));
            assert!(!tickets.open(slot, 2, 2, true));
            assert!(tickets.open(slot + 1, 1, 1, false));
            tickets.confirm(slot, 2);
            assert!(tickets.has_confirmed(slot, 2));
            assert!(!tickets.can_prepare(slot, 2));
            assert!(tickets.can_prepare(slot, 3));
        }
    }

    #[test]
    fn timeout_recovery_carries_both_recorded_fast_cuts_through_later_views() {
        for (first, later) in [
            ([1801, 1799, 1799, 1799], [1801, 1800, 1800, 1799]),
            ([1818, 1817, 1821, 1816], [1818, 1818, 1821, 1817]),
        ] {
            // A TC of three includes at least two correct reporters. A later
            // report of the same cut must still contribute to that support.
            for other in 0..3 {
                let mut tc = vec![(1, first, 1), (3, first, 1), (3, later, 1)];
                tc.rotate_left(other);
                assert_eq!(recovery_winner(tc, None, 2), Some(first));
            }
        }
    }

    #[test]
    fn certified_view_wins_ties_but_cannot_hide_a_higher_supported_cut() {
        let reports = vec![(4, 10, 1), (3, 10, 1), (4, 20, 1)];
        for view in [3, 4] {
            assert_eq!(
                recovery_winner(reports.clone(), Some((view, 30)), 2),
                Some(30)
            );
        }
        assert_eq!(recovery_winner(reports, Some((2, 30)), 2), Some(10));
        assert_eq!(recovery_winner(vec![(2, 10, 1)], None, 2), None);
    }

    #[test]
    fn own_prepare_and_window_commit_arm_slot_five_in_either_order() {
        for prepare_first in [false, true] {
            let mut replica = Replica::default();
            // The preceding slot leader bypasses remote validation and has no views[4].
            let prepare = AcceptedPrepare { slot: 4, view: 1 };
            let commit = Committed { slot: 1 };
            if prepare_first {
                assert!(replica.observe(prepare, 4).is_empty());
                assert!(replica.observe(commit, 4).contains(&5));
            } else {
                assert!(!replica.observe(commit, 4).contains(&5));
                assert_eq!(replica.observe(prepare, 4), vec![5]);
            }
            assert!(replica.tickets.has_voted(4, 1));
            assert!(!replica.tickets.has_voted(4, 2));
            assert!(replica
                .observe(AcceptedPrepare { slot: 4, view: 1 }, 4)
                .is_empty());
            assert!(replica.observe(Committed { slot: 1 }, 4).is_empty());
        }
    }

    #[test]
    fn bootstrap_and_sequential_slots_use_their_own_tickets() {
        let mut parallel = Replica::default();
        for slot in 1..4 {
            assert_eq!(
                parallel.observe(AcceptedPrepare { slot, view: 1 }, 4),
                vec![slot + 1]
            );
        }
        let mut sequential = Replica::default();
        assert!(sequential
            .observe(AcceptedPrepare { slot: 1, view: 1 }, 1)
            .is_empty());
        assert_eq!(sequential.observe(Committed { slot: 1 }, 1), vec![2]);
    }

    #[test]
    fn certificates_can_witness_a_predecessor_but_obsolete_timers_stay_closed() {
        let mut replica = Replica::default();
        replica.observe(Committed { slot: 1 }, 4);
        assert!(replica.observe(Committed { slot: 4 }, 4).contains(&5));

        let mut obsolete = Replica::default();
        obsolete.views.insert(5, 2);
        obsolete.observe(Committed { slot: 1 }, 4);
        assert!(!obsolete
            .observe(AcceptedPrepare { slot: 4, view: 1 }, 4)
            .contains(&5));
        obsolete.views.remove(&5);
        obsolete.observe(Committed { slot: 5 }, 4);
        assert!(!obsolete
            .observe(AcceptedPrepare { slot: 4, view: 1 }, 4)
            .contains(&5));
    }
}
