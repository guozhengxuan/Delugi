use std::collections::{HashMap, HashSet};

pub(crate) enum TicketEvent {
    AcceptedPrepare { slot: u64, view: u64 },
    Committed { slot: u64 },
}

#[derive(Default)]
pub(crate) struct FirstViewTickets {
    votes: HashMap<u64, HashSet<u64>>,
}

impl FirstViewTickets {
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
                // COMMIT(s) supplies the s+k window ticket and proves PREPARE(s) for s+1.
                [Some(slot + k), (k > 1).then(|| slot + 1)]
            }
        };
        candidates.map(|candidate| {
            let slot = candidate?;
            let predecessor = slot - 1;
            let ready = !commits.contains_key(&slot)
                && views.get(&slot).copied().unwrap_or(1) <= 1
                && (self.votes.contains_key(&predecessor) || commits.contains_key(&predecessor))
                && (slot <= k || commits.contains_key(&(slot - k)));
            (ready && timers.insert((slot, 1))).then_some(slot)
        })
    }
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
