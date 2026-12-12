//! Transaction freshness, input readiness, and recovery in the signed composed core.
//! Virtual time tests causality and recovery cycles, not machine throughput.
use delugi_core::availability::AvailabilityConfig;
use delugi_core::composed::{self, Effect, Node};
use delugi_core::end_to_end::transactions;
use delugi_core::replica::{Effect as OrderingEffect, OrderingSchedule};
use delugi_core::wire::{self, Committee, Digest, Id, Message};
use delugi_core::{scanner::Status, slot::Terminal};
use std::collections::{BTreeMap, BTreeSet};

const N: Id = 4;
const DELTA: u64 = 10;
const BOUND: u64 = 100;

#[derive(Clone)]
enum Packet {
    Ordering(Message),
    Availability(composed::Message),
}
enum Event {
    Start(Id),
    Produce(Id, u64),
    Timer(Id),
    Receive(Id, Id, Packet),
}
struct Network {
    committee: Committee,
    availability: AvailabilityConfig,
    nodes: Vec<Node>,
    silent: BTreeSet<Id>,
    delivery_delay: fn(u64) -> u64,
    now: u64,
    serial: u64,
    events: BTreeMap<(u64, u64), Event>,
    proposed: BTreeMap<u64, u64>,
    committed: BTreeMap<(Id, u64), u64>,
    entered: BTreeMap<(Id, u64), u64>,
    observations: BTreeMap<(Id, u64), usize>,
}
fn leader(round: u64, members: Id) -> Id {
    ((round - 1) % u64::from(members)) as Id
}
impl Network {
    fn new(members: Id, silent: &[Id], rounds: u64) -> Self {
        Self::with_schedule(members, silent, rounds, OrderingSchedule::Canonical)
    }
    fn with_schedule(members: Id, silent: &[Id], rounds: u64, schedule: OrderingSchedule) -> Self {
        let mut committee = Committee::new(
            [103; 32],
            (0..members)
                .map(|id| wire::fixture_key(id).public)
                .collect(),
        )
        .unwrap();
        if let Some(tag) = schedule.recovery_tag() {
            committee.bind_recovery(tag, BOUND, 4);
        }
        let availability = AvailabilityConfig::new(committee.clone(), 4).unwrap();
        let nodes = (0..members)
            .map(|id| {
                let mut node = Node::new(
                    committee.clone(),
                    id,
                    wire::fixture_key(id),
                    BOUND,
                    availability.clone(),
                    4,
                )
                .unwrap();
                node.ordering.configure_ordering(schedule).unwrap();
                node.set_construction_round_limit(rounds).unwrap();
                node
            })
            .collect();
        Self {
            committee,
            availability,
            nodes,
            silent: silent.iter().copied().collect(),
            delivery_delay: |_| DELTA,
            now: 0,
            serial: 0,
            events: BTreeMap::new(),
            proposed: BTreeMap::new(),
            committed: BTreeMap::new(),
            entered: BTreeMap::new(),
            observations: BTreeMap::new(),
        }
    }
    fn schedule(&mut self, at: u64, event: Event) {
        self.events.insert((at, self.serial), event);
        self.serial += 1;
    }
    fn send(&mut self, from: Id, to: Option<Id>, packet: Packet) {
        let members = self.nodes.len() as Id;
        match &packet {
            Packet::Ordering(Message::Propose(proposal)) => {
                let r = proposal.header.body.round;
                assert_eq!(from, leader(r, members));
                self.committee
                    .verify_proposal(proposal, |r, x, proof| self.availability.q(r, x, proof))
                    .unwrap();
                assert!(self.proposed.insert(r, self.now).is_none());
            }
            Packet::Availability(composed::Message::Observation(observation)) => {
                *self
                    .observations
                    .entry((from, observation.body.round))
                    .or_default() += 1;
            }
            _ => {}
        }
        // Production handles self delivery; never synthesize another self vote.
        for recipient in to.map_or_else(|| (0..members).collect::<Vec<_>>(), |id| vec![id]) {
            if recipient != from {
                self.schedule(
                    self.now + (self.delivery_delay)(self.now),
                    Event::Receive(from, recipient, packet.clone()),
                );
            }
        }
    }
    fn effects(&mut self, id: Id, effects: Vec<Effect>) {
        for effect in effects {
            match effect {
                Effect::Ordering(OrderingEffect::Send { to, message }) => {
                    self.send(id, to, Packet::Ordering(message))
                }
                Effect::Ordering(OrderingEffect::Wake { at }) => {
                    self.schedule(at, Event::Timer(id))
                }
                Effect::Ordering(OrderingEffect::DirectCommit { round, .. }) => {
                    assert!(self.committed.insert((id, round), self.now).is_none());
                }
                Effect::Ordering(OrderingEffect::Notice { kind, round }) if kind == "admission" => {
                    assert!(self.entered.insert((id, round), self.now).is_none());
                }
                Effect::Send { to, message } => self.send(id, to, Packet::Availability(message)),
                _ => {}
            }
        }
    }
    fn run(&mut self, until: u64) {
        let mut count = 0;
        while self
            .events
            .first_key_value()
            .is_some_and(|(&(at, _), _)| at <= until)
        {
            let ((at, _), event) = self.events.pop_first().unwrap();
            self.now = at;
            let id = match &event {
                Event::Start(id) | Event::Produce(id, _) | Event::Timer(id) => *id,
                Event::Receive(_, id, _) => *id,
            };
            if self.silent.contains(&id) {
                continue;
            }
            let effects = match event {
                Event::Start(_) => self.nodes[id as usize].start(at),
                Event::Produce(_, height) => self.nodes[id as usize]
                    .produce(at, wire::encode(&transactions(id, height, 1, 8)).unwrap()),
                Event::Timer(_) => self.nodes[id as usize].tick(at),
                Event::Receive(from, _, packet) => match packet {
                    Packet::Ordering(message) => {
                        let bytes = self.committee.encode(&message).unwrap();
                        self.nodes[id as usize]
                            .receive_ordering(at, self.committee.decode(&bytes).unwrap())
                    }
                    Packet::Availability(message) => {
                        let bytes = self.committee.encode(&message).unwrap();
                        self.nodes[id as usize].receive(
                            at,
                            from,
                            self.committee.decode(&bytes).unwrap(),
                        )
                    }
                },
            }
            .unwrap_or_else(|e| panic!("node {id} at {at}: {e}"));
            self.effects(id, effects);
            count += 1;
            assert!(count < 1_000_000, "fixture produced unbounded events");
        }
    }
    fn output(&self, node: Id, producer: Id, height: u64) -> (u64, u64) {
        let transaction: Digest = transactions(producer, height, 1, 8)[0].id;
        let n = &self.nodes[node as usize];
        let executed: Vec<_> = n
            .executed
            .iter()
            .filter(|e| e.transaction == transaction)
            .collect();
        assert_eq!(
            executed.len(),
            1,
            "node {node}, producer {producer}, height {height}"
        );
        (executed[0].round, n.executed_at[&executed[0].round])
    }
    fn assert_agreement(&self) {
        let honest: Vec<_> = (0..self.nodes.len() as Id)
            .filter(|id| !self.silent.contains(id))
            .collect();
        for &id in &honest {
            assert_eq!(
                self.nodes[id as usize].executed,
                self.nodes[honest[0] as usize].executed
            );
        }
        assert!(
            self.observations.values().all(|count| *count == 1),
            "freshness cannot be repaired by re-signing an observation"
        );
    }
}

#[test]
fn later_batches_cross_a_silent_slot_without_changing_earlier_snapshots() {
    let mut net = Network::new(N, &[0], 16);
    for id in 1..N {
        net.schedule(0, Event::Produce(id, 1));
        net.schedule(2 * DELTA, Event::Start(id));
        net.schedule(55, Event::Produce(id, 2));
        net.schedule(105, Event::Produce(id, 3));
    }
    net.run(3_000);
    net.assert_agreement();
    for id in 1..N {
        for producer in 1..N {
            assert_eq!(
                net.nodes[id as usize].observations[&1].body.coordinates[producer as usize].height,
                1
            );
            let mut prior = 0;
            for height in 1..=3 {
                let (round, output_at) = net.output(id, producer, height);
                assert!(round >= prior);
                assert!(output_at >= net.committed[&(id, round)]);
                prior = round;
            }
        }
        assert_eq!(net.nodes[id as usize].ordering.statuses()[&1], Status::Skip);
    }
}

#[test]
fn healthy_pipeline_keeps_delta_cadence_with_post_start_arrivals() {
    let mut net = Network::new(N, &[], 24);
    for id in 0..N {
        net.schedule(0, Event::Start(id));
        // No preloaded payloads: repeated arrivals straddle observation cutoffs.
        for height in 1..=24 {
            net.schedule(5 + (height - 1) * 7, Event::Produce(id, height));
        }
    }
    net.run(350);
    net.assert_agreement();
    for round in 5..=24 {
        assert_eq!(
            net.proposed[&round] - net.proposed[&(round - 1)],
            DELTA,
            "fixing recovery freshness must preserve the healthy pipeline"
        );
        for id in 0..N {
            assert_eq!(
                net.committed[&(id, round)] - net.proposed[&round],
                3 * DELTA
            );
        }
    }
    for producer in 0..N {
        for height in 1..=24 {
            let admitted = 5 + (height - 1) * 7;
            for id in 0..N {
                let (_, output_at) = net.output(id, producer, height);
                assert!(
                    output_at <= admitted + 7 * DELTA,
                    "live payload ({producer},{height}) waited {} ms",
                    output_at - admitted
                );
            }
        }
    }
}

#[test]
fn entry_observations_prepare_the_successor_input_before_silent_history_closes() {
    let round = 4;
    let collector = leader(round, N);
    let mut net = Network::new(N, &[0], round);
    for id in 1..N {
        net.schedule(0, Event::Start(id));
    }
    net.schedule(0, Event::Produce(1, 1));
    net.run(10 * BOUND);
    net.assert_agreement();
    let entry = net.entered[&(collector, round)];
    let ready = net.nodes[collector as usize].input_ready[&round];
    assert_eq!(ready - entry, DELTA);
    assert!(net.proposed[&round] > ready);
    for id in 1..N {
        assert_eq!(net.nodes[id as usize].ordering.statuses()[&1], Status::Skip);
        assert!(net.committed.contains_key(&(id, round)));
        net.output(id, 1, 1);
    }
}

#[test]
fn pre_gst_messages_arrive_after_stabilization_and_close_empty_rounds() {
    const GST: u64 = 3 * BOUND;
    const RELEASE: u64 = GST + 2 * DELTA;
    // Only round 1 admits automatic inputs, and its leader is silent.
    // The ordering core consequently receives no application input at any time.
    let mut net = Network::new(N, &[0], 1);
    net.delivery_delay = |sent_at| {
        if sent_at < GST {
            RELEASE - sent_at
        } else {
            DELTA
        }
    };
    for id in 1..N {
        net.schedule(0, Event::Start(id));
    }
    net.run(GST);
    for id in 1..N {
        assert_eq!(net.nodes[id as usize].ordering.current_round(), 1);
    }
    net.run(RELEASE);
    for id in 1..N {
        assert_eq!(net.entered[&(id, 2)], RELEASE);
    }
    net.run(RELEASE + 8 * BOUND);
    assert!(net.proposed.is_empty() && net.committed.is_empty());
    for id in 1..N {
        let node = &net.nodes[id as usize];
        assert!(node.input_ready.is_empty() && node.executed.is_empty());
        for round in 1..=3 {
            assert_eq!(node.ordering.terminal(round), Terminal::NoCer);
            let report = &node.ordering.own_reports()[&round];
            delugi_core::history::verify_report(&net.committee, report).unwrap();
            assert!(report.header.body.positives.is_empty());
        }
    }
}

#[test]
fn two_silent_validators_in_seven_replicas_resolve_with_three_honest_anchors() {
    // Silent rounds 1 and 4 split the five correct leaders into runs of two
    // and three. Rounds 5, 6, 7 must cover both gaps at the maximum fault count.
    let correct = [1, 2, 4, 5, 6];
    let mut net = Network::new(7, &[0, 3], 7);
    for id in correct {
        net.schedule(0, Event::Produce(id, 1));
        net.schedule(2 * DELTA, Event::Start(id));
    }
    net.run(16 * BOUND);
    net.assert_agreement();
    assert_eq!(
        net.proposed.keys().copied().collect::<Vec<_>>(),
        [2, 3, 5, 6, 7]
    );
    let deliveries = net.nodes[1].ordering.deliveries();
    assert_eq!(
        deliveries.iter().map(|d| d.round).collect::<Vec<_>>(),
        [2, 3, 5, 6, 7]
    );
    for id in correct {
        let node = &net.nodes[id as usize];
        assert_eq!(node.ordering.deliveries(), deliveries);
        let certificates: Vec<_> = node.ordering.direct_certificates_before(8).collect();
        assert_eq!(certificates.len(), deliveries.len());
        for (_, _, certificate) in certificates {
            let signers: BTreeSet<_> = certificate.iter().map(|s| s.signer).collect();
            assert_eq!(signers, BTreeSet::from(correct));
        }
        for round in [1, 4] {
            assert_eq!(node.ordering.statuses()[&round], Status::Skip);
        }
        for round in [5, 6, 7] {
            assert!(net.committed.contains_key(&(id, round)));
        }
        for producer in correct {
            net.output(id, producer, 1);
        }
    }
}

#[test]
fn consecutive_silent_leaders_in_seven_require_independent_evidence_for_each_gap() {
    use delugi_core::{replica::Exclusion, wire::Kind};
    let correct = [2, 3, 4, 5, 6];
    for schedule in [
        OrderingSchedule::RecoveryTimers,
        OrderingSchedule::RecoveryStrict,
        OrderingSchedule::Recovery,
    ] {
        let mut net = Network::with_schedule(7, &[0, 1], 7, schedule);
        for id in correct {
            net.schedule(0, Event::Produce(id, 1));
            net.schedule(2 * DELTA, Event::Start(id));
        }
        let first_close = 4 * DELTA + 2 * BOUND;
        net.run(first_close);
        // Deliver one closure in 30 ms instead of 10 ms, still below Δ.
        // Replica 2 receives all five closures for round 2 before its fifth
        // for round 1. A later closure cannot replace a round-1 promise.
        let key = net
            .events
            .iter()
            .find_map(|(key, event)| match event {
                Event::Receive(3, 2, Packet::Ordering(Message::Closed(s))) if s.body.round == 1 => {
                    Some(*key)
                }
                _ => None,
            })
            .unwrap();
        let delayed = net.events.remove(&key).unwrap();
        let late = first_close + 3 * DELTA;
        net.schedule(late, delayed);
        let strict = schedule != OrderingSchedule::RecoveryTimers;
        net.run(first_close + DELTA);
        for id in correct {
            let cursor = net.nodes[id as usize].ordering.last_delivered();
            assert_eq!(cursor, u64::from(strict && id != 2));
        }
        net.run(late - 1);
        assert_eq!(net.nodes[2].ordering.last_delivered(), 0);
        assert!(net.nodes[2].executed.is_empty());
        assert!(net.nodes[2].ordering.exclusion_proof(2).is_none());
        for id in correct {
            assert_eq!(net.committed[&(id, 3)], 8 * DELTA);
            if strict && id != 2 {
                assert_eq!(
                    net.nodes[id as usize].ordered_at[&3],
                    first_close + 2 * DELTA
                );
            }
        }
        net.run(late);
        assert_eq!(
            net.nodes[2].ordering.last_delivered(),
            if strict { 3 } else { 0 }
        );
        net.run(4 * BOUND);
        net.assert_agreement();
        for id in correct {
            let node = &net.nodes[id as usize];
            assert_eq!(
                node.ordering.deliveries(),
                net.nodes[2].ordering.deliveries()
            );
            assert_eq!(node.executed_rounds, [3, 4, 5, 6, 7]);
            for r in 3..=7 {
                assert_eq!(net.committed[&(id, r)], net.proposed[&r] + 3 * DELTA);
            }
            if !strict {
                assert_eq!(node.ordered_at[&3], net.committed[&(id, 5)]);
            }
            for gap in [1, 2] {
                assert_eq!(node.ordering.statuses()[&gap], Status::Skip);
                if strict {
                    let Some(Exclusion::Strict(proof)) = node.ordering.exclusion_proof(gap) else {
                        panic!("missing strict proof for {gap}");
                    };
                    let signers = proof
                        .iter()
                        .map(|s| {
                            net.committee.verify_statement(s).unwrap();
                            assert_eq!((s.body.kind, s.body.round), (Kind::ClosedNoVote, gap));
                            s.signer
                        })
                        .collect::<BTreeSet<_>>();
                    assert_eq!(signers, BTreeSet::from(correct));
                } else {
                    assert!(node.ordering.exclusion_proof(gap).is_none());
                }
            }
            for producer in correct {
                assert_eq!(net.output(id, producer, 1), (3, node.ordered_at[&3]));
            }
        }
        println!(
            "{schedule:?} commit3={} release3_late={} release3_others={} commit5={}",
            net.committed[&(2, 3)],
            net.nodes[2].ordered_at[&3],
            net.nodes[3].ordered_at[&3],
            net.committed[&(2, 5)]
        );
    }
}

#[test]
fn skipped_admissions_emit_one_observation_per_round_without_a_predecessor_proposal() {
    use delugi_core::wire::{Kind, Statement};
    let mut net = Network::new(N, &[], 4);
    let replica = 3;
    let base = net.nodes[replica as usize].start(0).unwrap();
    net.effects(replica, base);
    for (at, signer) in [(1, 0), (2, 1), (3, 1)] {
        let progress = wire::sign(
            &wire::fixture_key(signer),
            signer,
            Statement {
                context: net.committee.context.clone(),
                kind: Kind::Prog,
                round: 3,
                digest: None,
            },
        );
        let effects = net.nodes[replica as usize]
            .receive_ordering(at, Message::Prog(progress))
            .unwrap();
        net.effects(replica, effects);
    }
    let node = &net.nodes[replica as usize];
    assert_eq!(node.ordering.current_round(), 4);
    assert!(node.ordering.own_reports().is_empty());
    assert!(node.input_ready.is_empty());
    assert_eq!(
        node.observations.keys().copied().collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    for round in 1..=4 {
        net.availability
            .verify_observation(round, &node.observations[&round])
            .unwrap();
        if replica != leader(round, N) {
            assert_eq!(net.observations[&(replica, round)], 1);
        }
    }
}
