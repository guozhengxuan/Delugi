//! Signed, serialized executions of the real composed core in constant-delay
//! virtual time. This is a protocol regression, not a performance benchmark.
use delugi_core::availability::{
    genesis_binding, AvailabilityConfig, AvailabilityProof, BaseCertificate, NamedBase,
};
use delugi_core::batch::{BatchStore, Record};
use delugi_core::composed::{self, Effect, Node};
use delugi_core::end_to_end::transactions;
use delugi_core::history::{self, Entries, History};
use delugi_core::process::ProposalCompression;
use delugi_core::replica::{Effect as OrderingEffect, OrderingSchedule};
use delugi_core::scanner::Status;
use delugi_core::wire::{self, Committee, Digest, Id, Kind, Message, Proposal, Statement};
use std::collections::{BTreeMap, BTreeSet};

const N: Id = 4;
const DELTA: u64 = 10;
const BOUND: u64 = 100;

#[derive(Clone, Debug)]
enum Packet {
    Ordering(Message),
    Availability(composed::Message),
}

impl Packet {
    fn canonical(&self, committee: &Committee) -> Vec<u8> {
        match self {
            Self::Ordering(m) => committee.encode(m).unwrap(),
            Self::Availability(m) => committee.encode(m).unwrap(),
        }
    }

    fn key(&self) -> (&'static str, u64) {
        match self {
            Self::Ordering(message) => delugi_core::simulation::message_kind(message),
            Self::Availability(message) => match message {
                composed::Message::Batch(record) => ("BATCH", record.header.body.height),
                composed::Message::Observation(obs) => ("OBS", obs.body.round),
                composed::Message::GetDescriptor { round, .. } => ("GET_DESCRIPTOR", *round),
                composed::Message::Descriptor { header, .. } => ("DESCRIPTOR", header.body.round),
                composed::Message::Fetch { target, .. } => ("FETCH", target.height),
                composed::Message::Data(data) => ("DATA", data.to.height),
                composed::Message::DataPart(part) => ("DATA", part.requested_to.height),
            },
        }
    }
}

#[derive(Clone, Debug)]
struct Sent {
    from: Id,
    to: Option<Id>,
    at: u64,
    packet: Packet,
}

#[derive(Clone, Debug)]
struct Received {
    to: Id,
    at: u64,
    packet: Packet,
}

enum Event {
    Start(Id),
    Produce(Id, u64),
    Timer(Id),
    Deliver {
        from: Id,
        to: Id,
        packet: Packet,
        reject: bool,
    },
}

struct Harness {
    committee: Committee,
    proposal_compression: ProposalCompression,
    compressed_deliveries: usize,
    availability: AvailabilityConfig,
    nodes: Vec<Node>,
    silent: BTreeSet<Id>,
    delta: u64,
    extra_closed_delay: u64,
    now: u64,
    serial: u64,
    events: BTreeMap<(u64, u64), Event>,
    sent: Vec<Sent>,
    received: Vec<Received>,
    observations: BTreeMap<(Id, u64), u64>,
    notices: BTreeMap<(Id, String, u64), u64>,
    commits: BTreeMap<(Id, u64), (u64, Digest)>,
    rejected: usize,
}

fn leader(round: u64) -> Id {
    ((round - 1) % u64::from(N)) as Id
}

impl Harness {
    fn new(silent: Option<Id>, rounds: u64) -> Self {
        Self::with_schedule(silent, rounds, OrderingSchedule::Canonical)
    }

    fn with_schedule(silent: Option<Id>, rounds: u64, schedule: OrderingSchedule) -> Self {
        let mut run = Self::with_members(N, rounds, schedule);
        run.silent.extend(silent);
        run
    }

    fn with_members(members: Id, rounds: u64, schedule: OrderingSchedule) -> Self {
        Self::with_profile(members, rounds, schedule, false)
    }

    fn with_profile(members: Id, rounds: u64, schedule: OrderingSchedule, compact: bool) -> Self {
        let mut committee = Committee::with_profile(
            [91; 32],
            (0..members)
                .map(|id| wire::fixture_key(id).public)
                .collect(),
            if members == 50 {
                wire::ResourceProfile::Complete64MibN50V1
            } else {
                wire::ResourceProfile::Legacy1MibV1
            },
        )
        .unwrap();
        if let Some(tag) = schedule.recovery_tag() {
            committee.bind_recovery(tag, BOUND, 4);
        }
        if compact {
            committee.bind_compact_vote().unwrap();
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
            proposal_compression: ProposalCompression::Off,
            compressed_deliveries: 0,
            availability,
            nodes,
            silent: BTreeSet::new(),
            delta: DELTA,
            extra_closed_delay: 0,
            now: 0,
            serial: 0,
            events: BTreeMap::new(),
            sent: vec![],
            received: vec![],
            observations: BTreeMap::new(),
            notices: BTreeMap::new(),
            commits: BTreeMap::new(),
            rejected: 0,
        }
    }

    fn schedule(&mut self, at: u64, event: Event) {
        self.events.insert((at, self.serial), event);
        self.serial += 1;
    }

    fn from_faulty_leader(&mut self, at: u64, to: Id, message: Message) {
        self.schedule(
            at,
            Event::Deliver {
                from: 0,
                to,
                packet: Packet::Ordering(message),
                reject: false,
            },
        );
    }

    fn workload(&mut self, batches: u64, interval: u64) {
        for id in 0..self.nodes.len() as Id {
            if self.silent.contains(&id) {
                continue;
            }
            for height in 1..=batches {
                self.schedule((height - 1) * interval, Event::Produce(id, height));
            }
            self.schedule(2 * self.delta, Event::Start(id));
        }
    }

    fn send(&mut self, from: Id, to: Option<Id>, packet: Packet) {
        self.sent.push(Sent {
            from,
            to,
            at: self.now,
            packet: packet.clone(),
        });
        // The actual cores already perform local self delivery; retain its
        // evidence for quorum checks, without delivering it a second time.
        if to.is_none() || to == Some(from) {
            self.received.push(Received {
                to: from,
                at: self.now,
                packet: packet.clone(),
            });
        }
        let delay = if matches!(&packet, Packet::Ordering(Message::Closed(_))) {
            self.delta + self.extra_closed_delay
        } else {
            self.delta
        };
        for recipient in to.map_or_else(
            || (0..self.nodes.len() as Id).collect::<Vec<_>>(),
            |id| vec![id],
        ) {
            if recipient != from {
                self.schedule(
                    self.now + delay,
                    Event::Deliver {
                        from,
                        to: recipient,
                        packet: packet.clone(),
                        reject: false,
                    },
                );
            }
        }
    }

    fn emit(&mut self, id: Id, effects: Vec<Effect>) {
        for effect in effects {
            match effect {
                Effect::Ordering(effect) => match effect {
                    OrderingEffect::Send { to, message } => {
                        self.send(id, to, Packet::Ordering(message))
                    }
                    OrderingEffect::Wake { at } => self.schedule(at, Event::Timer(id)),
                    OrderingEffect::Notice { kind, round } => {
                        self.notices
                            .entry((id, kind.into(), round))
                            .or_insert(self.now);
                    }
                    OrderingEffect::DirectCommit { round, digest } => {
                        assert!(self
                            .commits
                            .insert((id, round), (self.now, digest))
                            .is_none());
                    }
                    OrderingEffect::Deliver(_) => {}
                },
                Effect::Send { to, message } => self.send(id, to, Packet::Availability(message)),
                Effect::Trace(_) => {}
            }
        }
        for &round in self.nodes[id as usize].observations.keys() {
            self.observations.entry((id, round)).or_insert(self.now);
        }
    }

    // Use the same ordering-member codec as the process. Virtual delivery time
    // is fixed and excludes actual compression, serialization and queue costs.
    fn roundtrip_ordering(&mut self, message: &Message) -> Message {
        let mode = self.proposal_compression;
        let (bytes, logical_len) = mode.encode(&self.committee, message).unwrap();
        if mode != ProposalCompression::Off {
            let canonical = self.committee.encode(message).unwrap();
            assert_eq!(logical_len, canonical.len());
            if bytes != canonical {
                assert!(matches!(message, Message::Propose(_)));
                assert!(bytes.len() < logical_len);
                self.compressed_deliveries += 1;
            }
        } else {
            assert_eq!(bytes.len(), logical_len);
        }
        let decoded = mode
            .decode(&self.committee, &bytes, self.committee.max_wire_bytes())
            .unwrap();
        assert_eq!(&decoded, message);
        decoded
    }

    fn run_until(&mut self, until: u64) {
        let mut steps = 0;
        while self
            .events
            .first_key_value()
            .is_some_and(|(&(at, _), _)| at <= until)
        {
            let ((at, _), event) = self.events.pop_first().unwrap();
            self.now = at;
            let id = match &event {
                Event::Start(id) | Event::Timer(id) | Event::Produce(id, _) => *id,
                Event::Deliver { to, .. } => *to,
            };
            if self.silent.contains(&id) {
                continue;
            }
            let effects = match event {
                Event::Start(_) => self.nodes[id as usize].start(at),
                Event::Timer(_) => self.nodes[id as usize].tick(at),
                Event::Produce(_, height) => self.nodes[id as usize]
                    .produce(at, wire::encode(&transactions(id, height, 1, 8)).unwrap()),
                Event::Deliver {
                    from,
                    packet,
                    reject,
                    ..
                } => {
                    // Serialize and bounded-decode every actual network delivery.
                    let result = match &packet {
                        Packet::Ordering(message) => {
                            let decoded = self.roundtrip_ordering(message);
                            self.nodes[id as usize].receive_ordering(at, decoded)
                        }
                        Packet::Availability(message) => {
                            let bytes = self.committee.encode(message).unwrap();
                            self.nodes[id as usize].receive(
                                at,
                                from,
                                self.committee.decode(&bytes).unwrap(),
                            )
                        }
                    };
                    if reject {
                        assert!(result.is_err(), "invalid packet accepted: {packet:?}");
                        self.rejected += 1;
                        continue;
                    }
                    if result.is_ok() {
                        self.received.push(Received { to: id, at, packet });
                    }
                    result
                }
            }
            .unwrap_or_else(|error| panic!("replica {id} at {at}: {error}\n{}", self.step_trace()));
            self.emit(id, effects);
            steps += 1;
            assert!(steps < 1_000_000, "unbounded fixture event production");
        }
    }

    fn advance_until(&mut self, reached: impl Fn(&Self) -> bool) {
        // Step by complete delivery waves, without prescribing a recovery time.
        for _ in 0..512 {
            if reached(self) {
                return;
            }
            let (&(at, _), _) = self.events.first_key_value().expect("no pending events");
            self.run_until(at);
        }
        panic!("pipeline stalled\n{}", self.step_trace());
    }

    fn step_trace(&self) -> String {
        self.sent
            .iter()
            .filter(|s| !matches!(s.packet.key().0, "BATCH" | "FETCH" | "DATA"))
            .take(300)
            .map(|s| {
                format!(
                    "t={} node={} {}({}) to={:?}\n",
                    s.at,
                    s.from,
                    s.packet.key().0,
                    s.packet.key().1,
                    s.to
                )
            })
            .collect()
    }

    fn sends(&self, from: Id, kind: &str, round: u64) -> Vec<&Sent> {
        self.sent
            .iter()
            .filter(|s| s.from == from && s.packet.key() == (kind, round))
            .collect()
    }

    fn only_send_time(&self, from: Id, kind: &str, round: u64) -> u64 {
        let sends = self.sends(from, kind, round);
        assert_eq!(
            sends.len(),
            1,
            "node {from} {kind}({round})\n{}",
            self.step_trace()
        );
        sends[0].at
    }

    fn report_first_successor(&self, case: &str) {
        let node = &self.nodes[1];
        println!(
            "{case} {:?} delta={} admission={} close={} commit2={} release2={} commit4={}",
            node.ordering.ordering_schedule(),
            self.delta,
            self.notices[&(1, "admission".into(), 3)],
            self.notices[&(1, "no_cer".into(), 1)],
            self.commits[&(1, 2)].0,
            node.ordered_at[&2],
            self.commits[&(1, 4)].0
        );
    }

    fn statement_signers(
        &self,
        to: Id,
        kind: Kind,
        round: u64,
        digest: Option<Digest>,
        by: u64,
    ) -> BTreeSet<Id> {
        self.received
            .iter()
            .filter(|r| r.to == to && r.at <= by)
            .filter_map(|r| {
                let statement = match &r.packet {
                    Packet::Ordering(Message::Vote { vote, .. }) => vote,
                    Packet::Ordering(Message::Prog(s) | Message::Cer(s) | Message::Closed(s)) => s,
                    _ => return None,
                };
                (statement.body.kind == kind
                    && statement.body.round == round
                    && statement.body.digest == digest)
                    .then_some(statement.signer)
            })
            .collect()
    }

    fn assert_typed_causality(&self) {
        let n = self.nodes.len();
        let f = (n - 1) / 3;
        let quorum = n - f;
        let leader = |round: u64| ((round - 1) % n as u64) as Id;
        for ((id, kind, round), at) in &self.notices {
            if kind == "admission" && *round > 1 {
                assert!(
                    self.statement_signers(*id, Kind::Prog, round - 1, None, *at)
                        .len()
                        >= quorum,
                    "admission needs a same-round PROG quorum"
                );
            }
        }
        for sent in &self.sent {
            match &sent.packet {
                Packet::Ordering(Message::History3(report)) => {
                    assert_eq!(sent.to, Some(leader(report.header.body.horizon + 3)));
                }
                Packet::Ordering(
                    Message::Propose(_)
                    | Message::Vote { .. }
                    | Message::Cer(_)
                    | Message::Closed(_)
                    | Message::Prog(_),
                ) => {
                    assert_eq!(sent.to, None, "this protocol message must be broadcast");
                }
                Packet::Availability(composed::Message::Observation(observation)) => {
                    assert_eq!(sent.to, Some(leader(observation.body.round)));
                }
                _ => {}
            }
            if let Packet::Ordering(message) = &sent.packet {
                match message {
                    Message::Vote { vote, .. } => {
                        self.committee.verify_statement(vote).unwrap();
                        assert!(
                            self.notices[&(sent.from, "admission".into(), vote.body.round + 1)]
                                <= sent.at
                        );
                        assert!(self.received.iter().any(|r| r.to == sent.from && r.at <= sent.at
                            && matches!(&r.packet, Packet::Ordering(Message::Propose(p))
                                if wire::proposal_digest(&p.header.body) == vote.body.digest.unwrap())));
                    }
                    Message::Cer(cer) => {
                        self.committee.verify_statement(cer).unwrap();
                        assert!(
                            self.notices[&(sent.from, "admission".into(), cer.body.round + 2)]
                                <= sent.at
                        );
                        let votes = self.statement_signers(
                            sent.from,
                            Kind::Vote,
                            cer.body.round,
                            cer.body.digest,
                            sent.at,
                        );
                        let mut cers = self.statement_signers(
                            sent.from,
                            Kind::Cer,
                            cer.body.round,
                            cer.body.digest,
                            sent.at,
                        );
                        // The CER currently being justified cannot count as
                        // one of its own amplification-trigger signatures.
                        cers.remove(&sent.from);
                        assert!(
                            votes.len() >= quorum || cers.len() > f,
                            "CER lacks typed trigger quorum"
                        );
                    }
                    Message::History3(report) => {
                        history::verify_report(&self.committee, report).unwrap();
                        for proof in &report.proofs {
                            assert!(
                                self.only_send_time(sent.from, "CER", proof.cer.body.round)
                                    <= sent.at
                            );
                        }
                    }
                    Message::Closed(closed) => {
                        self.committee.verify_statement(closed).unwrap();
                        if closed.body.kind == Kind::ClosedNoVote {
                            assert!(self.sends(sent.from, "VOTE", closed.body.round).is_empty());
                            assert!(
                                self.notices[&(sent.from, "no_cer".into(), closed.body.round)]
                                    <= sent.at
                            );
                        }
                        assert!(
                            self.only_send_time(sent.from, "HISTORY3", closed.body.round)
                                <= sent.at
                        );
                    }
                    Message::Propose(proposal) => {
                        let round = proposal.header.body.round;
                        self.committee
                            .verify_proposal(proposal, |r, value, witness| {
                                self.availability.q(r, value, witness)
                            })
                            .unwrap();
                        let proof: AvailabilityProof =
                            self.committee.decode(&proposal.witness).unwrap();
                        if self.nodes[sent.from as usize]
                            .ordering
                            .ordering_schedule()
                            .is_recovery()
                        {
                            assert_eq!(proof.pool.len(), quorum);
                            assert!(proof.pool.iter().any(|o| o.signer == sent.from));
                        }
                        assert!((quorum..=n).contains(
                            &proof
                                .pool
                                .iter()
                                .map(|o| o.signer)
                                .collect::<BTreeSet<_>>()
                                .len()
                        ));
                        for observation in &proof.pool {
                            assert_eq!(observation.body.round, round);
                            if observation.signer == sent.from {
                                assert!(self.observations[&(sent.from, round)] <= sent.at);
                            } else {
                                assert!(self.received.iter().any(|r| r.to == sent.from && r.at <= sent.at
                                    && matches!(&r.packet, Packet::Availability(composed::Message::Observation(o)) if o == observation)));
                            }
                        }
                        if let History::Evidence { reports, .. } = &proposal.history {
                            assert_eq!(
                                reports
                                    .iter()
                                    .map(|h| h.signer)
                                    .collect::<BTreeSet<_>>()
                                    .len(),
                                quorum
                            );
                            for header in reports {
                                assert_eq!(header.body.horizon, round - 3);
                                assert!(self.received.iter().any(|r| r.to == sent.from && r.at <= sent.at
                                    && matches!(&r.packet, Packet::Ordering(Message::History3(h)) if h.header == *header)));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for ((id, round), (at, digest)) in &self.commits {
            assert!(
                self.statement_signers(*id, Kind::Cer, *round, Some(*digest), *at)
                    .len()
                    >= quorum,
                "direct commitment lacks a same-digest CER quorum"
            );
        }
    }
}

fn replay_profile(members: Id, mute: bool, mode: ProposalCompression, compact: bool) -> Harness {
    let mut run = Harness::with_profile(members, 4, OrderingSchedule::Recovery, compact);
    run.proposal_compression = mode;
    if mute {
        // Silence L(1) and f-1 others. L(2)..L(4) remain correct.
        let quorum = members - (members - 1) / 3;
        run.silent.insert(0);
        run.silent.extend(quorum + 1..members);
    }
    let active: Vec<_> = (0..members).filter(|i| !run.silent.contains(i)).collect();
    run.workload(1, 0);
    run.advance_until(|r| {
        active.iter().all(|&id| {
            let node = &r.nodes[id as usize];
            node.ordering.last_delivered() >= 4 && node.executed.len() == active.len()
        })
    });
    run
}

fn assert_compact_replay(members: Id, mute: bool) {
    let run = replay_profile(members, mute, ProposalCompression::Off, true);
    let first = &run.nodes[usize::from(mute)];
    for node in &run.nodes {
        if run.silent.contains(&node.id) {
            continue;
        }
        assert_eq!(node.executed.len(), members as usize - run.silent.len());
        assert_eq!(node.executed, first.executed);
        assert_eq!(node.ordering.deliveries(), first.ordering.deliveries());
        assert_eq!(node.ordering.snapshot()["descriptor_repair"]["requests"], 0);
        for delivery in node.ordering.deliveries() {
            let sent = run.sends(node.id, "VOTE", delivery.round);
            assert_eq!(sent.len(), 1);
            let Packet::Ordering(Message::Vote {
                vote,
                header: Some(header),
                value: None,
            }) = &sent[0].packet
            else {
                panic!("vote must carry only the signed statement and leader header");
            };
            run.committee.verify_statement(vote).unwrap();
            run.committee.verify_header(header).unwrap();
            assert_eq!(vote.body.digest, Some(wire::proposal_digest(&header.body)));
            let full = Message::Vote {
                vote: vote.clone(),
                header: Some(header.clone()),
                value: Some(delivery.value.clone()),
            };
            let old = run.committee.encode(&full).unwrap().len();
            let compact = sent[0].packet.canonical(&run.committee).len();
            assert_eq!(old - compact, delivery.value.len() + 8);
            if node.id == first.id && !mute {
                eprintln!(
                    "n={members} round={} VOTE canonical bytes full={old} compact={compact}",
                    delivery.round
                );
            }
        }
    }
    assert!(!run
        .sent
        .iter()
        .any(|s| matches!(s.packet.key().0, "GET_DESCRIPTOR" | "DESCRIPTOR")));
}

#[test]
fn compact_vote_has_no_repair_for_timely_or_silent_leaders() {
    for mute in [false, true] {
        assert_compact_replay(N, mute);
    }
}

#[test]
#[ignore = "50-member signed committee qualification"]
fn fifty_compact_vote_healthy_and_sixteen_silent() {
    for mute in [false, true] {
        assert_compact_replay(50, mute);
    }
}

#[test]
#[ignore = "50-member signed committee qualification"]
fn fifty_compact_vote_selective_leader_and_fifteen_silent() {
    let mut run = Harness::with_profile(50, 4, OrderingSchedule::Recovery, true);
    run.silent.extend(35..50);
    run.workload(1, 0);
    run.run_until(3 * DELTA);
    // L(1) supplies its proposal and vote to 33 other replicas, withholds
    // both from 34, and stops. Exactly 34 correct processes remain.
    run.events.retain(|_, event| {
        !matches!(
            event,
            Event::Deliver {
                from: 0,
                to: 34,
                packet: Packet::Ordering(Message::Propose(_) | Message::Vote { .. }),
                ..
            }
        )
    });
    run.silent.insert(0);
    run.advance_until(|r| r.commits.contains_key(&(34, 1)));
    assert_eq!(run.nodes[34].ordering.last_delivered(), 0);
    assert_eq!(run.sends(34, "GET_DESCRIPTOR", 1).len(), 1);
    run.advance_until(|r| (1..=34).all(|i| r.nodes[i].executed_rounds.contains(&1)));
    assert!(run.sends(34, "VOTE", 1).is_empty());
    let repair = &run.nodes[34].ordering.snapshot()["descriptor_repair"];
    assert_eq!(repair["accepted"], 1);
    assert_eq!(repair["pending"], 0);
    assert!(run.sends(0, "DESCRIPTOR", 1).is_empty());
    for id in 1..=33 {
        assert_eq!(run.sends(id, "DESCRIPTOR", 1).len(), 1);
        assert_eq!(
            run.nodes[id as usize].ordering.deliveries()[0],
            run.nodes[34].ordering.deliveries()[0]
        );
        assert_eq!(run.nodes[id as usize].executed, run.nodes[34].executed);
    }
    assert_eq!(run.nodes[34].executed.len(), 35);
}

fn compare_proposal_modes(replay: impl Fn(ProposalCompression) -> Harness) -> Harness {
    let mut baseline = replay(ProposalCompression::Off);
    // Save the ordered schedule and release the bulky per-recipient copies
    // before constructing a second 50-member committee.
    let receive_key = |r: &Received| (r.at, r.to, r.packet.key());
    let schedule: Vec<_> = baseline.received.iter().map(receive_key).collect();
    baseline.received.clear();
    let compare = |mode| {
        let run = replay(mode);
        assert!(
            run.compressed_deliveries > 0,
            "only raw fallback for {mode:?}"
        );
        assert!(run
            .received
            .iter()
            .map(receive_key)
            .eq(schedule.iter().copied()));
        assert_same_execution(&baseline, &run);
        run
    };
    compare(ProposalCompression::Zstd1);
    compare(ProposalCompression::PoaV1);
    compare(ProposalCompression::PoaV1Zstd1)
}

fn assert_same_execution(baseline: &Harness, run: &Harness) {
    assert_eq!(run.now, baseline.now);
    assert_eq!(run.serial, baseline.serial);
    assert!(run.events.keys().eq(baseline.events.keys()));
    assert_eq!(run.rejected, baseline.rejected);
    assert_eq!(run.observations, baseline.observations);
    assert_eq!(run.notices, baseline.notices);
    assert_eq!(run.commits, baseline.commits);
    assert_eq!(run.sent.len(), baseline.sent.len());
    for (a, b) in run.sent.iter().zip(&baseline.sent) {
        assert_eq!(
            (a.from, a.to, a.at, a.packet.key()),
            (b.from, b.to, b.at, b.packet.key())
        );
        assert_eq!(
            a.packet.canonical(&run.committee),
            b.packet.canonical(&baseline.committee)
        );
    }
    for (a, b) in run.nodes.iter().zip(&baseline.nodes) {
        assert_eq!(a.ordering.current_round(), b.ordering.current_round());
        assert_eq!(a.ordering.statuses(), b.ordering.statuses());
        assert_eq!(a.ordering.deliveries(), b.ordering.deliveries());
        assert_eq!(a.input_ready, b.input_ready);
        assert_eq!(a.ordered_at, b.ordered_at);
        assert_eq!(a.executed_at, b.executed_at);
        assert_eq!(a.executed_rounds, b.executed_rounds);
        assert_eq!(a.executed, b.executed);
        assert_eq!(a.materialized_batches, b.materialized_batches);
        assert_eq!(a.state_hash(), b.state_hash());
    }
}

#[test]
fn proposal_compression_preserves_signed_healthy_and_silent_leader_runs() {
    for mute in [false, true] {
        let expected = if mute {
            vec![2, 3, 4]
        } else {
            vec![1, 2, 3, 4]
        };
        for compact in [false, true] {
            let run = compare_proposal_modes(|mode| replay_profile(N, mute, mode, compact));
            run.assert_typed_causality();
            for node in &run.nodes {
                if !run.silent.contains(&node.id) {
                    assert_eq!(node.executed_rounds, expected);
                }
            }
        }
    }
}

#[test]
fn compact_poa_preserves_divergent_tips_cross_chunk_proofs_and_idle_directions() {
    let mut run = Harness::with_schedule(None, 1, OrderingSchedule::Recovery);
    run.workload(5, 0);
    run.advance_until(|r| r.commits.contains_key(&(1, 1)));
    let (header, value, cers) = run.nodes[1]
        .ordering
        .direct_certificates_before(2)
        .next()
        .unwrap();
    let base = NamedBase {
        round: 2,
        identity: 1,
        frontier: run.availability.decode_descriptor(&value).unwrap().targets,
        authentication: wire::encode(&BaseCertificate {
            header,
            value,
            cers,
        })
        .unwrap(),
    };
    assert!(base.frontier.iter().all(|c| c.height == 5));

    // At chunk capacity four these columns give (1) four distinct tips,
    // (2) idle with witnesses above and below the base, (3) repeated
    // nonempty idle proofs, and (4) two roots at the same height.
    let tips = [[2, 3, 6, 9], [1, 9, 3, 3], [3; 4], [1; 4]];
    let store = || BatchStore::new(run.committee.clone(), 4).unwrap();
    let mut source = store();
    let mut observers = [store(), store(), store(), store()];
    for k in 0..N {
        let key = wire::fixture_key(k);
        for height in 1..=9 {
            let payload = wire::encode(&transactions(k, height, 1, 8)).unwrap();
            let record = source.produce(&key, k, payload).unwrap();
            for (i, observer) in observers.iter_mut().enumerate() {
                if k == 3 && i == 3 && height == 1 {
                    source
                        .receive(observer.produce(&key, k, vec![42]).unwrap())
                        .unwrap();
                } else if height <= tips[k as usize][i] {
                    observer.receive(record.clone()).unwrap();
                }
            }
        }
    }
    let pool: Vec<_> = [2, 0, 3, 1]
        .into_iter()
        .map(|i| {
            run.availability
                .observe(2, i, &wire::fixture_key(i), &mut observers[i as usize])
                .unwrap()
        })
        .collect();
    assert_ne!(pool[0].body.coordinates[3], pool[2].body.coordinates[3]);
    let (value, witness) = run
        .availability
        .build_all_current(&base, &pool, &source)
        .unwrap();
    let mut pi: AvailabilityProof = run.committee.decode(&witness).unwrap();
    assert_eq!(pi.forks.len(), 1);
    assert_eq!(pi.witness_ids(0).unwrap(), [3, 2]);
    assert_eq!(pi.witness_ids(1).unwrap(), [1, 2]);
    let idle = &pi.coordinates[2].as_ref().unwrap().witnesses;
    assert_eq!(idle[0].proof, idle[1].proof);
    assert!(matches!(
        idle[0].proof,
        delugi_core::mmr::PrefixProof::Crossing { .. }
    ));
    let check = |pi: &AvailabilityProof, expect_compact: bool| {
        let witness = run.committee.encode(pi).unwrap();
        let header = wire::sign(
            &wire::fixture_key(1),
            1,
            wire::Header {
                context: run.committee.context.clone(),
                round: 2,
                value_hash: run.committee.hash(&value),
                witness_hash: run.committee.hash(&witness),
                history_hash: wire::empty_history_hash(),
                entries: Entries::empty(),
            },
        );
        let message = Message::Propose(Proposal {
            header,
            value: value.clone(),
            witness,
            history: History::Empty,
        });
        let raw = run.committee.encode(&message).unwrap();
        for mode in [ProposalCompression::PoaV1, ProposalCompression::PoaV1Zstd1] {
            let (bytes, logical) = mode.encode(&run.committee, &message).unwrap();
            assert_eq!(bytes.len() < raw.len(), expect_compact, "{mode:?}");
            let decoded = mode.decode(&run.committee, &bytes, logical).unwrap();
            assert_eq!(run.committee.encode(&decoded).unwrap(), raw);
            let Message::Propose(p) = decoded else {
                unreachable!()
            };
            run.committee
                .verify_proposal(&p, |r, x, pi| run.availability.q(r, x, pi))
                .unwrap();
        }
    };
    check(&pi, true);
    pi.coordinates[2] = None; // The fork and two witnessed chains still suffice.
    check(&pi, true);
    // Q permits arbitrary witness order. Bitmap decoding only reconstructs
    // the constructor's order, so this signed permutation must travel raw.
    pi.coordinates[0].as_mut().unwrap().witnesses.reverse();
    check(&pi, false);
}

// Full n=50 signed fan-out is expensive in debug. Run this explicitly for qualification.
#[test]
#[ignore = "50-member signed committee qualification"]
fn fifty_recovery_materializes_through_history_with_and_without_sixteen_silent_members() {
    for mute in [false, true] {
        let run = compare_proposal_modes(|mode| replay_profile(50, mute, mode, false));
        let active: Vec<_> = (0..50).filter(|i| !run.silent.contains(i)).collect();
        let first = &run.nodes[active[0] as usize];
        let expected: Vec<_> = if mute {
            vec![2, 3, 4]
        } else {
            vec![1, 2, 3, 4]
        };
        for &id in &active {
            let node = &run.nodes[id as usize];
            let delivered = node.ordering.deliveries();
            assert_eq!(delivered, first.ordering.deliveries());
            assert_eq!(
                delivered.iter().map(|d| d.round).collect::<Vec<_>>(),
                expected
            );
            assert_eq!(node.state_hash(), first.state_hash());
            assert_eq!(node.executed.len(), active.len());
            for &r in &expected {
                let (at, d) = run.commits[&(id, r)];
                let signers = run.statement_signers(id, Kind::Cer, r, Some(d), at);
                assert!(signers.len() >= 34);
                if mute {
                    assert_eq!(signers.len(), 34);
                }
            }
        }
        let proposals = run.sends(3, "PROPOSE", 4);
        assert_eq!(proposals.len(), 1);
        let Packet::Ordering(Message::Propose(p)) = &proposals[0].packet else {
            unreachable!()
        };
        let History::Evidence { reports, .. } = &p.history else {
            panic!("round 4 must be anchored by HISTORY3(1)");
        };
        assert_eq!(reports.len(), 34);
        assert!(reports.iter().all(|h| h.body.horizon == 1));
    }
}

#[test]
fn healthy_pipeline_emits_the_complete_signed_wave_every_delta() {
    assert_healthy_wave(OrderingSchedule::Canonical);
}

#[test]
fn cutoff_paced_healthy_pipeline_keeps_the_same_delta_cadence() {
    assert_healthy_wave(OrderingSchedule::CutoffPaced);
}

#[test]
fn recovery_preserves_healthy_cadence_and_batch_output() {
    for schedule in [
        OrderingSchedule::RecoveryTimers,
        OrderingSchedule::RecoveryStrict,
        OrderingSchedule::Recovery,
    ] {
        assert_healthy_wave(schedule);
    }
}

fn assert_healthy_wave(schedule: OrderingSchedule) {
    let mut run = Harness::with_schedule(None, 12, schedule);
    // Keep batches arriving across the measured waves, so equality-only inputs
    // cannot accidentally satisfy the pipeline regression.
    run.workload(12, DELTA);
    run.run_until(18 * DELTA);
    let startup = 2 * DELTA;
    for round in 1..=12 {
        let collector = leader(round);
        let entry = startup + (round - 1) * DELTA;
        let proposal_at = entry + DELTA;
        assert_eq!(
            run.nodes[collector as usize].input_ready[&round],
            proposal_at
        );
        assert_eq!(run.only_send_time(collector, "PROPOSE", round), proposal_at);
        for id in 0..N {
            assert_eq!(run.observations[&(id, round)], entry);
            if id != collector {
                assert_eq!(run.only_send_time(id, "OBS", round), entry);
            }
            assert_eq!(run.commits[&(id, round)].0, proposal_at + 3 * DELTA);
        }
    }
    for round in 4..=10 {
        let proposal_at = run.only_send_time(leader(round), "PROPOSE", round);
        for id in 0..N {
            let vote_at = if id == leader(round - 1) {
                proposal_at - DELTA
            } else {
                proposal_at
            };
            assert_eq!(run.only_send_time(id, "VOTE", round - 1), vote_at);
            for kind in ["CER", "HISTORY3", "CLOSED"] {
                assert_eq!(run.only_send_time(id, kind, round - 2), proposal_at);
            }
        }
    }
    run.assert_typed_causality();
    assert_eq!(run.nodes[0].executed.len(), 48);
    for node in &run.nodes {
        assert_eq!(node.executed, run.nodes[0].executed);
        assert_eq!(node.executed_rounds, (1..=12).collect::<Vec<_>>());
        for round in 4..=10 {
            assert!(
                node.materialized_batches
                    .iter()
                    .any(|batch| batch.round == round),
                "wave {round} carried no fresh payload"
            );
        }
    }
}

#[test]
fn silent_leader_pipeline_keeps_three_anchors_and_finishes_late_streamed_batches() {
    let mut run = Harness::new(Some(0), 12);
    run.workload(12, DELTA / 2);
    run.run_until(3500);
    let expected: BTreeSet<_> = (1..N)
        .flat_map(|id| (1..=12).map(move |height| transactions(id, height, 1, 8)[0].id))
        .collect();
    for node in &run.nodes[1..] {
        assert_eq!(node.ordering.last_delivered(), 12);
        assert_eq!(node.executed, run.nodes[1].executed);
        assert_eq!(
            node.executed
                .iter()
                .map(|e| e.transaction)
                .collect::<BTreeSet<_>>(),
            expected
        );
        assert_eq!(node.executed.len(), expected.len());
        for silent_round in [1, 5, 9] {
            assert_eq!(node.ordering.statuses()[&silent_round], Status::Skip);
            for anchor in silent_round + 1..=silent_round + 3 {
                assert!(run.commits.contains_key(&(node.id, anchor)));
            }
            assert!(
                node.executed_at[&(silent_round + 1)]
                    >= run.commits[&(node.id, silent_round + 3)].0
            );
        }
    }
    for id in 1..N {
        for round in 1..=12 {
            assert_eq!(
                run.observations[&(id, round)],
                run.notices[&(id, "admission".into(), round)]
            );
        }
        assert!(run.nodes[id as usize]
            .executed
            .iter()
            .any(|e| e.height == 12));
    }
    run.assert_typed_causality();
}

#[test]
fn cutoff_paced_pipelines_across_silent_rounds_and_releases_on_closure() {
    assert_silent_pipeline(OrderingSchedule::CutoffPaced, DELTA);
}

#[test]
fn recovery_releases_muted_rounds_on_verified_promises_without_waiting_for_an_anchor() {
    for schedule in [
        OrderingSchedule::RecoveryTimers,
        OrderingSchedule::RecoveryStrict,
        OrderingSchedule::Recovery,
    ] {
        assert_silent_pipeline(schedule, DELTA);
    }
    assert_silent_pipeline(OrderingSchedule::Recovery, BOUND - 1);
}

fn assert_silent_pipeline(schedule: OrderingSchedule, delta: u64) {
    let mut run = Harness::with_schedule(Some(0), 12, schedule);
    run.delta = delta;
    run.workload(12, DELTA / 2);
    // Stop when the last tested anchor commits, before synthetic rounds
    // beyond the finite workload can affect the delivery cursor.
    while (1..N).any(|id| !run.commits.contains_key(&(id, 12))) {
        let (&(at, _), _) = run.events.first_key_value().unwrap();
        assert!(at < 5000, "stalled at {schedule:?}, delta={delta}");
        run.run_until(at);
    }
    let expected = (1..N)
        .flat_map(|id| (1..=12).map(move |height| transactions(id, height, 1, 8)[0].id))
        .collect::<BTreeSet<_>>();
    for id in 1..N {
        let node = &run.nodes[id as usize];
        assert_eq!(node.executed, run.nodes[1].executed);
        assert_eq!(node.executed.len(), expected.len());
        assert_eq!(
            node.executed
                .iter()
                .map(|e| e.transaction)
                .collect::<BTreeSet<_>>(),
            expected
        );
        for silent in [1, 5, 9] {
            let timeout = run.notices[&(id, "no_cer".into(), silent)];
            assert_eq!(node.ordering.statuses()[&silent], Status::Skip);
            let admitted = run.notices[&(id, "admission".into(), silent + 2)];
            let multiplier = if schedule.is_recovery() { 2 } else { 7 };
            assert_eq!(timeout, admitted + multiplier * BOUND);
            assert!(run.notices[&(id, "admission".into(), silent + 4)] <= timeout);
            assert!(run.notices[&(id, "admission".into(), silent + 5)] >= timeout);
            for r in [silent + 1, silent + 2] {
                let proposed = run.only_send_time(leader(r), "PROPOSE", r);
                let commit = run.commits[&(id, r)].0;
                assert!(commit <= proposed + 3 * delta);
                if delta == DELTA {
                    assert!(commit < timeout);
                }
            }
            let third_anchor = silent + 3;
            assert!(run.only_send_time(leader(third_anchor), "PROPOSE", third_anchor) >= timeout);
            let anchor_commit = run.commits[&(id, third_anchor)].0;
            let release = node.ordered_at[&(silent + 1)];
            if matches!(
                schedule,
                OrderingSchedule::RecoveryStrict | OrderingSchedule::Recovery
            ) {
                let proof_at = run.notices[&(id, "no_vote_skip".into(), silent)];
                assert!(node.ordering.exclusion_proof(silent).is_some());
                assert_eq!(
                    run.statement_signers(id, Kind::ClosedNoVote, silent, None, proof_at)
                        .len(),
                    3
                );
                assert_eq!(release, proof_at.max(run.commits[&(id, silent + 1)].0));
                assert!(release < anchor_commit);
            } else {
                assert_eq!(release, anchor_commit);
            }
            assert_eq!(node.executed_at[&(silent + 1)], release);
        }
    }
    run.report_first_successor("mute");
    run.assert_typed_causality();
}

#[test]
fn cutoff_paced_full_proposals_enable_progress_before_remote_closed_arrives() {
    let mut run = Harness::with_schedule(None, 12, OrderingSchedule::CutoffPaced);
    run.extra_closed_delay = 7 * BOUND;
    run.workload(12, DELTA);
    run.run_until(40 * DELTA);
    for round in 5..=12 {
        let proposed = run.only_send_time(leader(round), "PROPOSE", round);
        for id in 0..N {
            let commit = run.commits[&(id, round)].0;
            assert!(commit <= proposed + 5 * DELTA);
            assert!(
                run.statement_signers(id, Kind::Closed, round - 4, None, commit)
                    .len()
                    < 3
            );
        }
    }
}

// Run the leader through its first signed proposal, then let it choose which
// recipients see the proposal or vote. Its original PROG(2) stays in flight.
fn withholding_leader(schedule: OrderingSchedule) -> (Harness, Proposal, Proposal) {
    selective_leader(schedule, false, ProposalCompression::Off)
}

fn selective_leader(
    schedule: OrderingSchedule,
    compact: bool,
    mode: ProposalCompression,
) -> (Harness, Proposal, Proposal) {
    let mut run = Harness::with_profile(N, 4, schedule, compact);
    run.proposal_compression = mode;
    run.workload(1, 0);
    run.run_until(3 * DELTA);
    run.silent.insert(0);
    run.events.retain(|_, event| {
        !matches!(
            event,
            Event::Deliver {
                from: 0,
                packet: Packet::Ordering(Message::Propose(_) | Message::Vote { .. }),
                ..
            }
        )
    });
    let Packet::Ordering(Message::Propose(a)) = run.sends(0, "PROPOSE", 1)[0].packet.clone() else {
        unreachable!()
    };
    // Use a different valid set of real signed observations. No correct
    // observer needs to equivocate for the leader to sign two headers.
    let mut b = a.clone();
    let mut witness: AvailabilityProof = run.committee.decode(&a.witness).unwrap();
    let extra = run
        .nodes
        .iter()
        .find(|node| !witness.pool.iter().any(|s| s.signer == node.id))
        .unwrap();
    witness.pool.push(extra.observations[&1].clone());
    b.witness = run.committee.encode(&witness).unwrap();
    b.header.body.witness_hash = run.committee.hash(&b.witness);
    b.header = wire::sign(&wire::fixture_key(0), 0, b.header.body);
    run.committee
        .verify_proposal(&b, |r, x, w| run.availability.q(r, x, w))
        .unwrap();
    (run, a, b)
}

#[test]
fn proposal_compression_preserves_signed_header_body_and_observation_checks() {
    compare_proposal_modes(malformed_proposals);
}

fn malformed_proposals(mode: ProposalCompression) -> Harness {
    let (mut run, valid, _) = withholding_leader(OrderingSchedule::Recovery);
    run.proposal_compression = mode;
    let mut forged = valid.clone();
    forged.header.signature[0] ^= 1;
    run.schedule(
        4 * DELTA,
        Event::Deliver {
            from: 0,
            to: 1,
            packet: Packet::Ordering(Message::Propose(forged)),
            reject: true,
        },
    );
    let mut mismatched = valid.clone();
    mismatched.witness[0] ^= 1;
    run.from_faulty_leader(4 * DELTA, 2, Message::Propose(mismatched));

    // Even a genuine leader signature over the new witness hash cannot
    // authorize an altered observation in the availability proof.
    let mut invalid = valid.clone();
    let mut proof: AvailabilityProof = run.committee.decode(&invalid.witness).unwrap();
    proof.pool[0].signature[0] ^= 1;
    invalid.witness = run.committee.encode(&proof).unwrap();
    invalid.header.body.witness_hash = run.committee.hash(&invalid.witness);
    invalid.header = wire::sign(&wire::fixture_key(0), 0, invalid.header.body);
    run.committee.verify_header(&invalid.header).unwrap();
    run.from_faulty_leader(4 * DELTA, 3, Message::Propose(invalid));
    run.run_until(4 * DELTA);
    if mode == ProposalCompression::Zstd1 {
        assert_eq!(run.compressed_deliveries, 3);
    }
    assert_eq!(run.rejected, 1);
    for id in 1..N {
        // Recovery retains independently verified headers only.
        assert_eq!(
            run.notices
                .contains_key(&(id, "rejected_proposal_body".into(), 1)),
            id != 1
        );
        assert!(!run.notices.contains_key(&(id, "full_validation".into(), 1)));
        assert!(run.sends(id, "VOTE", 1).is_empty());
    }
    // Repair and replay the original. Neither the duplicate nor the earlier
    // corrupt body may cause a second vote.
    for id in [1, 2] {
        for _ in 0..2 {
            run.from_faulty_leader(5 * DELTA, id, Message::Propose(valid.clone()));
        }
    }
    run.run_until(5 * DELTA);
    for id in [1, 2] {
        assert_eq!(run.notices[&(id, "full_validation".into(), 1)], 5 * DELTA);
        assert_eq!(run.only_send_time(id, "VOTE", 1), 5 * DELTA);
    }
    run
}

#[test]
fn recovery_leader_progress_disables_only_the_mute_check() {
    let (mut run, _, _) = withholding_leader(OrderingSchedule::Recovery);
    run.run_until(5 * BOUND);
    for id in 1..N {
        let admitted = run.notices[&(id, "admission".into(), 3)];
        assert_eq!(run.notices[&(id, "no_cer".into(), 1)], admitted + 4 * BOUND);
        assert_eq!(
            run.nodes[id as usize].ordered_at[&2],
            admitted + 4 * BOUND + DELTA
        );
    }
    run.report_first_successor("progress-only");
    run.assert_typed_causality();
}

#[test]
fn recovery_selective_proposal_without_equivocation_still_needs_an_anchor() {
    let (mut run, a, _) = withholding_leader(OrderingSchedule::Recovery);
    for id in [1, 2] {
        run.from_faulty_leader(4 * DELTA, id, Message::Propose(a.clone()));
    }
    run.run_until(5 * BOUND);
    for node in &run.nodes[1..] {
        let id = node.id;
        // Two full recipients must wait through max(p+2Δ,e+3Δ). The third
        // sees only a voter's header one hop later and waits through p+Δ.
        let expiry = if id == 3 {
            5 * DELTA + BOUND
        } else {
            3 * DELTA + 3 * BOUND
        };
        assert_eq!(run.notices[&(id, "no_cer".into(), 1)], expiry);
        assert!(node.ordering.exclusion_proof(1).is_none());
        assert_eq!(node.ordered_at[&2], run.commits[&(id, 4)].0);
        assert_eq!(node.executed_rounds, [2, 3, 4]);
        assert_eq!(node.executed, run.nodes[1].executed);
    }
    run.report_first_successor("selective");
    run.assert_typed_causality();
}

#[test]
fn recovery_distance_is_tight_at_3f_for_spaced_faults() {
    // Exercise both the bootstrap cutoff and a target after a healthy rotation.
    for (f, rotations) in [(2, 0), (3, 1)] {
        let n = 3 * f + 1;
        let j = 1 + rotations * u64::from(n);
        let anchor = j + u64::from(3 * f);
        let mut run = Harness::with_members(n, anchor, OrderingSchedule::Recovery);
        run.workload(1, 0);
        run.advance_until(|r| !r.sends(0, "PROPOSE", j).is_empty());

        // The first faulty leader sends one valid proposal only to f+1 correct
        // voters. Suppress its own outbound vote. The other faulty leaders
        // stay silent at j+3, j+6, ... and all prior traffic stays in flight.
        run.silent.extend((0..3 * f).step_by(3));
        let correct: BTreeSet<_> = (0..n).filter(|id| !run.silent.contains(id)).collect();
        let voters: BTreeSet<_> = correct.iter().take(f as usize + 1).copied().collect();
        run.events.retain(|_, event| match event {
            Event::Deliver {
                from: 0,
                to,
                packet,
                ..
            } => match packet.key() {
                ("PROPOSE", r) if r == j => voters.contains(to),
                ("VOTE", r) if r == j => false,
                _ => true,
            },
            _ => true,
        });
        let Packet::Ordering(Message::Propose(p)) = &run.sends(0, "PROPOSE", j)[0].packet else {
            unreachable!()
        };
        let digest = wire::proposal_digest(&p.header.body);

        // Before the final CERs arrive, every intervening correct proposal
        // has committed. Later gaps even have strict promise quorums, which
        // cannot change the backward scan or release anything past j.
        run.advance_until(|r| {
            correct
                .iter()
                .all(|&id| !r.sends(id, "CER", anchor).is_empty())
        });
        for &id in &correct {
            let node = &run.nodes[id as usize];
            assert_eq!(
                run.statement_signers(id, Kind::Vote, j, Some(digest), run.now),
                voters
            );
            // The distance counts the last anchor used, even if admission is ahead.
            assert!(node.ordering.current_round() >= anchor + 2);
            assert_eq!(node.ordering.last_delivered(), j - 1);
            assert!(node.ordering.exclusion_proof(j).is_none());
            assert!(!run.commits.contains_key(&(id, anchor)));
            for gap in (j..anchor).step_by(3) {
                assert_eq!(node.ordering.statuses()[&gap], Status::Undecided);
                if gap > j {
                    assert_eq!(
                        run.statement_signers(id, Kind::ClosedNoVote, gap, None, run.now),
                        correct
                    );
                }
                for r in [gap + 1, gap + 2] {
                    assert!(run.commits.contains_key(&(id, r)));
                }
            }
        }

        run.advance_until(|r| {
            correct
                .iter()
                .all(|&id| r.commits.contains_key(&(id, anchor)))
        });
        let expected: Vec<_> = (j..=anchor)
            .filter(|&r| r == anchor || (r - j) % 3 != 0)
            .collect();
        for &id in &correct {
            let node = &run.nodes[id as usize];
            assert_eq!(node.ordering.last_delivered(), anchor);
            for gap in (j..anchor).step_by(3) {
                assert_eq!(node.ordering.statuses()[&gap], Status::Skip);
                assert!(node.ordering.exclusion_proof(gap).is_none());
            }
            assert_eq!(
                node.ordering
                    .deliveries()
                    .iter()
                    .map(|d| d.round)
                    .filter(|&r| r >= j)
                    .collect::<Vec<_>>(),
                expected
            );
        }
        run.assert_typed_causality();
    }
}

#[test]
fn recovery_split_votes_and_one_promise_release_the_successor_only_with_mixed_proof() {
    for schedule in [OrderingSchedule::RecoveryStrict, OrderingSchedule::Recovery] {
        let (mut run, a, b) = withholding_leader(schedule);
        run.from_faulty_leader(4 * DELTA, 1, Message::Propose(a));
        run.from_faulty_leader(4 * DELTA, 2, Message::Propose(b));
        run.run_until(7 * DELTA);
        for id in 1..N {
            let node = &run.nodes[id as usize];
            assert_eq!(run.commits[&(id, 2)].0, 7 * DELTA);
            assert_eq!(
                run.statement_signers(id, Kind::ClosedNoVote, 1, None, run.now),
                BTreeSet::from([3])
            );
            assert_eq!(node.ordering.statuses()[&1], Status::Undecided);
            if schedule == OrderingSchedule::Recovery {
                assert!(run.notices[&(id, "equivocation_exclusion".into(), 1)] < run.now);
                assert_eq!(node.ordered_at[&2], run.now);
            } else {
                assert_eq!(node.ordering.last_delivered(), 0);
            }
        }
        run.run_until(12 * DELTA);
        for node in &run.nodes[1..] {
            assert_eq!(node.executed_rounds, [2, 3, 4]);
            assert_eq!(node.executed, run.nodes[1].executed);
            assert_eq!(node.ordering.statuses()[&1], Status::Skip);
            assert_eq!(
                node.ordering.exclusion_proof(1).is_some(),
                schedule == OrderingSchedule::Recovery
            );
            if schedule == OrderingSchedule::RecoveryStrict {
                assert_eq!(node.ordered_at[&2], run.commits[&(node.id, 4)].0);
            }
        }
        run.report_first_successor("split");
        run.assert_typed_causality();
    }
}

#[test]
fn compact_vote_reordered_correct_multicast_still_requires_verified_batch_data() {
    let mut run = Harness::with_profile(N, 4, OrderingSchedule::Recovery, true);
    run.workload(1, 0);
    run.run_until(0);
    // Defer one batch and the first proposal on a reordering channel.
    // All four replicas follow the protocol and every send eventually arrives.
    let defer = |run: &mut Harness, kind: &str| {
        let key = *run
            .events
            .iter()
            .find(|(_, event)| {
                matches!(event,
                    Event::Deliver { from: 0, to: 3, packet, .. } if packet.key() == (kind, 1)
                )
            })
            .unwrap()
            .0;
        run.events.remove(&key).unwrap()
    };
    let batch = defer(&mut run, "BATCH");
    run.run_until(3 * DELTA);
    let proposal = defer(&mut run, "PROPOSE");
    run.advance_until(|r| r.commits.contains_key(&(3, 1)));
    let now = run.now;
    run.schedule(now + 5 * DELTA, proposal);
    run.schedule(now + 5 * DELTA, batch);
    run.run_until(now + 2 * DELTA);
    assert_eq!(
        run.nodes[3].ordering.snapshot()["descriptor_repair"]["accepted"],
        1
    );
    assert!(run.nodes[3].ordered_at.contains_key(&1));
    assert!(run.nodes[3].executed.is_empty());
    assert!(run.sends(3, "VOTE", 1).is_empty());
    assert!(run.sends(3, "FETCH", 1).iter().any(|s| s.to.is_none()));
    run.run_until(now + 4 * DELTA);
    assert_eq!(run.nodes[3].executed, run.nodes[1].executed);
    assert_eq!(run.nodes[3].executed.len(), 4);
    run.run_until(now + 5 * DELTA);
    assert_eq!(run.nodes[3].executed.len(), 4);
}

#[test]
fn compact_vote_direct_commit_repairs_without_prior_header_or_accepts_late_proposal() {
    let replay = |mode, late_proposal: bool| {
        let (mut run, a, _) = selective_leader(OrderingSchedule::Recovery, true, mode);
        let digest = wire::proposal_digest(&a.header.body);
        let Packet::Ordering(vote) = run.sends(0, "VOTE", 1)[0].packet.clone() else {
            unreachable!()
        };
        // The Byzantine leader gives only 1 and 2 the proposal and vote.
        // Delay both correct votes to 3 until after its certificate.
        for id in [1, 2] {
            run.from_faulty_leader(4 * DELTA, id, Message::Propose(a.clone()));
            run.from_faulty_leader(4 * DELTA, id, vote.clone());
        }
        run.run_until(4 * DELTA);
        let mut delayed = Vec::new();
        run.events.retain(|_, event| {
            if let Event::Deliver {
                from,
                to: 3,
                packet: Packet::Ordering(m @ Message::Vote { vote, .. }),
                ..
            } = &*event
            {
                if vote.body.round == 1 {
                    delayed.push((*from, m.clone()));
                    return false;
                }
            }
            true
        });
        assert_eq!(delayed.len(), 2);
        assert!(run.sends(3, "GET_DESCRIPTOR", 1).is_empty());
        run.advance_until(|r| r.commits.contains_key(&(3, 1)));
        let now = run.now;
        assert_eq!(run.nodes[3].ordering.statuses()[&1], Status::Commit(digest));
        assert_eq!(run.nodes[3].ordering.last_delivered(), 0);
        assert_eq!(run.only_send_time(3, "GET_DESCRIPTOR", 1), now);
        assert!(run.sends(3, "VOTE", 1).is_empty());
        if late_proposal {
            run.from_faulty_leader(now + 1, 3, Message::Propose(a.clone()));
        }
        for (from, m) in delayed {
            run.schedule(
                now + 3 * DELTA,
                Event::Deliver {
                    from,
                    to: 3,
                    packet: Packet::Ordering(m),
                    reject: false,
                },
            );
        }
        run.run_until(now + 3 * DELTA);
        let recipient = &run.nodes[3];
        assert_eq!(recipient.ordering.deliveries()[0].value, a.value);
        assert_eq!(
            recipient
                .executed_rounds
                .iter()
                .filter(|&&r| r == 1)
                .count(),
            1
        );
        assert_eq!(
            recipient.ordering.snapshot()["descriptor_repair"]["accepted"],
            u64::from(!late_proposal)
        );
        assert_eq!(
            recipient.ordering.snapshot()["descriptor_repair"]["pending"],
            0
        );
        if !late_proposal {
            assert!(run.sends(3, "VOTE", 1).is_empty());
        }
        run.assert_typed_causality();
        run
    };
    for late_proposal in [false, true] {
        compare_proposal_modes(|mode| replay(mode, late_proposal));
    }
}

#[test]
fn recovery_two_matching_votes_survive_equivocation_and_late_private_proof() {
    compare_proposal_modes(|mode| private_proof(false, mode));
}

#[test]
fn compact_vote_selective_indirect_commit_waits_for_exact_repair() {
    compare_proposal_modes(|mode| private_proof(true, mode));
}

fn private_proof(compact: bool, mode: ProposalCompression) -> Harness {
    let (mut run, a, b) = selective_leader(OrderingSchedule::Recovery, compact, mode);
    let digest = wire::proposal_digest(&a.header.body);
    let signed = |kind, digest| {
        wire::sign(
            &wire::fixture_key(0),
            0,
            Statement {
                context: a.header.body.context.clone(),
                kind,
                round: 1,
                digest: Some(digest),
            },
        )
    };
    for id in [1, 2] {
        run.from_faulty_leader(4 * DELTA, id, Message::Propose(a.clone()));
    }
    // Everyone sees the conflicting header through a leader vote, but no
    // correct voter ever receives B's complete proposal.
    let fork_at = 6 * DELTA;
    for id in 1..N {
        run.from_faulty_leader(
            fork_at,
            id,
            Message::Vote {
                vote: signed(Kind::Vote, wire::proposal_digest(&b.header.body)),
                header: Some(b.header.clone()),
                value: Some(b.value.clone()),
            },
        );
    }
    run.run_until(fork_at);
    for id in 1..N {
        assert_eq!(run.notices[&(id, "no_cer".into(), 1)], fork_at);
        assert_eq!(run.nodes[id as usize].ordering.last_delivered(), 0);
    }
    // A,A,promise still allows the withheld A vote to complete a quorum.
    // Disclose the positive proof privately to L(4) after honest reports.
    let triggers = (0..=2)
        .map(|id| {
            let Packet::Ordering(Message::Vote { vote, .. }) = &run.sends(id, "VOTE", 1)[0].packet
            else {
                unreachable!()
            };
            vote.clone()
        })
        .collect();
    let report = history::Report {
        header: wire::sign(
            &wire::fixture_key(0),
            0,
            history::ReportHeader {
                context: run.committee.context.clone(),
                horizon: 1,
                positives: vec![(1, digest)],
            },
        ),
        proofs: vec![history::CerProof {
            cer: signed(Kind::Cer, digest),
            triggers,
        }],
    };
    run.from_faulty_leader(fork_at + 1, leader(4), Message::History3(report));
    run.advance_until(|r| r.commits.contains_key(&(3, 4)));
    if compact {
        let lagging = &run.nodes[3];
        assert_eq!(lagging.ordering.statuses()[&1], Status::Commit(digest));
        assert_eq!(lagging.ordering.last_delivered(), 0);
        assert!(lagging.executed.is_empty());
        assert_eq!(
            run.only_send_time(3, "GET_DESCRIPTOR", 1),
            run.commits[&(3, 4)].0
        );
        assert!(run.sends(3, "VOTE", 1).is_empty());
        // The leader is silent and the conflicting signed header B even
        // binds identical descriptor bytes. B cannot release A.
        let now = run.now;
        let mut bad = a.clone();
        bad.header.signature[0] ^= 1;
        let mut corrupt = a.clone();
        corrupt.value[0] ^= 1;
        for wrong in [b, bad, corrupt] {
            let reply = composed::Message::Descriptor {
                header: wrong.header,
                value: wrong.value,
            };
            assert!(run.nodes[3].receive(now, 0, reply).is_err());
            assert_eq!(run.nodes[3].ordering.last_delivered(), 0);
        }
        run.run_until(now + DELTA);
        for voter in [1, 2] {
            let response = run.sends(voter, "DESCRIPTOR", 1);
            assert_eq!(response.len(), 1);
            assert_eq!(response[0].to, Some(3));
            // A repeated authenticated request cannot amplify the reply.
            let request = composed::Message::GetDescriptor { round: 1, digest };
            assert!(run.nodes[voter as usize]
                .receive(now + DELTA, 3, request)
                .unwrap()
                .is_empty());
        }
        assert_eq!(run.nodes[3].ordering.last_delivered(), 0);
        run.run_until(now + 2 * DELTA);
        assert!(run.sends(3, "VOTE", 1).is_empty());
        let snapshot = run.nodes[3].ordering.snapshot();
        assert_eq!(snapshot["descriptor_repair"]["accepted"], 1);
        assert_eq!(snapshot["descriptor_repair"]["pending"], 0);
    } else {
        run.run_until(12 * DELTA);
    }
    for node in &run.nodes[1..] {
        assert!(!run.commits.contains_key(&(node.id, 1)));
        assert!(node.ordering.exclusion_proof(1).is_none());
        assert_eq!(node.ordering.statuses()[&1], Status::Commit(digest));
        let repair = if compact && node.id == 3 {
            2 * DELTA
        } else {
            0
        };
        assert_eq!(node.ordered_at[&1], run.commits[&(node.id, 4)].0 + repair);
        assert_eq!(node.executed_rounds, [1, 2, 3, 4]);
        assert_eq!(node.executed, run.nodes[1].executed);
    }
    run.report_first_successor("private-proof");
    run.assert_typed_causality();
    run
}

fn fork_proposals(run: &Harness) -> (Proposal, Proposal, Record, Record) {
    let mut a = BatchStore::new(run.committee.clone(), 4).unwrap();
    let mut b = BatchStore::new(run.committee.clone(), 4).unwrap();
    let mut empty = BatchStore::new(run.committee.clone(), 4).unwrap();
    let record_a = a
        .produce(
            &wire::fixture_key(0),
            0,
            wire::encode(&transactions(0, 1, 1, 8)).unwrap(),
        )
        .unwrap();
    let record_b = b
        .produce(
            &wire::fixture_key(0),
            0,
            wire::encode(&transactions(0, 2, 1, 8)).unwrap(),
        )
        .unwrap();
    let base = genesis_binding(a.config(), 1, N as usize);
    let common = run
        .availability
        .observe(base.round, 3, &wire::fixture_key(3), &mut empty)
        .unwrap();
    let make = |store: &mut BatchStore, honest: Id| {
        let pool = vec![
            run.availability
                .observe(base.round, 0, &wire::fixture_key(0), store)
                .unwrap(),
            run.availability
                .observe(base.round, honest, &wire::fixture_key(honest), store)
                .unwrap(),
            common.clone(),
        ];
        let (value, witness) = run
            .availability
            .build_all_current(&base, &pool, store)
            .unwrap();
        let history = History::Empty;
        let header = wire::sign(
            &wire::fixture_key(0),
            0,
            wire::Header {
                context: run.committee.context.clone(),
                round: 1,
                value_hash: wire::hash(&value),
                witness_hash: wire::hash(&witness),
                history_hash: wire::hash(&history),
                entries: Entries::empty(),
            },
        );
        Proposal {
            header,
            value,
            witness,
            history,
        }
    };
    (make(&mut a, 1), make(&mut b, 2), record_a, record_b)
}

#[test]
fn equivocating_leader_cannot_turn_forked_witnesses_into_conflicting_commits() {
    compare_proposal_modes(forked_witnesses);
}

fn forked_witnesses(mode: ProposalCompression) -> Harness {
    let mut run = Harness::new(Some(0), 4);
    run.proposal_compression = mode;
    run.workload(1, 0);
    let (a, b, record_a, record_b) = fork_proposals(&run);
    // The two honest witness identities retain the exact source branch they
    // signed; only producer/leader zero equivocates in this fixture.
    for (to, record) in [(1, record_a), (2, record_b)] {
        run.schedule(
            0,
            Event::Deliver {
                from: 0,
                to,
                packet: Packet::Availability(composed::Message::Batch(record)),
                reject: false,
            },
        );
    }
    for proposal in [&a, &b] {
        run.committee
            .verify_proposal(proposal, |r, value, witness| {
                run.availability.q(r, value, witness)
            })
            .unwrap();
    }
    let digest_a = wire::proposal_digest(&a.header.body);
    assert_ne!(digest_a, wire::proposal_digest(&b.header.body));
    for id in 1..N {
        for (at, proposal) in [
            (35, if id == 3 { &b } else { &a }),
            (45, if id == 3 { &a } else { &b }),
        ] {
            run.schedule(
                at,
                Event::Deliver {
                    from: 0,
                    to: id,
                    packet: Packet::Ordering(Message::Propose(proposal.clone())),
                    reject: false,
                },
            );
        }
        let vote = wire::sign(
            &wire::fixture_key(0),
            0,
            Statement {
                context: run.committee.context.clone(),
                kind: Kind::Vote,
                round: 1,
                digest: Some(digest_a),
            },
        );
        run.schedule(
            37,
            Event::Deliver {
                from: 0,
                to: id,
                packet: Packet::Ordering(Message::Vote {
                    vote,
                    header: Some(a.header.clone()),
                    value: Some(a.value.clone()),
                }),
                reject: false,
            },
        );
        // Sign a header around a cross-branch value/witness splice: signature
        // authenticity must not substitute for the actual availability proof.
        let mut graft = a.clone();
        graft.witness = b.witness.clone();
        graft.header.body.witness_hash = wire::hash(&graft.witness);
        graft.header = wire::sign(&wire::fixture_key(0), 0, graft.header.body);
        run.schedule(
            55,
            Event::Deliver {
                from: 0,
                to: id,
                packet: Packet::Ordering(Message::Propose(graft)),
                reject: true,
            },
        );
    }
    run.run_until(1000);
    assert_eq!(run.rejected, 3);
    for id in 1..N {
        let votes = run.sends(id, "VOTE", 1);
        assert_eq!(votes.len(), 1, "honest node voted twice for equivocation");
        let Packet::Ordering(Message::Vote { vote, .. }) = &votes[0].packet else {
            unreachable!()
        };
        assert_eq!(
            vote.body.digest,
            Some(if id == 3 {
                wire::proposal_digest(&b.header.body)
            } else {
                digest_a
            })
        );
        assert_eq!(run.commits[&(id, 1)].1, digest_a);
        assert_eq!(run.nodes[id as usize].ordering.committed(1), Some(digest_a));
    }
    assert_eq!(
        run.commits
            .iter()
            .filter(|((_, round), _)| *round == 1)
            .map(|(_, (_, digest))| digest)
            .collect::<BTreeSet<_>>()
            .len(),
        1
    );
    run
}

#[test]
fn closed_messages_do_not_gate_observation_or_substitute_for_a_current_quorum() {
    let mut run = Harness::new(None, 5);
    let effects = run.nodes[0].start(0).unwrap();
    run.emit(0, effects);
    let statement = |kind, round, signer, committee: &Committee| {
        wire::sign(
            &wire::fixture_key(signer),
            signer,
            Statement {
                context: committee.context.clone(),
                kind,
                round,
                digest: None,
            },
        )
    };
    for (at, signer) in [(1, 1), (2, 2)] {
        run.schedule(
            at,
            Event::Deliver {
                from: signer,
                to: 0,
                packet: Packet::Ordering(Message::Prog(statement(
                    Kind::Prog,
                    4,
                    signer,
                    &run.committee,
                ))),
                reject: false,
            },
        );
    }
    run.run_until(2);
    assert_eq!(run.nodes[0].ordering.current_round(), 5);
    assert!(run.nodes[0].ordering.own_reports().is_empty());
    assert_eq!(run.observations[&(0, 5)], 2);
    for (at, signer) in [(3, 1), (4, 1), (5, 2)] {
        run.schedule(
            at,
            Event::Deliver {
                from: signer,
                to: 0,
                packet: Packet::Ordering(Message::Closed(statement(
                    Kind::Closed,
                    2,
                    signer,
                    &run.committee,
                ))),
                reject: false,
            },
        );
    }
    let mut forged = statement(Kind::Closed, 2, 2, &run.committee);
    forged.signature[0] ^= 1;
    run.schedule(
        6,
        Event::Deliver {
            from: 2,
            to: 0,
            packet: Packet::Ordering(Message::Closed(forged)),
            reject: true,
        },
    );
    run.run_until(6);
    assert_eq!(run.rejected, 1);
    assert!(!run.nodes[0].input_ready.contains_key(&5));
    assert!(!run.nodes[0].ordering.input_preparation_ready(5));
    let mut store = BatchStore::new(run.committee.clone(), 4).unwrap();
    for (at, signer) in [(7, 1), (8, 1), (9, 2)] {
        let obs = run
            .availability
            .observe(5, signer, &wire::fixture_key(signer), &mut store)
            .unwrap();
        run.schedule(
            at,
            Event::Deliver {
                from: signer,
                to: 0,
                packet: Packet::Availability(composed::Message::Observation(obs)),
                reject: false,
            },
        );
    }
    run.run_until(8);
    assert!(!run.nodes[0].input_ready.contains_key(&5));
    run.run_until(9);
    assert_eq!(run.nodes[0].input_ready[&5], 9);
    assert!(run.sends(0, "PROPOSE", 5).is_empty());
}
#[test]
fn silent_leader_still_recovers_when_link_delay_is_close_to_the_timer_bound() {
    let mut run = Harness::new(Some(0), 12);
    run.delta = BOUND - 1;
    run.workload(12, 0);
    run.run_until(3500);
    for node in &run.nodes[1..] {
        assert_eq!(node.ordering.last_delivered(), 12);
        assert_eq!(node.executed_rounds, vec![2, 3, 4, 6, 7, 8, 10, 11, 12]);
        assert_eq!(node.executed, run.nodes[1].executed);
        assert_eq!(node.executed.len(), 36);
        for silent_round in [1, 5, 9] {
            assert_eq!(node.ordering.statuses()[&silent_round], Status::Skip);
            for anchor in silent_round + 1..=silent_round + 3 {
                assert!(run.commits.contains_key(&(node.id, anchor)));
            }
            assert!(
                node.executed_at[&(silent_round + 1)]
                    >= run.commits[&(node.id, silent_round + 3)].0
            );
        }
    }
    assert!(run.observations[&(leader(12), 12)] > 4 * run.delta);
    run.assert_typed_causality();
}

#[test]
fn split_predecessor_without_a_quorum_preserves_the_original_successor() {
    let mut run = Harness::new(Some(0), 8);
    run.workload(1, 0);
    let (x, y, record_x, record_y) = fork_proposals(&run);
    for (to, record) in [(1, record_x), (2, record_y)] {
        run.schedule(
            0,
            Event::Deliver {
                from: 0,
                to,
                packet: Packet::Availability(composed::Message::Batch(record)),
                reject: false,
            },
        );
    }
    // The faulty leader sends X to its successor, Y to both other voters,
    // withholds every ballot, and is silent when it leads again at round 5.
    for id in 1..N {
        run.schedule(
            35,
            Event::Deliver {
                from: 0,
                to: id,
                packet: Packet::Ordering(Message::Propose(if id == 1 {
                    x.clone()
                } else {
                    y.clone()
                })),
                reject: false,
            },
        );
    }
    run.run_until(6 * DELTA);
    let second = run.only_send_time(leader(2), "PROPOSE", 2);
    run.run_until(second + 3 * DELTA);
    for id in 1..N {
        let node = &run.nodes[id as usize];
        assert!(run.commits.contains_key(&(id, 2)));
        assert!(matches!(
            node.ordering.statuses().get(&1),
            None | Some(Status::Undecided)
        ));
        assert_eq!(node.ordering.last_delivered(), 0);
        assert!(node.executed_rounds.is_empty());
    }
    run.run_until(2500);
    for id in 1..N {
        let expected = if id == 1 { &x } else { &y };
        let votes = run.sends(id, "VOTE", 1);
        assert_eq!(votes.len(), 1);
        let Packet::Ordering(Message::Vote { vote, .. }) = &votes[0].packet else {
            unreachable!()
        };
        assert_eq!(
            vote.body.digest,
            Some(wire::proposal_digest(&expected.header.body))
        );
        for skipped in [1, 5] {
            assert!(run.sends(id, "CER", skipped).is_empty());
            assert_eq!(
                run.nodes[id as usize].ordering.statuses()[&skipped],
                Status::Skip
            );
        }
        assert_eq!(
            run.nodes[id as usize].executed_rounds,
            vec![2, 3, 4, 6, 7, 8]
        );
        assert_eq!(run.nodes[id as usize].executed, run.nodes[1].executed);
    }
    for round in [2, 3, 4, 6, 7, 8] {
        let sends = run.sends(leader(round), "PROPOSE", round);
        assert_eq!(sends.len(), 1);
        let Packet::Ordering(Message::Propose(proposal)) = &sends[0].packet else {
            unreachable!()
        };
        let digest = wire::proposal_digest(&proposal.header.body);
        let at = sends[0].at;
        let commit_times: Vec<_> = (1..N)
            .map(|id| {
                let (time, committed) = run.commits[&(id, round)];
                assert_eq!(digest, committed);
                assert_eq!(time - at, 3 * DELTA);
                time
            })
            .collect();
        println!(
            "round={round} first_proposal={at} direct_commits={commit_times:?} origin_output={:?}",
            run.nodes[leader(round) as usize].executed_at[&round]
        );
    }
    run.assert_typed_causality();
}
