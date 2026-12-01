//! Local signed-core experiments. The only ablation is the test-only
//! advancing-source equality check in the production constructor.
use super::*;
use crate::batch::{payload_hash, record_digest, Record};
use crate::composed::{self, Effect, Node, ReportSchedule};
use crate::end_to_end::transactions;
use crate::replica::{Effect as OrderEffect, OrderingSchedule};
use crate::wire::ResourceProfile;
use serde_json::{json, Value};
use std::sync::Arc;

const DELAY: u64 = 10_000; // microseconds
const SEED: u64 = 379;

#[derive(Clone, Copy)]
enum Links {
    Flat,
    Jitter(u64),
    Regions([[u64; 4]; 4]),
}
impl Links {
    fn delay(self, from: Id, to: Id, sent: u64) -> u64 {
        match self {
            Self::Flat => DELAY,
            Self::Jitter(seed) => {
                // SplitMix64 mixer on event time and directed link. Unlike a
                // shared random stream, unrelated sends cannot shift the draw.
                let mut x = seed
                    ^ sent.wrapping_mul(0x9e3779b97f4a7c15)
                    ^ ((u64::from(from) + 1) << 32)
                    ^ u64::from(to);
                x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
                6_000 + ((x ^ (x >> 31)) % 8_001)
            }
            Self::Regions(m) => m[from as usize % 4][to as usize % 4],
        }
    }
    fn maximum(self) -> u64 {
        match self {
            Self::Flat => DELAY,
            Self::Jitter(_) => 14_000,
            Self::Regions(m) => *m.iter().flatten().max().unwrap(),
        }
    }
}

enum Event {
    Start(Id),
    Produce(Id, u64),
    Wake(Id),
    Receive {
        from: Id,
        to: Id,
        ordering: bool,
        bytes: Arc<Vec<u8>>,
    },
}

struct Simulation {
    committee: Committee,
    availability: AvailabilityConfig,
    nodes: Vec<Node>,
    links: Links,
    faulty_producers: u32,
    spoilers_per_epoch: u32,
    serial: u64,
    now: u64,
    rounds: u64,
    events: BTreeMap<(u64, u64), Event>,
    proposals: BTreeMap<u64, (u64, Descriptor, AvailabilityProof)>,
    reports: BTreeMap<u64, u64>,
    entries: BTreeMap<(Id, u64), u64>,
    commits: BTreeMap<(Id, u64), u64>,
    fetches: u64,
    forks: BTreeSet<(Id, u64)>,
    withheld: BTreeSet<(Id, u64)>,
    rejected_fork_ids: BTreeSet<Digest>,
    compare_constructors: bool,
    at_input: BTreeMap<u64, BatchStore>,
    paired: BTreeMap<u64, (Descriptor, Descriptor)>,
    sparse_mask: Option<bool>,
    sparse_eligible: u64,
    sparse_drops: Vec<(u64, Id)>,
}
impl Simulation {
    fn new(n: Id, rounds: u64, links: Links, exact: bool, faulty_producers: u32) -> Self {
        let committee = Committee::with_profile(
            [101; 32],
            (0..n).map(|i| wire::fixture_key(i).public).collect(),
            ResourceProfile::Complete64MibN50V1,
        )
        .unwrap();
        let mut availability = AvailabilityConfig::new(committee.clone(), 8).unwrap();
        availability.horizontal_exact = exact;
        let nodes = (0..n)
            .map(|i| {
                let mut node = Node::new(
                    committee.clone(),
                    i,
                    wire::fixture_key(i),
                    5 * links.maximum(),
                    availability.clone(),
                    8,
                )
                .unwrap();
                node.ordering
                    .configure_ordering(OrderingSchedule::Canonical)
                    .unwrap();
                node.configure_report_schedule(ReportSchedule::Pipeline)
                    .unwrap();
                node.set_opportunity_limit(rounds).unwrap();
                node
            })
            .collect();
        Self {
            committee,
            availability,
            nodes,
            links,
            faulty_producers,
            serial: 0,
            now: 0,
            rounds,
            spoilers_per_epoch: 1,
            events: BTreeMap::new(),
            proposals: BTreeMap::new(),
            reports: BTreeMap::new(),
            entries: BTreeMap::new(),
            commits: BTreeMap::new(),
            fetches: 0,
            forks: BTreeSet::new(),
            withheld: BTreeSet::new(),
            rejected_fork_ids: BTreeSet::new(),
            compare_constructors: false,
            at_input: BTreeMap::new(),
            paired: BTreeMap::new(),
            sparse_mask: None,
            sparse_eligible: 0,
            sparse_drops: Vec::new(),
        }
    }
    fn schedule(&mut self, time: u64, e: Event) {
        self.events.insert((time, self.serial), e);
        self.serial += 1;
    }
    fn send(&mut self, from: Id, to: Option<Id>, ordering: bool, bytes: Vec<u8>) {
        let bytes = Arc::new(bytes);
        for dest in 0..self.nodes.len() as Id {
            if dest != from && (to.is_none() || to == Some(dest)) {
                self.schedule(
                    self.now + self.links.delay(from, dest, self.now),
                    Event::Receive {
                        from,
                        to: dest,
                        ordering,
                        bytes: bytes.clone(),
                    },
                );
            }
        }
    }
    fn faulty_batch(&mut self, from: Id, original: &Record) -> bool {
        let height = original.header.body.height;
        // Rotate the active set within two fixed faulty identities. Only the
        // first height of each four-height epoch is withheld or equivocated.
        if from >= self.faulty_producers || (height - 1) % 4 != 0 {
            return false;
        }
        let epoch = (height - 1) / 4;
        let active_start = (epoch % u64::from(self.faulty_producers)) as Id;
        let offset = (from + self.faulty_producers - active_start) % self.faulty_producers;
        if offset >= self.spoilers_per_epoch {
            return false;
        }
        let n = self.nodes.len() as Id;
        if (epoch / u64::from(self.faulty_producers)) % 2 == 0 {
            // Only the malicious origin initially holds this exact parent.
            self.withheld.insert((from, height));
            let bytes = Arc::new(
                self.committee
                    .encode(&composed::Message::Batch(original.clone()))
                    .unwrap(),
            );
            for dest in 0..n {
                if dest != from {
                    self.schedule(
                        self.now + 3 * DELAY + self.links.delay(from, dest, self.now),
                        Event::Receive {
                            from,
                            to: dest,
                            ordering: false,
                            bytes: bytes.clone(),
                        },
                    );
                }
            }
            return true;
        }
        self.forks.insert((from, height));
        let mut tx = transactions(from, height, 1, 1);
        tx[0].id = wire::hash(&("fork", from, height));
        let payload = wire::encode(&tx).unwrap();
        let mut header = original.header.body.clone();
        header.payload_hash = payload_hash(&payload);
        let alt = Record {
            header: wire::sign(&wire::fixture_key(from), from, header),
            payload,
        };
        assert_ne!(record_digest(&alt), record_digest(original));
        self.rejected_fork_ids.insert(record_digest(&alt));
        let f = (n - 1) / 3;
        for to in 0..n {
            if from == to {
                continue;
            }
            // The minority sees a valid equal-height fork. It has at most f
            // holders, the remaining n-f see the authentic primary branch.
            let distance = (to + n - from) % n;
            let r = if distance <= f { &alt } else { original };
            self.send(
                from,
                Some(to),
                false,
                self.committee
                    .encode(&composed::Message::Batch(r.clone()))
                    .unwrap(),
            );
        }
        true
    }
    fn sparse_batch(&mut self, source: Id, record: &Record) -> bool {
        let Some(omit) = self.sparse_mask else {
            return false;
        };
        if source != 0 {
            return false;
        }
        let n = self.nodes.len() as Id;
        let bytes = self
            .committee
            .encode(&composed::Message::Batch(record.clone()))
            .unwrap();
        for dest in 1..n {
            self.sparse_eligible += 1;
            let number = (record.header.body.height - 1) * u64::from(n - 1) + u64::from(dest - 1);
            if omit && number % 64 == 23 {
                self.sparse_drops.push((record.header.body.height, dest));
            } else {
                self.send(source, Some(dest), false, bytes.clone());
            }
        }
        true
    }
    fn effects(&mut self, id: Id, effects: Vec<Effect>) {
        for e in effects {
            match e {
                Effect::Trace(v)
                    if self.compare_constructors && v["event"] == "ordering_input_ready" =>
                {
                    let r = v["round"].as_u64().unwrap();
                    self.at_input
                        .insert(r, self.nodes[id as usize].store.try_clone_memory().unwrap());
                }
                Effect::Ordering(OrderEffect::Wake { at }) => self.schedule(at, Event::Wake(id)),
                Effect::Ordering(OrderEffect::DirectCommit { round, .. }) => {
                    assert!(self.commits.insert((id, round), self.now).is_none());
                }
                Effect::Ordering(OrderEffect::Notice { kind, round }) if kind == "admission" => {
                    self.entries.insert((id, round), self.now);
                }
                Effect::Ordering(OrderEffect::Send { to, message }) => {
                    if let wire::Message::Propose(p) = &message {
                        let r = p.header.body.round;
                        self.committee
                            .verify_proposal(p, |r, x, pi| self.availability.q(r, x, pi))
                            .unwrap();
                        let x: Descriptor = self.committee.decode(&p.value).unwrap();
                        let pi: AvailabilityProof = self.committee.decode(&p.witness).unwrap();
                        if self.compare_constructors {
                            let store = self.at_input.remove(&r).unwrap();
                            let base = NamedBase {
                                opportunity: r,
                                identity: x.base,
                                frontier: x.frontier.clone(),
                                authentication: pi.authentication.clone(),
                            };
                            let build = |exact| {
                                let mut cfg = self.availability.clone();
                                cfg.horizontal_exact = exact;
                                let (value, witness) =
                                    cfg.build_all_current(&base, &pi.pool, &store).unwrap();
                                if self.availability.horizontal_exact == exact {
                                    assert_eq!(value, p.value);
                                    assert_eq!(witness, p.witness);
                                }
                                self.committee.decode(&value).unwrap()
                            };
                            self.paired.insert(r, (build(false), build(true)));
                        }
                        assert!(self.proposals.insert(r, (self.now, x, pi)).is_none());
                    }
                    self.send(id, to, true, self.committee.encode(&message).unwrap());
                }
                Effect::Send { to, message } => {
                    match &message {
                        composed::Message::Report { base, .. } => {
                            self.reports.insert(base.opportunity, self.now);
                        }
                        composed::Message::Fetch { .. } => {
                            self.fetches += 1;
                        }
                        composed::Message::Batch(b) if self.faulty_batch(id, b) => continue,
                        composed::Message::Batch(b) if self.sparse_batch(id, b) => continue,
                        _ => {}
                    }
                    self.send(id, to, false, self.committee.encode(&message).unwrap());
                }
                _ => {}
            }
        }
    }
    fn run_to(&mut self, until: u64) {
        while self
            .events
            .first_key_value()
            .is_some_and(|(&(t, _), _)| t <= until)
        {
            let ((at, _), e) = self.events.pop_first().unwrap();
            self.now = at;
            let (id, out) = match e {
                Event::Start(i) => (i, self.nodes[i as usize].start(at)),
                Event::Produce(i, h) => (
                    i,
                    self.nodes[i as usize]
                        .produce(at, wire::encode(&transactions(i, h, 1, 1)).unwrap()),
                ),
                Event::Wake(i) => (i, self.nodes[i as usize].tick(at)),
                Event::Receive {
                    from,
                    to,
                    ordering,
                    bytes,
                } => {
                    let r = if ordering {
                        self.nodes[to as usize]
                            .receive_ordering(at, self.committee.decode(&bytes).unwrap())
                    } else {
                        self.nodes[to as usize].receive(
                            at,
                            from,
                            self.committee.decode(&bytes).unwrap(),
                        )
                    };
                    (to, r)
                }
            };
            self.effects(id, out.unwrap_or_else(|e| panic!("node {id} at {at}: {e}")));
        }
    }
    fn assert_logs(&self, good: Id, heights: u64) {
        let reference = &self.nodes[good as usize].materialized_batches;
        let ids: BTreeSet<_> = reference
            .iter()
            .map(|m| {
                (
                    m.header.producer,
                    m.header.height,
                    crate::batch::header_digest(&m.header),
                )
            })
            .collect();
        assert_eq!(ids.len(), reference.len());
        assert!(ids
            .iter()
            .all(|(_, _, d)| !self.rejected_fork_ids.contains(d)));
        for node in &self.nodes[good as usize..] {
            assert_eq!(&node.materialized_batches, reference);
            assert_eq!(node.executed, self.nodes[good as usize].executed);
            for i in good..self.nodes.len() as Id {
                let actual: BTreeSet<_> = node
                    .executed
                    .iter()
                    .filter(|e| e.producer == i)
                    .map(|e| e.transaction)
                    .collect();
                let expected: BTreeSet<_> = (1..=heights)
                    .map(|h| transactions(i, h, 1, 1)[0].id)
                    .collect();
                assert_eq!(actual, expected);
            }
        }
    }
}

fn paired_prefix_study(seed: u64, exact: bool) -> Value {
    let mut sim = Simulation::new(4, 36, Links::Jitter(seed), exact, 0);
    sim.compare_constructors = true;
    let heights = 120;
    let step = 1_000;
    let first = 5_000;
    let last = first + (heights - 1) * step;
    for i in 0..4 {
        sim.schedule(0, Event::Start(i));
        for h in 1..=heights {
            sim.schedule(first + (h - 1) * step, Event::Produce(i, h));
        }
    }
    sim.run_to(550_000);
    sim.assert_logs(0, heights);
    // Exclude startup and the final drain. Denominator = every producer in
    // every such opportunity. A named base can lag the previous proposal;
    // separate novel high-water advances from base-relative advances.
    let mut measured = 0;
    let mut unequal = 0;
    let mut advance = 0;
    let mut intermediate = 0;
    let mut novel = 0;
    let mut paired_exact = 0;
    let mut paired_ancestry = 0;
    let mut high = [0; 4];
    for (r, (at, x, pi)) in &sim.proposals {
        for (k, t) in x.targets.iter().enumerate() {
            let endpoints: Vec<_> = pi
                .pool
                .iter()
                .map(|o| &o.body.coordinates[k].checkpoint)
                .collect();
            if *at >= first + 2 * DELAY && *at <= last {
                measured += 1;
                unequal += u64::from(endpoints.iter().any(|s| *s != endpoints[0]));
                advance += u64::from(t.height > x.frontier[k].height);
                intermediate += u64::from(
                    t.height > x.frontier[k].height
                        && endpoints.iter().any(|s| s.height > t.height),
                );
                novel += u64::from(t.height > high[k]);
                let (a, b) = &sim.paired[r];
                paired_ancestry += u64::from(a.targets[k].height > x.frontier[k].height);
                paired_exact += u64::from(b.targets[k].height > x.frontier[k].height);
            }
            high[k] = high[k].max(t.height);
        }
    }
    assert!(measured > 0);
    assert!(paired_ancestry >= paired_exact);
    json!({"seed":seed,"exact":exact,"active_coordinates":measured,"unequal_endpoints":unequal,
        "advanced_from_base":advance,"intermediate_advances":intermediate,"novel_highwater_advances":novel,
        "same_pool_ancestry_advances":paired_ancestry,"same_pool_exact_advances":paired_exact,
        "final_exact_output_batches_per_node":sim.nodes[0].materialized_batches.len()})
}

fn spoiling(k: u32) -> Value {
    let mut sim = Simulation::new(7, 52, Links::Jitter(SEED), false, if k > 0 { 2 } else { 0 });
    sim.spoilers_per_epoch = k;
    let heights = 48;
    let start = 0;
    let interval = 6_000;
    let stop = start + heights * interval;
    for i in 0..7 {
        sim.schedule(28_000, Event::Start(i));
        for h in 1..=heights {
            sim.schedule(start + (h - 1) * interval, Event::Produce(i, h));
        }
    }
    sim.run_to(stop);
    // For every run, measure only producers 2..6 on the same five honest
    // observers. Exclude partial catch-up after the input cutoff from goodput.
    let in_window: Vec<_> = sim.nodes[2..]
        .iter()
        .map(|n| n.executed.iter().filter(|tx| tx.producer >= 2).count())
        .collect();
    sim.run_to(640_000);
    sim.assert_logs(2, heights);
    let first_honest = sim
        .proposals
        .iter()
        .find(|(_, (_, x, _))| x.targets[2..].iter().any(|t| t.height > 0))
        .map(|(r, _)| r)
        .unwrap();
    let primary_forks_materialized = sim.nodes[2]
        .materialized_batches
        .iter()
        .filter(|b| sim.forks.contains(&(b.header.producer, b.header.height)))
        .count();
    let mut honest_by_round = BTreeMap::<u64, usize>::new();
    for tx in sim.nodes[2].executed.iter().filter(|tx| tx.producer >= 2) {
        *honest_by_round.entry(tx.round).or_default() += 1;
    }
    json!({"active_spoilers_per_epoch":k,"distinct_faulty_ids":sim.faulty_producers,
        "withheld_identity_count":sim.withheld.len(),"forked_identity_count":sim.forks.len(),
        "forked_primary_materialized":primary_forks_materialized,
        "minority_fork_batches_materialized":0,"first_honest_nonempty_proposal_round":first_honest,
        "honest_outputs_at_input_cutoff_by_honest_validator":in_window,"honest_outputs_by_round":honest_by_round,
        "offered_honest_batches":5*heights,"drained_honest_batches_per_honest_validator":5*heights,
        "unique_output_batches_per_honest_validator":sim.nodes[2].materialized_batches.len()})
}

fn matrix() -> [[u64; 4]; 4] {
    let evidence: Value = serde_json::from_str(include_str!(
        "../../../../benchmarks/results/delta-wan-2026-11-18/network-matrix.json"
    ))
    .unwrap();
    let mut rtt = [[0; 4]; 4];
    for row in evidence["directed_rtt"].as_array().unwrap() {
        rtt[row["from"].as_u64().unwrap() as usize][row["to"].as_u64().unwrap() as usize] =
            (row["median_ms"].as_f64().unwrap() * 1_000.0).round() as u64;
    }
    std::array::from_fn(|i| {
        std::array::from_fn(|j| {
            if i == j {
                1_000
            } else {
                (rtt[i][j] + rtt[j][i]) / 4
            }
        })
    })
}

fn healthy_scale(n: Id, links: Links, schedule: ReportSchedule) -> Value {
    let rounds = 8;
    let mut sim = Simulation::new(n, rounds, links, false, 0);
    let start = 2 * links.maximum();
    for id in 0..n {
        sim.nodes[id as usize]
            .configure_report_schedule(schedule)
            .unwrap();
        sim.schedule(0, Event::Produce(id, 1));
        sim.schedule(start, Event::Start(id));
    }
    let mut stop = start;
    // Finish the observations for precisely the finite opportunities supplied.
    while sim.commits.len() < n as usize * sim.rounds as usize
        || sim
            .nodes
            .iter()
            .any(|n| n.materialized_batches.len() != sim.nodes.len())
    {
        stop += links.maximum();
        assert!(stop < 30 * links.maximum());
        sim.run_to(stop);
    }
    sim.assert_logs(0, 1);
    assert_eq!(sim.fetches, 0);
    let mut rows = Vec::new();
    for round in 1..=rounds {
        let leader = ((round - 1) % u64::from(n)) as Id;
        let node = &sim.nodes[leader as usize];
        let proposal = sim.proposals[&round].0;
        let commits: Vec<_> = (0..n)
            .map(|i| sim.commits[&(i, round)] - proposal)
            .collect();
        let entry = sim.entries[&(leader, round)];
        let input = node.input_ready[&round];
        if schedule == ReportSchedule::Admission {
            assert_eq!(sim.reports[&round], entry);
            assert!(input - entry <= 2 * links.maximum());
        }
        rows.push(json!({"round":round,"leader":leader,"leader_entry_us":entry,
            "report_us":sim.reports[&round],"input_ready_us":input,"proposal_us":proposal,
            "input_minus_entry_us":i128::from(input)-i128::from(entry),
            "aligned_at_proposal":(0..n).all(|i|sim.entries[&(i,round)]<=proposal),
            "min_direct_after_proposal_us":commits.iter().min(),"max_direct_after_proposal_us":commits.iter().max()}));
    }
    let max_delay = links.maximum();
    assert!(rows
        .iter()
        .all(|r| r["max_direct_after_proposal_us"].as_u64().unwrap()
            <= if r["aligned_at_proposal"] == true {
                3 * max_delay
            } else {
                5 * max_delay
            }));
    if matches!(links, Links::Flat) {
        for r in 2..=rounds {
            assert_eq!(sim.proposals[&r].0 - sim.proposals[&(r - 1)].0, DELAY);
        }
    }
    json!({"nodes":n,"link_model":if matches!(links,Links::Flat){"uniform_10ms"}else{"nov18_four_region"},
        "report_policy":schedule,"unique_payloads":n,"bound_us":5*max_delay,"max_one_way_us":max_delay,"fetches":sim.fetches,"rounds":rows})
}

fn save(name: &str, values: Value) {
    if let Ok(path) = std::env::var(name) {
        let mut bytes = serde_json::to_vec_pretty(&values).unwrap();
        bytes.push(b'\n');
        std::fs::write(path, bytes).unwrap();
    }
}

#[test]
#[ignore = "signed-core prefix ablation and rotating-fault comparison"]
fn report_prefix_ablation() {
    let mut f1 = Vec::new();
    for seed in [SEED, 897, 2026] {
        for exact in [false, true] {
            f1.push(paired_prefix_study(seed, exact));
        }
    }
    let f3: Vec<_> = (0..=2).map(spoiling).collect();
    save(
        "DELUGI_PREFIX_REPORT",
        json!({"endpoint_ablation":f1,"rotating_spoilers":f3}),
    );
}

#[test]
#[ignore = "signed-core four-region scaling with 16 and 40 validators"]
fn report_scale() {
    let mut runs = Vec::new();
    for n in [16, 40] {
        for links in [Links::Flat, Links::Regions(matrix())] {
            runs.push(healthy_scale(n, links, ReportSchedule::Pipeline));
            runs.push(healthy_scale(n, links, ReportSchedule::Admission));
        }
    }
    save(
        "DELUGI_SCALE_REPORT",
        json!({"region_one_way_us":matrix(),"healthy_runs":runs}),
    );
}

#[test]
fn advancing_exact_ablation_rejects_unequal_endpoints_but_keeps_current_empty_proofs() {
    let committee = Committee::new(
        [91; 32],
        (0..4).map(|id| wire::fixture_key(id).public).collect(),
    )
    .unwrap();
    let mut cfg = AvailabilityConfig::new(committee.clone(), 8).unwrap();
    let base = genesis_binding(&cfg.mmr, 1, 4);
    let mut source = BatchStore::new(committee.clone(), 8).unwrap();
    let chain: Vec<_> = (1..=3)
        .map(|h| source.produce(&wire::fixture_key(0), 0, vec![h]).unwrap())
        .collect();
    let mut pool = Vec::new();
    for id in 0..3 {
        let mut observer = BatchStore::new(committee.clone(), 8).unwrap();
        for record in chain.iter().take(id as usize + 1) {
            observer.receive(record.clone()).unwrap();
        }
        pool.push(
            cfg.observe(&base, &mut observer, &wire::fixture_key(id), id)
                .unwrap(),
        );
    }
    for (exact, height) in [(false, 2), (true, 0)] {
        cfg.horizontal_exact = exact;
        let (value, witness) = cfg.build_all_current(&base, &pool, &source).unwrap();
        let x: Descriptor = committee.decode(&value).unwrap();
        let pi: AvailabilityProof = committee.decode(&witness).unwrap();
        assert_eq!(x.targets[0].height, height);
        assert_eq!(pi.pool, pool);
        assert!(pi
            .coordinates
            .iter()
            .all(|wa| matches!(wa, WeakAvailability::Witnesses { .. })));
        assert!(cfg.q(1, &value, &witness));
    }
}

#[test]
#[ignore = "native Delugi commit boundary under matched original-copy omission"]
fn report_sparse_omission() {
    let n = 16;
    let heights = 24;
    let mut rows = Vec::new();
    for omit in [false, true] {
        let mut sim = Simulation::new(n, 32, Links::Flat, false, 0);
        sim.sparse_mask = Some(omit);
        for id in 0..n {
            sim.schedule(0, Event::Start(id));
            for h in 1..=heights {
                sim.schedule((h - 1) * DELAY, Event::Produce(id, h));
            }
        }
        sim.run_to(40 * DELAY);
        sim.assert_logs(0, heights);
        let mut duration = Vec::new();
        for round in 1..=heights {
            let sent = sim.proposals[&round].0;
            for id in 0..n {
                duration.push(sim.commits[&(id, round)] - sent);
            }
        }
        duration.sort_unstable();
        assert_eq!(sim.sparse_eligible, 360);
        assert_eq!(sim.sparse_drops.len(), if omit { 6 } else { 0 });
        let original_missing = sim
            .sparse_drops
            .iter()
            .filter(|(h, id)| {
                sim.nodes[*id as usize]
                    .executed
                    .iter()
                    .any(|e| e.producer == 0 && e.height == *h)
            })
            .count();
        assert_eq!(original_missing, sim.sparse_drops.len());
        rows.push(json!({"omit":omit,"nodes":n,"faulty_senders":u64::from(omit),"eligible_original_copies":sim.sparse_eligible,
            "omitted_height_recipient_pairs":sim.sparse_drops,"model_one_way_ms":10,"timeout_bound_ms":50,
            "fetch_effects":sim.fetches,"materialized_omitted_at_intended_recipients":original_missing,
            "leader_receiver_pairs":duration.len(),"direct_after_proposal_us":{"p50":duration[(duration.len()-1)/2],
            "p99":duration[(duration.len()*99).div_ceil(100)-1],"max":duration.last(),
            "mean":duration.iter().sum::<u64>() as f64/duration.len() as f64},
            "unique_materialized_batches_per_node":sim.nodes[0].materialized_batches.len()}));
    }
    save("DELUGI_SPARSE_REPORT", json!({"runs":rows}));
}
