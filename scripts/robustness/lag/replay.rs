//! Appendix D signed ordering replay. Run via run.py in an isolated workspace.
//! This test supplies each immutable ordering input one hop after local entry.
//! The signed Rust engine decides when the remaining guards have been met.
use delugi_core::{
    replica::{Effect, Exclusion, OrderingSchedule, Replica},
    scanner::{self, Status},
    wire::{
        self, Committee, Digest, Id, Kind, Message, ResourceProfile, GENESIS_HISTORY_ROUNDS as L,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufWriter, Write},
    path::Path,
    rc::Rc,
};

const N: Id = 31;
const F: Id = (N - 1) / 3;
const J: u64 = N as u64 + 1; // a complete warm rotation before the injected failure
const HOP: u64 = 10;
const BOUND: u64 = 100;

fn leader(r: u64) -> Id {
    ((r - 1) % N as u64) as Id
}
fn hex(d: &Digest) -> String {
    d.iter().map(|v| format!("{v:02x}")).collect()
}
fn output(root: &Path, name: &str) -> BufWriter<File> {
    BufWriter::new(File::create_new(root.join(name)).unwrap())
}

enum Event {
    Start,
    Wake,
    Input(u64),
    Receive(Rc<Message>),
}

type Times = BTreeMap<(Id, u64), u64>;

struct Trial {
    committee: Committee,
    nodes: Vec<Replica>,
    faulty: BTreeSet<Id>,
    correct: Vec<Id>,
    selective: bool,
    muted: bool,
    voters: BTreeSet<Id>,
    queue: BTreeMap<(u64, u64), (Id, Event)>,
    now: u64,
    serial: u64,
    entry: Times,
    commit: Times,
    delivered: Times,
    no_vote_skip: Times,
    events: BufWriter<File>,
}

impl Trial {
    fn new(root: &Path, selective: bool) -> Self {
        let faulty: BTreeSet<_> = (0..if selective { F } else { 1 })
            .map(|k| leader(J + u64::from(k) * L))
            .collect();
        assert_eq!(faulty.len(), if selective { F as usize } else { 1 });
        let correct: Vec<_> = (0..N).filter(|id| !faulty.contains(id)).collect();
        let mut committee = Committee::with_profile(
            wire::hash(&("Appendix-D", selective)),
            (0..N).map(|id| wire::fixture_key(id).public).collect(),
            ResourceProfile::Complete32MibN31V1,
        )
        .unwrap();
        committee.bind_recovery("recovery", BOUND, 4);
        assert_eq!(wire::MAX_ROUND.checked_add(L), Some(u64::MAX));
        let budget = committee.input_budget();
        assert!(budget > 9 && budget < committee.max_wire_bytes());
        assert!(committee
            .validate_input_size(&vec![0; budget], &[0])
            .is_err());
        let nodes = (0..N)
            .map(|id| {
                let mut node = Replica::new(
                    committee.clone(),
                    id,
                    wire::fixture_key(id),
                    BOUND,
                    BTreeMap::new(),
                    |r, x, pi| x == r.to_le_bytes() && pi == [1],
                );
                node.configure_ordering(OrderingSchedule::Recovery).unwrap();
                node
            })
            .collect();
        let name = if selective { "distance" } else { "silence" };
        let mut events = output(root, &format!("{name}.csv"));
        writeln!(events, "ms,replica,event,round,leader,digest").unwrap();
        let mut profile = output(root, &format!("{name}.profile"));
        writeln!(profile,"configuration={} n={N} f={F} lag={L} j={J} faulty={faulty:?} budget={budget} max_round={}", hex(&committee.context.configuration),wire::MAX_ROUND).unwrap();
        let mut t = Self {
            committee,
            nodes,
            faulty,
            correct,
            selective,
            muted: false,
            voters: BTreeSet::new(),
            queue: BTreeMap::new(),
            now: 0,
            serial: 0,
            entry: Times::new(),
            commit: Times::new(),
            delivered: Times::new(),
            no_vote_skip: Times::new(),
            events,
        };
        for id in 0..N {
            t.insert(0, id, Event::Start);
        }
        t
    }
    fn insert(&mut self, at: u64, id: Id, event: Event) {
        self.serial += 1;
        self.queue.insert((at, self.serial), (id, event));
    }
    fn record(&mut self, id: Id, kind: &str, r: u64, digest: Option<Digest>) {
        writeln!(
            self.events,
            "{},{},{},{},{},{}",
            self.now,
            id,
            kind,
            r,
            leader(r),
            digest.as_ref().map(hex).unwrap_or_default()
        )
        .unwrap();
    }
    fn send(&mut self, id: Id, to: Option<Id>, message: Message) {
        let disclose = matches!(&message, Message::Propose(p) if p.header.body.round == J);
        if disclose {
            assert!(self.selective && !self.muted && id == leader(J));
            self.muted = true;
        }
        if self.muted && self.faulty.contains(&id) && !disclose {
            return;
        }
        let (tag, r, d) = match &message {
            Message::Propose(p) => {
                let h = &p.header.body;
                assert_eq!(id, leader(h.round));
                assert_eq!(h.entries.horizon, h.round.saturating_sub(L));
                ("PROPOSE", h.round, Some(wire::proposal_digest(h)))
            }
            Message::Vote { vote, .. } => {
                if vote.body.round == J {
                    assert!(self.voters.insert(id));
                }
                ("VOTE", vote.body.round, vote.body.digest)
            }
            Message::Cer(s) => ("CER", s.body.round, s.body.digest),
            Message::Prog(s) => ("PROG", s.body.round, None),
            Message::Closed(s) => (
                if s.body.kind == Kind::ClosedNoVote {
                    "NO-VOTE"
                } else {
                    "CLOSED"
                },
                s.body.round,
                None,
            ),
            Message::History3(h) => {
                let tip = &h.header.body;
                assert_eq!(to, Some(leader(tip.horizon + L)));
                assert!(tip.positives.len() <= L as usize);
                ("HISTORY", tip.horizon, None)
            }
        };
        self.record(id, tag, r, d);
        // Canonical bounded wire round-trip once per broadcast. Every receiver
        // still performs the normal full verification in Replica::receive.
        let encoded = self.committee.encode(&message).unwrap();
        let msg = Rc::new(self.committee.decode::<Message>(&encoded).unwrap());
        let recipients: Vec<_> = if disclose {
            self.correct
                .iter()
                .take((F + 1) as usize)
                .copied()
                .collect()
        } else if let Some(peer) = to {
            vec![peer]
        } else {
            (0..N).collect()
        };
        for peer in recipients {
            // Self-delivery is already drained inside Replica::settle.
            if peer != id && !(self.muted && self.faulty.contains(&peer)) {
                self.insert(self.now + HOP, peer, Event::Receive(msg.clone()));
            }
        }
    }
    fn step(&mut self, id: Id, e: Event) {
        if self.muted && self.faulty.contains(&id) {
            return;
        }
        let node = &mut self.nodes[id as usize];
        let effects = match e {
            Event::Start => node.start(self.now),
            Event::Wake => node.tick(self.now),
            Event::Input(r) => node.supply_input(self.now, r, r.to_le_bytes().to_vec(), vec![1]),
            Event::Receive(msg) => node.receive(self.now, Rc::unwrap_or_clone(msg)),
        }
        .unwrap();
        for effect in effects {
            match effect {
                Effect::Send { to, message } => self.send(id, to, message),
                Effect::Wake { at } => self.insert(at, id, Event::Wake),
                Effect::DirectCommit { round, digest } => {
                    assert!(self.commit.insert((id, round), self.now).is_none());
                    self.record(id, "direct", round, Some(digest));
                }
                Effect::Deliver(d) => {
                    assert!(self.delivered.insert((id, d.round), self.now).is_none());
                    self.record(id, "release", d.round, Some(d.digest));
                }
                Effect::Notice { kind, round } => {
                    self.record(id, &kind, round, None);
                    match kind.as_str() {
                        "admission" => {
                            if round == J && !self.selective {
                                self.muted = true;
                            }
                            assert!(self.entry.insert((id, round), self.now).is_none());
                            if leader(round) == id {
                                self.insert(self.now + HOP, id, Event::Input(round));
                            }
                        }
                        "no_vote_skip" => {
                            self.no_vote_skip.insert((id, round), self.now);
                        }
                        "rejected_proposal_body" => panic!("invalid replay proposal"),
                        _ => {}
                    }
                }
            }
        }
    }
    fn run(&mut self) {
        loop {
            // Finish the entire timestamp before observing either endpoint.
            let (&(now, _), _) = self.queue.first_key_value().expect("execution stopped");
            self.now = now;
            assert!(
                now < 1_000_000 && self.serial < 10_000_000,
                "no convergence"
            );
            while self
                .queue
                .first_key_value()
                .is_some_and(|(&(at, _), _)| at == now)
            {
                let (_, (id, e)) = self.queue.pop_first().unwrap();
                self.step(id, e);
            }
            if self.correct.iter().all(|&id| {
                if self.selective {
                    self.nodes[id as usize].statuses().get(&J) == Some(&Status::Skip)
                } else {
                    self.delivered.contains_key(&(id, J + 1))
                        && (1..L).all(|i| self.commit.contains_key(&(id, J + i)))
                }
            }) {
                break;
            }
        }
        assert!(self.muted);
        for &id in &self.correct {
            assert_eq!(self.entry[&(id, J)], (J - 1) * HOP);
            assert!(!self.commit.contains_key(&(id, J)));
            assert!(self.delivered.contains_key(&(id, J - 1)));
            if self.selective {
                assert!(self.nodes[id as usize].exclusion_proof(J).is_none());
            } else {
                assert!(matches!(
                    self.nodes[id as usize].exclusion_proof(J),
                    Some(Exclusion::Strict(_))
                ));
            }
        }
        if self.selective {
            assert_eq!(
                self.voters,
                self.correct
                    .iter()
                    .take((F + 1) as usize)
                    .copied()
                    .collect()
            );
        } else {
            assert!(self.voters.is_empty());
        }
        self.events.flush().unwrap();
    }
    fn measure_independent(&self, root: &Path) -> (usize, u64) {
        let mut commits = output(root, "commits.csv");
        writeln!(commits, "lag,observer,i,commit_ms,release_ms,strict_before").unwrap();
        let mut observer_rows = BTreeSet::new();
        for &id in &self.correct {
            let entry = self.entry[&(id, J)];
            let release = self.delivered[&(id, J + 1)] - entry;
            assert_eq!(self.no_vote_skip[&(id, J)], entry + release);
            let mut before = 0;
            for i in 1..L {
                let direct = self.commit[&(id, J + i)] - entry;
                let earlier = usize::from(direct < release);
                before += earlier;
                writeln!(commits, "{L},{id},{i},{direct},{release},{earlier}").unwrap();
                assert_eq!(direct, (i + 4) * HOP, "aligned prediction failed");
            }
            assert_eq!(release, 2 * BOUND + 3 * HOP, "mute prediction failed");
            observer_rows.insert((before, release));
        }
        assert_eq!(observer_rows.len(), 1);
        observer_rows.pop_first().unwrap()
    }
    fn measure_distance(&self, root: &Path) -> u64 {
        let mut csv = output(root, "scan.csv");
        writeln!(csv, "lag,observer,target,horizon,status").unwrap();
        let mut evidence = output(root, "mature.bin");
        let mut maximum = 0;
        for &id in &self.correct {
            let replica = &self.nodes[id as usize];
            let mut direct = BTreeMap::new();
            let mut headers = BTreeMap::new();
            for (header, value, proof) in
                replica.direct_certificates_before(replica.current_round() + 1)
            {
                self.committee.verify_header(&header).unwrap();
                let d = wire::proposal_digest(&header.body);
                let r = header.body.round;
                assert_eq!(self.committee.hash(&value), header.body.value_hash);
                let mut signers = BTreeSet::new();
                for cer in &proof {
                    self.committee.verify_statement(cer).unwrap();
                    assert_eq!(
                        (cer.body.kind, cer.body.round, cer.body.digest),
                        (Kind::Cer, r, Some(d))
                    );
                    assert!(signers.insert(cer.signer));
                }
                assert_eq!(signers.len(), (N - F) as usize);
                let bytes = self.committee.encode(&(id, &header, value, proof)).unwrap();
                evidence
                    .write_all(&(bytes.len() as u64).to_le_bytes())
                    .unwrap();
                evidence.write_all(&bytes).unwrap();
                assert!(direct.insert(r, d).is_none());
                headers.insert((r, d), header);
            }
            // Every possible anchor in this trace is an honest direct commit.
            // No faulty slot has a vote quorum. No forward shortcuts are used.
            let last = *direct.keys().next_back().unwrap();
            for r in J..=last {
                assert_eq!(direct.contains_key(&r), !self.faulty.contains(&leader(r)));
            }
            let mut first = None;
            for horizon in J..=last {
                let state = scanner::scan(horizon, &direct, &headers)[&J];
                assert_ne!(state, Status::Commit([0; 32]));
                let status = match state {
                    Status::Undecided => {
                        assert!(first.is_none());
                        "undecided"
                    }
                    Status::Skip => {
                        first.get_or_insert(horizon);
                        "skip"
                    }
                    Status::Commit(_) => panic!("the selectively disclosed proposal cannot commit"),
                };
                writeln!(csv, "{L},{id},{J},{horizon},{status}").unwrap();
            }
            maximum = maximum.max(first.expect("mature scan failed") - J);
        }
        assert_eq!(maximum, u64::from(F) * L, "tight horizon mismatch");
        maximum
    }
}

fn main() {
    let root = std::path::PathBuf::from(std::env::args_os().nth(1).unwrap());
    std::fs::create_dir(&root).unwrap();
    let (before, release) = {
        let mut trial = Trial::new(&root, false);
        trial.run();
        trial.measure_independent(&root)
    };
    let mut trial = Trial::new(&root, true);
    trial.run();
    let distance = trial.measure_distance(&root);
    let mut summary = output(&root, "summary.csv");
    writeln!(
        summary,
        "lag,n,f,independent,strict_before,release_ms,distance,expected_distance"
    )
    .unwrap();
    writeln!(
        summary,
        "{L},{N},{F},{},{before},{release},{distance},{}",
        L - 1,
        u64::from(F) * L
    )
    .unwrap();
    println!(
        "lag {L}, {before}/{} before {release} ms, worst horizon {distance}",
        L - 1
    );
}
