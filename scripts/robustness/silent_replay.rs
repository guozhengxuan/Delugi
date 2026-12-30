//! Warm, single silent leader, signed ordering replay. See silent_replay.py.
//! Virtual time is in ms. All timestamps come from the protocol's own effects.
//! Self delivery is internal to each engine. Every remote packet takes one hop.
use delugi_core::{
    availability::AvailabilityConfig,
    composed::{self, Effect, Node},
    end_to_end::transactions,
    replica::{Effect as Ordering, Exclusion, OrderingSchedule},
    wire::{self, Digest, Id, Message},
};
use delugi_moonshot::{
    consensus::{CommitProof, MoonshotEngine, OutboundTarget},
    types::{hex_encode, Committee, Proposal, ValidatorKeypair, WireMessage},
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::rc::Rc;

const HOP: u64 = 10;
const J: u64 = 6;
const MUTED: Id = (J - 1) as Id;
// Freeze the future leader while the previous rounds still have a quorum.
// No in-flight packet from before the fault is withdrawn.
const MUTE_AT: u64 = (J - 3) * HOP;
const CHUNK: u64 = 4;
const DELUGI: &str = "Delugi";

fn marker(offset: u64) -> Vec<u8> {
    wire::encode(&transactions(0, offset, 1, 8)).unwrap()
}

#[derive(Clone, Copy)]
struct Case {
    n: Id,
    silent: bool,
    bound: u64,
}
impl Case {
    fn observers(self) -> impl Iterator<Item = Id> {
        (0..self.n).filter(move |id| !self.silent || *id != MUTED)
    }
    fn scenario(self) -> &'static str {
        if self.silent {
            "silent"
        } else {
            "healthy"
        }
    }
}

enum Event {
    Start,
    Input(u64),
    Tick,
    Expire(u64, u64),
    Receive(Id, u8, Rc<Vec<u8>>),
}

struct Run {
    cfg: Case,
    name: &'static str,
    events: BTreeMap<(u64, u64), (Id, Event)>,
    serial: u64,
    now: u64,
    times: BTreeMap<(Id, u64, &'static str), u64>,
    first: BTreeMap<u64, (u64, Digest, &'static str)>,
    commits: BTreeMap<(Id, u64), Digest>,
    log: String,
    archive: BufWriter<File>,
}

impl Run {
    fn new(cfg: Case, name: &'static str, tag: &str, dir: &Path) -> Self {
        let file = dir.join(format!(
            "{tag}-n{}-{}-d{}.bin",
            cfg.n,
            cfg.scenario(),
            cfg.bound
        ));
        let mut r = Self {
            cfg,
            name,
            events: BTreeMap::new(),
            serial: 0,
            now: 0,
            times: BTreeMap::new(),
            first: BTreeMap::new(),
            commits: BTreeMap::new(),
            log: String::new(),
            archive: BufWriter::new(File::create_new(file).unwrap()),
        };
        for id in 0..cfg.n {
            r.put(0, id, Event::Start);
        }
        r
    }
    fn put(&mut self, at: u64, id: Id, event: Event) {
        assert!(at >= self.now);
        self.serial += 1;
        self.events.insert((at, self.serial), (id, event));
    }
    fn next(&mut self) -> (Id, Event) {
        loop {
            let ((at, _), (id, event)) = self.events.pop_first().expect("stalled replay");
            assert!(
                at < 10 * self.cfg.bound + 50 * HOP && self.serial < 2_000_000,
                "event loop did not finish, now={at}"
            );
            self.now = at;
            if !(self.cfg.silent && id == MUTED && at >= MUTE_AT) {
                return (id, event);
            }
        }
    }
    // Framed archive: event time LE u64, sender and destination LE u32
    // (u32::MAX for multicast), family byte and payload length LE u32.
    // Family 0 Delugi ordering, 1 Delugi dissemination, 2 Commit Moonshot.
    fn send(&mut self, from: Id, to: Option<Id>, family: u8, bytes: Vec<u8>) {
        self.archive.write_all(&self.now.to_le_bytes()).unwrap();
        self.archive.write_all(&from.to_le_bytes()).unwrap();
        self.archive
            .write_all(&to.unwrap_or(Id::MAX).to_le_bytes())
            .unwrap();
        self.archive.write_all(&[family]).unwrap();
        self.archive
            .write_all(&u32::try_from(bytes.len()).unwrap().to_le_bytes())
            .unwrap();
        self.archive.write_all(&bytes).unwrap();
        let bytes = Rc::new(bytes);
        for dst in 0..self.cfg.n {
            if dst != from && (to.is_none() || to == Some(dst)) {
                self.put(
                    self.now + HOP,
                    dst,
                    Event::Receive(from, family, bytes.clone()),
                );
            }
        }
    }
    fn event(&mut self, id: Id, round: u64, kind: &'static str, digest: Option<Digest>) {
        assert!(
            self.times.insert((id, round, kind), self.now).is_none(),
            "duplicate {id} {round} {kind}"
        );
        self.log.push_str(&format!(
            "{},{},{HOP},{},{},{J},{id},{round},{},{kind},{}\n",
            self.cfg.n,
            self.cfg.scenario(),
            self.cfg.bound,
            self.name,
            self.now,
            digest.map(|d| hex_encode(&d)).unwrap_or_default()
        ));
    }
    fn proposed(&mut self, id: Id, round: u64, digest: Digest, mode: &'static str) {
        assert_eq!(id, ((round - 1) % u64::from(self.cfg.n)) as Id);
        assert!(!(self.cfg.silent && round == J));
        self.first.entry(round).or_insert((self.now, digest, mode));
        self.event(id, round, mode, Some(digest));
    }
    fn committed(&mut self, id: Id, round: u64, digest: Digest, proof: &'static str) {
        assert!(self.commits.insert((id, round), digest).is_none());
        self.event(id, round, "commit", Some(digest));
        self.event(id, round, proof, Some(digest));
    }
    fn released(&mut self, id: Id, round: u64, digest: Digest) {
        assert_eq!(self.commits.get(&(id, round)), Some(&digest));
        let prior = if self.cfg.silent && round == J + 1 {
            J - 1
        } else {
            round - 1
        };
        assert!(prior == 0 || self.times.contains_key(&(id, prior, "release")));
        self.event(id, round, "release", Some(digest));
    }
    fn done(&self) -> bool {
        self.cfg
            .observers()
            .all(|id| self.times.contains_key(&(id, J + 2, "release")))
    }
    fn finish(mut self) -> (String, String) {
        self.archive.flush().unwrap();
        let cfg = self.cfg;
        let time = |id, r, k| self.times[&(id, r, k)];
        let start = time(0, J, "enter");
        for id in cfg.observers() {
            assert_eq!(time(id, J, "enter"), start, "unaligned view entry");
            assert_eq!(self.commits.contains_key(&(id, J)), !cfg.silent);
            assert!(self.commits.contains_key(&(id, J - 1)));
        }
        let last = |r, k| cfg.observers().map(|id| time(id, r, k)).max().unwrap();
        let mut summary = String::new();
        for offset in [1, 2] {
            let r = J + offset;
            let &(propose, digest, mode) = self.first.get(&r).unwrap();
            let commit = last(r, "commit");
            let release = last(r, "release");
            assert!(propose <= commit && commit <= release);
            let survived = cfg.observers().all(|id| self.commits[&(id, r)] == digest);
            assert!(
                survived,
                "unexpected changed parent in a healthy or fully silent view"
            );
            let proof = if cfg.silent && self.name == DELUGI {
                (last(J, "no_vote_skip") - start).to_string()
            } else {
                String::new()
            };
            summary.push_str(&format!(
                "{},{},{HOP},{},{},{J},{offset},{},{},{},{proof},{mode},{survived}\n",
                cfg.n,
                cfg.scenario(),
                cfg.bound,
                self.name,
                propose as i64 - start as i64,
                commit - start,
                release - start
            ));
        }
        (summary, self.log)
    }
}

fn delugi(cfg: Case, dir: &Path) -> (String, String) {
    let mut run = Run::new(cfg, DELUGI, "delugi", dir);
    let schedule = OrderingSchedule::Recovery;
    let mut committee = wire::Committee::with_profile(
        [91; 32],
        (0..cfg.n).map(|id| wire::fixture_key(id).public).collect(),
        wire::ResourceProfile::Complete32MibN31V1,
    )
    .unwrap();
    committee.bind_recovery(schedule.recovery_tag().unwrap(), cfg.bound, CHUNK);
    let av = AvailabilityConfig::new(committee.clone(), CHUNK).unwrap();
    let mut nodes: Vec<_> = (0..cfg.n)
        .map(|id| {
            let mut node = Node::new(
                committee.clone(),
                id,
                wire::fixture_key(id),
                cfg.bound,
                av.clone(),
                CHUNK,
            )
            .unwrap();
            node.ordering.configure_ordering(schedule).unwrap();
            node.set_construction_round_limit(J + 2).unwrap();
            node
        })
        .collect();
    // Producer 0 sends two marker batches one hop before the corresponding
    // successor's entry. Earlier observations can see that new tip locally
    // but do not yet have f+1 matching observations. All data is ready for
    // the target OBS. Propagation, Q validation and output use the live core.
    for i in [1, 2] {
        run.put((J + i - 2) * HOP - 1, 0, Event::Input(i));
    }
    while !run.done() {
        let (id, event) = run.next();
        let node = &mut nodes[id as usize];
        let act = match event {
            Event::Start => node.start(run.now),
            Event::Input(i) => node.produce(run.now, marker(i)),
            Event::Tick => node.tick(run.now),
            Event::Receive(_, 0, bytes) => {
                node.receive_ordering(run.now, committee.decode(&bytes).unwrap())
            }
            Event::Receive(from, 1, bytes) => {
                node.receive(run.now, from, committee.decode(&bytes).unwrap())
            }
            _ => unreachable!(),
        }
        .unwrap();
        for e in act {
            match e {
                Effect::Ordering(Ordering::Send { to, message }) => {
                    match &message {
                        Message::Propose(p) => run.proposed(
                            id,
                            p.header.body.round,
                            wire::proposal_digest(&p.header.body),
                            "propose",
                        ),
                        Message::Prog(s) => run.event(id, s.body.round, "prog", None),
                        Message::Vote { vote, .. } => {
                            run.event(id, vote.body.round, "vote", vote.body.digest)
                        }
                        Message::Cer(s) => run.event(id, s.body.round, "cer", s.body.digest),
                        _ => {}
                    }
                    run.send(id, to, 0, committee.encode(&message).unwrap());
                }
                Effect::Ordering(Ordering::Notice { round, kind }) => {
                    let k = match kind.as_str() {
                        "admission" => "enter",
                        "mute_expiry" => "mute_expiry",
                        "no_cer" => "no_cer",
                        "no_vote_skip" => "no_vote_skip",
                        _ => continue,
                    };
                    run.event(id, round, k, None);
                }
                Effect::Ordering(Ordering::Wake { at }) => run.put(at, id, Event::Tick),
                Effect::Ordering(Ordering::DirectCommit { round, digest }) => {
                    run.committed(id, round, digest, "direct")
                }
                Effect::Ordering(Ordering::Deliver(d)) => run.released(id, d.round, d.digest),
                Effect::Send { to, message } => {
                    assert!(
                        matches!(
                            message,
                            composed::Message::Batch(_) | composed::Message::Observation(_)
                        ),
                        "ready fixture unexpectedly needed repair"
                    );
                    run.send(id, to, 1, committee.encode(&message).unwrap());
                }
                Effect::Trace(_) => {}
            }
        }
    }
    for id in cfg.observers() {
        let node = &nodes[id as usize];
        assert_eq!(node.executed.len(), 2);
        for i in [1, 2] {
            let tx = &node.executed[(i - 1) as usize];
            assert_eq!(
                (tx.round, tx.transaction),
                (J + i, transactions(0, i, 1, 8)[0].id)
            );
            assert_eq!(node.executed_at[&(J + i)], node.ordered_at[&(J + i)]);
        }
        if cfg.silent {
            let snapshot = node.ordering.snapshot();
            let guard = snapshot["recovery"]["mute_deadlines"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["round"] == J)
                .unwrap();
            let wave = guard["wave"].as_u64().unwrap();
            assert_eq!(wave, J + 1);
            assert!(!run.times.contains_key(&(MUTED, wave, "prog")));
            let expiry = run.times[&(id, J, "mute_expiry")];
            assert_eq!(guard["deadline"], expiry);
            assert_eq!(run.times[&(id, J, "no_cer")], expiry);
            assert!(
                matches!(node.ordering.exclusion_proof(J), Some(Exclusion::Strict(s))
                    if s.len() >= cfg.n as usize - (cfg.n as usize-1)/3)
            );
        }
    }
    run.finish()
}

fn moonshot(cfg: Case, dir: &Path, optimized: bool) -> (String, String) {
    let (name, tag) = if optimized {
        ("Commit Moonshot (2Δ/3Δ)", "moon-opt")
    } else {
        ("Commit Moonshot (3Δ)", "moon")
    };
    let mut run = Run::new(cfg, name, tag, dir);
    let keys: Vec<_> = (0..cfg.n)
        .map(|id| ValidatorKeypair::from_seed(id, [id as u8; 32]).unwrap())
        .collect();
    let committee = Committee::new(keys.iter().map(|key| key.public_bytes()).collect()).unwrap();
    let mut nodes: Vec<_> = keys
        .into_iter()
        .enumerate()
        .map(|(id, key)| MoonshotEngine::new(id as u32, committee.clone(), key, 1))
        .collect();
    // Hold unique marker payloads at their designated leaders well before
    // their earliest optimistic send, after the initial leader has proposed.
    for i in [1, 2] {
        run.put(HOP, committee.leader(J + i), Event::Input(i));
    }
    let mut voted = BTreeSet::new();
    while !run.done() {
        let (id, event) = run.next();
        let node = &mut nodes[id as usize];
        let step = match event {
            Event::Start => node.start_view_1(),
            Event::Input(i) => {
                assert!(node.enqueue_transaction(marker(i)));
                continue;
            }
            Event::Receive(from, 2, bytes) => node
                .on_message(from, wire::decode(&bytes).unwrap())
                .unwrap(),
            Event::Expire(v, delay) => {
                if node.current_view != v || (delay == 2 && voted.contains(&(id, v))) {
                    continue;
                }
                run.event(id, v, "expiry", None);
                node.on_view_timeout(v)
            }
            _ => unreachable!(),
        };
        if let Some(view) = step.reset_view_timer_for {
            run.event(id, view, "enter", None);
            // Moonshot Fig. 10 (https://arxiv.org/pdf/2401.01791#page=21).
            // Early expiry is suppressed by an actual prepare vote. The
            // standard deadline stays tied to the original view entry.
            if optimized {
                run.put(run.now + 2 * cfg.bound, id, Event::Expire(view, 2));
            }
            run.put(run.now + 3 * cfg.bound, id, Event::Expire(view, 3));
        }
        for c in step.committed {
            let b = c.block;
            if (J + 1..=J + 2).contains(&b.view) {
                assert_eq!(b.transactions, vec![marker(b.view - J)]);
            }
            let mode = match c.proof {
                CommitProof::Explicit { .. } => "explicit",
                CommitProof::Chained { .. } => "chained",
                _ => "ancestor",
            };
            run.committed(id, b.view, b.id, mode);
            run.released(id, b.view, b.id);
        }
        for env in step.outbound {
            match &env.message {
                WireMessage::Proposal(p) => {
                    let mode = match p {
                        Proposal::Optimistic { .. } => "optimistic",
                        Proposal::Normal { .. } => "normal",
                        Proposal::Fallback { .. } => "fallback",
                    };
                    run.proposed(id, p.view(), p.block().id, mode);
                }
                WireMessage::PrepareVote(v) => {
                    if voted.insert((id, v.view)) {
                        run.event(id, v.view, "vote", Some(v.block_id));
                    }
                }
                WireMessage::Timeout(t) => run.event(id, t.view, "timeout", None),
                _ => {}
            }
            let to = match env.target {
                OutboundTarget::Peer(peer) => Some(peer),
                OutboundTarget::Broadcast => None,
            };
            run.send(id, to, 2, wire::encode(&env.message).unwrap());
        }
    }
    if cfg.silent {
        assert_eq!(run.first[&(J + 1)].2, "fallback");
        for id in cfg.observers() {
            assert!(!voted.contains(&(id, J)));
            assert_eq!(
                run.times[&(id, J, "expiry")] - run.times[&(id, J, "enter")],
                (if optimized { 2 } else { 3 }) * cfg.bound
            );
        }
    }
    run.finish()
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(
        args.len(),
        3,
        "usage: silent_replay OUTPUT_DIRECTORY COMMITTEE_SIZE"
    );
    let dir = Path::new(&args[1]);
    let n = args[2].parse().unwrap();
    assert!(n == 7 || n == 31);
    let mut summary =
        BufWriter::new(File::create_new(dir.join(format!("summary-{n}.csv"))).unwrap());
    let mut trace = BufWriter::new(File::create_new(dir.join(format!("events-{n}.csv"))).unwrap());
    writeln!(summary,"n,case,hop_ms,Delta_ms,protocol,j,successor,propose_ms,commit_ms,release_ms,exclusion_ms,mode,original_survived").unwrap();
    writeln!(
        trace,
        "n,case,hop_ms,Delta_ms,protocol,j,replica,round,time_ms,event,digest"
    )
    .unwrap();
    for bound in [100, 20, 50, 150, 200] {
        for silent in [true, false] {
            let cfg = Case { n, bound, silent };
            for protocol in [0, 1, 2] {
                eprintln!("n={n} Δ={bound} {} engine={protocol}", cfg.scenario());
                let (rows, events) = match protocol {
                    0 => delugi(cfg, dir),
                    1 => moonshot(cfg, dir, false),
                    _ => moonshot(cfg, dir, true),
                };
                write!(summary, "{rows}").unwrap();
                write!(trace, "{events}").unwrap();
                summary.flush().unwrap();
                trace.flush().unwrap();
            }
        }
    }
}
