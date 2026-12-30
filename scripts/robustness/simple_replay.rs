//! Virtual transport for the pinned Opt-Mempool-Simple-IT ordering handlers.
//! Build with simple_replay.py. The Python adapter verifies the pinned hashes,
//! copies the native wire types and aggregators and includes the cut, timeout,
//! DECIDE and ordered-output methods verbatim. No speculative step is added.
//!
//! Each remote transmission takes HOP virtual ms, local delivery is inline.
//! The pinned ordering messages are signature-free. This fixture binds the
//! sender to an authenticated channel and checks identity-bearing messages.
//! Certified tips are ready inputs. We stop at the primary's ordered cut
//! output channel, before payload retrieval or execution.
#![allow(dead_code, unused_imports, unused_variables)]

extern crate self as store;
// Storage is outside this replay. This unreachable type keeps the native error enum intact.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {}
#[macro_use]
mod error;
mod aggregators;
mod leader;
#[allow(non_snake_case)]
mod messages;
mod primary;

use aggregators::*;
use async_recursion::async_recursion;
use bytes::Bytes;
use config::{Authority, Committee, ConsensusAddresses, PrimaryAddresses};
use crypto::{Digest, Hash as _, PublicKey};
use error::{DagError, DagResult};
use futures::stream::FuturesUnordered;
use leader::LeaderElector;
use log::info;
use messages::*;
use primary::PrimaryMessage;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::future::Future;
use std::io::{BufWriter, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::time::{sleep, Duration};

const J: u64 = 6;
const HOP: u64 = 10;
const MULTIPLIER: u64 = 8;
const LABEL: &str = "Opt-Mempool-Simple-IT";

// No network connections. Addresses are deterministic actor identifiers.
#[derive(Default)]
struct Outbox(Vec<(Vec<SocketAddr>, Bytes)>);
impl Outbox {
    async fn broadcast(&mut self, peers: Vec<SocketAddr>, bytes: Bytes) -> Vec<()> {
        self.0.push((peers, bytes));
        Vec::new()
    }
}

// Retain only fields consumed by the native cut handlers. No storage, network
// tasks, GC, payload generation, or transport retries run on the virtual clock.
struct Core {
    name: PublicKey,
    committee: Committee,
    leader_elector: LeaderElector,
    network: Outbox,
    gc_round: u64,
    consensus_cancel_handlers: HashMap<u64, Vec<()>>,
    tx_committer: Sender<ConsensusMessage>,
    current_certified_tips: HashMap<PublicKey, Proposal>,
    cut_vote_aggregators: HashMap<Digest, CutVoteAggregator>,
    timeouts_aggregators: HashMap<u64, TimeoutAggregator>,
    timeout_accept_aggregators: HashMap<u64, TimeoutAcceptAggregator>,
    cut_proposals: HashMap<Digest, CutProposal>,
    pending_cut_children: HashMap<Digest, Vec<CutProposal>>,
    cut_parents: HashMap<Digest, Digest>,
    cut_round_by_id: HashMap<Digest, u64>,
    leader_cut_by_round: HashMap<u64, Digest>,
    cut_certificates: HashMap<u64, CutCertificate>,
    decide_aggregators: HashMap<(u64, Digest), DecideAggregator>,
    decides_by_round: HashMap<u64, Decide>,
    voted_cut_rounds: HashSet<u64>,
    proposed_cut_rounds: HashSet<u64>,
    sent_decide_rounds: HashSet<u64>,
    sent_commit_rounds: HashSet<u64>,
    sent_timeouts: HashSet<u64>,
    sent_timeout_accepts: HashSet<u64>,
    crash_author: Option<PublicKey>,
    crash_on_proposal: u64,
    crash_duration: u64,
    cut_proposal_count: u64,
    crash_triggered: bool,
    certified_timed_out: HashSet<u64>,
    scheduled_cut_timers: HashSet<u64>,
    cut_timer_futures: FuturesUnordered<Pin<Box<dyn Future<Output = u64> + Send>>>,
    cut_round: u64,
    highest_certified_cut: Digest,
    timeout_delay: u64,
}

include!("native.rs");

fn key(id: usize) -> PublicKey {
    PublicKey([id as u8 + 1; 32])
}

fn committee(n: usize) -> Committee {
    let authorities = (0..n)
        .map(|id| {
            let address = SocketAddr::from(([127, 0, 0, 1], 10000 + id as u16));
            (
                key(id),
                Authority {
                    node_id: Some(id),
                    stake: 1,
                    primary: PrimaryAddresses {
                        primary_to_primary: address,
                        worker_to_primary: address,
                    },
                    consensus: ConsensusAddresses {
                        consensus_to_consensus: address,
                    },
                    workers: HashMap::new(),
                },
            )
        })
        .collect();
    Committee::new(authorities, ((n - 1) / 3) as u32)
}

fn actor(id: usize, committee: &Committee, bound: u64) -> (Core, Receiver<ConsensusMessage>) {
    let (tx_committer, rx) = channel(64);
    let core = Core {
        name: key(id),
        committee: committee.clone(),
        leader_elector: LeaderElector::new(committee.clone()),
        network: Outbox::default(),
        gc_round: 0,
        consensus_cancel_handlers: HashMap::new(),
        tx_committer,
        current_certified_tips: Header::genesis_proposals(committee),
        cut_vote_aggregators: HashMap::new(),
        timeouts_aggregators: HashMap::new(),
        timeout_accept_aggregators: HashMap::new(),
        cut_proposals: HashMap::new(),
        pending_cut_children: HashMap::new(),
        cut_parents: HashMap::new(),
        cut_round_by_id: HashMap::new(),
        leader_cut_by_round: HashMap::new(),
        cut_certificates: HashMap::new(),
        decide_aggregators: HashMap::new(),
        decides_by_round: HashMap::new(),
        voted_cut_rounds: HashSet::new(),
        proposed_cut_rounds: HashSet::new(),
        sent_decide_rounds: HashSet::new(),
        sent_commit_rounds: HashSet::new(),
        sent_timeouts: HashSet::new(),
        sent_timeout_accepts: HashSet::new(),
        crash_author: None,
        crash_on_proposal: 0,
        crash_duration: 0,
        cut_proposal_count: 0,
        crash_triggered: false,
        certified_timed_out: HashSet::new(),
        scheduled_cut_timers: HashSet::new(),
        cut_timer_futures: FuturesUnordered::new(),
        cut_round: 1,
        highest_certified_cut: Digest::default(),
        timeout_delay: MULTIPLIER * bound,
    };
    (core, rx)
}

enum Event {
    Start,
    Timer(u64),
    Tip(u64),
    Receive(usize, Bytes),
}

// A distinct marker tip for each honest successor. The native cut digest
// binds these markers to the proposer, round and parent.
fn marker(r: u64) -> Proposal {
    Proposal {
        height: 1,
        header_digest: Digest([r as u8; 32]),
    }
}

async fn apply(node: &mut Core, event: Event) -> DagResult<()> {
    match event {
        Event::Start => {
            node.try_propose_cut_for_current_round().await?;
            node.schedule_cut_timer(node.cut_round);
            Ok(())
        }
        Event::Timer(r) => node.process_cut_timer(r).await,
        Event::Tip(r) => {
            let author = node.leader_elector.get_leader(r);
            node.current_certified_tips.insert(author, marker(r));
            node.try_propose_cut_for_current_round().await
        }
        Event::Receive(src, bytes) => {
            let msg = bincode::deserialize::<PrimaryMessage>(&bytes)?;
            let sender = key(src);
            match msg {
                PrimaryMessage::CutProposal(p) => {
                    assert_eq!(p.proposer, sender);
                    node.process_cut_proposal(p).await
                }
                PrimaryMessage::CutVote(v) => {
                    assert_eq!(v.author, sender);
                    node.process_cut_vote(v).await
                }
                PrimaryMessage::CutCertificate(c) => node.process_cut_certificate(c).await,
                PrimaryMessage::Decide(d) => {
                    assert_eq!(d.author, sender);
                    node.process_decide(d).await
                }
                PrimaryMessage::Timeout(t) => {
                    assert_eq!(t.author, sender);
                    node.handle_timeout(t).await
                }
                PrimaryMessage::TimeoutAccept(a) => {
                    assert_eq!(a.author, sender);
                    node.sanitize_timeout_accept(&a)?;
                    node.process_timeout_accept(a).await
                }
                other => panic!("unexpected message {:?}", other),
            }
        }
    }
}

#[derive(Default)]
struct Timeline {
    entry: BTreeMap<u64, u64>,
    certificates: BTreeMap<u64, u64>,
    decisions: BTreeMap<u64, u64>,
    release: BTreeMap<u64, u64>,
    timeout: BTreeMap<u64, u64>,
    accepts: BTreeMap<u64, u64>,
    timed_out: BTreeMap<u64, u64>,
}

async fn trial(
    n: usize,
    silent: bool,
    bound: u64,
    summary: &mut impl Write,
    trace: &mut impl Write,
) {
    let c = committee(n);
    let leader = |r: u64| r as usize % n;
    let inactive = |id: usize| silent && id == leader(J);
    let correct: Vec<_> = (0..n).filter(|&id| !inactive(id)).collect();
    let mut replicas: Vec<_> = (0..n).map(|i| actor(i, &c, bound)).collect();
    let mut times: Vec<_> = (0..n).map(|_| Timeline::default()).collect();
    let mut proposals = BTreeMap::new();
    let mut queue: BTreeMap<u64, VecDeque<(usize, Event)>> = BTreeMap::new();
    for id in 0..n {
        assert_eq!(replicas[id].0.leader_elector.get_leader(J), key(leader(J)));
        queue.entry(0).or_default().push_back((id, Event::Start));
    }
    let mut last_sent_by_muted = None;
    while let Some((now, mut due)) = queue.pop_first() {
        assert!(now < 10_000, "ordering stalled");
        while let Some((id, event)) = due.pop_front() {
            let (node, output) = &mut replicas[id];
            // Stop the single sender before its turn. In-flight messages
            // from previous views remain in the event queue.
            if inactive(id) && node.cut_round >= J - 1 {
                continue;
            }
            apply(node, event).await.unwrap();
            let observer = &mut times[id];
            let current = node.cut_round;
            if !observer.entry.contains_key(&current) {
                // Native timer futures never poll a wall clock. Their registration
                // arms a virtual event and only the native expiry handler can act.
                assert!(node.scheduled_cut_timers.contains(&current));
                observer.entry.insert(current, now);
                queue
                    .entry(now + node.timeout_delay)
                    .or_default()
                    .push_back((id, Event::Timer(current)));
                if current == J || current == J + 1 {
                    queue
                        .entry(now + HOP)
                        .or_default()
                        .push_back((id, Event::Tip(current + 1)));
                }
            }
            for &r in node.cut_certificates.keys() {
                observer.certificates.entry(r).or_insert(now);
            }
            for &r in &node.sent_timeouts {
                observer.timeout.entry(r).or_insert(now);
            }
            for &r in &node.sent_timeout_accepts {
                observer.accepts.entry(r).or_insert(now);
            }
            for &r in &node.certified_timed_out {
                observer.timed_out.entry(r).or_insert(now);
            }
            for (r, d) in &node.decides_by_round {
                if node.leader_cut_by_round.get(r) == Some(&d.id) {
                    observer.decisions.entry(*r).or_insert(now);
                }
            }
            while let Ok(commit) = output.try_recv() {
                let ConsensusMessage::Commit {
                    round,
                    proposals: tips,
                } = commit
                else {
                    panic!()
                };
                assert!(observer.release.insert(round, now).is_none());
                if [J + 1, J + 2].contains(&round) {
                    assert_eq!(tips[&key(leader(round))], marker(round));
                }
            }
            for (peers, bytes) in node.network.0.drain(..) {
                if inactive(id) {
                    last_sent_by_muted = Some(now);
                }
                let m: PrimaryMessage = bincode::deserialize(&bytes).unwrap();
                if let PrimaryMessage::CutProposal(p) = m {
                    assert_eq!(id, leader(p.round));
                    assert!(proposals.insert(p.round, (now, p.id())).is_none());
                }
                assert_eq!(peers.len(), n - 1);
                for address in peers {
                    let peer = address.port() as usize - 10000;
                    assert_ne!(peer, id);
                    queue
                        .entry(now + HOP)
                        .or_default()
                        .push_back((peer, Event::Receive(id, bytes.clone())));
                }
            }
        }
        if correct
            .iter()
            .all(|&id| times[id].release.contains_key(&(J + 2)))
        {
            break;
        }
    }
    let origin = times[correct[0]].entry[&J];
    let case = if silent { "silent" } else { "healthy" };
    assert_eq!(proposals.contains_key(&J), !silent);
    if silent {
        assert!(last_sent_by_muted.unwrap() < origin);
    }
    for &id in &correct {
        let node = &replicas[id].0;
        let t = &times[id];
        assert_eq!(t.entry[&J], origin);
        assert_eq!(t.timeout.len(), silent as usize);
        assert_eq!(t.timed_out.contains_key(&J), silent);
        for r in 1..=J + 2 {
            let digest = proposals
                .get(&r)
                .map(|(_, d)| format!("{:?}", d))
                .unwrap_or_default();
            if !silent || r != J {
                assert_eq!(node.decides_by_round[&r].id, proposals[&r].1);
                assert_eq!(node.leader_cut_by_round[&r], proposals[&r].1);
                assert!(t.decisions[&r] <= t.release[&r]);
                if r > 1 && !(silent && r == J + 1) {
                    assert!(t.release[&(r - 1)] <= t.release[&r]);
                }
            } else {
                assert!(!t.release.contains_key(&r));
                assert!(t.timed_out[&r] <= t.entry[&(r + 1)]);
                assert!(t.release[&(r - 1)] <= t.release[&(r + 1)]);
            }
            for (kind, stamp) in [
                ("entry", t.entry.get(&r)),
                (
                    "propose",
                    proposals
                        .get(&r)
                        .filter(|_| leader(r) == id)
                        .map(|(at, _)| at),
                ),
                ("certificate", t.certificates.get(&r)),
                ("timeout", t.timeout.get(&r)),
                ("timeout_accept", t.accepts.get(&r)),
                ("timeout_certificate", t.timed_out.get(&r)),
                ("commit", t.decisions.get(&r)),
                ("release", t.release.get(&r)),
            ] {
                if let Some(at) = stamp {
                    let digest = if kind == "entry" { "" } else { digest.as_str() };
                    writeln!(
                        trace,
                        "{n},{case},{HOP},{bound},{id},{r},{kind},{at},{origin},{digest}"
                    )
                    .unwrap();
                }
            }
        }
    }
    for offset in 1..=2 {
        let r = J + offset;
        let proposal = proposals[&r].0 - origin;
        let commit = correct
            .iter()
            .map(|&id| times[id].decisions[&r])
            .max()
            .unwrap()
            - origin;
        let release = correct
            .iter()
            .map(|&id| times[id].release[&r])
            .max()
            .unwrap()
            - origin;
        writeln!(
            summary,
            "{n},{case},{HOP},{bound},{LABEL},{J},{offset},{proposal},{commit},{release},,opt-rbc-8D,true"
        ).unwrap();
    }
}

fn main() {
    let out = PathBuf::from(std::env::args_os().nth(1).unwrap());
    let mut summary = BufWriter::new(File::create(out.join("summary.csv")).unwrap());
    let mut trace = BufWriter::new(File::create(out.join("events.csv")).unwrap());
    writeln!(
        summary,
        "n,case,hop_ms,Delta_ms,protocol,j,successor,propose_ms,commit_ms,release_ms,exclusion_ms,mode,original_survived"
    ).unwrap();
    writeln!(
        trace,
        "n,case,hop_ms,Delta_ms,observer,round,event,absolute_ms,origin_ms,proposal_digest"
    )
    .unwrap();
    for n in [7, 31] {
        for bound in [20, 50, 100, 150, 200] {
            for silent in [false, true] {
                futures::executor::block_on(trial(n, silent, bound, &mut summary, &mut trace));
            }
        }
    }
    summary.flush().unwrap();
    trace.flush().unwrap();
}
