//! Authenticated, all-to-all Simple-IT lane dissemination. The transport
//! authenticates each voter. A fetched header still needs the origin signature.
use crate::{
    lane::{Header, Pool, Tip},
    lane_auth as auth,
    process::monotonic_us,
    transport::{MoonshotChannel, MoonshotEndpoint, MAX_PAYLOAD_BYTES},
    types::{Digest, NodeId},
};
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const LOOKAHEAD: u64 = 8;
const REPAIR_INTERVAL_US: u64 = 500_000;
const REQUEST_SPACING_US: u64 = 25_000;
const REPAIR_FANOUT: usize = 3;

#[derive(Serialize, Deserialize)]
enum Message {
    Header(Header),
    Vote(Tip, auth::Ballot),
    Fetch(Tip),
    FetchProof(NodeId, u64),
    Proof(Tip, auth::Cert, auth::Cert),
}

#[derive(Debug, Default)]
struct Slot {
    header: Option<Tip>,
    voted: bool,
    // n <= 31. One vote per authenticated sender across *all* forks.
    voters: u64,
    ballots: HashMap<Digest, Vec<([u8; 32], auth::Ballot)>>,
}

#[derive(Debug)]
struct Retry {
    due_us: u64,
    cursor: usize,
}

impl Retry {
    fn new(due_us: u64, origin: NodeId, height: u64) -> Self {
        Self {
            due_us,
            cursor: (height as usize).wrapping_add(origin as usize),
        }
    }

    // Lanes require n = 3f + 1. Partition the cyclic list after self into
    // f disjoint triples, spreading each triple across that list. For the
    // same request at every replica, each responder receives three fetches.
    // A private cursor per repair keeps unrelated retries from skipping peers.
    fn take(&mut self, now: u64, me: NodeId, n: usize) -> [NodeId; REPAIR_FANOUT] {
        let groups = (n - 1) / REPAIR_FANOUT;
        debug_assert_eq!(groups * REPAIR_FANOUT, n - 1);
        let group = self.cursor % groups;
        self.cursor = (group + 1) % groups;
        self.due_us = now.saturating_add(REPAIR_INTERVAL_US);
        std::array::from_fn(|k| ((me as usize + 1 + group + k * groups) % n) as NodeId)
    }
}

#[derive(Debug)]
struct Catchup {
    target: u64,
    requested_height: u64,
    retry: Retry,
}

#[derive(Debug, Default)]
pub(crate) struct State {
    slots: HashMap<(NodeId, u64), Slot>,
    pub(crate) endorsed: HashMap<(NodeId, u64), Tip>,
    // Bounded by committee size, independent of a peer's claimed height.
    catchup: HashMap<NodeId, Catchup>,
    overflow: HashMap<NodeId, u64>,
    pub(crate) lookahead_deferred: u64,
    pub(crate) proof_repairs: u64,
    body_requests: HashMap<Tip, Retry>,
    next_request: u64,
    prefer_proof: bool,
    next_reply: HashMap<NodeId, u64>,
    verifiers: Option<Verifiers>,
    pub(crate) worker_count: usize,
}

// One sender always uses the same FIFO. Other senders can finish before it.
// Headers and fetches normally run inline, but cannot pass their sender's
// preceding ballot. Those messages cross the worker unchanged as barriers.
struct Job {
    from: NodeId,
    message: Message,
    bytes: usize,
}

#[derive(Debug)]
struct Verifiers {
    inputs: Vec<SyncSender<Job>>,
    completed: Receiver<(Job, bool)>,
    workers: Vec<JoinHandle<()>>,
    closing: Arc<AtomicBool>,
    capacity: usize,
    outstanding: usize,
    bytes: usize,
    pending: Vec<usize>,
}

impl Verifiers {
    fn new(members: &[[u8; 32]], count: usize) -> Result<Self, String> {
        let capacity = members.len() * members.len();
        // The global limit counts queued, executing *and* unconsumed results.
        // The result queue can therefore always drain, including on shutdown.
        let (results, completed) = mpsc::sync_channel(capacity);
        let mut pool = Self {
            inputs: Vec::new(),
            completed,
            workers: Vec::new(),
            closing: Arc::new(AtomicBool::new(false)),
            capacity,
            outstanding: 0,
            bytes: 0,
            pending: vec![0; members.len()],
        };
        for i in 0..count {
            let (tx, rx) = mpsc::sync_channel::<Job>(capacity);
            let keys = members.to_vec();
            let closing = pool.closing.clone();
            let results = results.clone();
            let worker = thread::Builder::new()
                .name(format!("lane-check-{i}"))
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        if closing.load(Ordering::Acquire) {
                            break;
                        }
                        let valid = match &job.message {
                            Message::Vote(tip, ballot) => {
                                keys.get(tip.origin as usize).is_some_and(|origin| {
                                    auth::verify(
                                        ballot,
                                        keys[job.from as usize],
                                        *origin,
                                        tip.height,
                                        tip.id,
                                    )
                                })
                            }
                            _ => true,
                        };
                        if results.send((job, valid)).is_err() {
                            break;
                        }
                    }
                })
                .map_err(|e| format!("start Moonshot lane verifier: {e}"))?;
            pool.inputs.push(tx);
            pool.workers.push(worker);
        }
        Ok(pool)
    }

    fn submit(&mut self, me: NodeId, job: Job) -> Result<(), String> {
        let sender = job.from as usize;
        let rank = sender - usize::from(job.from > me);
        let len = job.bytes;
        self.inputs[rank % self.inputs.len()]
            .send(job)
            .map_err(|_| "lane verifier stopped")?;
        self.pending[sender] += 1;
        self.outstanding += 1;
        self.bytes += len;
        Ok(())
    }

    fn reap(&mut self, wait: bool) -> Result<Option<(Job, bool)>, String> {
        if self.outstanding == 0 {
            return Ok(None);
        }
        let (job, valid) = loop {
            if self.workers.iter().any(JoinHandle::is_finished) {
                return Err("lane verifier exited unexpectedly".into());
            }
            if !wait {
                match self.completed.try_recv() {
                    Ok(done) => break done,
                    Err(mpsc::TryRecvError::Empty) => return Ok(None),
                    Err(_) => return Err("lane verifier disconnected".into()),
                }
            }
            match self.completed.recv_timeout(Duration::from_millis(100)) {
                Ok(done) => break done,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err("lane verifier disconnected".into()),
            }
        };
        self.outstanding -= 1;
        self.pending[job.from as usize] -= 1;
        self.bytes -= job.bytes;
        Ok(Some((job, valid)))
    }

    fn shutdown(&mut self) -> Result<(), String> {
        // At freeze, no queued result can create a certificate or an output.
        // Finish non-cancellable pairings before taking the crypto snapshot.
        self.closing.store(true, Ordering::Release);
        self.inputs.clear();
        let mut failed = false;
        for handle in self.workers.drain(..) {
            failed |= handle.join().is_err();
        }
        if failed {
            Err("Moonshot lane verifier panicked".into())
        } else {
            Ok(())
        }
    }
}

impl Drop for Verifiers {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn encode(message: &Message) -> Result<Vec<u8>, String> {
    bincode::serialize(message).map_err(|e| e.to_string())
}

// Both batches already passed Layout::validate. Check that the DLG-MS01
// sequence also continues across the boundary before signing a child.
fn follows(parent: &Header, child: &Header) -> bool {
    fn sequence(tx: &[u8]) -> Option<u64> {
        Some(u64::from_le_bytes(tx.get(44..52)?.try_into().ok()?))
    }
    let (Some(last), Some(first)) = (parent.body.last(), child.body.first()) else {
        return false;
    };
    sequence(first).is_some_and(|seq| sequence(last).and_then(|s| s.checked_add(1)) == Some(seq))
}

impl Pool {
    pub(crate) fn schedule_repair(&mut self, tip: Tip) {
        if self
            .latest
            .get(tip.origin as usize)
            .is_some_and(|last| tip.height > last.height)
        {
            let state = self.net.catchup.entry(tip.origin).or_insert_with(|| Catchup {
                target: tip.height,
                requested_height: 0,
                retry: Retry::new(
                    monotonic_us().saturating_add(REPAIR_INTERVAL_US),
                    tip.origin,
                    tip.height,
                ),
            });
            state.target = state.target.max(tip.height);
        }
    }

    pub(crate) fn unresolved_lookahead(&self) -> usize {
        self.net
            .overflow
            .iter()
            .filter(|(i, h)| self.latest[**i as usize].height < **h)
            .count()
    }

    fn poll_repair(&mut self, now: u64, ep: &mut MoonshotEndpoint) -> Result<(), String> {
        self.net
            .catchup
            .retain(|i, state| self.latest[*i as usize].height < state.target);
        if now < self.net.next_request {
            return Ok(());
        }
        // Alternate when both classes are due. Within each class the oldest
        // deadline wins, even if new missing bodies keep arriving.
        let requests = &mut self.net.body_requests;
        let body = self
            .missing
            .iter()
            .filter_map(|&tip| {
                let retry = requests
                    .entry(tip)
                    .or_insert_with(|| Retry::new(now, tip.origin, tip.height));
                (retry.due_us <= now).then_some((retry.due_us, tip))
            })
            .min();
        let proof = self
            .net
            .catchup
            .iter()
            .filter(|(_, state)| now >= state.retry.due_us)
            .map(|(&i, state)| (state.retry.due_us, i))
            .min();
        let (message, retry) = if let Some((_, i)) =
            proof.filter(|_| self.net.prefer_proof || body.is_none())
        {
            self.net.prefer_proof = false;
            let height = self.latest[i as usize].height + 1;
            let state = self.net.catchup.get_mut(&i).unwrap();
            state.requested_height = height;
            (Message::FetchProof(i, height), &mut state.retry)
        } else if let Some((_, tip)) = body {
            self.net.prefer_proof = true;
            (Message::Fetch(tip), requests.get_mut(&tip).unwrap())
        } else {
            return Ok(());
        };
        self.net.next_request = now.saturating_add(REQUEST_SPACING_US);
        let bytes = encode(&message)?;
        for peer in retry.take(now, self.me, self.c.n) {
            ep.send(peer, MoonshotChannel::Dissemination, bytes.clone())?;
        }
        self.repairs += 1;
        Ok(())
    }

    pub(crate) fn start_verifiers(&mut self) -> Result<(), String> {
        if self.net.verifiers.is_some() {
            return Err("Moonshot lane verifiers already started".into());
        }
        // Follow LaneVerifier::for_primary unless explicitly testing shared-host contention.
        let count = self.cfg.verification_workers.unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, |n| n.get().saturating_sub(1).clamp(1, 3))
        });
        if count != 0 {
            self.net.verifiers = Some(Verifiers::new(&self.c.public_keys_bytes, count)?);
        }
        self.net.worker_count = count;
        Ok(())
    }

    pub(crate) fn stop_verifiers(&mut self) -> Result<(), String> {
        if let Some(mut workers) = self.net.verifiers.take() {
            workers.shutdown()?;
        }
        Ok(())
    }

    fn apply_verification(
        &mut self,
        wait: bool,
        ep: &mut MoonshotEndpoint,
    ) -> Result<bool, String> {
        let Some(workers) = &mut self.net.verifiers else {
            return Ok(false);
        };
        let Some((job, valid)) = workers.reap(wait)? else {
            return Ok(false);
        };
        if valid {
            // Repeat all membership, slot and ballot checks at the exact point
            // of mutation. Only the original locally checked proof carries a
            // crypto marker, bound to its digest, public key and signer.
            self.handle_lane_message(job.from, job.message, ep)?;
        }
        Ok(true)
    }

    fn broadcast_lane(&self, message: &Message, ep: &mut MoonshotEndpoint) -> Result<(), String> {
        let bytes = encode(message)?;
        for peer in 0..self.c.n as NodeId {
            if peer != self.me {
                ep.send(peer, MoonshotChannel::Dissemination, bytes.clone())?;
            }
        }
        Ok(())
    }

    fn live_height(&self, tip: Tip) -> bool {
        self.latest.get(tip.origin as usize).is_some_and(|last| {
            tip.height > last.height && tip.height <= last.height.saturating_add(LOOKAHEAD)
        })
    }

    pub(crate) fn tick(
        &mut self,
        now: u64,
        end: u64,
        ep: &mut MoonshotEndpoint,
    ) -> Result<(), String> {
        // Bound work per turn so a burst of completions cannot starve consensus.
        for _ in 0..32 {
            if !self.apply_verification(false, ep)? {
                break;
            }
        }
        self.poll_repair(now, ep)?;

        let Some(&(first, _)) = self.queue.front() else {
            return Ok(());
        };
        let parent = self.latest[self.me as usize];
        let height = parent
            .height
            .checked_add(1)
            .ok_or("lane height exhausted")?;
        if self
            .net
            .slots
            .get(&(self.me, height))
            .is_some_and(|s| s.header.is_some())
            || (parent.height != 0
                && (!self.strong.contains_key(&parent) || !self.bodies.contains_key(&parent)))
        {
            return Ok(());
        }
        let mut bytes = 0usize;
        let mut count = 0;
        for (_, tx) in &self.queue {
            if bytes.saturating_add(tx.len()) > self.cfg.batch_bytes {
                break;
            }
            bytes += tx.len();
            count += 1;
        }
        if count == 0 {
            return Err("lane batch cannot fit one transaction".into());
        }
        if count == self.queue.len()
            && bytes < self.cfg.batch_bytes
            && now < end
            && now.saturating_sub(first) < self.cfg.delay_ms.saturating_mul(1000)
        {
            return Ok(());
        }
        let body = self.queue.drain(..count).map(|(_, tx)| tx).collect();
        let header = self.make_header(parent, body);
        self.validate(&header)?;
        self.created_us.insert(header.tip, monotonic_us());
        self.headers += 1;
        // Keep the owned header for repair and materialization. Do not make
        // an extra per-transaction allocation just to serialize a batch.
        let msg = Message::Header(header);
        self.broadcast_lane(&msg, ep)?;
        if let Message::Header(header) = msg {
            self.install_lane_header(header, ep)?;
        }
        Ok(())
    }

    pub(crate) fn receive(
        &mut self,
        from: NodeId,
        payload: &[u8],
        ep: &mut MoonshotEndpoint,
    ) -> Result<(), String> {
        if from == self.me || from as usize >= self.c.n || payload.len() > MAX_PAYLOAD_BYTES {
            return Ok(());
        }
        let Ok(msg) = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(payload.len() as u64)
            .reject_trailing_bytes()
            .deserialize::<Message>(payload)
        else {
            return Ok(());
        };
        // Reject out-of-committee origins and already-consumed votes cheaply.
        // Delay height checks until delivery, since a preceding vote can move
        // the same origin's frontier while this vote is pending.
        if let Message::Vote(tip, _) = &msg {
            if tip.origin as usize >= self.c.n
                || tip.height == 0
                || tip.height <= self.latest[tip.origin as usize].height
                || self.strong.contains_key(tip)
                || self
                    .net
                    .slots
                    .get(&(tip.origin, tip.height))
                    .is_some_and(|slot| slot.voters & (1u64 << from) != 0)
            {
                return Ok(());
            }
        }
        // Count a delayed header's nested vectors as well as its wire bytes.
        let bytes = payload.len()
            + match &msg {
                Message::Header(h) => h.body.len() * std::mem::size_of::<Vec<u8>>(),
                _ => 0,
            };
        if bytes > MAX_PAYLOAD_BYTES {
            self.limit_drops += 1;
            return Ok(());
        }
        while let Some(workers) = &mut self.net.verifiers {
            if !matches!(msg, Message::Vote(..)) && workers.pending[from as usize] == 0 {
                break;
            }
            if workers.outstanding < workers.capacity && workers.bytes + bytes <= MAX_PAYLOAD_BYTES
            {
                return workers.submit(
                    self.me,
                    Job {
                        from,
                        message: msg,
                        bytes,
                    },
                );
            }
            // One wave of votes or a full byte window: apply a completion to
            // free capacity rather than losing a frame already read from TCP.
            self.apply_verification(true, ep)?;
        }
        self.handle_lane_message(from, msg, ep)
    }

    fn handle_lane_message(
        &mut self,
        from: NodeId,
        msg: Message,
        ep: &mut MoonshotEndpoint,
    ) -> Result<(), String> {
        let tip = match &msg {
            Message::Vote(tip, _) => Some(*tip),
            Message::Header(h) if !self.missing.contains(&h.tip) => Some(h.tip),
            _ => None,
        };
        if let Some(t) = tip.filter(|t| {
            self.latest
                .get(t.origin as usize)
                .is_some_and(|last| t.height > last.height.saturating_add(LOOKAHEAD))
        }) {
            // Keep one high-water mark per origin instead of retaining
            // arbitrary far-future bodies. Unresolved gaps fail qualification.
            let valid = match &msg {
                Message::Vote(_, v) => auth::verify(
                    v,
                    self.c.public_keys_bytes[from as usize],
                    self.c.public_keys_bytes[t.origin as usize],
                    t.height,
                    t.id,
                ),
                Message::Header(h) => from == t.origin && self.validate(h).is_ok(),
                _ => false,
            };
            if valid {
                self.schedule_repair(t);
                self.net.lookahead_deferred += 1;
                let high = self.net.overflow.entry(t.origin).or_default();
                *high = (*high).max(t.height);
            }
            return Ok(());
        }
        match msg {
            Message::Header(h) => {
                let tip = h.tip;
                let repair = self.missing.contains(&tip);
                if self.bodies.contains_key(&tip)
                    || (!repair && (tip.origin != from || !self.live_height(tip)))
                    || self.validate(&h).is_err()
                {
                    return Ok(());
                }
                self.install_lane_header(h, ep)
            }
            Message::Vote(tip, ballot) => {
                if self.live_height(tip) && self.collect_lane_vote(from, tip, ballot)? {
                    self.progress_lane(tip.origin, tip.height, ep)?;
                }
                Ok(())
            }
            Message::FetchProof(origin, height) => {
                let Some(&tip) = self.net.endorsed.get(&(origin, height)) else {
                    return Ok(());
                };
                if let (Some(weak), Some(strong)) = (self.weak.get(&tip), self.strong.get(&tip)) {
                    let now = monotonic_us();
                    let next = self.net.next_reply.entry(from).or_default();
                    if now >= *next {
                        *next = now.saturating_add(20_000);
                        ep.send(
                            from,
                            MoonshotChannel::Dissemination,
                            encode(&Message::Proof(tip, weak.clone(), strong.clone()))?,
                        )?;
                    }
                }
                Ok(())
            }
            Message::Proof(tip, weak, strong) => {
                // Accept only an outstanding request for the next height.
                // A peer can relay group proofs but cannot supply local votes.
                let Some(state) = self.net.catchup.get(&tip.origin) else {
                    return Ok(());
                };
                if tip.height == 0
                    || state.requested_height != tip.height
                    || self.latest[tip.origin as usize].height != tip.height - 1
                    || self.strong.contains_key(&tip)
                    || self
                        .net
                        .endorsed
                        .get(&(tip.origin, tip.height))
                        .is_some_and(|t| *t != tip)
                {
                    return Ok(());
                }
                let key = self.c.public_keys_bytes[tip.origin as usize];
                if !auth::check(&weak, key, tip.height, tip.id, false)
                    || !auth::check(&strong, key, tip.height, tip.id, true)
                {
                    return Ok(());
                }
                self.net.proof_repairs += 1;
                self.weak.insert(tip, weak);
                self.strong.insert(tip, strong);
                self.certified_us.insert(tip, monotonic_us());
                let slot = self.net.slots.entry((tip.origin, tip.height)).or_default();
                slot.ballots.clear();
                if !self.bodies.contains_key(&tip) {
                    self.missing.insert(tip);
                    if !slot.voted {
                        slot.header = None;
                    }
                    return Ok(());
                }
                slot.header = Some(tip);
                self.progress_lane(tip.origin, tip.height, ep)
            }
            Message::Fetch(tip) => {
                let now = monotonic_us();
                if let Some(h) = self.bodies.get(&tip) {
                    let next = self.net.next_reply.entry(from).or_default();
                    if now >= *next {
                        *next = now.saturating_add(20_000);
                        ep.send(
                            from,
                            MoonshotChannel::Dissemination,
                            encode(&Message::Header(h.clone()))?,
                        )?;
                    }
                }
                Ok(())
            }
        }
    }

    fn install_lane_header(&mut self, h: Header, ep: &mut MoonshotEndpoint) -> Result<(), String> {
        let tip = h.tip;
        if tip.height == 0 || (tip.height == 1) != (h.parent == [0; 32]) {
            return Ok(());
        }
        let repair = self.missing.remove(&tip);
        self.net.body_requests.remove(&tip);
        if self.live_height(tip) {
            let slot = self.net.slots.entry((tip.origin, tip.height)).or_default();
            if slot.header.is_none() {
                slot.header = Some(tip);
                self.bodies.insert(tip, h);
                return self.progress_lane(tip.origin, tip.height, ep);
            }
        }
        // A signed ancestor fetched to materialize a certified cut may be
        // outside the live voting window. It never reopens a vote slot.
        if repair {
            self.bodies.insert(tip, h);
        }
        Ok(())
    }

    /// Votes can precede their header on different authenticated connections.
    /// Return true only when a newly reached threshold might unblock a lane.
    fn collect_lane_vote(
        &mut self,
        voter: NodeId,
        tip: Tip,
        vote: auth::Ballot,
    ) -> Result<bool, String> {
        let slot = self.net.slots.entry((tip.origin, tip.height)).or_default();
        let mask = 1u64 << voter;
        if slot.voters & mask != 0 || self.strong.contains_key(&tip) {
            return Ok(false);
        }
        let author = self.c.public_keys_bytes[voter as usize];
        let origin = self.c.public_keys_bytes[tip.origin as usize];
        if !auth::verify(&vote, author, origin, tip.height, tip.id) {
            return Ok(false);
        }
        slot.voters |= mask;
        self.votes += 1;
        let votes = slot.ballots.entry(tip.id).or_default();
        votes.push((author, vote));
        if votes.len() == self.c.amplification {
            let cert = auth::combine(votes, origin, tip.height, tip.id, false)?;
            self.weak.insert(tip, cert);
            if self.bodies.contains_key(&tip) {
                // Previously fetched to expand a cut outside the live window.
                slot.header.get_or_insert(tip);
            } else {
                self.missing.insert(tip);
            }
            return Ok(true);
        }
        if votes.len() == self.c.quorum {
            let cert = auth::combine(votes, origin, tip.height, tip.id, true)?;
            self.certified_us.insert(tip, monotonic_us());
            self.strong.insert(tip, cert);
            slot.ballots.clear();
            return Ok(true);
        }
        Ok(false)
    }

    /// A weak parent plus the complete local chain permits voting. Only a
    /// strong certificate advances the selectable frontier and local producer.
    fn progress_lane(
        &mut self,
        origin: NodeId,
        mut height: u64,
        ep: &mut MoonshotEndpoint,
    ) -> Result<(), String> {
        loop {
            let key = (origin, height);
            let Some(slot) = self.net.slots.get(&key) else {
                break;
            };
            let Some(tip) = slot.header else { break };
            if !slot.voted {
                let Some(header) = self.bodies.get(&tip) else {
                    break;
                };
                if height > 1 {
                    let parent = Tip {
                        origin,
                        height: height - 1,
                        id: header.parent,
                    };
                    let Some(previous) = self.bodies.get(&parent) else {
                        self.missing.insert(parent);
                        break;
                    };
                    if !follows(previous, header)
                        || !self.weak.contains_key(&parent)
                        || !self
                            .net
                            .slots
                            .get(&(origin, height - 1))
                            .is_some_and(|s| s.voted && s.header == Some(parent))
                    {
                        break;
                    }
                }
                self.net.slots.entry(key).or_default().voted = true;
                if self.net.endorsed.insert(key, tip).is_some() {
                    return Err("attempted to endorse a lane height twice".into());
                }
                let vote = auth::sign(self.c.public_keys_bytes[origin as usize], height, tip.id);
                self.broadcast_lane(&Message::Vote(tip, vote.clone()), ep)?;
                self.collect_lane_vote(self.me, tip, vote)?;
            }
            if self.strong.contains_key(&tip) && self.latest[origin as usize].height < height {
                // Older slots cannot reopen after advancement. Keep the
                // frontier's voted marker to check the next child, plus the
                // immutable signed bodies and certificates for cut replay.
                for old in self.latest[origin as usize].height..height {
                    self.net.slots.remove(&(origin, old));
                }
                self.latest[origin as usize] = tip;
            }
            if !self.weak.contains_key(&tip) || height == u64::MAX {
                break;
            }
            height += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        process::MoonshotConfig,
        transport::InMemoryAuthenticatedEndpoint,
        types::{hex_encode, sha256, Committee, ValidatorKeypair},
    };
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};
    use std::{env, fs, os::unix::fs::DirBuilderExt, path::PathBuf, process::Command, sync::Arc};

    type Peers = BTreeMap<NodeId, InMemoryAuthenticatedEndpoint>;

    // Exercise signed requests through the real wire codec without issuing
    // ballots or loading a threshold signing context.
    fn repair_mesh() -> (Pool, MoonshotEndpoint, Peers) {
        let active: Vec<NodeId> = (0..31).collect();
        let keys: Vec<_> = active
            .iter()
            .map(|&id| ValidatorKeypair::from_seed(id, [id as u8 + 1; 32]).unwrap())
            .collect();
        let members: Vec<_> = keys.iter().map(ValidatorKeypair::public_bytes).collect();
        let nodes: Vec<_> = members
            .iter()
            .enumerate()
            .map(|(i, key)| {
                json!({
                    "id": i, "address": format!("127.0.0.1:{}", 9000 + i),
                    "public_key": hex_encode(key), "key_path": "",
                    "observer_dir": "", "ingress_path": ""
                })
            })
            .collect();
        let cfg: MoonshotConfig = serde_json::from_value(json!({
            "nodes": nodes, "active": active, "arm_path":"", "run_id":hex_encode(&[7;32]),
            "dissemination":"simpleit", "useful_bytes":25, "drain_us":5_000_000,
            "lanes":{"batch_bytes":8192, "delay_ms":0, "public_sha256":hex_encode(&[0;32])}
        }))
        .unwrap();
        let c = Committee::new(members).unwrap();
        let pool = Pool::new(&cfg, &c, 0, None).unwrap();
        let mut mesh = InMemoryAuthenticatedEndpoint::build_mesh(
            Arc::new(c),
            &keys,
            &cfg.active,
            cfg.max_wire_bytes,
        );
        (pool, MoonshotEndpoint::InMemory(mesh.remove(&0).unwrap()), mesh)
    }

    fn check_wave(peers: &Peers, expected: Message) -> Vec<NodeId> {
        let bytes = encode(&expected).unwrap();
        let mut targets = Vec::new();
        for (&id, peer) in peers {
            if let Some(frame) = peer.try_recv() {
                assert_eq!((frame.from, frame.layer), (0, MoonshotChannel::Dissemination));
                assert_eq!(frame.payload, bytes);
                assert!(peer.try_recv().is_none());
                targets.push(id);
            }
        }
        assert_eq!(targets.len(), 3);
        targets
    }

    #[test]
    fn silent_peers_rotate_for_body_and_proof_independently() {
        let (mut pool, mut ep, peers) = repair_mesh();
        let tip = Tip { origin: 21, height: 7, id: [3; 32] };
        pool.missing.insert(tip);
        pool.schedule_repair(tip);
        let start = monotonic_us() + REPAIR_INTERVAL_US;
        let mut bodies = BTreeSet::new();
        let mut proofs = BTreeSet::new();
        for wave in 0..10 {
            let now = start + wave * REPAIR_INTERVAL_US;
            pool.tick(now, now, &mut ep).unwrap();
            bodies.extend(check_wave(&peers, Message::Fetch(tip)));
            pool.tick(now + REQUEST_SPACING_US - 1, now, &mut ep).unwrap();
            assert_eq!(pool.repairs, wave * 2 + 1);
            pool.tick(now + REQUEST_SPACING_US, now, &mut ep).unwrap();
            proofs.extend(check_wave(&peers, Message::FetchProof(21, 1)));
            pool.tick(now + REPAIR_INTERVAL_US - 1, now, &mut ep).unwrap();
            assert_eq!(pool.repairs, wave * 2 + 2);
        }
        assert_eq!(bodies, (1..31).collect());
        assert_eq!(proofs, bodies);
        assert!(pool.missing.contains(&tip));
        assert_eq!(pool.latest[21], Tip::zero(21));
    }

    #[test]
    fn simultaneous_repair_load_is_balanced_across_31_responders() {
        let mut incoming = [[0; 31]; 10];
        for me in 0..31 {
            let mut retry = Retry::new(0, 21, 1);
            for (wave, counts) in incoming.iter_mut().enumerate() {
                for peer in retry.take(wave as u64 * REPAIR_INTERVAL_US, me, 31) {
                    assert_ne!(peer, me);
                    counts[peer as usize] += 1;
                }
            }
        }
        assert_eq!(incoming, [[3; 31]; 10]);
    }

    #[test]
    fn saturated_body_queue_and_proof_queue_both_make_progress() {
        let (mut pool, mut ep, peers) = repair_mesh();
        let tip = |origin: NodeId| Tip { origin, height: 1, id: [origin as u8; 32] };
        for origin in 1..31 {
            pool.missing.insert(tip(origin));
            pool.schedule_repair(tip(origin));
        }
        // Thirty stalled bodies alone could consume every 25 ms slot.
        // Even once retries are due, older requests must get a turn first.
        let mut now = monotonic_us() + REPAIR_INTERVAL_US;
        for origin in 1..31 {
            pool.poll_repair(now, &mut ep).unwrap();
            check_wave(&peers, Message::Fetch(tip(origin)));
            now += REQUEST_SPACING_US;
            pool.poll_repair(now, &mut ep).unwrap();
            check_wave(&peers, Message::FetchProof(origin, 1));
            now += REQUEST_SPACING_US;
        }
        assert_eq!(pool.repairs, 60);
    }

    fn transaction(origin: NodeId, seq: u64) -> Vec<u8> {
        let mut tx = b"DLG-MS01".to_vec();
        tx.extend_from_slice(&[7; 32]);
        tx.extend_from_slice(&origin.to_le_bytes());
        tx.extend_from_slice(&seq.to_le_bytes());
        tx.extend_from_slice(&sha256(&tx)[..25]);
        tx
    }

    #[test]
    fn delayed_parent() {
        const DIR: &str = "DELUGI_LANE_NETWORK_TEST_DIR";
        const ROLE: &str = "DELUGI_LANE_NETWORK_TEST_ROLE";
        let keys: Vec<_> = (0..4)
            .map(|id| ValidatorKeypair::from_seed(id, [id as u8 + 1; 32]).unwrap())
            .collect();
        let members: Vec<_> = keys.iter().map(ValidatorKeypair::public_bytes).collect();
        // A fresh process per signer isolates the backend's single key context.
        // Voters 1 and 2 supply genuine shares to observer 0.
        let Some(path) = env::var_os(DIR) else {
            let mut nonce = [0; 16];
            getrandom::getrandom(&mut nonce).unwrap();
            let dir = env::temp_dir().join(format!("lane-net-{}", hex_encode(&nonce)));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            auth::generate(&dir, &members).unwrap();
            let ok = [1, 2, 0].into_iter().all(|role| {
                Command::new(env::current_exe().unwrap())
                    .args(["--exact", "lane_network::tests::delayed_parent"])
                    .env(DIR, &dir)
                    .env(ROLE, role.to_string())
                    .env_remove("DELUGI_AUTOBAHN_THRESHOLD_METRICS")
                    .status()
                    .unwrap()
                    .success()
            });
            fs::remove_dir_all(dir).unwrap();
            assert!(ok);
            return;
        };
        let dir = PathBuf::from(path);
        let me = env::var(ROLE).unwrap().parse::<usize>().unwrap();
        let public = dir.join("threshold-public.json");
        let nodes: Vec<_> = members.iter().enumerate().map(|(i, key)| json!({
            "id": i, "address": format!("127.0.0.1:{}", 9000 + i), "public_key": hex_encode(key),
            "key_path": dir.join(format!("{i}.json")), "observer_dir": dir, "ingress_path": ""
        })).collect();
        let cfg: MoonshotConfig = serde_json::from_value(json!({
            "nodes": nodes, "active":[0,1,2,3], "arm_path":"", "run_id":hex_encode(&[7;32]),
            "dissemination":"simpleit", "useful_bytes":25, "drain_us":5_000_000,
            "lanes":{"batch_bytes":8192, "delay_ms":0,
                "public_sha256":hex_encode(&sha256(&fs::read(public).unwrap()))}
        }))
        .unwrap();
        crate::lane::initialize(&cfg, Some(me as NodeId)).unwrap();
        let c = Committee::new(members.clone()).unwrap();
        let mut p = Pool::new(&cfg, &c, me as NodeId, Some(keys[me].clone())).unwrap();
        if me == 1 {
            let first = p.make_header(Tip::zero(1), vec![transaction(1, 0)]);
            let second = p.make_header(first.tip, vec![transaction(1, 1)]);
            let gap = p.make_header(second.tip, vec![transaction(1, 3)]);
            for h in [first, second, gap] {
                fs::write(
                    dir.join(format!("h{}", h.tip.height)),
                    bincode::serialize(&h).unwrap(),
                )
                .unwrap();
            }
        }
        let header = |height| {
            bincode::deserialize::<Header>(&fs::read(dir.join(format!("h{height}"))).unwrap())
                .unwrap()
        };
        let first = header(1);
        let second = header(2);
        let parent = first.tip;
        let child = second.tip;
        let file = |sender, height| dir.join(format!("v{sender}-{height}"));
        let producer = Pool::new(&cfg, &c, 2, Some(keys[2].clone())).unwrap();
        let mut chain = Vec::new();
        let mut prev = Tip::zero(2);
        for seq in 0..=LOOKAHEAD {
            let h = producer.make_header(prev, vec![transaction(2, seq)]);
            prev = h.tip;
            chain.push(h);
        }
        let share = |sender, height| dir.join(format!("lag-{sender}-{height}"));
        if me != 0 {
            for h in &chain {
                let ballot = auth::sign(members[2], h.tip.height, h.tip.id);
                fs::write(
                    share(me, h.tip.height),
                    bincode::serialize(&ballot).unwrap(),
                )
                .unwrap();
            }
            for t in [parent, child, header(3).tip] {
                let vote = auth::sign(members[1], t.height, t.id);
                fs::write(file(me, t.height), encode(&Message::Vote(t, vote)).unwrap()).unwrap();
            }
            return;
        }

        let mut mesh = InMemoryAuthenticatedEndpoint::build_mesh(
            Arc::new(c),
            &keys,
            &cfg.active,
            cfg.max_wire_bytes,
        );
        let mut ep = MoonshotEndpoint::InMemory(mesh.remove(&0).unwrap());
        let vote = |sender, height| fs::read(file(sender, height)).unwrap();
        p.start_verifiers().unwrap();
        assert!(p.start_verifiers().is_err());
        let drain = |p: &mut Pool, ep: &mut MoonshotEndpoint| {
            while p.apply_verification(true, ep).unwrap() {}
        };
        // More than one wave of invalid ballots forces real backpressure.
        let wrong = vote(1, 1);
        for _ in 0..17 {
            p.receive(2, &wrong, &mut ep).unwrap();
        }
        let workers = p.net.verifiers.as_ref().unwrap();
        assert_eq!(workers.outstanding, 16);
        assert!((1..=3).contains(&workers.workers.len()));
        drain(&mut p, &mut ep);
        assert_eq!(p.votes, 0);
        p.receive(1, &vote(1, 2), &mut ep).unwrap(); // before its header
        p.receive(1, &encode(&Message::Header(second)).unwrap(), &mut ep)
            .unwrap();
        assert!(p.bodies.is_empty()); // header cannot overtake pending vote
        assert!(p.apply_verification(true, &mut ep).unwrap());
        assert!(p.bodies.is_empty());
        assert_eq!(p.votes, 1);
        drain(&mut p, &mut ep);
        assert!(p.missing.contains(&parent));
        p.tick(1, 10, &mut ep).unwrap();
        assert_eq!((p.headers, p.repairs), (0, 1));
        for sender in [1, 2] {
            p.receive(sender as NodeId, &vote(sender, 2), &mut ep)
                .unwrap();
        }
        drain(&mut p, &mut ep);
        assert_eq!(p.votes, 2);
        assert!(!p.strong.contains_key(&child));
        let mut bad = first.clone();
        bad.signature.0[0] ^= 1;
        p.receive(3, &encode(&Message::Header(bad)).unwrap(), &mut ep)
            .unwrap();
        assert_eq!(p.votes, 2);
        // A relayed header alone supplies the body, but is short of f+1.
        p.receive(
            3,
            &encode(&Message::Header(first.clone())).unwrap(),
            &mut ep,
        )
        .unwrap();
        assert_eq!(p.votes, 3);
        assert!(p.missing.is_empty());
        p.receive(1, &vote(1, 1), &mut ep).unwrap();
        // Polling consumes completions even with no new network frames.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while p.net.verifiers.as_ref().unwrap().outstanding != 0 {
            assert!(std::time::Instant::now() < deadline);
            p.tick(1, 10, &mut ep).unwrap();
            thread::yield_now();
        }
        assert_eq!(p.votes, 5);
        assert!(p.weak.contains_key(&parent));
        assert!(p.strong.contains_key(&child));
        assert_eq!(p.latest[1], child);
        p.receive(1, &encode(&Message::Header(header(3))).unwrap(), &mut ep)
            .unwrap();
        assert_eq!(p.votes, 5); // correctly signed, but skips sequence 2

        // A producer waits for its own strong parent despite ready transactions.
        p.queue.push_back((1, transaction(0, 0)));
        p.tick(2, 10, &mut ep).unwrap();
        p.queue.push_back((3, transaction(0, 1)));
        p.tick(4, 10, &mut ep).unwrap();
        assert_eq!((p.headers, p.queue.len()), (1, 1));
        // Freeze with work outstanding. Cleanup is idempotent.
        let accepted = p.votes;
        p.receive(1, &vote(1, 3), &mut ep).unwrap();
        assert_eq!(p.net.verifiers.as_ref().unwrap().outstanding, 1);
        p.stop_verifiers().unwrap();
        p.stop_verifiers().unwrap();
        assert_eq!(p.votes, accepted);
        // The consensus leader can select another origin's prefix. The
        // receiving gate still requires local support even for a fetch.
        use crate::types::{Block, Proposal, WireMessage};
        let genesis = Block::genesis().id;
        let entries = crate::lane::encode(&p.latest);
        let block = Block::new(2, 1, genesis, 1, entries.clone());
        let msg = WireMessage::Proposal(Proposal::new_optimistic(2, block.clone(), &keys[1]));
        let proof = p.weak.remove(&child).unwrap();
        assert!(p.gate(1, msg.clone(), &genesis).is_none());
        assert!(p.gate(1, msg.clone(), &genesis).is_none());
        assert!(p
            .gate(2, WireMessage::BlockData(block.clone()), &genesis)
            .is_none());
        assert!(p.ready().is_none());
        p.weak.insert(child, proof);
        assert_eq!(p.ready(), Some((1, msg)));
        assert_eq!(p.ready(), Some((2, WireMessage::BlockData(block.clone()))));
        assert!(p.ready().is_none());
        let other = Block::new(1, 1, genesis, 0, entries);
        let proof = p.strong.remove(&child).unwrap();
        assert!(p.apply(&other).is_err());
        p.strong.insert(child, proof);
        let missing = p.bodies.remove(&parent).unwrap();
        assert!(p.apply(&other).unwrap().is_none());
        assert!(p.delivered.is_empty());
        p.bodies.insert(parent, missing);
        p.missing.remove(&parent);
        assert_eq!(
            p.apply(&other).unwrap(),
            Some(vec![sha256(&transaction(1, 0)), sha256(&transaction(1, 1))])
        );
        assert_eq!(p.apply(&block).unwrap(), Some(vec![]));
        let mut old = p.latest.clone();
        old[1] = parent;
        let stale = Block::new(2, 2, other.id, 1, crate::lane::encode(&old));
        assert_eq!(p.apply(&stale).unwrap(), Some(vec![]));
        old[1].id[0] ^= 1;
        let fork = Block::new(2, 2, other.id, 1, crate::lane::encode(&old));
        assert!(p.apply(&fork).is_err());
        // A weak marker cannot override either an endorsed or an applied prefix.
        p.weak.insert(old[1], p.weak[&parent].clone());
        assert!(p.gate(1, WireMessage::BlockData(fork), &genesis).is_none());
        assert!(p.ready().is_none());
        assert_eq!(p.cfg.queue_capacity, 4096);
        p.cfg.queue_capacity = 1;
        assert!(p.full());

        // The repair protocol uses both independently verified group proofs.
        // A requested proof cannot replace a signed header or reopen a vote.
        let mut repaired = Pool::new(&cfg, &p.c, 0, Some(keys[0].clone())).unwrap();
        let mut ballots = vec![(members[0], auth::sign(members[1], 1, parent.id))];
        for sender in [1, 2] {
            let Message::Vote(_, ballot) = bincode::deserialize(&vote(sender, 1)).unwrap() else {
                panic!("expected ballot");
            };
            ballots.push((members[sender], ballot));
        }
        let cert = auth::combine(&ballots, members[1], 1, parent.id, true).unwrap();
        let reply = encode(&Message::Proof(
            parent,
            p.weak[&parent].clone(),
            cert.clone(),
        ))
        .unwrap();
        repaired.receive(3, &reply, &mut ep).unwrap();
        assert!(repaired.strong.is_empty());
        repaired.schedule_repair(parent);
        repaired
            .poll_repair(monotonic_us() + REPAIR_INTERVAL_US, &mut ep)
            .unwrap();
        let wrong = encode(&Message::Proof(parent, p.weak[&child].clone(), cert)).unwrap();
        repaired.receive(3, &wrong, &mut ep).unwrap();
        assert!(repaired.strong.is_empty());
        repaired.receive(3, &reply, &mut ep).unwrap();
        assert!(repaired.missing.contains(&parent));
        assert_eq!(repaired.latest[1], Tip::zero(1));
        let recovered = encode(&Message::Header(first)).unwrap();
        repaired.receive(2, &recovered, &mut ep).unwrap();
        repaired.receive(2, &recovered, &mut ep).unwrap();
        assert_eq!(repaired.latest[1], parent);
        assert_eq!(repaired.net.endorsed.len(), 1);
        assert_eq!(repaired.net.proof_repairs, 1);
        // Receive height 9 first, with no intervening ballots. Pull each
        // certified ancestor in order. No header bypasses its signature check.
        let distant = encode(&Message::Header(chain.last().unwrap().clone())).unwrap();
        repaired.receive(2, &distant, &mut ep).unwrap();
        assert_eq!(repaired.unresolved_lookahead(), 1);
        for h in chain {
            let t = h.tip;
            let mut shares = vec![(members[0], auth::sign(members[2], t.height, t.id))];
            for sender in [1, 2] {
                shares.push((
                    members[sender],
                    bincode::deserialize(&fs::read(share(sender, t.height)).unwrap()).unwrap(),
                ));
            }
            let weak = auth::combine(&shares[..2], members[2], t.height, t.id, false).unwrap();
            let strong = auth::combine(&shares, members[2], t.height, t.id, true).unwrap();
            repaired
                .poll_repair(
                    monotonic_us() + (1 + t.height) * REPAIR_INTERVAL_US,
                    &mut ep,
                )
                .unwrap();
            let answer = encode(&Message::Proof(t, weak, strong)).unwrap();
            repaired.receive(1, &answer, &mut ep).unwrap();
            assert!(repaired.missing.contains(&t));
            repaired
                .receive(1, &encode(&Message::Header(h)).unwrap(), &mut ep)
                .unwrap();
            assert_eq!(repaired.latest[2], t);
        }
        assert_eq!(repaired.net.lookahead_deferred, 1);
        assert_eq!(repaired.net.proof_repairs, LOOKAHEAD + 2);
        assert_eq!(repaired.unresolved_lookahead(), 0);
        let saved = p.save(&dir).unwrap();
        let mut replay = Pool::replay(&cfg, &p.c, 0, Some(&saved)).unwrap().unwrap();
        for b in [&other, &block, &stale] {
            assert!(replay.apply(b).unwrap().is_some());
        }
        replay.finish(3).unwrap();
        let path = dir.join("lanes.bin");
        let mut corrupted = fs::read(&path).unwrap();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 1;
        fs::write(path, &corrupted).unwrap();
        assert!(Pool::replay(&cfg, &p.c, 0, Some(&saved)).is_err());
        let mut forged = saved;
        forged["evidence_sha256"] = json!(hex_encode(&sha256(&corrupted)));
        assert!(Pool::replay(&cfg, &p.c, 0, Some(&forged)).is_err());
    }
}
