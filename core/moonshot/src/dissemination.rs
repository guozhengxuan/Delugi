//! Optional transaction distribution for the timed benchmark. Each sender batches
//! its own admitted requests exactly once. Forwarding is a hint to future leaders,
//! never a voting prerequisite or a substitute for the inline proposal payload.
use crate::{
    consensus::MoonshotEngine,
    process::MoonshotConfig,
    transport::{MoonshotChannel, MoonshotEndpoint},
    types::{hex_decode_32, sha256, Digest, NodeId},
};
use serde::{Deserialize, Serialize};

const ID_BYTES: usize = 52;
const MAX_BATCH: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dissemination {
    #[default]
    Local,
    Shared,
    #[cfg(feature = "simpleit-lanes")]
    Simpleit,
}

impl Dissemination {
    pub fn is_local(&self) -> bool {
        *self == Self::Local
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ForwardingStats {
    // Counts before fanout. Per-peer actual bytes are in the transport snapshot.
    pub sent_batches: u64,
    pub sent_requests: u64,
    pub received_batches: u64,
    pub inserted_requests: u64,
    pub already_known: u64,
    pub rejected_batches: u64,
}

/// Exact public workload layout used by scripts/run_moonshot_local.py.
/// No access to other validators' ingress files or private keys.
pub(crate) struct Layout {
    run: Digest,
    active: Vec<NodeId>,
    total: u64,
    rate: u64,
    width: usize,
    interval_us: u64,
}

impl Layout {
    pub fn from_config(cfg: &MoonshotConfig) -> Result<Option<Self>, String> {
        if cfg.dissemination.is_local() {
            return match cfg.forward_interval_ms {
                None => Ok(None),
                Some(_) => Err("forward_interval_ms requires shared dissemination".into()),
            };
        }
        let interval = cfg.forward_interval_ms.unwrap_or(10);
        if !(1..=1000).contains(&interval)
            || !(1..=4096).contains(&cfg.useful_bytes)
            || cfg.total_rate > 500_000
            || !(1..=60_000_000).contains(&cfg.duration_us)
            || cfg.active.is_empty()
            || cfg.active.windows(2).any(|pair| pair[0] >= pair[1])
            || cfg.active.iter().any(|&id| id as usize >= cfg.nodes.len())
        {
            return Err("invalid shared Moonshot interval, schedule or committee".into());
        }
        Ok(Some(Self {
            run: hex_decode_32(&cfg.run_id)?,
            active: cfg.active.clone(),
            total: cfg.total_rate * cfg.duration_us / 1_000_000,
            rate: cfg.total_rate,
            width: ID_BYTES + cfg.useful_bytes,
            interval_us: interval * 1000,
        }))
    }

    fn ordinal(&self, origin: NodeId, sequence: u64) -> Option<u64> {
        let rank = self.active.binary_search(&origin).ok()?;
        let position = sequence
            .checked_mul(self.active.len() as u64)?
            .checked_add(rank as u64)?;
        (position < self.total).then_some(position)
    }

    // Fixed-width encoding prevents untrusted lengths from directing allocation.
    // The Ed25519 frame establishes the sender, independently of the payload.
    pub(crate) fn validate(&self, from: NodeId, tx: &[u8]) -> Option<u64> {
        if tx.len() != self.width
            || &tx[..8] != b"DLG-MS01"
            || tx[8..40] != self.run
            || tx[40..44] != from.to_le_bytes()
        {
            return None;
        }
        let seq = u64::from_le_bytes(tx[44..ID_BYTES].try_into().ok()?);
        self.ordinal(from, seq)?;
        let seed = sha256(&tx[..ID_BYTES]);
        tx[ID_BYTES..]
            .chunks(seed.len())
            .all(|part| part == &seed[..part.len()])
            .then_some(seq)
    }

    pub fn validate_schedule(&self, id: NodeId, rows: &[(u64, Vec<u8>)]) -> Result<(), String> {
        for (i, (offset, tx)) in rows.iter().enumerate() {
            if self.validate(id, tx) != Some(i as u64)
                || self
                    .ordinal(id, i as u64)
                    .map(|pos| pos * 1_000_000 / self.rate)
                    != Some(*offset)
            {
                return Err("noncanonical shared Moonshot ingress".into());
            }
        }
        if self.ordinal(id, rows.len() as u64).is_some() {
            return Err("incomplete shared Moonshot ingress".into());
        }
        Ok(())
    }

    pub fn valid_inline(&self, tx: &[u8]) -> bool {
        tx.len() == self.width
            && self
                .validate(u32::from_le_bytes(tx[40..44].try_into().unwrap()), tx)
                .is_some()
    }
}

pub(crate) struct Forwarder {
    layout: Layout,
    id: NodeId,
    nodes: usize,
    batch: Vec<u8>,
    deadline: u64,
    pub stats: ForwardingStats,
}

impl Forwarder {
    pub fn new(layout: Layout, id: NodeId, nodes: usize) -> Self {
        Self {
            layout,
            id,
            nodes,
            batch: Vec::new(),
            deadline: u64::MAX,
            stats: ForwardingStats::default(),
        }
    }

    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    pub fn admitted(
        &mut self,
        tx: &[u8],
        admitted_us: u64,
        ep: &mut MoonshotEndpoint,
    ) -> Result<(), String> {
        if self.batch.is_empty() {
            self.deadline = admitted_us.saturating_add(self.layout.interval_us);
        }
        self.batch.extend_from_slice(tx);
        if self.batch.len() + self.layout.width > MAX_BATCH {
            self.flush(ep)?;
        }
        Ok(())
    }

    pub fn flush(&mut self, ep: &mut MoonshotEndpoint) -> Result<(), String> {
        if self.batch.is_empty() {
            return Ok(());
        }
        // Same authenticated FIFO, retry logic and resource accounting as proposals.
        // Do not use the benchmark's fault schedule to prune recipients.
        for peer in 0..self.nodes as NodeId {
            if peer != self.id {
                ep.send(peer, MoonshotChannel::Dissemination, self.batch.clone())?;
            }
        }
        self.stats.sent_batches += 1;
        self.stats.sent_requests += (self.batch.len() / self.layout.width) as u64;
        self.batch.clear();
        self.deadline = u64::MAX;
        Ok(())
    }

    pub fn receive(&mut self, from: NodeId, payload: &[u8], engine: &mut MoonshotEngine) {
        let width = self.layout.width;
        // Reject an entire malformed frame before exposing even its first request.
        if from == self.id
            || payload.is_empty()
            || payload.len() > MAX_BATCH
            || payload.len() % width != 0
            || payload
                .chunks_exact(width)
                .any(|item| self.layout.validate(from, item).is_none())
        {
            self.stats.rejected_batches += 1;
            return;
        }
        self.stats.received_batches += 1;
        for tx in payload.chunks_exact(width) {
            if engine.enqueue_transaction(tx.to_vec()) {
                self.stats.inserted_requests += 1;
            } else {
                // Pending and already-committed requests share the engine's deduplication.
                self.stats.already_known += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{InMemoryAuthenticatedEndpoint, MoonshotWireAuth};
    use crate::types::{Committee, ValidatorKeypair, WireMessage};
    use shared_network::Authentication;
    use std::sync::Arc;

    fn layout() -> Layout {
        Layout {
            run: [7; 32],
            active: vec![0, 1, 2, 3],
            total: 12,
            rate: 12,
            width: ID_BYTES + 25,
            interval_us: 10_000,
        }
    }

    fn tx(origin: u32, seq: u64) -> Vec<u8> {
        let mut t = b"DLG-MS01".to_vec();
        t.extend_from_slice(&[7; 32]);
        t.extend_from_slice(&origin.to_le_bytes());
        t.extend_from_slice(&seq.to_le_bytes());
        t.extend_from_slice(&sha256(&t)[..25]);
        t
    }

    fn committee() -> (Committee, Vec<ValidatorKeypair>) {
        let keys: Vec<_> = (0..4)
            .map(|id| ValidatorKeypair::from_seed(id, [id as u8; 32]).unwrap())
            .collect();
        (
            Committee::new(keys.iter().map(|k| k.public_bytes()).collect()).unwrap(),
            keys,
        )
    }

    #[test]
    fn first_leader_can_propose_another_origins_admitted_payload() {
        let (c, keys) = committee();
        let mut mesh = InMemoryAuthenticatedEndpoint::build_mesh(
            Arc::new(c.clone()),
            &keys,
            &[0, 1, 2, 3],
            MAX_BATCH,
        );
        let mut ep = MoonshotEndpoint::InMemory(mesh.remove(&2).unwrap());
        let mut sender = Forwarder::new(layout(), 2, 4);
        let mut receiver = Forwarder::new(layout(), 0, 4);
        let mut leader = MoonshotEngine::new(0, c, keys[0].clone(), 2);
        let (a, b) = (tx(2, 0), tx(2, 1));
        sender.admitted(&a, 10, &mut ep).unwrap();
        sender.admitted(&b, 15, &mut ep).unwrap();
        assert_eq!(sender.deadline(), 10_010);
        assert!(mesh[&0].try_recv().is_none());
        sender.flush(&mut ep).unwrap();
        assert_eq!(
            (sender.stats.sent_batches, sender.stats.sent_requests),
            (1, 2)
        );
        for peer in [0, 1, 3] {
            let frame = mesh[&peer].try_recv().unwrap();
            assert_eq!(
                (frame.from, frame.layer),
                (2, MoonshotChannel::Dissemination)
            );
            if peer == 0 {
                receiver.receive(frame.from, &frame.payload, &mut leader);
                receiver.receive(frame.from, &frame.payload, &mut leader);
            }
        }
        assert_eq!(receiver.stats.inserted_requests, 2);
        assert_eq!(receiver.stats.already_known, 2);
        assert_eq!(receiver.stats.sent_batches, 0);
        let step = leader.start_view_1();
        let proposal = step
            .outbound
            .iter()
            .find_map(|e| match &e.message {
                WireMessage::Proposal(p) => Some(p),
                _ => None,
            })
            .unwrap();
        assert_eq!(proposal.block().proposer, 0);
        assert_eq!(proposal.block().transactions, vec![a, b]);
    }

    #[test]
    fn authenticated_channel_and_payload_are_bound_and_invalid_batches_are_atomic() {
        let (c, keys) = committee();
        let auth = MoonshotWireAuth::new(Arc::new(c.clone()), keys[1].clone(), MAX_BATCH);
        let a = tx(1, 0);
        let mut frame = auth
            .encode_frame(1, 0, 1, MoonshotChannel::Dissemination, a.clone())
            .unwrap()
            .bytes;
        assert!(auth.decode_frame(0, &frame[4..]).is_ok());
        frame[4 + 16] = 1; // reinterpret a signed batch as a proposal
        assert!(auth.decode_frame(0, &frame[4..]).is_err());

        let mut leader = MoonshotEngine::new(0, c, keys[0].clone(), 1);
        let mut receiver = Forwarder::new(layout(), 0, 4);
        let mut wrong_run = tx(1, 1);
        wrong_run[8] ^= 1;
        let mut bad_body = tx(1, 1);
        bad_body[52] ^= 1;
        for bad in [
            tx(2, 1),
            tx(1, 3),
            tx(1, u64::MAX),
            wrong_run,
            bad_body,
            vec![1],
            vec![0; MAX_BATCH + 1],
        ] {
            receiver.receive(1, &[a.clone(), bad].concat(), &mut leader);
        }
        assert_eq!(receiver.stats.rejected_batches, 7);
        assert_eq!(receiver.stats.inserted_requests, 0);
        assert!(leader.enqueue_transaction(a)); // first entry was never inserted
    }

    #[test]
    fn exact_schedule_skips_silent_origins_and_never_invents_a_tail() {
        let mut l = layout();
        l.active = vec![1, 2, 3];
        l.total = 4;
        assert_eq!(l.validate(0, &tx(0, 0)), None);
        assert!(l
            .validate_schedule(1, &[(0, tx(1, 0)), (250_000, tx(1, 1))])
            .is_ok());
        assert!(l.validate_schedule(1, &[(0, tx(1, 0))]).is_err());
        assert!(l.validate_schedule(2, &[(83_333, tx(2, 0))]).is_ok());
        assert!(l.validate_schedule(2, &[(83_334, tx(2, 0))]).is_err());
        assert_eq!(l.validate(2, &tx(2, 1)), None);
        l.total = 0;
        l.rate = 0;
        assert!(l.validate_schedule(2, &[]).is_ok());
        assert!(l.validate_schedule(2, &[(0, tx(2, 0))]).is_err());
    }
}
