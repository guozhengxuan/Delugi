//! Ed25519-authenticated wire framing for Commit Moonshot over `shared_network::Transport`
//! (plus an in-memory authenticated mesh using the exact same `encode_frame` / `decode_frame`
//! and `encode_ack` / `verify_ack` wire authentication).

use crate::types::{sha256, Committee, NodeId, Sig64, ValidatorKeypair, WireMessage};
use shared_network::{
    Accounting, Authentication, EncodedFrame, FrameMeta, Id, Received, TransportSnapshot,
    WrittenCategories,
};
use std::{
    collections::BTreeMap,
    sync::{
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum MoonshotChannel {
    #[default]
    ProposalPayload,
    ConsensusControl,
    BlockRepair,
    /// Direct signed origin batches. The channel is part of the frame signature.
    Dissemination,
}

impl MoonshotChannel {
    pub fn for_message(msg: &WireMessage) -> Self {
        match msg {
            WireMessage::Proposal(_) => Self::ProposalPayload,
            WireMessage::FetchBlock(_) | WireMessage::BlockData(_) => Self::BlockRepair,
            _ => Self::ConsensusControl,
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            Self::ProposalPayload => 1,
            Self::ConsensusControl => 2,
            Self::BlockRepair => 3,
            Self::Dissemination => 4,
        }
    }

    fn from_byte(b: u8) -> Result<Self, String> {
        match b {
            1 => Ok(Self::ProposalPayload),
            2 => Ok(Self::ConsensusControl),
            3 => Ok(Self::BlockRepair),
            4 => Ok(Self::Dissemination),
            _ => Err(format!("unknown MoonshotChannel byte {b}")),
        }
    }
}

pub(crate) const MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

#[derive(Default)]
pub struct MoonshotAccounting;

impl Accounting<MoonshotChannel> for MoonshotAccounting {
    fn validate(&self, _channel: MoonshotChannel, payload: &[u8]) -> Result<(), String> {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_BYTES {
            return Err("invalid Moonshot wire payload size".into());
        }
        Ok(())
    }

    fn written(
        &self,
        payload_offset: usize,
        payload_len: usize,
        start: usize,
        count: usize,
    ) -> WrittenCategories {
        let end = start + count;
        let payload_end = payload_offset + payload_len;
        let in_payload_start = start.max(payload_offset).min(payload_end);
        let in_payload_end = end.max(payload_offset).min(payload_end);
        let body = (in_payload_end - in_payload_start) as u64;
        let overhead = (count as u64).saturating_sub(body);
        WrittenCategories {
            payload_bytes: body,
            evidence_control_bytes: 0,
            repair_bytes: 0,
            transport_overhead_bytes: overhead,
            total_written_bytes: count as u64,
        }
    }
}

const FRAME_HEADER_BYTES: usize = 4 + 4 + 8 + 1 + 4 + 64; // from(4)+to(4)+seq(8)+ch(1)+plen(4)+sig(64) = 85
pub(crate) const FRAME_OVERHEAD_BYTES: usize = FRAME_HEADER_BYTES + 4;
const ACK_BODY_BYTES: usize = 4 + 4 + 8 + 32 + 64; // acker(4)+from(4)+seq(8)+hash(32)+sig(64) = 112

#[derive(Clone)]
pub struct MoonshotWireAuth {
    pub committee: Arc<Committee>,
    pub keypair: ValidatorKeypair,
    pub max_payload_bytes: usize,
}

impl MoonshotWireAuth {
    pub fn new(committee: Arc<Committee>, keypair: ValidatorKeypair, max_payload_bytes: usize) -> Self {
        Self {
            committee,
            keypair,
            max_payload_bytes: max_payload_bytes.max(64 * 1024),
        }
    }

    fn frame_sig_preimage(
        from: Id,
        to: Id,
        sequence: u64,
        channel: MoonshotChannel,
        payload_hash: &[u8; 32],
    ) -> [u8; 68] {
        let mut out = [0u8; 68];
        out[..19].copy_from_slice(b"CM-WIRE-FRAME-V1\0\0\0");
        out[19..23].copy_from_slice(&from.to_be_bytes());
        out[23..27].copy_from_slice(&to.to_be_bytes());
        out[27..35].copy_from_slice(&sequence.to_be_bytes());
        out[35] = channel.to_byte();
        out[36..68].copy_from_slice(payload_hash);
        out
    }

    fn ack_sig_preimage(acker: Id, from: Id, sequence: u64, payload_hash: &[u8; 32]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..16].copy_from_slice(b"CM-WIRE-ACK-V1\0\0");
        out[16..20].copy_from_slice(&acker.to_be_bytes());
        out[20..24].copy_from_slice(&from.to_be_bytes());
        out[24..32].copy_from_slice(&sequence.to_be_bytes());
        out[32..64].copy_from_slice(payload_hash);
        out
    }
}

impl Authentication for MoonshotWireAuth {
    type Channel = MoonshotChannel;
    type Accounting = MoonshotAccounting;

    fn independent_inbox_routes(&self) -> bool {
        true
    }

    fn valid_local_identity(&self, id: Id, members: usize) -> bool {
        members == self.committee.n && (id as usize) < members && id == self.keypair.id
    }

    fn max_wire_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    fn max_frame_body_bytes(&self) -> usize {
        FRAME_HEADER_BYTES + self.max_payload_bytes
    }

    fn max_ack_bytes(&self) -> usize {
        ACK_BODY_BYTES
    }

    fn profile_identifier(&self) -> String {
        "commit-moonshot-ed25519-tcp-v1".to_owned()
    }

    fn written_category_boundary(&self) -> String {
        "Ed25519-signed TCP frames and ACKs".to_owned()
    }

    fn encode_frame(
        &self,
        from: Id,
        to: Id,
        sequence: u64,
        channel: Self::Channel,
        payload: Vec<u8>,
    ) -> Result<EncodedFrame<Self::Channel>, String> {
        if from != self.keypair.id {
            return Err("frame sender id mismatch".into());
        }
        if payload.len() > self.max_payload_bytes {
            return Err("payload exceeds max_payload_bytes".into());
        }
        let payload_hash = sha256(&payload);
        let pre = Self::frame_sig_preimage(from, to, sequence, channel, &payload_hash);
        let sig = self.keypair.sign(&pre);
        let body_len = FRAME_HEADER_BYTES + payload.len();
        let mut bytes = Vec::with_capacity(4 + body_len);
        // `shared_network::read_frame_reserved` decodes the 4-byte outer length prefix little-endian.
        bytes.extend_from_slice(&(body_len as u32).to_le_bytes());
        bytes.extend_from_slice(&from.to_be_bytes());
        bytes.extend_from_slice(&to.to_be_bytes());
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.push(channel.to_byte());
        bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&sig.0);
        let payload_offset = bytes.len();
        bytes.extend_from_slice(&payload);
        Ok(EncodedFrame {
            auth: FrameMeta {
                from,
                to,
                sequence,
                layer: channel,
                payload_length: payload.len() as u32,
                payload_hash,
            },
            bytes,
            payload_offset,
        })
    }

    fn decode_frame(
        &self,
        to: Id,
        bytes: &[u8],
    ) -> Result<(FrameMeta<Self::Channel>, Vec<u8>), String> {
        if bytes.len() < FRAME_HEADER_BYTES {
            return Err("truncated Moonshot frame".into());
        }
        let from = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        let target = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
        if target != to {
            return Err("misrouted Moonshot frame".into());
        }
        let sequence = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let channel = MoonshotChannel::from_byte(bytes[16])?;
        let plen = u32::from_be_bytes(bytes[17..21].try_into().unwrap()) as usize;
        if FRAME_HEADER_BYTES + plen != bytes.len() {
            return Err("Moonshot frame length mismatch".into());
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&bytes[21..85]);
        let payload = bytes[85..].to_vec();
        let payload_hash = sha256(&payload);
        let pre = Self::frame_sig_preimage(from, to, sequence, channel, &payload_hash);
        self.committee.verify_sig(from, &pre, &Sig64(sig_arr))?;
        Ok((
            FrameMeta {
                from,
                to,
                sequence,
                layer: channel,
                payload_length: plen as u32,
                payload_hash,
            },
            payload,
        ))
    }

    fn encode_ack(&self, id: Id, frame: &FrameMeta<Self::Channel>) -> Vec<u8> {
        let pre = Self::ack_sig_preimage(id, frame.from, frame.sequence, &frame.payload_hash);
        let sig = self.keypair.sign(&pre);
        let mut out = Vec::with_capacity(4 + ACK_BODY_BYTES);
        // `shared_network::read_frame` decodes the 4-byte outer ACK length prefix little-endian.
        out.extend_from_slice(&(ACK_BODY_BYTES as u32).to_le_bytes());
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&frame.from.to_be_bytes());
        out.extend_from_slice(&frame.sequence.to_be_bytes());
        out.extend_from_slice(&frame.payload_hash);
        out.extend_from_slice(&sig.0);
        out
    }

    fn verify_ack(&self, frame: &FrameMeta<Self::Channel>, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() != ACK_BODY_BYTES {
            return Err("invalid ACK length".into());
        }
        let acker = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        let from = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
        let seq = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        if acker != frame.to || from != frame.from || seq != frame.sequence {
            return Err("ACK header mismatch".into());
        }
        if &bytes[16..48] != &frame.payload_hash {
            return Err("ACK payload hash mismatch".into());
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&bytes[48..112]);
        let pre = Self::ack_sig_preimage(acker, from, seq, &frame.payload_hash);
        self.committee.verify_sig(acker, &pre, &Sig64(sig_arr))
    }
}

/// Abstract endpoint allowing `MoonshotRunner` to run identically over real `shared_network::Network`
/// TCP sockets OR `InMemoryAuthenticatedEndpoint` inside sandboxed tests.
pub enum MoonshotEndpoint {
    Tcp(shared_network::Transport<MoonshotWireAuth>),
    InMemory(InMemoryAuthenticatedEndpoint),
}

impl MoonshotEndpoint {
    pub fn send(&mut self, to: NodeId, channel: MoonshotChannel, payload: Vec<u8>) -> Result<(), String> {
        match self {
            Self::Tcp(net) => {
                net.send_or_defer(to, channel, payload)?;
                Ok(())
            }
            Self::InMemory(mem) => mem.send(to, channel, payload),
        }
    }

    pub fn retry_deferred(&mut self) -> Result<(), String> {
        match self {
            Self::Tcp(net) => {
                net.retry_deferred()?;
                Ok(())
            }
            Self::InMemory(_) => Ok(()),
        }
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Result<Received<MoonshotChannel>, RecvTimeoutError> {
        match self {
            Self::Tcp(net) => net.recv_timeout(timeout),
            Self::InMemory(mem) => mem.recv_timeout(timeout),
        }
    }

    pub fn try_recv(&self) -> Option<Received<MoonshotChannel>> {
        match self {
            Self::Tcp(net) => net.try_recv().ok(),
            Self::InMemory(mem) => mem.try_recv(),
        }
    }

    pub fn snapshot(&self) -> Option<TransportSnapshot<MoonshotChannel>> {
        match self {
            Self::Tcp(net) => Some(net.snapshot()),
            Self::InMemory(_) => None,
        }
    }

    pub fn shutdown(&mut self) {
        if let Self::Tcp(net) = self {
            net.shutdown();
        }
    }
}

pub struct InMemoryAuthenticatedEndpoint {
    id: NodeId,
    auth: MoonshotWireAuth,
    sequences: BTreeMap<NodeId, u64>,
    peers: BTreeMap<NodeId, SyncSender<(NodeId, Vec<u8>)>>,
    rx: Receiver<(NodeId, Vec<u8>)>,
}

impl InMemoryAuthenticatedEndpoint {
    pub fn build_mesh(
        committee: Arc<Committee>,
        keypairs: &[ValidatorKeypair],
        active_nodes: &[NodeId],
        max_wire_bytes: usize,
    ) -> BTreeMap<NodeId, Self> {
        let mut txs = BTreeMap::new();
        let mut rxs = BTreeMap::new();
        for &id in active_nodes {
            let (tx, rx) = mpsc::sync_channel(8192);
            txs.insert(id, tx);
            rxs.insert(id, rx);
        }
        let mut out = BTreeMap::new();
        for &id in active_nodes {
            let kp = keypairs[id as usize].clone();
            let auth = MoonshotWireAuth::new(committee.clone(), kp, max_wire_bytes);
            let mut peers = BTreeMap::new();
            for (&pid, ptx) in &txs {
                if pid != id {
                    peers.insert(pid, ptx.clone());
                }
            }
            out.insert(
                id,
                Self {
                    id,
                    auth,
                    sequences: BTreeMap::new(),
                    peers,
                    rx: rxs.remove(&id).unwrap(),
                },
            );
        }
        out
    }

    pub fn send(&mut self, to: NodeId, channel: MoonshotChannel, payload: Vec<u8>) -> Result<(), String> {
        let seq = self.sequences.entry(to).or_insert(0);
        *seq += 1;
        let encoded = self.auth.encode_frame(self.id, to, *seq, channel, payload)?;
        if encoded.bytes.len() < 4 {
            return Err("encoded frame missing 4-byte outer prefix".into());
        }
        let outer_len = u32::from_le_bytes(encoded.bytes[0..4].try_into().unwrap()) as usize;
        if outer_len == 0
            || outer_len > self.auth.max_frame_body_bytes()
            || outer_len + 4 != encoded.bytes.len()
        {
            return Err("encoded frame little-endian outer length mismatch".into());
        }
        let body = encoded.bytes[4..].to_vec();
        if let Some(tx) = self.peers.get(&to) {
            let _ = tx.try_send((self.id, body));
        }
        Ok(())
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Result<Received<MoonshotChannel>, RecvTimeoutError> {
        let (_sender, body) = self.rx.recv_timeout(timeout)?;
        let (meta, payload) = self
            .auth
            .decode_frame(self.id, &body)
            .expect("authenticated in-memory frame");
        let ack = self.auth.encode_ack(self.id, &meta);
        let ack_len = u32::from_le_bytes(ack[0..4].try_into().unwrap()) as usize;
        assert_eq!(ack_len, self.auth.max_ack_bytes());
        assert_eq!(ack_len + 4, ack.len());
        self.auth
            .verify_ack(&meta, &ack[4..])
            .expect("authenticated in-memory ACK");
        Ok(Received {
            from: meta.from,
            sequence: meta.sequence,
            layer: meta.layer,
            payload,
            received_at: Instant::now(),
        })
    }

    pub fn try_recv(&self) -> Option<Received<MoonshotChannel>> {
        let (_sender, body) = self.rx.try_recv().ok()?;
        let (meta, payload) = self.auth.decode_frame(self.id, &body).ok()?;
        let ack = self.auth.encode_ack(self.id, &meta);
        let ack_len = u32::from_le_bytes(ack[0..4].try_into().ok()?) as usize;
        if ack_len != self.auth.max_ack_bytes() || ack_len + 4 != ack.len() {
            return None;
        }
        self.auth.verify_ack(&meta, &ack[4..]).ok()?;
        Some(Received {
            from: meta.from,
            sequence: meta.sequence,
            layer: meta.layer,
            payload,
            received_at: Instant::now(),
        })
    }
}
