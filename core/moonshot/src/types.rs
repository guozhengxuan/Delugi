//! Cryptographic primitives, committee invariants, blocks, homogeneous prepare/commit/timeout
//! certificates, and domain-separated Ed25519 messages for Commit Moonshot (DSN 2024).

use ed25519_dalek::{Keypair, PublicKey, SecretKey, Signature, Signer, Verifier};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

pub type NodeId = u32;
pub type View = u64;
pub type Digest = [u8; 32];

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn hex_decode_32(s: &str) -> Result<[u8; 32], String> {
    let v = hex_decode(s)?;
    v.try_into()
        .map_err(|_| "expected 32-byte hex value".to_owned())
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char 0x{b:02x}")),
    }
}

pub fn sha256(data: &[u8]) -> Digest {
    let mut h = Sha256::new();
    h.update(data);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sig64(pub [u8; 64]);

impl Default for Sig64 {
    fn default() -> Self {
        Self([0u8; 64])
    }
}

impl std::fmt::Debug for Sig64 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sig64({}..)", hex_encode(&self.0[..4]))
    }
}

impl Serialize for Sig64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex_encode(&self.0))
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for Sig64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let v = hex_decode(&s).map_err(de::Error::custom)?;
            let arr: [u8; 64] = v
                .try_into()
                .map_err(|_| de::Error::custom("signature hex must be 64 bytes"))?;
            Ok(Self(arr))
        } else {
            struct V;
            impl<'de> de::Visitor<'de> for V {
                type Value = Sig64;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, "64 signature bytes")
                }
                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Sig64, E> {
                    let arr: [u8; 64] = v
                        .try_into()
                        .map_err(|_| E::custom("signature must be 64 bytes"))?;
                    Ok(Sig64(arr))
                }
                fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Sig64, A::Error> {
                    let mut arr = [0u8; 64];
                    for b in &mut arr {
                        *b = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::custom("short sig"))?;
                    }
                    Ok(Sig64(arr))
                }
            }
            deserializer.deserialize_bytes(V)
        }
    }
}

pub struct ValidatorKeypair {
    pub id: NodeId,
    secret_seed: [u8; 32],
    keypair: Keypair,
}

impl Clone for ValidatorKeypair {
    fn clone(&self) -> Self {
        Self::from_seed(self.id, self.secret_seed).expect("valid seed")
    }
}

impl ValidatorKeypair {
    pub fn from_seed(id: NodeId, seed: [u8; 32]) -> Result<Self, String> {
        let secret = SecretKey::from_bytes(&seed).map_err(|e| e.to_string())?;
        let public = PublicKey::from(&secret);
        let mut kp_bytes = [0u8; 64];
        kp_bytes[..32].copy_from_slice(&seed);
        kp_bytes[32..].copy_from_slice(public.as_bytes());
        let keypair = Keypair::from_bytes(&kp_bytes).map_err(|e| e.to_string())?;
        Ok(Self {
            id,
            secret_seed: seed,
            keypair,
        })
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret_seed
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.keypair.public.to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> Sig64 {
        Sig64(self.keypair.sign(message).to_bytes())
    }
}

#[derive(Clone, Debug)]
pub struct Committee {
    pub n: usize,
    pub f: usize,
    pub quorum: usize,
    pub amplification: usize,
    pub public_keys_bytes: Vec<[u8; 32]>,
    public_keys: Vec<PublicKey>,
}

impl Committee {
    /// The paper specializes to n = 3f + 1. Our only extension is the
    /// 50-validator experiment with n = 3f + 2 and f = 16.
    pub(crate) fn fault_bound(n: usize) -> Result<usize, String> {
        if n < 4 || (n % 3 != 1 && n != 50) {
            return Err(format!(
                "Commit Moonshot requires n = 3f + 1 (n >= 4) or n = 50, got n = {n}"
            ));
        }
        Ok((n - 1) / 3)
    }

    pub fn new(public_keys_bytes: Vec<[u8; 32]>) -> Result<Self, String> {
        let n = public_keys_bytes.len();
        let f = Self::fault_bound(n)?;
        let mut seen = BTreeSet::new();
        let mut public_keys = Vec::with_capacity(n);
        for (idx, raw) in public_keys_bytes.iter().enumerate() {
            if !seen.insert(*raw) {
                return Err(format!("duplicate validator public key at index {idx}"));
            }
            let pk = PublicKey::from_bytes(raw)
                .map_err(|e| format!("invalid Ed25519 public key at {idx}: {e}"))?;
            public_keys.push(pk);
        }
        Ok(Self {
            n,
            f,
            // At n=50, two 33-vote sets could intersect in only the 16
            // faulty validators. Two 34-vote sets overlap in at least 18.
            quorum: n - f,
            amplification: f + 1,
            public_keys_bytes,
            public_keys,
        })
    }

    /// DSN 2024 round-robin leader schedule: `L(v) = (v - 1) % n` (`L(1) = 0`).
    pub fn leader(&self, view: View) -> NodeId {
        assert!(view >= 1, "leader only defined for view >= 1");
        ((view - 1) % (self.n as u64)) as NodeId
    }

    pub fn verify_sig(
        &self,
        signer: NodeId,
        message: &[u8],
        sig: &Sig64,
    ) -> Result<(), String> {
        let pk = self
            .public_keys
            .get(signer as usize)
            .ok_or_else(|| format!("signer {signer} outside committee 0..{}", self.n))?;
        let dsig = Signature::from_bytes(&sig.0).map_err(|e| e.to_string())?;
        pk.verify(message, &dsig)
            .map_err(|e| format!("Ed25519 verification failed for signer {signer}: {e}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub view: View,
    pub height: u64,
    pub parent_id: Digest,
    pub proposer: NodeId,
    pub transactions: Vec<Vec<u8>>,
    pub id: Digest,
}

impl Block {
    pub fn genesis() -> Self {
        let mut b = Self {
            view: 0,
            height: 0,
            parent_id: [0u8; 32],
            proposer: u32::MAX,
            transactions: Vec::new(),
            id: [0u8; 32],
        };
        b.id = b.compute_id();
        b
    }

    pub fn new(
        view: View,
        height: u64,
        parent_id: Digest,
        proposer: NodeId,
        transactions: Vec<Vec<u8>>,
    ) -> Self {
        let mut b = Self {
            view,
            height,
            parent_id,
            proposer,
            transactions,
            id: [0u8; 32],
        };
        b.id = b.compute_id();
        b
    }

    pub fn compute_id(&self) -> Digest {
        let mut h = Sha256::new();
        h.update(b"CM-BLOCK-V1\0");
        h.update(self.view.to_be_bytes());
        h.update(self.height.to_be_bytes());
        h.update(self.parent_id);
        h.update(self.proposer.to_be_bytes());
        h.update((self.transactions.len() as u64).to_be_bytes());
        for tx in &self.transactions {
            h.update((tx.len() as u64).to_be_bytes());
            h.update(tx);
        }
        let res = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&res);
        out
    }

    pub fn verify_well_formed(&self, committee: &Committee) -> Result<(), String> {
        if self.compute_id() != self.id {
            return Err("block id does not match canonical SHA-256 preimage".into());
        }
        if self.view == 0 {
            if self.height != 0
                || self.parent_id != [0u8; 32]
                || self.proposer != u32::MAX
                || !self.transactions.is_empty()
            {
                return Err("malformed genesis block".into());
            }
            return Ok(());
        }
        if self.height == 0 {
            return Err("non-genesis block cannot have height 0".into());
        }
        if self.proposer != committee.leader(self.view) {
            return Err(format!(
                "block proposer {} != leader {} for view {}",
                self.proposer,
                committee.leader(self.view),
                self.view
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoteKind {
    Optimistic,
    Normal,
    Fallback,
}

impl VoteKind {
    pub fn domain_byte(self) -> u8 {
        match self {
            Self::Optimistic => 1,
            Self::Normal => 2,
            Self::Fallback => 3,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Optimistic => "optimistic",
            Self::Normal => "normal",
            Self::Fallback => "fallback",
        }
    }
}

pub fn prepare_vote_preimage(kind: VoteKind, view: View, block_id: &Digest, voter: NodeId) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"CM-PREPARE-VOTE-V1\0");
    buf.push(kind.domain_byte());
    buf.extend_from_slice(&view.to_be_bytes());
    buf.extend_from_slice(block_id);
    buf.extend_from_slice(&voter.to_be_bytes());
    buf
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareVote {
    pub kind: VoteKind,
    pub view: View,
    pub block_id: Digest,
    pub voter: NodeId,
    pub signature: Sig64,
}

impl PrepareVote {
    pub fn new_signed(kind: VoteKind, view: View, block_id: Digest, kp: &ValidatorKeypair) -> Self {
        let pre = prepare_vote_preimage(kind, view, &block_id, kp.id);
        Self {
            kind,
            view,
            block_id,
            voter: kp.id,
            signature: kp.sign(&pre),
        }
    }

    pub fn verify(&self, committee: &Committee) -> Result<(), String> {
        if self.view == 0 {
            return Err("prepare vote cannot target view 0".into());
        }
        let pre = prepare_vote_preimage(self.kind, self.view, &self.block_id, self.voter);
        committee.verify_sig(self.voter, &pre, &self.signature)
    }
}

/// Homogeneous block certificate `C_v^o(B)`, `C_v^n(B)`, or `C_v^f(B)` (DSN 2024 §IV-A).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareQC {
    pub kind: VoteKind,
    pub view: View,
    pub block_id: Digest,
    pub votes: Vec<(NodeId, Sig64)>,
}

impl PrepareQC {
    pub fn genesis(genesis_id: Digest) -> Self {
        Self {
            kind: VoteKind::Normal,
            view: 0,
            block_id: genesis_id,
            votes: Vec::new(),
        }
    }

    pub fn verify(&self, committee: &Committee, genesis_id: &Digest) -> Result<(), String> {
        if self.view == 0 {
            if &self.block_id != genesis_id || !self.votes.is_empty() {
                return Err("invalid genesis PrepareQC".into());
            }
            return Ok(());
        }
        if self.votes.len() < committee.quorum {
            return Err(format!(
                "PrepareQC in view {} has {} votes, need {}",
                self.view,
                self.votes.len(),
                committee.quorum
            ));
        }
        let mut seen = BTreeSet::new();
        for &(voter, ref sig) in &self.votes {
            if !seen.insert(voter) {
                return Err(format!("duplicate voter {voter} in PrepareQC"));
            }
            let pre = prepare_vote_preimage(self.kind, self.view, &self.block_id, voter);
            committee.verify_sig(voter, &pre, sig)?;
        }
        Ok(())
    }
}

pub fn commit_vote_preimage(view: View, block_id: &Digest, voter: NodeId) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"CM-COMMIT-VOTE-V1\0");
    buf.extend_from_slice(&view.to_be_bytes());
    buf.extend_from_slice(block_id);
    buf.extend_from_slice(&voter.to_be_bytes());
    buf
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitVote {
    pub view: View,
    pub block_id: Digest,
    pub voter: NodeId,
    pub signature: Sig64,
}

impl CommitVote {
    pub fn new_signed(view: View, block_id: Digest, kp: &ValidatorKeypair) -> Self {
        let pre = commit_vote_preimage(view, &block_id, kp.id);
        Self {
            view,
            block_id,
            voter: kp.id,
            signature: kp.sign(&pre),
        }
    }

    pub fn verify(&self, committee: &Committee) -> Result<(), String> {
        if self.view == 0 {
            return Err("commit vote cannot target view 0".into());
        }
        let pre = commit_vote_preimage(self.view, &self.block_id, self.voter);
        committee.verify_sig(self.voter, &pre, &self.signature)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitQC {
    pub view: View,
    pub block_id: Digest,
    pub votes: Vec<(NodeId, Sig64)>,
}

impl CommitQC {
    pub fn verify(&self, committee: &Committee) -> Result<(), String> {
        if self.view == 0 {
            return Err("CommitQC cannot target view 0".into());
        }
        if self.votes.len() < committee.quorum {
            return Err("CommitQC below quorum".into());
        }
        let mut seen = BTreeSet::new();
        for &(voter, ref sig) in &self.votes {
            if !seen.insert(voter) {
                return Err("duplicate voter in CommitQC".into());
            }
            let pre = commit_vote_preimage(self.view, &self.block_id, voter);
            committee.verify_sig(voter, &pre, sig)?;
        }
        Ok(())
    }
}

pub fn timeout_preimage(view: View, high_qc: &PrepareQC, voter: NodeId) -> Vec<u8> {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(b"CM-TIMEOUT-V1\0");
    buf.extend_from_slice(&view.to_be_bytes());
    buf.push(high_qc.kind.domain_byte());
    buf.extend_from_slice(&high_qc.view.to_be_bytes());
    buf.extend_from_slice(&high_qc.block_id);
    buf.extend_from_slice(&voter.to_be_bytes());
    buf
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutMsg {
    pub view: View,
    pub high_qc: PrepareQC,
    pub voter: NodeId,
    pub signature: Sig64,
}

impl TimeoutMsg {
    pub fn new_signed(view: View, high_qc: PrepareQC, kp: &ValidatorKeypair) -> Self {
        let pre = timeout_preimage(view, &high_qc, kp.id);
        Self {
            view,
            high_qc,
            voter: kp.id,
            signature: kp.sign(&pre),
        }
    }

    pub fn verify(&self, committee: &Committee, genesis_id: &Digest) -> Result<(), String> {
        if self.view == 0 {
            return Err("TimeoutMsg cannot target view 0".into());
        }
        if self.high_qc.view >= self.view {
            return Err("TimeoutMsg high_qc.view must be < timeout view".into());
        }
        self.high_qc.verify(committee, genesis_id)?;
        let pre = timeout_preimage(self.view, &self.high_qc, self.voter);
        committee.verify_sig(self.voter, &pre, &self.signature)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutCertificate {
    pub view: View,
    pub timeouts: Vec<TimeoutMsg>,
}

impl TimeoutCertificate {
    pub fn verify(&self, committee: &Committee, genesis_id: &Digest) -> Result<(), String> {
        if self.view == 0 {
            return Err("TimeoutCertificate cannot target view 0".into());
        }
        if self.timeouts.len() < committee.quorum {
            return Err("TimeoutCertificate below quorum".into());
        }
        let mut seen = BTreeSet::new();
        for t in &self.timeouts {
            if t.view != self.view {
                return Err("TimeoutCertificate entry view mismatch".into());
            }
            if !seen.insert(t.voter) {
                return Err("duplicate voter in TimeoutCertificate".into());
            }
            t.verify(committee, genesis_id)?;
        }
        Ok(())
    }

    pub fn highest_qc(&self) -> &PrepareQC {
        self.timeouts
            .iter()
            .map(|t| &t.high_qc)
            .max_by_key(|qc| qc.view)
            .expect("verified TimeoutCertificate is non-empty")
    }
}

pub fn proposal_preimage(
    tag: &[u8],
    view: View,
    block_id: &Digest,
    justify_view: Option<View>,
    justify_block: Option<&Digest>,
    tc_view: Option<View>,
    proposer: NodeId,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(112);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(&view.to_be_bytes());
    buf.extend_from_slice(block_id);
    if let (Some(jv), Some(jb)) = (justify_view, justify_block) {
        buf.push(1);
        buf.extend_from_slice(&jv.to_be_bytes());
        buf.extend_from_slice(jb);
    } else {
        buf.push(0);
    }
    if let Some(tv) = tc_view {
        buf.push(1);
        buf.extend_from_slice(&tv.to_be_bytes());
    } else {
        buf.push(0);
    }
    buf.extend_from_slice(&proposer.to_be_bytes());
    buf
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Proposal {
    Optimistic {
        view: View,
        block: Block,
        proposer: NodeId,
        signature: Sig64,
    },
    Normal {
        view: View,
        block: Block,
        justify_qc: PrepareQC,
        proposer: NodeId,
        signature: Sig64,
    },
    Fallback {
        view: View,
        block: Block,
        lock_qc: PrepareQC,
        tc: TimeoutCertificate,
        proposer: NodeId,
        signature: Sig64,
    },
}

impl Proposal {
    pub fn new_optimistic(view: View, block: Block, kp: &ValidatorKeypair) -> Self {
        let pre = proposal_preimage(b"CM-OPT-PROPOSE-V1\0", view, &block.id, None, None, None, kp.id);
        Self::Optimistic {
            view,
            block,
            proposer: kp.id,
            signature: kp.sign(&pre),
        }
    }

    pub fn new_normal(
        view: View,
        block: Block,
        justify_qc: PrepareQC,
        kp: &ValidatorKeypair,
    ) -> Self {
        let pre = proposal_preimage(
            b"CM-NORM-PROPOSE-V1\0",
            view,
            &block.id,
            Some(justify_qc.view),
            Some(&justify_qc.block_id),
            None,
            kp.id,
        );
        Self::Normal {
            view,
            block,
            justify_qc,
            proposer: kp.id,
            signature: kp.sign(&pre),
        }
    }

    pub fn new_fallback(
        view: View,
        block: Block,
        lock_qc: PrepareQC,
        tc: TimeoutCertificate,
        kp: &ValidatorKeypair,
    ) -> Self {
        let pre = proposal_preimage(
            b"CM-FB-PROPOSE-V1\0",
            view,
            &block.id,
            Some(lock_qc.view),
            Some(&lock_qc.block_id),
            Some(tc.view),
            kp.id,
        );
        Self::Fallback {
            view,
            block,
            lock_qc,
            tc,
            proposer: kp.id,
            signature: kp.sign(&pre),
        }
    }

    pub fn view(&self) -> View {
        match self {
            Self::Optimistic { view, .. }
            | Self::Normal { view, .. }
            | Self::Fallback { view, .. } => *view,
        }
    }

    pub fn block(&self) -> &Block {
        match self {
            Self::Optimistic { block, .. }
            | Self::Normal { block, .. }
            | Self::Fallback { block, .. } => block,
        }
    }

    pub fn verify(&self, committee: &Committee, genesis_id: &Digest) -> Result<(), String> {
        match self {
            Self::Optimistic {
                view,
                block,
                proposer,
                signature,
            } => {
                if *view == 0 || *proposer != committee.leader(*view) || block.view != *view {
                    return Err("invalid optimistic proposal view/leader".into());
                }
                block.verify_well_formed(committee)?;
                let pre = proposal_preimage(
                    b"CM-OPT-PROPOSE-V1\0",
                    *view,
                    &block.id,
                    None,
                    None,
                    None,
                    *proposer,
                );
                committee.verify_sig(*proposer, &pre, signature)
            }
            Self::Normal {
                view,
                block,
                justify_qc,
                proposer,
                signature,
            } => {
                if *view == 0 || *proposer != committee.leader(*view) || block.view != *view {
                    return Err("invalid normal proposal view/leader".into());
                }
                if justify_qc.view + 1 != *view {
                    return Err("normal proposal justify_qc must be from view - 1".into());
                }
                if block.parent_id != justify_qc.block_id {
                    return Err("normal proposal block does not extend justify_qc".into());
                }
                block.verify_well_formed(committee)?;
                justify_qc.verify(committee, genesis_id)?;
                let pre = proposal_preimage(
                    b"CM-NORM-PROPOSE-V1\0",
                    *view,
                    &block.id,
                    Some(justify_qc.view),
                    Some(&justify_qc.block_id),
                    None,
                    *proposer,
                );
                committee.verify_sig(*proposer, &pre, signature)
            }
            Self::Fallback {
                view,
                block,
                lock_qc,
                tc,
                proposer,
                signature,
            } => {
                if *view < 2 || *proposer != committee.leader(*view) || block.view != *view {
                    return Err("invalid fallback proposal view/leader".into());
                }
                if tc.view != *view - 1 {
                    return Err("fallback proposal TC must be from view - 1".into());
                }
                if lock_qc.view >= *view {
                    return Err("fallback proposal lock must precede its view".into());
                }
                if block.parent_id != lock_qc.block_id {
                    return Err("fallback proposal block does not extend lock_qc".into());
                }
                block.verify_well_formed(committee)?;
                lock_qc.verify(committee, genesis_id)?;
                tc.verify(committee, genesis_id)?;
                if lock_qc.view < tc.highest_qc().view {
                    return Err(
                        "fallback proposal justification ranks below highest certificate in TC"
                            .into(),
                    );
                }
                let pre = proposal_preimage(
                    b"CM-FB-PROPOSE-V1\0",
                    *view,
                    &block.id,
                    Some(lock_qc.view),
                    Some(&lock_qc.block_id),
                    Some(tc.view),
                    *proposer,
                );
                committee.verify_sig(*proposer, &pre, signature)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireMessage {
    Proposal(Proposal),
    PrepareVote(PrepareVote),
    PrepareQC(PrepareQC),
    CommitVote(CommitVote),
    CommitQC(CommitQC),
    Timeout(TimeoutMsg),
    TimeoutCert(TimeoutCertificate),
    FetchBlock(Digest),
    BlockData(Block),
}
