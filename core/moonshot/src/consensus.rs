//! Pure deterministic Commit Moonshot consensus state machine (Doidge et al., DSN 2024, Figs. 3 & 4).
//!
//! Owns all view transitions, homogeneous prepare quorums (`opt-vote`, `vote`, `fb-vote`),
//! continuous lock updates, Bracha `f+1` and `TC` timeout amplification, Direct & Indirect
//! Pre-commit (`CommitVote`), Chained consecutive-view 2-QC commits, Alternative Direct
//! `n-f` `CommitVote` commits, missing-ancestor block buffering/repair, and idempotent
//! ancestor-first block delivery.

use crate::types::{
    Block, CommitQC, CommitVote, Committee, Digest, NodeId, PrepareQC, PrepareVote, Proposal,
    Sig64, TimeoutCertificate, TimeoutMsg, ValidatorKeypair, View, VoteKind, WireMessage,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundTarget {
    Broadcast,
    Peer(NodeId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundEnvelope {
    pub target: OutboundTarget,
    pub message: WireMessage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedBlockEvent {
    pub block: Block,
    pub proof: CommitProof,
    /// Already applied by this step. The evidence verifier hashes the block independently.
    pub(crate) transaction_ids: Vec<Digest>,
    /// Observer-local diagnostics only. Never included in proposals, votes or proofs.
    pub selection: Option<ProposalSelection>,
    pub proposal_us: Option<u64>,
    pub validated_proposal_us: Option<u64>,
    pub commit_us: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProposalSelection {
    pub start_us: u64,
    /// Includes requests reserved on uncommitted ancestors.
    pub pending: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "proof_kind", rename_all = "snake_case")]
pub enum CommitProof {
    Explicit {
        commit_qc: CommitQC,
    },
    Chained {
        parent_qc: PrepareQC,
        child_block: Block,
        child_qc: PrepareQC,
    },
    AncestorOfExplicit {
        anchor_block_id: Digest,
        anchor_block: Block,
        anchor_chain: Vec<Block>,
        commit_qc: CommitQC,
    },
    AncestorOfChained {
        anchor_block_id: Digest,
        anchor_block: Block,
        anchor_chain: Vec<Block>,
        parent_qc: PrepareQC,
        child_block: Block,
        child_qc: PrepareQC,
    },
}

/// Externally-tagged native binary mirror of `CommitProof` for canonical `bincode` encoding/decoding
/// (`bincode` rejects `#[serde(tag = "proof_kind")]` because internally-tagged enums invoke `deserialize_any`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RawCommitProof {
    Explicit {
        commit_qc: CommitQC,
    },
    Chained {
        parent_qc: PrepareQC,
        child_block: Block,
        child_qc: PrepareQC,
    },
    AncestorOfExplicit {
        anchor_block_id: Digest,
        anchor_block: Block,
        anchor_chain: Vec<Block>,
        commit_qc: CommitQC,
    },
    AncestorOfChained {
        anchor_block_id: Digest,
        anchor_block: Block,
        anchor_chain: Vec<Block>,
        parent_qc: PrepareQC,
        child_block: Block,
        child_qc: PrepareQC,
    },
}

impl CommitProof {
    pub fn to_raw(&self) -> RawCommitProof {
        match self {
            Self::Explicit { commit_qc } => RawCommitProof::Explicit {
                commit_qc: commit_qc.clone(),
            },
            Self::Chained {
                parent_qc,
                child_block,
                child_qc,
            } => RawCommitProof::Chained {
                parent_qc: parent_qc.clone(),
                child_block: child_block.clone(),
                child_qc: child_qc.clone(),
            },
            Self::AncestorOfExplicit {
                anchor_block_id,
                anchor_block,
                anchor_chain,
                commit_qc,
            } => RawCommitProof::AncestorOfExplicit {
                anchor_block_id: *anchor_block_id,
                anchor_block: anchor_block.clone(),
                anchor_chain: anchor_chain.clone(),
                commit_qc: commit_qc.clone(),
            },
            Self::AncestorOfChained {
                anchor_block_id,
                anchor_block,
                anchor_chain,
                parent_qc,
                child_block,
                child_qc,
            } => RawCommitProof::AncestorOfChained {
                anchor_block_id: *anchor_block_id,
                anchor_block: anchor_block.clone(),
                anchor_chain: anchor_chain.clone(),
                parent_qc: parent_qc.clone(),
                child_block: child_block.clone(),
                child_qc: child_qc.clone(),
            },
        }
    }

    pub fn from_raw(raw: RawCommitProof) -> Self {
        match raw {
            RawCommitProof::Explicit { commit_qc } => Self::Explicit { commit_qc },
            RawCommitProof::Chained {
                parent_qc,
                child_block,
                child_qc,
            } => Self::Chained {
                parent_qc,
                child_block,
                child_qc,
            },
            RawCommitProof::AncestorOfExplicit {
                anchor_block_id,
                anchor_block,
                anchor_chain,
                commit_qc,
            } => Self::AncestorOfExplicit {
                anchor_block_id,
                anchor_block,
                anchor_chain,
                commit_qc,
            },
            RawCommitProof::AncestorOfChained {
                anchor_block_id,
                anchor_block,
                anchor_chain,
                parent_qc,
                child_block,
                child_qc,
            } => Self::AncestorOfChained {
                anchor_block_id,
                anchor_block,
                anchor_chain,
                parent_qc,
                child_block,
                child_qc,
            },
        }
    }

    pub fn encode_bincode(&self) -> Result<Vec<u8>, String> {
        bincode::serialize(&self.to_raw()).map_err(|e| e.to_string())
    }

    pub fn decode_bincode(bytes: &[u8]) -> Result<Self, String> {
        use bincode::Options;
        let raw: RawCommitProof = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(bytes)
            .map_err(|e| e.to_string())?;
        Ok(Self::from_raw(raw))
    }
}

#[derive(Default, Clone, Debug)]
pub struct StepOutcome {
    pub outbound: Vec<OutboundEnvelope>,
    pub committed: Vec<CommittedBlockEvent>,
    pub reset_view_timer_for: Option<View>,
}

impl StepOutcome {
    fn merge(&mut self, other: Self) {
        self.outbound.extend(other.outbound);
        self.committed.extend(other.committed);
        if other.reset_view_timer_for.is_some() {
            self.reset_view_timer_for = other.reset_view_timer_for;
        }
    }
}

/// Local proposal construction policy, independent of voting and quorum rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalBudget {
    Transactions(usize),
    /// Sum of the bincode-encoded entries, excluding the outer vector length.
    SerializedBytes(usize),
}

impl ProposalBudget {
    fn consume(&mut self, tx: &[u8]) -> bool {
        let (left, cost) = match self {
            Self::Transactions(left) => (left, 1),
            // bincode::serialize uses a fixed u64 length for each Vec<u8>.
            Self::SerializedBytes(left) => (left, tx.len() + std::mem::size_of::<u64>()),
        };
        if cost > *left {
            return false;
        }
        *left -= cost;
        true
    }

    pub fn fits(mut self, transactions: &[Vec<u8>]) -> bool {
        transactions.iter().all(|tx| self.consume(tx))
    }
}

pub struct MoonshotEngine {
    pub id: NodeId,
    pub committee: Committee,
    keypair: ValidatorKeypair,
    pub genesis: Block,
    pub current_view: View,
    pub timeout_view: View,
    pub lock_qc: PrepareQC,
    proposal_budget: ProposalBudget,

    pub blocks: HashMap<Digest, Block>,
    children_index: HashMap<Digest, HashSet<Digest>>,
    // Keep eligible local and forwarded requests in arrival order until commit.
    // The reverse index permits out-of-order removal without scanning the backlog.
    pending_txs: BTreeMap<u64, (Digest, Vec<u8>)>,
    pending_positions: HashMap<Digest, u64>,
    committed_tx_hashes: HashSet<Digest>,
    // Select the full certified cut at construction, including optimistic views.
    #[cfg(feature = "simpleit-lanes")]
    pub(crate) lane_cut: Option<Vec<crate::lane::Tip>>,

    /// Blocks proposed by `self` per `(view, parent_id)` so optimistic + normal proposals reuse the same block.
    own_blocks_by_view_parent: HashMap<(View, Digest), Block>,
    own_optimistic_blocks: HashMap<View, Digest>,
    sent_norm_or_fb_proposal_views: HashSet<View>,

    /// Vote guards per view (Fig. 3 Rule 2).
    voted_opt_in_view: HashMap<View, Digest>,
    voted_non_opt_in_view: HashSet<View>,
    sent_timeout_views: HashSet<View>,
    multicasted_qcs: HashSet<(VoteKind, View, Digest)>,
    unicasted_tcs: HashSet<View>,

    /// Pre-commit tracking (Fig. 4 Rules 1 & 2): `(view, block_id)` pairs for which `self` sent `CommitVote`.
    commit_voted: HashSet<(View, Digest)>,
    commit_voted_blocks: HashSet<Digest>,

    /// Vote & timeout aggregators.
    prepare_votes: HashMap<(VoteKind, View, Digest), BTreeMap<NodeId, Sig64>>,
    formed_prepare_qcs: HashMap<(VoteKind, View, Digest), PrepareQC>,
    qcs_by_view_block: HashMap<(View, Digest), PrepareQC>,

    commit_votes: HashMap<(View, Digest), BTreeMap<NodeId, Sig64>>,
    formed_commit_qcs: HashMap<(View, Digest), CommitQC>,

    timeouts_by_view: HashMap<View, BTreeMap<NodeId, TimeoutMsg>>,
    formed_tcs: HashMap<View, TimeoutCertificate>,

    /// Buffered future optimistic proposals (`view >= current_view`).
    buffered_opt_proposals: HashMap<View, Proposal>,
    /// Pending proposals/QCs waiting for missing ancestor blocks (`missing_block_id -> queued WireMessages`).
    waiting_on_block: HashMap<Digest, Vec<(NodeId, WireMessage)>>,
    requested_blocks: HashSet<Digest>,

    /// Committed block set (`id`) to guarantee single-delivery idempotence across replays.
    committed_blocks: HashSet<Digest>,
    pending_commit_anchors: VecDeque<(Digest, CommitProof)>,

    // Optional process clock. Timing never influences state transitions.
    trace_clock: Option<fn() -> u64>,
    selections: HashMap<Digest, ProposalSelection>,
    // Exact block ID -> first local signing or first successful remote verification.
    first_proposal_us: HashMap<Digest, u64>,
    trace_remote_proposals: bool,
    verification_times: crate::role_timing::Timings,
}

impl MoonshotEngine {
    pub fn new(
        id: NodeId,
        committee: Committee,
        keypair: ValidatorKeypair,
        max_block_txs: usize,
    ) -> Self {
        Self::with_budget(
            id, committee, keypair, ProposalBudget::Transactions(max_block_txs.max(1)),
        )
    }

    pub fn with_budget(
        id: NodeId,
        committee: Committee,
        keypair: ValidatorKeypair,
        proposal_budget: ProposalBudget,
    ) -> Self {
        assert_eq!(id, keypair.id);
        let genesis = Block::genesis();
        let genesis_id = genesis.id;
        let genesis_qc = PrepareQC::genesis(genesis_id);
        let mut blocks = HashMap::new();
        blocks.insert(genesis_id, genesis.clone());
        let mut committed_blocks = HashSet::new();
        committed_blocks.insert(genesis_id);
        let mut qcs_by_view_block = HashMap::new();
        qcs_by_view_block.insert((0, genesis_id), genesis_qc.clone());

        Self {
            id,
            committee,
            keypair,
            genesis,
            current_view: 1,
            timeout_view: 0,
            lock_qc: genesis_qc,
            proposal_budget,
            blocks,
            children_index: HashMap::new(),
            pending_txs: BTreeMap::new(),
            pending_positions: HashMap::new(),
            committed_tx_hashes: HashSet::new(),
            #[cfg(feature = "simpleit-lanes")]
            lane_cut: None,
            own_blocks_by_view_parent: HashMap::new(),
            own_optimistic_blocks: HashMap::new(),
            sent_norm_or_fb_proposal_views: HashSet::new(),
            voted_opt_in_view: HashMap::new(),
            voted_non_opt_in_view: HashSet::new(),
            sent_timeout_views: HashSet::new(),
            multicasted_qcs: HashSet::new(),
            unicasted_tcs: HashSet::new(),
            commit_voted: HashSet::new(),
            commit_voted_blocks: HashSet::new(),
            prepare_votes: HashMap::new(),
            formed_prepare_qcs: HashMap::new(),
            qcs_by_view_block,
            commit_votes: HashMap::new(),
            formed_commit_qcs: HashMap::new(),
            timeouts_by_view: HashMap::new(),
            formed_tcs: HashMap::new(),
            buffered_opt_proposals: HashMap::new(),
            waiting_on_block: HashMap::new(),
            requested_blocks: HashSet::new(),
            committed_blocks,
            pending_commit_anchors: VecDeque::new(),
            trace_clock: None,
            selections: HashMap::new(),
            first_proposal_us: HashMap::new(),
            trace_remote_proposals: false,
            verification_times: Default::default(),
        }
    }

    pub fn trace_origin_stages(&mut self, clock_us: fn() -> u64) {
        self.trace_clock = Some(clock_us);
    }

    pub(crate) fn trace_remote_proposals(&mut self) {
        self.trace_remote_proposals = true;
    }

    /// Completed proposal verification calls since enabling the benchmark clock.
    pub fn role_timing(&self) -> BTreeMap<String, Vec<u64>> {
        self.verification_times.snapshot()
    }

    pub(crate) fn committed_requests(&self) -> &HashSet<Digest> {
        &self.committed_tx_hashes
    }

    fn record_signed_proposal(&mut self, proposal: &Proposal) {
        if let Some(now) = self.trace_clock {
            // An optimistic draft and its normal proposal can share a block.
            // A replacement on a different parent must get its own timestamp.
            self.first_proposal_us.entry(proposal.block().id).or_insert_with(now);
        }
    }

    pub fn enqueue_transaction(&mut self, tx_bytes: Vec<u8>) -> bool {
        self.enqueue_if(tx_bytes, || Some(())).is_some()
    }

    /// The consensus event loop owns both indexes. Sample admission after insertion
    /// and undo an expired insertion before any proposal can see it.
    pub(crate) fn enqueue_if<T>(
        &mut self,
        tx_bytes: Vec<u8>,
        admit: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        // Never admit an item that could permanently block the FIFO head.
        if !self.proposal_budget.fits(std::slice::from_ref(&tx_bytes)) {
            return None;
        }
        let h = crate::types::sha256(&tx_bytes);
        if self.committed_tx_hashes.contains(&h) || self.pending_positions.contains_key(&h) {
            return None;
        }
        let position = self
            .pending_txs
            .last_key_value()
            .map_or(0, |(pos, _)| pos + 1);
        self.pending_positions.insert(h, position);
        self.pending_txs.insert(position, (h, tx_bytes));
        let result = admit();
        if result.is_none() {
            self.pending_txs.remove(&position);
            self.pending_positions.remove(&h);
        }
        result
    }

    /// Supply an externally fixed payload for `(view, parent_id)` (used by deterministic fixture schedules).
    pub fn preset_block_for_view_parent(
        &mut self,
        view: View,
        parent_id: Digest,
        transactions: Vec<Vec<u8>>,
    ) -> Block {
        let parent_height = self
            .blocks
            .get(&parent_id)
            .map(|b| b.height)
            .unwrap_or(0);
        let blk = Block::new(view, parent_height + 1, parent_id, self.id, transactions);
        self.store_block(blk.clone());
        self.own_blocks_by_view_parent
            .insert((view, parent_id), blk.clone());
        blk
    }

    pub fn store_block(&mut self, block: Block) {
        if block.view > 0 {
            self.children_index
                .entry(block.parent_id)
                .or_default()
                .insert(block.id);
        }
        self.blocks.insert(block.id, block);
    }

    pub fn has_complete_ancestry(&self, mut block_id: Digest) -> bool {
        loop {
            if block_id == self.genesis.id {
                return true;
            }
            let Some(b) = self.blocks.get(&block_id) else {
                return false;
            };
            block_id = b.parent_id;
        }
    }

    pub fn first_missing_ancestor(&self, mut block_id: Digest) -> Option<Digest> {
        loop {
            if block_id == self.genesis.id {
                return None;
            }
            let Some(b) = self.blocks.get(&block_id) else {
                return Some(block_id);
            };
            block_id = b.parent_id;
        }
    }

    /// Boot view 1: reset timer for view 1, and if `self == L(1) == 0`, send initial NormalProposal(1).
    pub fn start_view_1(&mut self) -> StepOutcome {
        let mut out = StepOutcome {
            reset_view_timer_for: Some(1),
            ..Default::default()
        };
        if self.id == self.committee.leader(1) && !self.sent_norm_or_fb_proposal_views.contains(&1)
        {
            self.sent_norm_or_fb_proposal_views.insert(1);
            let g_qc = PrepareQC::genesis(self.genesis.id);
            let blk = self.build_or_reuse_own_block(1, self.genesis.id);
            let prop = Proposal::new_normal(1, blk, g_qc, &self.keypair);
            self.record_signed_proposal(&prop);
            let self_msg = WireMessage::Proposal(prop.clone());
            out.outbound.push(OutboundEnvelope {
                target: OutboundTarget::Broadcast,
                message: self_msg.clone(),
            });
            let self_step = self.on_message(self.id, self_msg).unwrap_or_default();
            out.merge(self_step);
        }
        out
    }

    /// A draft reserves requests only on its own branch. A later leader turn
    /// can retry them if that branch was abandoned, even after a view jump.
    fn proposal_payload(&self, view: View, mut parent_id: Digest) -> Vec<Vec<u8>> {
        #[cfg(feature = "simpleit-lanes")]
        if let Some(cut) = &self.lane_cut {
            return crate::lane::encode(cut);
        }
        if self.pending_txs.is_empty() {
            return Vec::new();
        }
        let mut in_branch = HashSet::new();
        while !self.committed_blocks.contains(&parent_id) {
            let parent = &self.blocks[&parent_id];
            in_branch.extend(
                parent
                    .transactions
                    .iter()
                    .map(|tx| crate::types::sha256(tx)),
            );
            parent_id = parent.parent_id;
        }

        if let Some(id) = self.own_optimistic_blocks.get(&view) {
            // A new parent changes the block ID, not the view's payload.
            // Omit requests already covered by the new chain or a commit.
            return self.blocks[id]
                .transactions
                .iter()
                .filter(|tx| {
                    let h = crate::types::sha256(tx);
                    self.pending_positions.contains_key(&h) && !in_branch.contains(&h)
                })
                .cloned()
                .collect();
        }

        // Charge only eligible requests. Stop at the first entry that does
        // not fit, leaving it and every later arrival in admission order.
        let mut remaining = self.proposal_budget;
        self.pending_txs
            .values()
            .filter(|(h, _)| !in_branch.contains(h))
            .take_while(|(_, tx)| remaining.consume(tx))
            .map(|(_, tx)| tx.clone())
            .collect()
    }

    fn build_or_reuse_own_block(&mut self, view: View, parent_id: Digest) -> Block {
        if let Some(existing) = self.own_blocks_by_view_parent.get(&(view, parent_id)) {
            return existing.clone();
        }
        let parent_height = self
            .blocks
            .get(&parent_id)
            .expect("parent block must exist locally when building own block")
            .height;
        // Optimistic and normal proposals can share a block. Record the first
        // construction only, with a fresh sample if the parent changes.
        let pending = self.pending_txs.len();
        #[cfg(feature = "simpleit-lanes")]
        let pending = self.lane_cut.as_ref().map_or(pending, Vec::len);
        let selection = self.trace_clock.map(|now| ProposalSelection {
            start_us: now(),
            pending,
        });
        let txs = self.proposal_payload(view, parent_id);
        let blk = Block::new(view, parent_height + 1, parent_id, self.id, txs);
        if let Some(selection) = selection {
            self.selections.insert(blk.id, selection);
        }
        self.store_block(blk.clone());
        self.own_blocks_by_view_parent
            .insert((view, parent_id), blk.clone());
        blk
    }

    /// Check if `self` has already sent a `CommitVote` for any strict descendant of `ancestor_id`
    /// (DSN 2024 Fig. 4 Rule 2: Indirect Pre-commit).
    fn has_commit_voted_descendant_of(&self, ancestor_id: Digest) -> bool {
        let mut stack: Vec<Digest> = self
            .children_index
            .get(&ancestor_id)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        let mut visited = HashSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if self.commit_voted_blocks.contains(&cur) {
                return true;
            }
            if let Some(kids) = self.children_index.get(&cur) {
                stack.extend(kids.iter().copied());
            }
        }
        false
    }

    pub fn on_view_timeout(&mut self, view: View) -> StepOutcome {
        let mut out = StepOutcome::default();
        if view != self.current_view {
            return out;
        }
        if !self.sent_timeout_views.contains(&view) {
            self.sent_timeout_views.insert(view);
            self.timeout_view = self.timeout_view.max(view);
            let tmsg = TimeoutMsg::new_signed(view, self.lock_qc.clone(), &self.keypair);
            out.outbound.push(OutboundEnvelope {
                target: OutboundTarget::Broadcast,
                message: WireMessage::Timeout(tmsg.clone()),
            });
            let inner = self.handle_verified_timeout(tmsg);
            out.merge(inner);
        }
        out
    }

    pub fn on_message(&mut self, from: NodeId, msg: WireMessage) -> Result<StepOutcome, String> {
        let mut out = StepOutcome::default();
        match msg {
            WireMessage::FetchBlock(bid) => {
                if let Some(blk) = self.blocks.get(&bid).cloned() {
                    out.outbound.push(OutboundEnvelope {
                        target: OutboundTarget::Peer(from),
                        message: WireMessage::BlockData(blk),
                    });
                }
            }
            WireMessage::BlockData(blk) => {
                blk.verify_well_formed(&self.committee)?;
                let bid = blk.id;
                let parent_id = blk.parent_id;
                self.store_block(blk);
                if let Some(missing) = self.first_missing_ancestor(parent_id) {
                    self.request_missing_block(from, missing, &mut out);
                }
                let ready_msgs = self.waiting_on_block.remove(&bid).unwrap_or_default();
                for (orig_from, queued) in ready_msgs {
                    let sub = self.on_message(orig_from, queued)?;
                    out.merge(sub);
                }
                self.try_drain_pending_commits(&mut out);
            }
            WireMessage::Proposal(prop) => {
                // Measure only the actual validator check. A proposal retried after
                // fetching an ancestor gets another check, with no fetch wait.
                let start = self.trace_clock.map(|_| std::time::Instant::now());
                let verified = prop.verify(&self.committee, &self.genesis.id);
                if let Some(start) = start {
                    let elapsed = start.elapsed();
                    let label = if from == self.id {
                        "proposal_verify_self"
                    } else if verified.is_ok() {
                        "proposal_verify"
                    } else {
                        "proposal_verify_rejected"
                    };
                    self.verification_times.record(label, elapsed);
                }
                verified?;
                // Rechecking after ancestor retrieval must not move this boundary.
                // BlockData alone is not proof of receiving a signed proposal.
                if self.trace_remote_proposals && prop.block().proposer != self.id
                    && !self.committed_blocks.contains(&prop.block().id)
                {
                    if let Some(now) = self.trace_clock {
                        self.first_proposal_us.entry(prop.block().id).or_insert_with(now);
                    }
                }
                let blk = prop.block().clone();
                let parent_id = blk.parent_id;
                self.store_block(blk);
                if let Some(missing) = self.first_missing_ancestor(parent_id) {
                    self.waiting_on_block
                        .entry(missing)
                        .or_default()
                        .push((from, WireMessage::Proposal(prop)));
                    self.request_missing_block(from, missing, &mut out);
                    return Ok(out);
                }
                let sub = self.handle_verified_proposal(prop);
                out.merge(sub);
            }
            WireMessage::PrepareVote(vote) => {
                vote.verify(&self.committee)?;
                let sub = self.handle_verified_prepare_vote(vote);
                out.merge(sub);
            }
            WireMessage::PrepareQC(qc) => {
                qc.verify(&self.committee, &self.genesis.id)?;
                if let Some(missing) = self.first_missing_ancestor(qc.block_id) {
                    self.waiting_on_block
                        .entry(missing)
                        .or_default()
                        .push((from, WireMessage::PrepareQC(qc)));
                    self.request_missing_block(from, missing, &mut out);
                    return Ok(out);
                }
                let sub = self.handle_verified_prepare_qc(qc);
                out.merge(sub);
            }
            WireMessage::CommitVote(cv) => {
                cv.verify(&self.committee)?;
                let sub = self.handle_verified_commit_vote(from, cv);
                out.merge(sub);
            }
            WireMessage::CommitQC(cqc) => {
                cqc.verify(&self.committee)?;
                if let Some(missing) = self.first_missing_ancestor(cqc.block_id) {
                    self.waiting_on_block
                        .entry(missing)
                        .or_default()
                        .push((from, WireMessage::CommitQC(cqc)));
                    self.request_missing_block(from, missing, &mut out);
                    return Ok(out);
                }
                let sub = self.handle_verified_commit_qc(cqc);
                out.merge(sub);
            }
            WireMessage::Timeout(tmsg) => {
                tmsg.verify(&self.committee, &self.genesis.id)?;
                if let Some(missing) = self.first_missing_ancestor(tmsg.high_qc.block_id) {
                    self.waiting_on_block
                        .entry(missing)
                        .or_default()
                        .push((from, WireMessage::Timeout(tmsg)));
                    self.request_missing_block(from, missing, &mut out);
                    return Ok(out);
                }
                let sub = self.handle_verified_timeout(tmsg);
                out.merge(sub);
            }
            WireMessage::TimeoutCert(tc) => {
                tc.verify(&self.committee, &self.genesis.id)?;
                for t in &tc.timeouts {
                    if let Some(missing) = self.first_missing_ancestor(t.high_qc.block_id) {
                        self.waiting_on_block
                            .entry(missing)
                            .or_default()
                            .push((from, WireMessage::TimeoutCert(tc)));
                        self.request_missing_block(from, missing, &mut out);
                        return Ok(out);
                    }
                }
                let sub = self.handle_verified_tc(tc);
                out.merge(sub);
            }
        }
        Ok(out)
    }

    fn request_missing_block(&mut self, peer: NodeId, missing: Digest, out: &mut StepOutcome) {
        if self.requested_blocks.insert(missing) || peer != self.id {
            let target = if peer != self.id {
                OutboundTarget::Peer(peer)
            } else {
                OutboundTarget::Broadcast
            };
            out.outbound.push(OutboundEnvelope {
                target,
                message: WireMessage::FetchBlock(missing),
            });
        }
    }

    fn handle_verified_proposal(&mut self, prop: Proposal) -> StepOutcome {
        let mut out = StepOutcome::default();
        match prop {
            Proposal::Optimistic { view, block, .. } => {
                let Some(parent_blk) = self.blocks.get(&block.parent_id) else {
                    return out;
                };
                if block.height != parent_blk.height + 1 {
                    return out;
                }
                if view > self.current_view {
                    self.buffered_opt_proposals
                        .entry(view)
                        .or_insert(Proposal::Optimistic {
                            view,
                            block,
                            proposer: self.committee.leader(view),
                            signature: Sig64::default(),
                        });
                    return out;
                }
                if view == self.current_view {
                    self.try_cast_optimistic_vote(view, &block, &mut out);
                }
            }
            Proposal::Normal {
                view,
                block,
                justify_qc,
                ..
            } => {
                let Some(parent_blk) = self.blocks.get(&block.parent_id) else {
                    return out;
                };
                if block.height != parent_blk.height + 1 || parent_blk.view != justify_qc.view {
                    return out;
                }
                // Fig. 3 Rule 2b: "After executing Advance View and Lock with all embedded certificates"
                let qc_step = self.handle_verified_prepare_qc(justify_qc.clone());
                out.merge(qc_step);

                if self.current_view == view
                    && self.timeout_view < view
                    && block.parent_id == justify_qc.block_id
                    && !self.voted_non_opt_in_view.contains(&view)
                {
                    let no_equivocating_opt = self
                        .voted_opt_in_view
                        .get(&view)
                        .map_or(true, |opt_id| *opt_id == block.id);
                    if no_equivocating_opt {
                        self.voted_non_opt_in_view.insert(view);
                        let vote =
                            PrepareVote::new_signed(VoteKind::Normal, view, block.id, &self.keypair);
                        out.outbound.push(OutboundEnvelope {
                            target: OutboundTarget::Broadcast,
                            message: WireMessage::PrepareVote(vote.clone()),
                        });
                        self.maybe_optimistic_propose(view, &block, &mut out);
                        let v_step = self.handle_verified_prepare_vote(vote);
                        out.merge(v_step);
                    }
                }
            }
            Proposal::Fallback {
                view,
                block,
                lock_qc,
                tc,
                ..
            } => {
                let Some(parent_blk) = self.blocks.get(&block.parent_id) else {
                    return out;
                };
                if block.height != parent_blk.height + 1 || parent_blk.view != lock_qc.view {
                    return out;
                }
                let highest_in_tc = tc.highest_qc().view;
                if lock_qc.view < highest_in_tc {
                    return out;
                }
                // Process embedded lock_qc and tc (Advance View and Lock)
                let qc_step = self.handle_verified_prepare_qc(lock_qc.clone());
                out.merge(qc_step);
                let tc_step = self.handle_verified_tc(tc);
                out.merge(tc_step);

                if self.current_view == view
                    && self.timeout_view < view
                    && block.parent_id == lock_qc.block_id
                    && lock_qc.view >= highest_in_tc
                    && !self.voted_non_opt_in_view.contains(&view)
                {
                    self.voted_non_opt_in_view.insert(view);
                    let vote =
                        PrepareVote::new_signed(VoteKind::Fallback, view, block.id, &self.keypair);
                    out.outbound.push(OutboundEnvelope {
                        target: OutboundTarget::Broadcast,
                        message: WireMessage::PrepareVote(vote.clone()),
                    });
                    self.maybe_optimistic_propose(view, &block, &mut out);
                    let v_step = self.handle_verified_prepare_vote(vote);
                    out.merge(v_step);
                }
            }
        }
        out
    }

    fn try_cast_optimistic_vote(&mut self, view: View, block: &Block, out: &mut StepOutcome) {
        // Fig. 3 Rule 2a:
        // (i) timeout_view_i < v - 1
        // (ii) lock_i = C_{v-1}(B_{k-1})
        // (iii) P_i has not voted in v
        if self.current_view == view
            && view >= 1
            && self.timeout_view < view - 1
            && self.lock_qc.view == view - 1
            && self.lock_qc.block_id == block.parent_id
            && !self.voted_opt_in_view.contains_key(&view)
            && !self.voted_non_opt_in_view.contains(&view)
        {
            self.voted_opt_in_view.insert(view, block.id);
            let vote =
                PrepareVote::new_signed(VoteKind::Optimistic, view, block.id, &self.keypair);
            out.outbound.push(OutboundEnvelope {
                target: OutboundTarget::Broadcast,
                message: WireMessage::PrepareVote(vote.clone()),
            });
            self.maybe_optimistic_propose(view, block, out);
            let v_step = self.handle_verified_prepare_vote(vote);
            out.merge(v_step);
        }
    }

    fn maybe_optimistic_propose(&mut self, voted_view: View, voted_block: &Block, out: &mut StepOutcome) {
        // Fig. 3 Rule 3: Upon voting for B_k in view v, if P_i is L_{v+1}, multicast <opt-propose, B_{k+1}, v+1>
        let next_view = voted_view + 1;
        if self.id == self.committee.leader(next_view)
            && !self.own_optimistic_blocks.contains_key(&next_view)
        {
            let child = self.build_or_reuse_own_block(next_view, voted_block.id);
            self.own_optimistic_blocks.insert(next_view, child.id);
            let opt_prop = Proposal::new_optimistic(next_view, child.clone(), &self.keypair);
            self.record_signed_proposal(&opt_prop);
            out.outbound.push(OutboundEnvelope {
                target: OutboundTarget::Broadcast,
                message: WireMessage::Proposal(opt_prop.clone()),
            });
            if self.current_view == next_view {
                self.try_cast_optimistic_vote(next_view, &child, out);
            } else if next_view > self.current_view {
                self.buffered_opt_proposals.insert(next_view, opt_prop);
            }
        }
    }

    fn handle_verified_prepare_vote(&mut self, vote: PrepareVote) -> StepOutcome {
        let mut out = StepOutcome::default();
        let key = (vote.kind, vote.view, vote.block_id);
        if self.formed_prepare_qcs.contains_key(&key) {
            return out;
        }
        let pool = self.prepare_votes.entry(key).or_default();
        pool.entry(vote.voter).or_insert(vote.signature);
        if pool.len() >= self.committee.quorum {
            let votes: Vec<(NodeId, Sig64)> = pool
                .iter()
                .take(self.committee.quorum)
                .map(|(&k, &v)| (k, v))
                .collect();
            let qc = PrepareQC {
                kind: vote.kind,
                view: vote.view,
                block_id: vote.block_id,
                votes,
            };
            self.formed_prepare_qcs.insert(key, qc.clone());
            if self.has_complete_ancestry(qc.block_id) {
                let sub = self.handle_verified_prepare_qc(qc);
                out.merge(sub);
            } else {
                let missing = self.first_missing_ancestor(qc.block_id).unwrap();
                self.waiting_on_block
                    .entry(missing)
                    .or_default()
                    .push((vote.voter, WireMessage::PrepareQC(qc)));
                self.request_missing_block(vote.voter, missing, &mut out);
            }
        }
        out
    }

    fn handle_verified_prepare_qc(&mut self, qc: PrepareQC) -> StepOutcome {
        let mut out = StepOutcome::default();
        if qc.view == 0 {
            return out;
        }
        let v = qc.view;
        let blk_id = qc.block_id;
        if let Some(existing_blk) = self.blocks.get(&blk_id) {
            if existing_blk.view != v {
                return out;
            }
        }

        // 1. Evaluate Fig. 4 Pre-commit Rules BEFORE Advance View mutates `self.current_view`!
        if self.timeout_view < v && !self.commit_voted.contains(&(v, blk_id)) {
            let direct_ok = self.current_view <= v;
            let indirect_ok = !direct_ok && self.has_commit_voted_descendant_of(blk_id);
            if direct_ok || indirect_ok {
                self.commit_voted.insert((v, blk_id));
                self.commit_voted_blocks.insert(blk_id);
                let cv = CommitVote::new_signed(v, blk_id, &self.keypair);
                out.outbound.push(OutboundEnvelope {
                    target: OutboundTarget::Broadcast,
                    message: WireMessage::CommitVote(cv.clone()),
                });
                let cv_step = self.handle_verified_commit_vote(self.id, cv);
                out.merge(cv_step);

                // Also check if newly pre-committing `blk_id` enables Indirect Pre-commit on any
                // already-observed ancestor QCs!
                self.check_indirect_precommit_ancestors(blk_id, &mut out);
            }
        }

        // 2. Store QC & check Chained 2-QC Commit (consecutive views `v-1` and `v`, or `v` and `v+1`).
        self.qcs_by_view_block
            .entry((v, blk_id))
            .or_insert_with(|| qc.clone());
        if let Some(blk) = self.blocks.get(&blk_id).cloned() {
            if v >= 2 {
                if let (Some(parent_qc), Some(parent_blk)) = (
                    self.qcs_by_view_block
                        .get(&(v - 1, blk.parent_id))
                        .cloned(),
                    self.blocks.get(&blk.parent_id),
                ) {
                    if parent_qc.view > 0
                        && parent_blk.view == parent_qc.view
                        && blk.view == qc.view
                        && blk.height == parent_blk.height + 1
                    {
                        self.commit_block_and_ancestors(
                            blk.parent_id,
                            CommitProof::Chained {
                                parent_qc,
                                child_block: blk.clone(),
                                child_qc: qc.clone(),
                            },
                            &mut out,
                        );
                    }
                }
            }
            // Check if any already-stored `v + 1` QC directly extends `blk_id`.
            let next_children: Vec<PrepareQC> = self
                .qcs_by_view_block
                .iter()
                .filter(|&(&(cv_view, _), _)| cv_view == v + 1)
                .map(|(_, cqc)| cqc.clone())
                .collect();
            for child_qc in next_children {
                if let Some(child_blk) = self.blocks.get(&child_qc.block_id).cloned() {
                    if child_blk.parent_id == blk_id
                        && child_blk.height == blk.height + 1
                        && child_blk.view == child_qc.view
                        && blk.view == qc.view
                    {
                        self.commit_block_and_ancestors(
                            blk_id,
                            CommitProof::Chained {
                                parent_qc: qc.clone(),
                                child_block: child_blk,
                                child_qc,
                            },
                            &mut out,
                        );
                    }
                }
            }
        }

        // 3. Fig. 3 Lock Rule: update `lock_qc` whenever `qc.view > lock_qc.view`.
        if v > self.lock_qc.view {
            self.lock_qc = qc.clone();
        }

        // 4. Fig. 3 Advance View via `C_{v'-1}` (`v' = v + 1 > current_view`).
        let target_view = v + 1;
        if target_view > self.current_view {
            if self.multicasted_qcs.insert((qc.kind, qc.view, qc.block_id)) {
                out.outbound.push(OutboundEnvelope {
                    target: OutboundTarget::Broadcast,
                    message: WireMessage::PrepareQC(qc.clone()),
                });
            }
            self.current_view = target_view;
            out.reset_view_timer_for = Some(target_view);
            let buffered = self.buffered_opt_proposals.remove(&target_view);

            // Fig. 3 Rule 1a (Normal Propose): If `self == L(v')` and entered `v'` via `C_{v'-1}`,
            // multicast `NormalProposal(v', B_k, C_{v'-1})`.
            if self.id == self.committee.leader(target_view)
                && !self.sent_norm_or_fb_proposal_views.contains(&target_view)
            {
                self.sent_norm_or_fb_proposal_views.insert(target_view);
                let blk = self.build_or_reuse_own_block(target_view, qc.block_id);
                let prop = Proposal::new_normal(target_view, blk, qc, &self.keypair);
                self.record_signed_proposal(&prop);
                out.outbound.push(OutboundEnvelope {
                    target: OutboundTarget::Broadcast,
                    message: WireMessage::Proposal(prop.clone()),
                });
                // Fig. 3 Rule 2a requires no prior vote. Try the matching draft
                // before the normal self-vote, never a draft on a replaced parent.
                if let Some(draft) = buffered.filter(|p| p.block().id == prop.block().id) {
                    self.try_cast_optimistic_vote(target_view, draft.block(), &mut out);
                }
                // The optimistic vote can complete a quorum and advance recursively.
                if self.current_view == target_view {
                    out.merge(self.handle_verified_proposal(prop));
                }
            } else if let Some(draft) = buffered {
                self.try_cast_optimistic_vote(target_view, draft.block(), &mut out);
            }
        }

        out
    }

    fn check_indirect_precommit_ancestors(&mut self, mut cur_id: Digest, out: &mut StepOutcome) {
        while let Some(cur_blk) = self.blocks.get(&cur_id).cloned() {
            let parent_id = cur_blk.parent_id;
            if parent_id == self.genesis.id {
                break;
            }
            let matching_qcs: Vec<View> = self
                .qcs_by_view_block
                .keys()
                .filter(|&&(_, bid)| bid == parent_id)
                .map(|&(v, _)| v)
                .collect();
            for anc_v in matching_qcs {
                if anc_v > 0
                    && self.timeout_view < anc_v
                    && !self.commit_voted.contains(&(anc_v, parent_id))
                {
                    self.commit_voted.insert((anc_v, parent_id));
                    self.commit_voted_blocks.insert(parent_id);
                    let cv = CommitVote::new_signed(anc_v, parent_id, &self.keypair);
                    out.outbound.push(OutboundEnvelope {
                        target: OutboundTarget::Broadcast,
                        message: WireMessage::CommitVote(cv.clone()),
                    });
                    let cv_step = self.handle_verified_commit_vote(self.id, cv);
                    out.merge(cv_step);
                }
            }
            cur_id = parent_id;
        }
    }

    fn handle_verified_commit_vote(&mut self, from: NodeId, cv: CommitVote) -> StepOutcome {
        let mut out = StepOutcome::default();
        let key = (cv.view, cv.block_id);
        if self.formed_commit_qcs.contains_key(&key) {
            return out;
        }
        let pool = self.commit_votes.entry(key).or_default();
        pool.entry(cv.voter).or_insert(cv.signature);
        if pool.len() >= self.committee.quorum {
            let votes: Vec<(NodeId, Sig64)> = pool
                .iter()
                .take(self.committee.quorum)
                .map(|(&k, &v)| (k, v))
                .collect();
            let cqc = CommitQC {
                view: cv.view,
                block_id: cv.block_id,
                votes,
            };
            self.formed_commit_qcs.insert(key, cqc.clone());
            if self.has_complete_ancestry(cqc.block_id) {
                let sub = self.handle_verified_commit_qc(cqc);
                out.merge(sub);
            } else {
                let missing = self.first_missing_ancestor(cqc.block_id).unwrap();
                self.waiting_on_block
                    .entry(missing)
                    .or_default()
                    .push((from, WireMessage::CommitQC(cqc)));
                self.request_missing_block(from, missing, &mut out);
            }
        }
        out
    }

    fn handle_verified_commit_qc(&mut self, cqc: CommitQC) -> StepOutcome {
        let mut out = StepOutcome::default();
        if let Some(blk) = self.blocks.get(&cqc.block_id) {
            if blk.view != cqc.view {
                return out;
            }
        }
        let key = (cqc.view, cqc.block_id);
        self.formed_commit_qcs
            .entry(key)
            .or_insert_with(|| cqc.clone());
        self.commit_block_and_ancestors(
            cqc.block_id,
            CommitProof::Explicit { commit_qc: cqc },
            &mut out,
        );
        out
    }

    fn handle_verified_timeout(&mut self, tmsg: TimeoutMsg) -> StepOutcome {
        let mut out = StepOutcome::default();
        // Process embedded high_qc first (Lock / Pre-commit / Advance View if high_qc advances us).
        let qc_step = self.handle_verified_prepare_qc(tmsg.high_qc.clone());
        out.merge(qc_step);

        let v = tmsg.view;
        let pool = self.timeouts_by_view.entry(v).or_default();
        pool.entry(tmsg.voter).or_insert(tmsg);
        let distinct_count = pool.len();

        // Fig. 3 Rule 4 (Bracha f+1 amplification):
        // "upon receiving f+1 distinct <timeout, v', *> messages ... such that v' >= v and not having sent T_{v'}"
        if distinct_count >= self.committee.amplification
            && v >= self.current_view
            && !self.sent_timeout_views.contains(&v)
        {
            self.sent_timeout_views.insert(v);
            self.timeout_view = self.timeout_view.max(v);
            let own_t = TimeoutMsg::new_signed(v, self.lock_qc.clone(), &self.keypair);
            out.outbound.push(OutboundEnvelope {
                target: OutboundTarget::Broadcast,
                message: WireMessage::Timeout(own_t.clone()),
            });
            let pool = self.timeouts_by_view.entry(v).or_default();
            pool.entry(own_t.voter).or_insert(own_t);
        }

        let pool_len = self.timeouts_by_view.get(&v).map_or(0, BTreeMap::len);
        if pool_len >= self.committee.quorum && !self.formed_tcs.contains_key(&v) {
            let timeouts: Vec<TimeoutMsg> = self
                .timeouts_by_view
                .get(&v)
                .unwrap()
                .values()
                .take(self.committee.quorum)
                .cloned()
                .collect();
            let tc = TimeoutCertificate { view: v, timeouts };
            self.formed_tcs.insert(v, tc.clone());
            let tc_step = self.handle_verified_tc(tc);
            out.merge(tc_step);
        }

        out
    }

    fn handle_verified_tc(&mut self, tc: TimeoutCertificate) -> StepOutcome {
        let mut out = StepOutcome::default();
        let v = tc.view;
        self.formed_tcs.entry(v).or_insert_with(|| tc.clone());

        // Process all embedded high_qcs first so `self.lock_qc >= tc.highest_qc()`.
        for t in &tc.timeouts {
            let qc_step = self.handle_verified_prepare_qc(t.high_qc.clone());
            out.merge(qc_step);
        }

        // Fig. 3 Rule 4: upon receiving TC_{v'} with v' >= v and not having sent T_{v'}, amplify!
        if v >= self.current_view && !self.sent_timeout_views.contains(&v) {
            self.sent_timeout_views.insert(v);
            self.timeout_view = self.timeout_view.max(v);
            let own_t = TimeoutMsg::new_signed(v, self.lock_qc.clone(), &self.keypair);
            out.outbound.push(OutboundEnvelope {
                target: OutboundTarget::Broadcast,
                message: WireMessage::Timeout(own_t),
            });
        }

        // Fig. 3 Rule 5 (Advance View via TC_{v'-1}):
        let target_view = v + 1;
        if target_view > self.current_view {
            let next_leader = self.committee.leader(target_view);
            if next_leader != self.id && self.unicasted_tcs.insert(v) {
                out.outbound.push(OutboundEnvelope {
                    target: OutboundTarget::Peer(next_leader),
                    message: WireMessage::TimeoutCert(tc.clone()),
                });
            }
            self.current_view = target_view;
            out.reset_view_timer_for = Some(target_view);

            // Fig. 3 Rule 1b (Fallback Propose):
            if self.id == next_leader && !self.sent_norm_or_fb_proposal_views.contains(&target_view)
            {
                self.sent_norm_or_fb_proposal_views.insert(target_view);
                let lock_qc = self.lock_qc.clone();
                let blk = self.build_or_reuse_own_block(target_view, lock_qc.block_id);
                let fb_prop =
                    Proposal::new_fallback(target_view, blk, lock_qc, tc, &self.keypair);
                self.record_signed_proposal(&fb_prop);
                out.outbound.push(OutboundEnvelope {
                    target: OutboundTarget::Broadcast,
                    message: WireMessage::Proposal(fb_prop.clone()),
                });
                let self_prop = self.handle_verified_proposal(fb_prop);
                out.merge(self_prop);
            }
        }

        out
    }

    fn commit_block_and_ancestors(
        &mut self,
        anchor_id: Digest,
        anchor_proof: CommitProof,
        out: &mut StepOutcome,
    ) {
        if self.committed_blocks.contains(&anchor_id) {
            return;
        }
        if !self.has_complete_ancestry(anchor_id) {
            self.pending_commit_anchors
                .push_back((anchor_id, anchor_proof));
            return;
        }
        let mut chain = Vec::new();
        let mut cur = anchor_id;
        while !self.committed_blocks.contains(&cur) {
            let blk = self
                .blocks
                .get(&cur)
                .expect("complete ancestry checked")
                .clone();
            cur = blk.parent_id;
            chain.push(blk);
        }
        chain.reverse();

        let anchor_block = chain
            .last()
            .expect("uncommitted anchor chain is non-empty");
        for (idx, blk) in chain.iter().enumerate() {
            self.committed_blocks.insert(blk.id);
            let own = blk.proposer == self.id;
            let commit_us = if own || self.trace_remote_proposals {
                self.trace_clock.map(|now| now())
            } else { None };
            let proposal = self.first_proposal_us.remove(&blk.id);
            let mut transaction_ids = Vec::with_capacity(blk.transactions.len());
            let payload = blk.transactions.as_slice();
            // A cut commits references. Only the ordered materializer may
            // mark the corresponding requests delivered.
            #[cfg(feature = "simpleit-lanes")]
            let payload = if self.lane_cut.is_some() { &[] } else { payload };
            for tx in payload {
                let h = crate::types::sha256(tx);
                transaction_ids.push(h);
                self.committed_tx_hashes.insert(h);
                if let Some(position) = self.pending_positions.remove(&h) {
                    self.pending_txs.remove(&position);
                }
            }
            let proof = if blk.id == anchor_id {
                anchor_proof.clone()
            } else {
                let anchor_chain = chain[idx + 1..].to_vec();
                match &anchor_proof {
                    CommitProof::Explicit { commit_qc }
                    | CommitProof::AncestorOfExplicit { commit_qc, .. } => {
                        CommitProof::AncestorOfExplicit {
                            anchor_block_id: anchor_id,
                            anchor_block: anchor_block.clone(),
                            anchor_chain,
                            commit_qc: commit_qc.clone(),
                        }
                    }
                    CommitProof::Chained {
                        parent_qc,
                        child_block,
                        child_qc,
                    }
                    | CommitProof::AncestorOfChained {
                        parent_qc,
                        child_block,
                        child_qc,
                        ..
                    } => CommitProof::AncestorOfChained {
                        anchor_block_id: anchor_id,
                        anchor_block: anchor_block.clone(),
                        anchor_chain,
                        parent_qc: parent_qc.clone(),
                        child_block: child_block.clone(),
                        child_qc: child_qc.clone(),
                    },
                }
            };
            out.committed.push(CommittedBlockEvent {
                block: blk.clone(),
                proof,
                transaction_ids,
                selection: self.selections.remove(&blk.id),
                proposal_us: proposal.filter(|_| own),
                validated_proposal_us: proposal.filter(|_| !own),
                commit_us,
            });
        }
    }

    fn try_drain_pending_commits(&mut self, out: &mut StepOutcome) {
        let mut remaining = VecDeque::new();
        while let Some((aid, proof)) = self.pending_commit_anchors.pop_front() {
            if self.has_complete_ancestry(aid) {
                self.commit_block_and_ancestors(aid, proof, out);
            } else {
                remaining.push_back((aid, proof));
            }
        }
        self.pending_commit_anchors = remaining;
    }

    pub fn retained_prepare_qcs(&self) -> Vec<PrepareQC> {
        self.qcs_by_view_block
            .values()
            .filter(|q| q.view > 0)
            .cloned()
            .collect()
    }

    pub fn retained_commit_qcs(&self) -> Vec<CommitQC> {
        self.formed_commit_qcs.values().cloned().collect()
    }

    pub fn retained_tcs(&self) -> Vec<TimeoutCertificate> {
        self.formed_tcs.values().cloned().collect()
    }
}
