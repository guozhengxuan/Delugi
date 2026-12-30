//! Native consensus and QS messages over the common authenticated byte service.
//! RPC correlation is transport metadata; every response retains native types.
use crate::config::RotatingOmission;
use crate::profile;
use anyhow::{anyhow, ensure, Result};
use aptos_consensus_types::{
    common::Author,
    proof_of_store::{ProofOfStore, ProofOfStoreMsg, SignedBatchInfo, SignedBatchInfoMsg},
};
use futures::StreamExt;
use raptr::{
    framework::{
        network::{MessageVerifier, NetworkSender, NetworkService},
        NodeId,
    },
    raptr::{Message as ConsensusMessage, Verifier},
};
use raptr_qs::{
    assembly::{Inbound, Message as QsMessage},
    network::NetworkTransport,
    quorum_store::types::{Batch, BatchMsg, BatchRequest, BatchResponse},
};
use raptr_shared_transport::{
    ByteAccounting, ByteRange, Category, Channel, ReceivedBytes, Receiver, Sender,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
#[path = "network_fault.rs"]
mod fault;
pub use fault::PayloadFaultSnapshot;

#[derive(Serialize, Deserialize)]
enum QsWire {
    Message(QsMessage),
    Request { id: u64, request: BatchRequest },
    Response { id: u64, response: BatchResponse },
}

/// Only broadcast_batch_msg constructs this variant. RPC responses may
/// carry exactly the same batch bytes but are never original publications.
fn publication_key(message: QsWire) -> Result<Option<String>> {
    let QsWire::Message(QsMessage::Batch(batch)) = message else {
        return Ok(None);
    };
    let batches = batch.take();
    ensure!(!batches.is_empty(), "empty native publication");
    let key = batches
        .iter()
        .map(|b| crate::config::hex(b.batch_info().digest().as_ref()))
        .collect::<Vec<_>>()
        .join("+");
    Ok(Some(key))
}

struct Pending {
    recipient: Author,
    // Keep the entry charged against maximum_rpcs until RpcRemoval runs,
    // including while the requester waits for a decode slot.
    response: Option<oneshot::Sender<RawReply>>,
}

// BCS enum variant 2 (one canonical ULEB128 byte), then little-endian u64.
// This prefix routes an already authenticated frame. It never validates a
// payload. The full enum and ID must decode again before native verification.
const RESPONSE_TAG: u8 = 2;
fn reply_id(bytes: &[u8]) -> Option<u64> {
    let rest = bytes.strip_prefix(&[RESPONSE_TAG])?;
    Some(u64::from_le_bytes(rest.get(..8)?.try_into().ok()?))
}

#[derive(Clone)]
struct RpcWorkers {
    tasks: shared_runtime_async::TaskGroup,
    decodes: Arc<Semaphore>,
}

impl RpcWorkers {
    fn new(tasks: shared_runtime_async::TaskGroup) -> Self {
        // One decode per runtime worker at most. Leave blocking capacity for
        // native persistence, materialization and speculative verification.
        let limit = tasks.executor().snapshot().limits.max_blocking_tasks;
        let width = tokio::runtime::Handle::current()
            .metrics()
            .num_workers()
            .min((limit / 4).max(1));
        Self {
            tasks,
            decodes: Arc::new(Semaphore::new(width)),
        }
    }
}

struct RawReply {
    leased: Leased,
    workers: RpcWorkers,
}

impl RawReply {
    async fn decode(self, expected: u64) -> Result<BatchResponse> {
        // Aptos network/framework/src/protocols/network/mod.rs:463-470
        // decodes only after the requester has received the wire response.
        let Self { leased, workers } = self;
        let slot = workers.decodes.acquire_owned().await?;
        let mut decode = AbortOnDrop(workers.tasks.spawn_blocking(move || {
            // A running blocking task cannot be interrupted. Its slot and
            // original byte lease remain charged even on RPC cancellation.
            let _slot = slot;
            let start = profile::now();
            let decoded = shared_crypto_aptos::decode::<QsWire>(&leased.frame.payload);
            profile::elapsed("qs_repair", "response_decode", start);
            (decoded, leased)
        }));
        let (wire, _lease) = (&mut decode.0).await?;
        match wire? {
            QsWire::Response { id, response } if id == expected => Ok(response),
            _ => Err(anyhow!("native RPC response does not match request")),
        }
    }
}

struct RotatingBroadcast {
    schedule: RotatingOmission,
    observed_round: i64,
    last_restricted: Option<i64>,
}

// Aptos network/framework/src/constants.rs at a4c98047. These are the
// inbound transport limits, independent of QS's client retry policy.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_RPC_LIMIT: usize = raptr_qs::assembly::REPAIR_REQUESTS_PER_PEER;

struct ReplyGate {
    slots: Arc<Semaphore>,
}

impl Default for ReplyGate {
    fn default() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(PEER_RPC_LIMIT)),
        }
    }
}

// Only allocated for the explicit Figure 4 publication schedule. One bounded
// encoded copy per remote peer at most, retained outside the transport FIFO.
#[derive(Clone)]
struct PublicationQueue {
    tasks: shared_runtime_async::TaskGroup,
    slots: Arc<Semaphore>,
}

#[derive(Clone)]
pub struct NativeSender {
    shared: Sender,
    authors: Arc<Vec<Author>>,
    own_id: NodeId,
    maximum_bytes: usize,
    maximum_rpcs: usize,
    inbound_rpcs: Arc<Semaphore>,
    // Waiters retain a charged request and both global and peer permits.
    reply_gates: Arc<Vec<ReplyGate>>,
    pending: Arc<Mutex<BTreeMap<u64, Pending>>>,
    next_rpc: Arc<AtomicU64>,
    rejected: Arc<AtomicU64>,
    payload_fault: fault::PayloadFault,
    rotating: Option<Arc<Mutex<RotatingBroadcast>>>,
    publications: Option<PublicationQueue>,
}

impl NativeSender {
    pub fn new(
        shared: Sender,
        authors: Vec<Author>,
        own_id: NodeId,
        maximum_bytes: usize,
        maximum_rpcs: usize,
    ) -> Result<Self> {
        ensure!(
            own_id < authors.len()
                && (1..=Semaphore::MAX_PERMITS).contains(&maximum_rpcs)
                && maximum_bytes > 0,
            "invalid native service bounds"
        );
        ensure!(
            authors
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == authors.len(),
            "duplicate native author"
        );
        Ok(Self {
            shared,
            reply_gates: Arc::new((0..authors.len()).map(|_| ReplyGate::default()).collect()),
            authors: Arc::new(authors),
            own_id,
            maximum_bytes,
            maximum_rpcs,
            inbound_rpcs: Arc::new(Semaphore::new(maximum_rpcs)),
            pending: Arc::new(Mutex::new(BTreeMap::new())),
            next_rpc: Arc::new(AtomicU64::new(1)),
            rejected: Arc::new(AtomicU64::new(0)),
            payload_fault: fault::PayloadFault::default(),
            rotating: None,
            publications: None,
        })
    }

    pub(crate) fn configure_publications(&mut self, tasks: shared_runtime_async::TaskGroup) {
        self.publications = Some(PublicationQueue {
            tasks,
            slots: Arc::new(Semaphore::new(self.authors.len() - 1)),
        });
    }

    pub(crate) fn publications_drained(&self) -> bool {
        self.publications.as_ref().map_or(true, |queue| {
            queue.slots.available_permits() == self.authors.len() - 1
        })
    }

    pub fn configure_rotation(&mut self, schedule: RotatingOmission) {
        self.rotating = Some(Arc::new(Mutex::new(RotatingBroadcast {
            schedule,
            observed_round: 0,
            last_restricted: None,
        })));
    }

    pub fn observe_round(&self, round: i64) {
        if let Some(fault) = &self.rotating {
            let mut fault = fault.lock().unwrap();
            fault.observed_round = fault.observed_round.max(round);
        }
    }

    pub fn rejected_messages(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
    pub fn configure_payload_fault(&self, drop_initial_batch_messages: u64) -> Result<()> {
        self.payload_fault.configure(drop_initial_batch_messages)
    }
    pub fn payload_fault_snapshot(&self) -> Option<PayloadFaultSnapshot> {
        self.payload_fault.snapshot()
    }
    pub fn status(&self) -> Result<()> {
        self.shared.check().map_err(anyhow::Error::msg)
    }
    pub fn fail(&self, error: impl std::fmt::Display) {
        self.shared.fail(error.to_string());
    }
    pub fn shared(&self) -> &Sender {
        &self.shared
    }

    /// Native send returns unit. A failure latches into the shared service and
    /// the owner must select this terminal future against Protocol::run_ctx.
    pub async fn failed(&self) -> String {
        loop {
            if let Err(error) = self.shared.check() {
                return error;
            }
            shared_runtime_async::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn id(&self, author: Author) -> Result<usize> {
        self.authors
            .iter()
            .position(|candidate| *candidate == author)
            .ok_or_else(|| anyhow!("native recipient is not a committee member"))
    }

    fn omit(&self, target: usize, channel: Channel, len: usize) -> Result<bool> {
        // Exactly one trial per remote logical message, before sequence allocation.
        Ok(target != self.own_id
            && shared_network::omission::omit(
                shared_runtime::monotonic_us().map_err(anyhow::Error::msg)?,
                target,
                match channel {
                    Channel::Consensus => "consensus",
                    Channel::QuorumStore => "quorum_store",
                },
                len,
            ))
    }

    async fn bytes(
        &self,
        target: usize,
        channel: Channel,
        bytes: Vec<u8>,
        accounting: ByteAccounting,
    ) -> Result<bool> {
        ensure!(
            target < self.authors.len(),
            "native target outside committee"
        );
        ensure!(
            bytes.len() <= self.maximum_bytes,
            "native encoded payload exceeds configured envelope"
        );
        if self.omit(target, channel, bytes.len())? {
            return Ok(true); // Injected wire loss is invisible to the sender.
        }
        let receipt = self
            .shared
            .send(u32::try_from(target)?, channel, bytes, accounting)
            .await
            .map_err(anyhow::Error::msg)?;
        Ok(!receipt.dropped)
    }

    // One full repair frame plus one ordinary frame. Check before retrieval
    // to bound response memory, and again after the asynchronous lookup.
    // The transport still enforces the exact signed frame size at enqueue.
    async fn wait_for_reply_room(&self, peer: usize) -> Result<()> {
        if peer != self.own_id {
            let peer = u32::try_from(peer)?;
            let mut waiting = None;
            while !self
                .shared
                .has_peer_headroom(peer, 2)
                .map_err(anyhow::Error::msg)?
            {
                waiting.get_or_insert_with(std::time::Instant::now);
                shared_runtime_async::time::sleep(Duration::from_millis(2)).await;
            }
            profile::elapsed("qs_repair", "headroom_wait", waiting);
        }
        Ok(())
    }

    async fn serve_repair(
        &self,
        qs: &Inbound,
        from: usize,
        id: u64,
        request: BatchRequest,
        deadline: std::time::Instant,
    ) -> &'static str {
        if std::time::Instant::now() >= deadline {
            return "expired";
        }
        let reply = async {
            self.wait_for_reply_room(from).await?;
            // Retain native validation (including epoch) and signed NotFound.
            let Ok(response) = qs.request_batch(self.authors[from], request).await else {
                return Ok::<_, anyhow::Error>("lookup_rejected");
            };
            self.wait_for_reply_room(from).await?;
            if std::time::Instant::now() >= deadline {
                return Ok("expired");
            }
            if self
                .qs(QsWire::Response { id, response }, vec![from])
                .await?
            {
                Ok("sent")
            } else {
                Ok("peer_stalled")
            }
        };
        match shared_runtime_async::time::timeout_at(deadline.into(), reply).await {
            Ok(Ok(stage)) => stage,
            Ok(Err(error)) => {
                self.fail(error);
                "transport_error"
            }
            Err(_) => "expired",
        }
    }

    fn defer_publication(
        &self,
        target: usize,
        key: &str,
        deadline_us: u64,
        bytes: &[u8],
        accounting: &ByteAccounting,
    ) -> Result<()> {
        let queue = self.publications.as_ref().expect("publication queue");
        let slot = queue
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow!("deferred publication queue exhausted"))?;
        let sender = self.clone();
        let (key, bytes, accounting) = (key.to_owned(), bytes.to_vec(), accounting.clone());
        // The shared executor owns and joins this task. No transport sequence,
        // lease, QS lock or ACK is held while waiting for the absolute deadline.
        drop(queue.tasks.spawn(async move {
            let _slot = slot;
            let send = async {
                loop {
                    let now = shared_runtime::monotonic_us().map_err(anyhow::Error::msg)?;
                    if now >= deadline_us {
                        break;
                    }
                    shared_runtime_async::time::sleep(Duration::from_micros(deadline_us - now))
                        .await;
                }
                ensure!(
                    sender
                        .bytes(target, Channel::QuorumStore, bytes, accounting)
                        .await?,
                    "delayed publication to peer {target} dropped by transport"
                );
                shared_network::omission::released(
                    shared_runtime::monotonic_us().map_err(anyhow::Error::msg)?,
                    target,
                    &key,
                );
                Ok::<_, anyhow::Error>(())
            };
            if let Err(error) = send.await {
                sender.fail(error);
            }
        }));
        Ok(())
    }

    async fn qs(&self, message: QsWire, targets: Vec<usize>) -> Result<bool> {
        let bytes = shared_crypto_aptos::encode(&message)?;
        // Native repair replies are separated from initial dissemination. Exact
        // payload subranges are recorded by the native Batch encoding adapter.
        let accounting = match &message {
            QsWire::Request { .. } => ByteAccounting::repair(bytes.len()),
            QsWire::Response { id, .. } => {
                ensure!(
                    reply_id(&bytes) == Some(*id),
                    "native reply envelope layout changed"
                );
                ByteAccounting::repair(bytes.len())
            }
            QsWire::Message(QsMessage::Batch(batch)) => {
                let encoded = batch.encode_with_payload_ranges()?;
                // Both native enums use variant0 for this message. Bind the
                // offsets to exact emitted bytes, rather than assuming layout.
                ensure!(
                    bytes.len() == encoded.bytes.len() + 2
                        && bytes[..2] == [0, 0]
                        && bytes[2..] == encoded.bytes,
                    "native batch envelope layout changed"
                );
                ByteAccounting {
                    ranges: encoded
                        .transaction_ranges
                        .into_iter()
                        .map(|range| ByteRange {
                            start: range.start + 2,
                            end: range.end + 2,
                            category: Category::Payload,
                        })
                        .collect(),
                }
            }
            _ => ByteAccounting::default(),
        };
        // The signed transport owns the per-peer FIFO and stall accounting.
        // Keep self-delivery independent of remote ACKs and destination order.
        let publication = if self.publications.is_some() {
            ensure!(bytes.len() <= self.maximum_bytes, "oversize native message");
            if let Some(key) = publication_key(message)? {
                let now = shared_runtime::monotonic_us().map_err(anyhow::Error::msg)?;
                Some((now, key))
            } else {
                None
            }
        } else {
            drop(message);
            None
        };
        let targets = targets
            .iter()
            .copied()
            .filter(|p| *p == self.own_id)
            .chain(targets.iter().copied().filter(|p| *p != self.own_id));
        let mut accepted = true;
        for target in targets {
            if let Some((now, key)) = &publication {
                if target != self.own_id {
                    use shared_network::omission::Action;
                    match shared_network::omission::publication(
                        *now,
                        target,
                        "QS_BATCH",
                        key,
                        bytes.len(),
                        accounting.ranges.len(),
                    ) {
                        Action::Pass => {}
                        Action::Drop => continue,
                        Action::Delay(us) => {
                            let deadline = now
                                .checked_add(us)
                                .ok_or_else(|| anyhow!("publication deadline overflow"))?;
                            self.defer_publication(target, key, deadline, &bytes, &accounting)?;
                            continue;
                        }
                    }
                }
            }
            accepted &= self
                .bytes(
                    target,
                    Channel::QuorumStore,
                    bytes.clone(),
                    accounting.clone(),
                )
                .await?;
        }
        ensure!(
            publication.is_none() || accepted,
            "native publication dropped by transport"
        );
        Ok(accepted)
    }

    async fn qs_or_fail(&self, message: QsWire, targets: Vec<usize>) {
        if let Err(error) = self.qs(message, targets).await {
            self.fail(error);
        }
    }
}

impl NetworkSender for NativeSender {
    type Message = ConsensusMessage;
    async fn send(&self, message: ConsensusMessage, targets: Vec<NodeId>) {
        let bytes = match raptr::rehost::encode(&message, self.maximum_bytes) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.fail(error);
                return;
            }
        };
        let accounting = if matches!(
            message,
            ConsensusMessage::FetchReq(_) | ConsensusMessage::FetchResp(_)
        ) {
            ByteAccounting::repair(bytes.len())
        } else {
            ByteAccounting::default()
        };
        for target in targets {
            if let Err(error) = self
                .bytes(
                    target,
                    Channel::Consensus,
                    bytes.clone(),
                    accounting.clone(),
                )
                .await
            {
                self.fail(error);
                return;
            }
        }
    }
    fn n_nodes(&self) -> usize {
        self.authors.len()
    }
}

struct RpcRemoval {
    pending: Arc<Mutex<BTreeMap<u64, Pending>>>,
    id: u64,
}
impl Drop for RpcRemoval {
    fn drop(&mut self) {
        self.pending.lock().unwrap().remove(&self.id);
    }
}

#[async_trait::async_trait]
impl NetworkTransport for NativeSender {
    fn batch_pull_paused(&self) -> bool {
        self.shared.stalled_peers() > self.authors.len().saturating_sub(1) / 3
    }

    async fn request_batch(
        &self,
        request: BatchRequest,
        recipient: Author,
        timeout: Duration,
    ) -> Result<BatchResponse> {
        let target = self.id(recipient)?;
        let request_digest = request.digest();
        let id = self
            .next_rpc
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| anyhow!("RPC sequence exhausted"))?;
        let (response, receive) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            ensure!(
                pending.len() < self.maximum_rpcs,
                "native RPC envelope exhausted"
            );
            pending.insert(
                id,
                Pending {
                    recipient,
                    response: Some(response),
                },
            );
        }
        let _remove = RpcRemoval {
            pending: self.pending.clone(),
            id,
        };
        let witness = self
            .payload_fault
            .request_started(id, request_digest, recipient)?;
        let result = async {
            match self.qs(QsWire::Request { id, request }, vec![target]).await {
                Ok(true) => {}
                // The native requester can immediately try another author.
                Ok(false) => return Err(anyhow!("batch request peer stalled")),
                Err(error) => {
                    self.fail(&error);
                    return Err(error);
                }
            }
            let response = shared_runtime_async::time::timeout(timeout, async {
                receive.await?.decode(id).await
            })
            .await??;
            // The extracted native QS NetworkSender verifies BatchResponse::Batch
            // exactly once; Native BatchRequester verifies a NotFound proof.
            Ok(response)
        }
        .await;
        self.payload_fault.request_finished(witness, &result)?;
        result
    }
    async fn send_signed_batch_info_msg(
        &self,
        infos: Vec<SignedBatchInfo>,
        recipients: Vec<Author>,
    ) {
        let targets = recipients
            .into_iter()
            .map(|author| self.id(author))
            .collect::<Result<Vec<_>>>();
        match targets {
            Ok(targets) => {
                self.qs_or_fail(
                    QsWire::Message(QsMessage::SignedBatchInfo(SignedBatchInfoMsg::new(infos))),
                    targets,
                )
                .await
            }
            Err(error) => self.fail(error),
        }
    }
    async fn broadcast_batch_msg(&self, mut batches: Vec<Batch>) {
        let restricted_round = self.rotating.as_ref().and_then(|fault| {
            let mut fault = fault.lock().unwrap();
            let round = fault.observed_round;
            if !batches.is_empty()
                && fault.schedule.active_creator(round) == Some(self.own_id)
                && fault.last_restricted != Some(round)
            {
                fault.last_restricted = Some(round);
                Some(round)
            } else {
                None
            }
        });
        if let Some(round) = restricted_round {
            let batch = batches.remove(0);
            let mut recipients = vec![self.own_id, (round as usize + 1) % self.authors.len()];
            recipients.dedup();
            raptr::latency::record(|| raptr::latency::EventKind::RestrictedBroadcast {
                round,
                batch: raptr_qs::latency::key(batch.batch_info()),
                recipients: recipients.clone(),
            });
            self.qs_or_fail(
                QsWire::Message(QsMessage::Batch(BatchMsg::new(vec![batch]))),
                recipients,
            )
            .await;
            if batches.is_empty() {
                return;
            }
        }
        self.qs_or_fail(
            QsWire::Message(QsMessage::Batch(BatchMsg::new(batches))),
            (0..self.authors.len()).collect(),
        )
        .await;
    }
    async fn broadcast_proof_of_store_msg(&self, proofs: Vec<ProofOfStore>) {
        self.qs_or_fail(
            QsWire::Message(QsMessage::Proof(ProofOfStoreMsg::new(proofs))),
            (0..self.authors.len()).collect(),
        )
        .await;
    }
    async fn send_proof_of_store_msg_to_self(&self, proofs: Vec<ProofOfStore>) {
        self.qs_or_fail(
            QsWire::Message(QsMessage::Proof(ProofOfStoreMsg::new(proofs))),
            vec![self.own_id],
        )
        .await;
    }
}

fn consensus_kind(message: &ConsensusMessage) -> &'static str {
    match message {
        ConsensusMessage::Propose(_) => "proposal",
        ConsensusMessage::QcVote(..) => "qc_vote",
        ConsensusMessage::CcVote(..) => "cc_vote",
        _ => "other_consensus",
    }
}

pub struct ConsensusInbox {
    sender: NativeSender,
    incoming: mpsc::Receiver<(
        ReceivedBytes<Channel>,
        ConsensusMessage,
        Option<std::time::Instant>,
    )>,
}
impl NetworkSender for ConsensusInbox {
    type Message = ConsensusMessage;
    async fn send(&self, message: Self::Message, targets: Vec<NodeId>) {
        self.sender.send(message, targets).await;
    }
    fn n_nodes(&self) -> usize {
        self.sender.n_nodes()
    }
}
impl NetworkService for ConsensusInbox {
    type Sender = NativeSender;
    fn new_sender(&self) -> NativeSender {
        self.sender.clone()
    }
    async fn recv(&mut self) -> (NodeId, ConsensusMessage) {
        match self.incoming.recv().await {
            Some((leased, message, queued)) => {
                profile::elapsed(consensus_kind(&message), "verified_inbox", queued);
                (leased.frame.from as usize, message)
            }
            None => {
                self.sender.fail("consensus dispatcher ended");
                std::future::pending().await
            }
        }
    }
}

// Aptos a4c98047 epoch_manager.rs:1627 runs QS verification on a bounded
// executor. Keep the native keyed FIFO per authenticated sender, without
// making a slow proof from one sender stall every other sender's batch.
// Lanes share the original mailbox capacity (even under skew)
// and the transport lease continues to charge the payload through validation.
type QsQueue<T> = mpsc::Receiver<(T, OwnedSemaphorePermit)>;
struct QsLanes<T> {
    lanes: Vec<mpsc::Sender<(T, OwnedSemaphorePermit)>>,
    slots: Arc<Semaphore>,
}

impl<T> QsLanes<T> {
    fn new(width: usize, capacity: usize) -> (Self, Vec<QsQueue<T>>) {
        let (lanes, receivers) = (0..width.min(capacity))
            .map(|_| mpsc::channel(capacity))
            .unzip();
        let slots = Arc::new(Semaphore::new(capacity));
        (Self { lanes, slots }, receivers)
    }

    async fn send(&self, from: usize, value: T) -> Result<(), ()> {
        let slot = self.slots.clone().acquire_owned().await.map_err(|_| ())?;
        self.lanes[from % self.lanes.len()]
            .send((value, slot))
            .await
            .map_err(|_| ())
    }
}

pub fn qs_lanes(
    pipeline: crate::config::NetworkPipeline,
    workers: usize,
    authors: usize,
    capacity: usize,
    ordered_fault: bool,
) -> usize {
    if !pipeline.parallel_verification || ordered_fault {
        return 1;
    }
    pipeline
        .max_qs_verification_lanes
        .map_or_else(
            || workers.saturating_sub(1).clamp(2, 4),
            |max| max.min(workers),
        )
        .min(authors)
        .min(capacity)
        .max(1)
}

// Keep a QS-only limit or a batch fault from changing consensus capacity.
pub(crate) fn consensus_lanes(
    pipeline: crate::config::NetworkPipeline,
    workers: usize,
    capacity: usize,
) -> usize {
    if pipeline.split_streams && pipeline.parallel_verification {
        workers.saturating_sub(1).clamp(2, 4).min(capacity).max(1)
    } else {
        1
    }
}

#[test]
fn resolved_qs_width() {
    let mut p = crate::config::NetworkPipeline::default();
    assert_eq!(qs_lanes(p, 4, 31, 64, false), 1);
    p.parallel_verification = true;
    for (workers, expected) in [(1, 2), (2, 2), (4, 3), (16, 4)] {
        assert_eq!(qs_lanes(p, workers, 31, 64, false), expected);
    }
    assert_eq!(qs_lanes(p, 4, 31, 64, true), 1);
    p.split_streams = true;
    assert_eq!(consensus_lanes(p, 4, 16), 3);
    assert_eq!(consensus_lanes(p, 4, 1), 1);
    p.max_qs_verification_lanes = Some(1);
    assert_eq!(consensus_lanes(p, 4, 16), 3);
    assert_eq!(qs_lanes(p, 4, 31, 64, false), 1);
}

/// In split mode, a full batch lane must never stop draining the independent
/// consensus or control receivers. RPC replies retain the original wire lease.
pub fn dispatch(
    mut incoming: Receiver,
    sender: NativeSender,
    verifier: Arc<Verifier>,
    qs: Inbound,
    capacity: usize,
    task_group: shared_runtime_async::TaskGroup,
    pipeline: crate::config::NetworkPipeline,
) -> Result<(ConsensusInbox, shared_runtime_async::Task<()>)> {
    ensure!(
        (1..=Semaphore::MAX_PERMITS).contains(&capacity),
        "invalid consensus inbox capacity"
    );
    let (tx, rx) = mpsc::channel(capacity);
    let service = ConsensusInbox {
        sender: sender.clone(),
        incoming: rx,
    };
    let children = RpcWorkers::new(task_group.clone());
    let split = if pipeline.split_streams {
        Some((
            incoming
                .take_stream(1)
                .ok_or_else(|| anyhow!("batch stream missing"))?,
            incoming
                .take_stream(2)
                .ok_or_else(|| anyhow!("repair stream missing"))?,
        ))
    } else {
        None
    };
    let task = task_group.spawn(async move {
        let mut workers = Vec::new();
        let width = qs_lanes(
            pipeline,
            tokio::runtime::Handle::current().metrics().num_workers(),
            sender.authors.len(),
            capacity,
            sender.payload_fault_snapshot().is_some(),
        );
        let mut forward = if pipeline.parallel_verification {
            let (send, receivers) = QsLanes::new(width, capacity);
            for recv in receivers {
                workers.push(AbortOnDrop(children.tasks.spawn(dispatch_loop(
                    Input::QuorumStore(recv),
                    sender.clone(),
                    verifier.clone(),
                    qs.clone(),
                    tx.clone(),
                    children.clone(),
                    None,
                ))));
            }
            Some(send)
        } else {
            None
        };
        if let Some((batches, control)) = split {
            // SignedBatchInfo and ProofOfStore share stream 2 with RPCs.
            // Dispatch these directly, without taking a bulk mailbox permit.
            for (rx, lanes) in [(batches, forward.take()), (control, None)] {
                workers.push(AbortOnDrop(children.tasks.spawn(dispatch_loop(
                    Input::Shared(rx),
                    sender.clone(),
                    verifier.clone(),
                    qs.clone(),
                    tx.clone(),
                    children.clone(),
                    lanes,
                ))));
            }
        }
        if pipeline.split_streams && pipeline.parallel_verification {
            let checks = consensus_lanes(
                pipeline,
                tokio::runtime::Handle::current().metrics().num_workers(),
                capacity,
            );
            consensus_pipeline(
                incoming,
                sender,
                verifier,
                tx,
                children.tasks.clone(),
                checks,
            )
            .await;
            return;
        }
        dispatch_loop(
            Input::Shared(incoming),
            sender,
            verifier,
            qs,
            tx,
            children,
            forward,
        )
        .await;
        drop(workers);
    });
    Ok((service, task))
}

// Aborting the parent also stops the QS consumer. All tasks, including
// pending RPCs, remain owned and joined by the shared executor at shutdown.
struct AbortOnDrop<T>(shared_runtime_async::Task<T>);
impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
#[tokio::test]
async fn qs_lanes_preserve_sender_fifo_and_one_frame_budget() {
    let (send, mut recv) = QsLanes::new(2, 3);
    send.send(1, 10).await.unwrap();
    send.send(1, 11).await.unwrap();
    send.send(2, 20).await.unwrap();
    // No lane can borrow extra slots while the other one is blocked.
    let next = send.send(2, 21);
    tokio::pin!(next);
    assert!(futures::poll!(&mut next).is_pending());
    // Sender 2 progresses even though sender 1 has not started verifying.
    assert_eq!(recv[0].recv().await.unwrap().0, 20);
    assert!(futures::poll!(&mut next).is_ready());
    assert_eq!(recv[0].recv().await.unwrap().0, 21);
    assert_eq!(recv[1].recv().await.unwrap().0, 10);
    assert_eq!(recv[1].recv().await.unwrap().0, 11);
    assert_eq!(send.slots.available_permits(), 3);
    drop(recv);
    assert!(send.send(1, 12).await.is_err());
    assert_eq!(send.slots.available_permits(), 3);
}

#[cfg(test)]
fn test_auth(id: u32, peers: u8, max_wire: usize) -> raptr_shared_transport::Auth {
    use raptr_shared_transport::{Auth, Context};
    use shared_crypto::{Keypair, PublicKey, SecretKey};

    let keys: Vec<_> = (1..=peers)
        .map(|i| {
            let secret = SecretKey::from_bytes(&[i; 32]).unwrap();
            Arc::new(Keypair {
                public: PublicKey::from(&secret),
                secret,
            })
        })
        .collect();
    Auth::new(
        id,
        Context {
            instance: [3; 32],
            configuration: [4; 32],
        },
        keys.iter().map(|k| k.public).collect(),
        keys[id as usize].clone(),
        max_wire,
    )
    .unwrap()
    .with_split_streams(true)
}

#[cfg(test)]
#[tokio::test]
async fn stalled_peer_gates_repairs_and_recovers_after_ack() {
    use raptr_shared_transport::{AsyncLimits, Service};
    use shared_network::{Transport, TransportSettings};
    use tokio::time::timeout;

    // Reproduce a 31-member sender's 128 MiB / 30 budget with two routes.
    // The 74,279-byte payload yields the observed 74,483-byte signed frame.
    // This exercises transport pressure, not native batch semantics.
    const WIRE: usize = 1 << 20;
    const CAP: usize = (128 << 20) / 30;
    let repair = vec![2; 74_279];
    let limits = TransportSettings {
        max_outstanding_bytes: CAP * 2,
        ..TransportSettings::default()
    };
    let [here, there, spare] =
        [0, 1, 2].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let addresses = vec![
        here.local_addr().unwrap(),
        there.local_addr().unwrap(),
        spare.local_addr().unwrap(),
    ];
    drop(here);
    let open =
        || Transport::bind(0, test_auth(0, 3, WIRE), addresses.clone(), limits.clone()).unwrap();
    // Until the receiver authenticates and admits frames, retain all credit.
    // The 61st frame must isolate just this peer before sequence allocation.
    {
        let mut before = open();
        for _ in 0..60 {
            before
                .send_or_defer(1, Channel::QuorumStore, repair.clone())
                .unwrap();
        }
        let outcome = before
            .send_or_defer(1, Channel::QuorumStore, repair.clone())
            .unwrap();
        assert!(outcome.dropped);
        assert_eq!(before.stalled_peers(), 1);
        assert_eq!(before.snapshot().resource_exhaustions, 0);
    }
    let (mut service, tx, _rx) = Service::start(open(), 0, WIRE, AsyncLimits::default()).unwrap();
    let sender = NativeSender::new(
        tx,
        vec![Author::ZERO, Author::new([1; 32]), Author::new([2; 32])],
        0,
        WIRE,
        1024,
    )
    .unwrap();
    let permits = sender.reply_gates[1].slots.clone();
    let full = permits.clone().try_acquire_many_owned(100).unwrap();
    assert!(permits.clone().try_acquire_owned().is_err());
    assert_eq!(sender.reply_gates[0].slots.available_permits(), 100);
    drop(full);

    // The next repair must wait while a full-sized consensus message fits.
    for _ in 0..32 {
        sender.wait_for_reply_room(1).await.unwrap();
        sender
            .shared
            .send(
                1,
                Channel::QuorumStore,
                repair.clone(),
                ByteAccounting::default(),
            )
            .await
            .unwrap();
    }
    assert!(
        timeout(Duration::from_millis(25), sender.wait_for_reply_room(1))
            .await
            .is_err()
    );
    sender
        .shared
        .send(
            1,
            Channel::Consensus,
            vec![1; WIRE],
            ByteAccounting::default(),
        )
        .await
        .unwrap();
    assert!(sender.shared.has_peer_headroom(2, 2).unwrap());
    drop(there);
    let peer = Transport::bind(1, test_auth(1, 3, WIRE), addresses, limits).unwrap();
    let (mut service2, _tx, mut rx) =
        Service::start(peer, 1, WIRE, AsyncLimits::default()).unwrap();
    timeout(Duration::from_secs(5), async {
        for _ in 32..83 {
            sender.wait_for_reply_room(1).await.unwrap();
            sender
                .shared
                .send(
                    1,
                    Channel::QuorumStore,
                    repair.clone(),
                    ByteAccounting::default(),
                )
                .await
                .unwrap();
        }
        let mut repairs = 0;
        for _ in 0..84 {
            let received = rx.recv().await.unwrap();
            if matches!(received.frame.layer, Channel::QuorumStore) {
                assert_eq!(received.frame.payload, repair);
                repairs += 1;
            } else {
                assert_eq!(received.frame.payload.len(), WIRE);
            }
        }
        assert_eq!(repairs, 83);
        sender.wait_for_reply_room(1).await.unwrap();
    })
    .await
    .unwrap();
    sender.status().unwrap();
    assert_eq!(sender.shared.snapshot().transport.resource_exhaustions, 0);
    service.shutdown();
    service2.shutdown();
}

#[cfg(test)]
#[tokio::test]
async fn abort_full_qs_mailbox_releases_queued_and_pending_leases() {
    use raptr_shared_transport::{AsyncLimits, Service};
    use shared_network::{Transport, TransportSettings};
    use shared_runtime_async::{Executor, Limits};

    let auth = test_auth(0, 2, 128);
    let listeners = [0, 1].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let addresses = listeners.iter().map(|s| s.local_addr().unwrap()).collect();
    drop(listeners);
    let transport = Transport::bind(0, auth, addresses, TransportSettings::default()).unwrap();
    let (mut service, tx, mut rx) =
        Service::start(transport, 0, 128, AsyncLimits::default()).unwrap();
    for _ in 0..2 {
        tx.send(
            0,
            Channel::QuorumStore,
            vec![0; 128],
            ByteAccounting::default(),
        )
        .await
        .unwrap();
    }
    let first = rx.recv().await.unwrap();
    let second = rx.recv().await.unwrap();
    let executor =
        Executor::new(tokio::runtime::Handle::current(), Limits::default(), |_| {}).unwrap();
    let group = executor.group("qs-cancellation").unwrap();
    let child = group.clone();
    let (ready, blocked) = oneshot::channel();
    let parent = group.spawn(async move {
        let (send, mut receivers) = QsLanes::new(1, 1);
        let recv = receivers.pop().unwrap();
        let _guard = AbortOnDrop(child.spawn(async move {
            let _input = Input::QuorumStore(recv);
            std::future::pending::<()>().await;
        }));
        send.send(0, first).await.unwrap();
        ready.send(()).unwrap();
        let _ = send.send(0, second).await;
    });
    blocked.await.unwrap();
    assert_eq!(tx.snapshot().leased_bytes, 256);
    parent.abort();
    assert!(parent.await.unwrap_err().is_cancelled());
    // The parent guard must stop the consumer even before executor shutdown.
    tokio::time::timeout(Duration::from_secs(2), async {
        while tx.snapshot().leased_bytes != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let snapshot = executor.shutdown().await.unwrap();
    assert_eq!(snapshot.joined_async, 2);
    assert_eq!(snapshot.retained_async, 0);
    service.shutdown();
}

type Leased = ReceivedBytes<Channel>;

// Pinned Aptos network/framework/src/protocols/rpc/mod.rs:689-721 drops
// expired replies at the RPC layer. A five-way fetch can cancel four other
// requests when one reply or a local subscription succeeds. Decoding all
// those signed transaction vectors in the QS FIFO delays fresh batches.
async fn route(
    leased: Leased,
    sender: &NativeSender,
    workers: &RpcWorkers,
    forward: Option<&QsLanes<Leased>>,
) -> Result<Option<Leased>, &'static str> {
    let from = leased.frame.from as usize;
    let author = sender
        .authors
        .get(from)
        .ok_or("authenticated sender outside committee")?;
    if leased.frame.layer == Channel::QuorumStore {
        if leased.frame.payload.first() == Some(&RESPONSE_TAG) {
            let received = leased.frame.received_at;
            raptr_qs::latency::role_finish(received, "qs_dispatch_queue");
            let Some(id) = reply_id(&leased.frame.payload) else {
                sender.rejected.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            };
            let mailbox = sender
                .pending
                .lock()
                .unwrap()
                .get_mut(&id)
                .filter(|pending| &pending.recipient == author)
                .and_then(|pending| pending.response.take());
            // Never hold the pending-map lock across wakeup or drop. Keep the
            // lease on the oneshot, so cancellation also releases its bytes.
            let delivered = mailbox.is_some_and(|tx| {
                tx.send(RawReply {
                    leased,
                    workers: workers.clone(),
                })
                .is_ok()
            });
            let outcome = if delivered {
                "response_matched"
            } else {
                "response_discarded"
            };
            profile::elapsed("qs_repair", outcome, Some(received));
            return Ok(None);
        }
        if let Some(worker) = forward {
            worker
                .send(from, leased)
                .await
                .map_err(|_| "native QS verification mailbox closed")?;
            return Ok(None);
        }
    }
    Ok(Some(leased))
}

enum Input {
    Shared(Receiver),
    QuorumStore(QsQueue<Leased>),
}
impl Input {
    async fn recv(&mut self) -> Result<Option<Leased>, String> {
        match self {
            Input::Shared(receiver) => receiver.recv().await.map(Some),
            Input::QuorumStore(receiver) => Ok(receiver.recv().await.map(|(frame, _slot)| frame)),
        }
    }
}

type VerifiedConsensus = (Leased, ConsensusMessage, Option<std::time::Instant>);

async fn verify_consensus(
    leased: Leased,
    sender: &NativeSender,
    verifier: &Verifier,
    started: Option<std::time::Instant>,
) -> Option<VerifiedConsensus> {
    let from = leased.frame.from as usize;
    let message = match raptr::rehost::decode(&leased.frame.payload, sender.maximum_bytes) {
        Ok(message) => message,
        Err(_) => return None,
    };
    // Same native boundary as upstream raikou_verify, after
    // decoding and before the verified inbox. A FetchResp also
    // carries a block, but it is not an incoming Propose.
    let proposal_start = if matches!(&message, ConsensusMessage::Propose(_)) {
        raptr_qs::latency::role_start()
    } else {
        None
    };
    let verified = verifier.verify(from, &message).await;
    if let Some(start) = proposal_start {
        let label = if verified.is_err() {
            "proposal_verify_rejected"
        } else if from == sender.own_id {
            "proposal_verify_self"
        } else {
            "proposal_verify"
        };
        raptr_qs::latency::role_finish(start, label);
    }
    if verified.is_err() {
        return None;
    }
    profile::dispatch(
        consensus_kind(&message),
        false,
        leased.frame.received_at,
        started,
    );
    Some((leased, message, profile::now()))
}

// Upstream raptr_manager schedules message checks concurrently. Keep the
// signed frame charged until consumption and deliver verified messages in
// receive order. A full inbox pauses stream 0 alone. The shared executor
// owns at most width checks, including completed checks waiting for a gap.
async fn consensus_pipeline(
    mut incoming: Receiver,
    sender: NativeSender,
    verifier: Arc<Verifier>,
    tx: mpsc::Sender<VerifiedConsensus>,
    tasks: shared_runtime_async::TaskGroup,
    width: usize,
) {
    let mut checks = futures::stream::FuturesOrdered::<
        shared_runtime_async::Task<Option<VerifiedConsensus>>,
    >::new();
    loop {
        tokio::select! {
            received = incoming.recv(), if checks.len() < width => {
                let leased = match received {
                    Ok(frame) => frame,
                    Err(error) => { sender.fail(error); return; }
                };
                if leased.frame.layer != Channel::Consensus ||
                    leased.frame.from as usize >= sender.authors.len() {
                    sender.fail("unexpected route or sender on consensus stream");
                    return;
                }
                let native = sender.clone();
                let verifier = verifier.clone();
                checks.push_back(tasks.spawn(async move {
                    raptr_qs::latency::role_finish(leased.frame.received_at, "consensus_dispatch_queue");
                    verify_consensus(leased, &native, &verifier, profile::now()).await
                }));
            }
            Some(checked) = checks.next(), if !checks.is_empty() => {
                match checked {
                    Ok(Some(value)) => if tx.send(value).await.is_err() {
                        sender.fail("native consensus inbox closed");
                        return;
                    },
                    Ok(None) => (),
                    Err(error) => { sender.fail(error); return; }
                }
            }
        }
    }
}

async fn dispatch_loop(
    mut incoming: Input,
    sender: NativeSender,
    verifier: Arc<Verifier>,
    qs: Inbound,
    tx: mpsc::Sender<(Leased, ConsensusMessage, Option<std::time::Instant>)>,
    children: RpcWorkers,
    forward: Option<QsLanes<Leased>>,
) {
    let mut requests = futures::stream::FuturesUnordered::new();
    loop {
        let leased = tokio::select! {
            received = incoming.recv() => match received {
                Ok(Some(value)) => value,
                Ok(None) => break,
                Err(error) => { sender.fail(error); break; }
            },
            Some(result) = requests.next(), if !requests.is_empty() => {
                if let Err(error) = result { sender.fail(error); break; }
                continue;
            }
        };
        let leased = match route(leased, &sender, &children, forward.as_ref()).await {
            Ok(Some(leased)) => leased,
            Ok(None) => continue,
            Err(error) => {
                sender.fail(error);
                break;
            }
        };
        // Measure once after the optional QS forward. The transport records
        // receipt before mailbox and scheduling delays, including self-send.
        let queue = match leased.frame.layer {
            Channel::Consensus => "consensus_dispatch_queue",
            Channel::QuorumStore => "qs_dispatch_queue",
        };
        raptr_qs::latency::role_finish(leased.frame.received_at, queue);
        let started = profile::now();
        let from = leased.frame.from as usize;
        match leased.frame.layer {
            Channel::Consensus => {
                let Some(value) = verify_consensus(leased, &sender, &verifier, started).await
                else {
                    continue;
                };
                if tx.try_send(value).is_err() {
                    sender.fail("native consensus inbox envelope exhausted or closed");
                    break;
                }
            }
            Channel::QuorumStore => {
                let message = match shared_crypto_aptos::decode::<QsWire>(&leased.frame.payload) {
                    Ok(message) => message,
                    Err(_) => continue,
                };
                let author = sender.authors[from];
                match message {
                    QsWire::Message(message) => {
                        let message = match message {
                            QsMessage::Batch(batch) => {
                                match sender.payload_fault.intercept(author, batch) {
                                    Ok(Some(batch)) => QsMessage::Batch(batch),
                                    Ok(None) => continue,
                                    Err(error) => {
                                        sender.fail(error);
                                        break;
                                    }
                                }
                            }
                            other => other,
                        };
                        let kind = match &message {
                            QsMessage::Batch(_) => "batch",
                            QsMessage::SignedBatchInfo(_) => "ack",
                            QsMessage::Proof(_) => "proof",
                        };
                        let result = if from == sender.own_id {
                            qs.receive_local(message)
                        } else {
                            qs.receive(author, message)
                        };
                        // Invalid peer payloads are rejected by the native verifier.
                        if result.is_err() {
                            sender.rejected.fetch_add(1, Ordering::Relaxed);
                        }
                        profile::dispatch(kind, true, leased.frame.received_at, started);
                    }
                    QsWire::Request { id, request } => {
                        if request.verify(author).is_err() {
                            sender.rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let received = leased.frame.received_at;
                        // The pinned RPC handler refuses excess requests from
                        // this peer. No synthetic response or successful ACK
                        // at the QS level: the native requester retries.
                        let slots = &sender.reply_gates[from].slots;
                        let Ok(peer_permit) = slots.clone().try_acquire_owned() else {
                            sender.rejected.fetch_add(1, Ordering::Relaxed);
                            profile::elapsed("qs_repair", "peer_overload", Some(received));
                            continue;
                        };
                        let Ok(permit) = sender.inbound_rpcs.clone().try_acquire_owned() else {
                            // No reply was admitted. Keep the receiver alive so the
                            // native requester can retry here or at another author.
                            sender.rejected.fetch_add(1, Ordering::Relaxed);
                            profile::elapsed("qs_repair", "global_overload", Some(received));
                            continue;
                        };
                        let qs = qs.clone();
                        let sender = sender.clone();
                        requests.push(children.tasks.spawn(async move {
                            // Charge queueing, lookup and byte pressure to the
                            // same inbound lifetime. A stalled peer cannot keep
                            // a slot or a looked-up payload indefinitely.
                            let outcome = sender
                                .serve_repair(&qs, from, id, request, received + REPLY_TIMEOUT)
                                .await;
                            profile::elapsed("qs_repair", outcome, Some(received));
                            drop(leased);
                            (permit, peer_permit)
                        }));
                    }
                    // A response must already have matched its canonical prefix.
                    QsWire::Response { .. } => {
                        sender.rejected.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
    for request in requests.iter() {
        request.abort();
    }
    while requests.next().await.is_some() {}
}

#[cfg(test)]
mod reply_tests {
    use super::*;
    use aptos_consensus_types::proof_of_store::BatchId;
    use aptos_crypto::{
        ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
        HashValue,
    };
    use aptos_types::{
        chain_id::ChainId,
        transaction::{RawTransaction, Script},
    };
    use raptr_qs::network::{NetworkSender as QsSender, QuorumStoreSender};
    use raptr_shared_transport::{AsyncLimits, Auth, Service};
    use shared_network::{Transport, TransportSettings};
    use shared_runtime_async::{Executor, Limits};

    struct Fixture {
        _service: Service<Auth>,
        sender: NativeSender,
        rx: Receiver,
        workers: RpcWorkers,
    }

    impl Fixture {
        fn new() -> Self {
            const WIRE: usize = 1 << 20;
            let listeners = [0, 1].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
            let addresses = listeners.iter().map(|s| s.local_addr().unwrap()).collect();
            drop(listeners);
            let transport = Transport::bind(
                0,
                test_auth(0, 2, WIRE),
                addresses,
                TransportSettings::default(),
            )
            .unwrap();
            let (service, tx, rx) =
                Service::start(transport, 0, WIRE, AsyncLimits::default()).unwrap();
            let sender =
                NativeSender::new(tx, vec![Author::ZERO, Author::new([1; 32])], 0, WIRE, 5)
                    .unwrap();
            let executor =
                Executor::new(tokio::runtime::Handle::current(), Limits::default(), |_| {})
                    .unwrap();
            let workers = RpcWorkers::new(executor.group("rpc-replies").unwrap());
            Self {
                _service: service,
                sender,
                rx,
                workers,
            }
        }

        async fn deliver(&mut self, bytes: Vec<u8>, lane: Option<&QsLanes<Leased>>) {
            let accounting = ByteAccounting::repair(bytes.len());
            self.sender
                .shared
                .send(0, Channel::QuorumStore, bytes, accounting)
                .await
                .unwrap();
            let frame = self.rx.recv().await.unwrap();
            let routed = tokio::time::timeout(
                Duration::from_secs(2),
                route(frame, &self.sender, &self.workers, lane),
            )
            .await
            .expect("reply blocked by the QS mailbox")
            .unwrap();
            assert!(routed.is_none());
        }

        async fn finish(self, decodes: u64) {
            assert!(self.sender.pending.lock().unwrap().is_empty());
            let snapshot = self.workers.tasks.executor().shutdown().await.unwrap();
            assert_eq!(snapshot.admitted_blocking, decodes);
            assert_eq!(snapshot.joined_blocking, decodes);
            assert_eq!(self.sender.shared.snapshot().leased_bytes, 0);
        }
    }

    fn batch(count: u64) -> Batch {
        let key = Ed25519PrivateKey::try_from(&[7; 32][..]).unwrap();
        let txns = (0..count)
            .map(|seq| {
                RawTransaction::new_script(
                    Author::ZERO,
                    seq,
                    Script::new(vec![7; 100], vec![], vec![]),
                    1_000_000,
                    1,
                    u64::MAX,
                    ChainId::test(),
                )
                .sign(&key, Ed25519PublicKey::from(&key))
                .unwrap()
                .into_inner()
            })
            .collect();
        Batch::new(BatchId::new_for_test(1), txns, 1, u64::MAX, Author::ZERO, 0)
    }

    #[test]
    fn local_publication_keys_preserve_batch_order_and_exclude_repairs() {
        let a = batch(1);
        let b = batch(2);
        let key = |b: &Batch| crate::config::hex(b.batch_info().digest().as_ref());
        let wire = |bs| QsWire::Message(QsMessage::Batch(BatchMsg::new(bs)));
        assert_eq!(
            publication_key(wire(vec![a.clone(), b.clone()])).unwrap(),
            Some(format!("{}+{}", key(&a), key(&b)))
        );
        assert!(publication_key(wire(vec![])).is_err());
        assert!(publication_key(QsWire::Response {
            id: 1,
            response: BatchResponse::Batch(a),
        })
        .unwrap()
        .is_none());
        assert!(
            publication_key(QsWire::Message(QsMessage::Proof(ProofOfStoreMsg::new(
                vec![]
            ),)))
            .unwrap()
            .is_none()
        );
    }

    fn reply(id: u64, batch: &Batch) -> Vec<u8> {
        let bytes = shared_crypto_aptos::encode(&QsWire::Response {
            id,
            response: BatchResponse::Batch(batch.clone()),
        })
        .unwrap();
        assert_eq!(reply_id(&bytes), Some(id));
        bytes
    }

    fn request_id(frame: &Leased) -> u64 {
        assert!(reply_id(&frame.frame.payload).is_none());
        match shared_crypto_aptos::decode::<QsWire>(&frame.frame.payload).unwrap() {
            QsWire::Request { id, .. } => id,
            _ => panic!("expected a native batch request"),
        }
    }

    /// Two members of a four-key committee communicate over real TCP. Leave
    /// the complete remote QS envelope occupied for the whole timed interval,
    /// including while checking all QC votes and correlated repair replies.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn held_native_batches_do_not_block_qc_votes_or_repair_replies() {
        use aptos_bitvec::BitVec;
        use aptos_consensus_types::proof_of_store::ProofCache;
        use aptos_crypto::{bls12381, Uniform};
        use aptos_types::{
            validator_signer::ValidatorSigner,
            validator_verifier::{ValidatorConsensusInfo, ValidatorVerifier},
        };
        use rand::SeedableRng;
        use raptr::{
            raptr::types::{QcVoteSignatureCommonData, N_SUB_BLOCKS},
            rehost::{native_config, CommitteeKeys},
        };
        use tokio::time::{timeout, Instant};

        let mut rng = rand::rngs::StdRng::seed_from_u64(109);
        let authors: Vec<_> = (1..=4).map(|i| Author::new([i; 32])).collect();
        let signers: Vec<_> = authors
            .iter()
            .map(|&author| {
                let key = bls12381::PrivateKey::generate(&mut rng);
                Arc::new(ValidatorSigner::new(author, Arc::new(key)))
            })
            .collect();
        let committee = Arc::new(ValidatorVerifier::new(
            signers
                .iter()
                .map(|s| ValidatorConsensusInfo::new(s.author(), s.public_key(), 1))
                .collect(),
        ));
        let keys = CommitteeKeys::new(signers[0].clone(), committee).unwrap();
        assert_eq!(keys.id, 0);
        let verifier = Verifier {
            config: native_config(
                4,
                Duration::from_millis(100),
                Instant::now() + Duration::from_secs(10),
            )
            .unwrap(),
            sig_verifier: keys.verifier,
            proof_cache: ProofCache::new(32),
        };
        let batches: Vec<_> = batch(14 * 8)
            .into_transactions()
            .chunks_exact(8)
            .enumerate()
            .map(|(i, txns)| {
                Batch::new(
                    BatchId::new_for_test(i as u64),
                    txns.to_vec(),
                    1,
                    u64::MAX,
                    authors[0],
                    0,
                )
            })
            .collect();
        let messages: Vec<_> = batches
            .iter()
            .map(|b| QsWire::Message(QsMessage::Batch(BatchMsg::new(vec![b.clone()]))))
            .collect();
        let wire = shared_crypto_aptos::encode(&messages[0]).unwrap().len();
        let unit = 2 * wire; // A repair reply has a larger envelope than a BatchMsg.
        let listeners = [0, 1, 2, 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let addresses: Vec<_> = listeners.iter().map(|s| s.local_addr().unwrap()).collect();
        drop(listeners);
        let open = |id| {
            let settings = TransportSettings {
                max_inbox_bytes: unit,
                inbox_capacity: 256,
                ..TransportSettings::default()
            };
            let transport =
                Transport::bind(id, test_auth(id, 4, unit), addresses.clone(), settings).unwrap();
            let (svc, tx, rx) = Service::start(
                transport,
                id,
                unit,
                AsyncLimits {
                    inbox_bytes: unit,
                    inbox_frames: 256,
                    ..AsyncLimits::default()
                },
            )
            .unwrap();
            let native = NativeSender::new(tx, authors.clone(), id as usize, unit, 10).unwrap();
            (svc, native, rx)
        };
        let (_b, receiver, mut consensus) = open(1);
        let (_a, sender, mut requests) = open(0);
        let mut held = consensus.take_stream(1).unwrap();
        let mut repairs = consensus.take_stream(2).unwrap();
        let executor =
            Executor::new(tokio::runtime::Handle::current(), Limits::default(), |_| {}).unwrap();
        let workers = RpcWorkers::new(executor.group("held-qs-replies").unwrap());
        let net = QsSender::new(Arc::new(receiver.clone()));

        // Real requests are outside the interval. Each timed reply still has
        // to match the sender and RPC ID, decode, and verify its batch digest.
        let mut waiting = Vec::new();
        for b in batches.iter().take(10) {
            let request = BatchRequest::new(authors[1], 1, *b.digest());
            let mut call = net.request_batch(request.clone(), authors[0], Duration::from_secs(10));
            assert!(futures::poll!(&mut call).is_pending());
            let frame = timeout(Duration::from_secs(3), requests.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame.frame.from, 1);
            let QsWire::Request {
                id,
                request: received,
            } = shared_crypto_aptos::decode(&frame.frame.payload).unwrap()
            else {
                panic!("expected native repair request")
            };
            received.verify(authors[1]).unwrap();
            assert_eq!(received, request);
            waiting.push((id, call));
        }
        let mut votes = Vec::new();
        for round in 1..=100 {
            let block_digest = HashValue::new([round as u8; 32]);
            let data = QcVoteSignatureCommonData {
                round,
                block_digest,
            };
            let signature = keys.signer.sign_tagged(&data, N_SUB_BLOCKS).unwrap();
            votes.push(ConsensusMessage::QcVote(
                round,
                N_SUB_BLOCKS,
                block_digest,
                signature,
                BitVec::with_num_bits(4),
            ));
        }
        assert!(verifier.verify(1, &votes[0]).await.is_err());
        assert!(batches[0].verify_with_digest(*batches[1].digest()).is_err());

        // Six slots in the async inbox, one staged, six in the TCP inbox,
        // one blocked on admission. All fourteen batches remain unconsumed.
        for message in messages {
            assert_eq!(shared_crypto_aptos::encode(&message).unwrap().len(), wire);
            assert!(sender.qs(message, vec![1]).await.unwrap());
        }
        timeout(Duration::from_secs(3), async {
            loop {
                let b = receiver.shared.snapshot();
                let a = sender.shared.snapshot();
                if b.leased_bytes == 3 * unit
                    && b.pending_bytes == wire as u64
                    && b.transport.inbox_streams[1].bytes == (3 * unit) as u64
                    && b.transport.peers[&0]
                        .backpressure
                        .as_ref()
                        .unwrap()
                        .inbox_blocked_frames
                        > 0
                    && a.transport.peers[&1].layers[&Channel::QuorumStore].acknowledged_frames == 13
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();

        let (tx, mut rx) = mpsc::channel(16);
        let width = consensus_lanes(
            crate::config::NetworkPipeline {
                parallel_verification: true,
                split_streams: true,
                ..Default::default()
            },
            4,
            16,
        );
        assert_eq!(width, 3);
        let consumer = tokio::spawn(consensus_pipeline(
            consensus,
            receiver.clone(),
            Arc::new(verifier),
            tx,
            workers.tasks.clone(),
            width,
        ));
        let started = std::time::Instant::now();
        timeout(Duration::from_secs(5), async {
            for (i, vote) in votes.into_iter().enumerate() {
                NetworkSender::send(&sender, vote, vec![1]).await;
                if i % 10 == 0 {
                    let id = waiting[i / 10].0;
                    let response = BatchResponse::Batch(batches[i / 10].clone());
                    assert!(sender
                        .qs(QsWire::Response { id, response }, vec![1])
                        .await
                        .unwrap());
                }
            }
            sender.status().unwrap();
            let mut calls = waiting.into_iter();
            for i in 0..100u64 {
                let (item, vote, _) = rx.recv().await.unwrap();
                assert_eq!(item.frame.from, 0);
                assert_eq!(item.frame.layer, Channel::Consensus);
                assert_eq!(item.frame.sequence, 1 + 3 * i);
                assert!(
                    matches!(vote, ConsensusMessage::QcVote(round, ..) if round == i as i64 + 1)
                );
                if i % 10 == 0 {
                    let (id, call) = calls.next().unwrap();
                    let frame = repairs.recv().await.unwrap();
                    assert_eq!(frame.frame.from, 0);
                    assert_eq!(frame.frame.layer, Channel::QuorumStore);
                    assert_eq!(frame.frame.sequence, 3 + 3 * (i / 10));
                    assert_eq!(reply_id(&frame.frame.payload), Some(id));
                    assert!(route(frame, &receiver, &workers, None)
                        .await
                        .unwrap()
                        .is_none());
                    assert!(matches!(call.await.unwrap(), BatchResponse::Batch(_)));
                }
            }
            loop {
                let a = sender.shared.snapshot();
                let p = &a.transport.peers[&1];
                if p.layers[&Channel::Consensus].acknowledged_frames == 100
                    && p.layers[&Channel::QuorumStore].acknowledged_frames == 23
                {
                    assert_eq!(p.outstanding_frames, 1);
                    assert_eq!(p.isolation.as_ref().unwrap().dropped_frames, 0);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let elapsed = started.elapsed();
        eprintln!("held BatchMsg TCP and async = {} bytes each, 100 native QC votes and 10 repair replies verified and transport-ACKed in {elapsed:?}", 3 * unit);
        assert_eq!(receiver.shared.snapshot().leased_bytes, 3 * unit);
        assert!(receiver.pending.lock().unwrap().is_empty());
        timeout(Duration::from_secs(3), async {
            for i in 0..14 {
                let frame = held.recv().await.unwrap();
                assert_eq!(frame.frame.sequence, 2 + 3 * i);
                let QsWire::Message(QsMessage::Batch(msg)) =
                    shared_crypto_aptos::decode(&frame.frame.payload).unwrap()
                else {
                    panic!("expected native BatchMsg")
                };
                msg.verify(authors[0], 1).unwrap();
            }
        })
        .await
        .unwrap();
        consumer.abort();
        let _ = consumer.await;
        let snapshot = executor.shutdown().await.unwrap();
        assert_eq!(snapshot.joined_blocking, 10);
        assert_eq!(receiver.shared.snapshot().leased_bytes, 0);
        if !cfg!(debug_assertions) {
            assert!(elapsed < Duration::from_millis(50));
        }
    }

    #[tokio::test]
    async fn five_way_burst_bypasses_stalled_qs_and_skips_cancelled_decodes() {
        let mut f = Fixture::new();
        let net = QsSender::new(Arc::new(f.sender.clone()));
        let (lane, stalled) = QsLanes::new(1, 1);
        // Leave one charged frame in the only QS lane for the entire burst.
        f.sender
            .qs(
                QsWire::Message(QsMessage::Batch(BatchMsg::new(vec![batch(1)]))),
                vec![0],
            )
            .await
            .unwrap();
        let queued = f.rx.recv().await.unwrap();
        let held = queued.frame.payload.len();
        assert!(route(queued, &f.sender, &f.workers, Some(&lane))
            .await
            .unwrap()
            .is_none());
        assert_eq!(lane.slots.available_permits(), 0);

        // Repeated deterministic self-delivery exercises the real RPC ID map,
        // byte leases and native digest verification without assuming a WAN RTT.
        let groups = 31;
        let count = 240;
        let batch = batch(count);
        let request = BatchRequest::new(Author::ZERO, 1, *batch.digest());
        let mut bytes = 0;
        for _ in 0..groups {
            let mut calls = Vec::new();
            let mut replies = Vec::new();
            for _ in 0..5 {
                let mut call =
                    net.request_batch(request.clone(), Author::ZERO, Duration::from_secs(5));
                assert!(futures::poll!(&mut call).is_pending());
                let id = request_id(&f.rx.recv().await.unwrap());
                calls.push(call);
                replies.push(reply(id, &batch));
            }
            let first = replies.remove(0);
            bytes += first.len();
            f.deliver(first.clone(), Some(&lane)).await;
            // Duplicates before the requester runs must not claim a second slot.
            f.deliver(first, Some(&lane)).await;
            assert_eq!(f.sender.pending.lock().unwrap().len(), 5);
            assert!(matches!(
                calls.remove(0).await.unwrap(),
                BatchResponse::Batch(_)
            ));
            drop(calls); // native requester returns on the first valid reply
            for late in replies {
                f.deliver(late, Some(&lane)).await;
            }
            assert_eq!(f.sender.shared.snapshot().leased_bytes, held);
        }
        drop(stalled);
        f.finish(groups).await;
        println!("Five-way replay excluding explicit duplicate probes: {} full decodes instead of {}, {} serialized transaction occurrences ({} B) skipped", groups, groups*5, groups*4*count, bytes*4);
    }

    #[tokio::test]
    async fn replies_reject_wrong_peer_bad_envelope_and_digest() {
        let mut f = Fixture::new();
        let batch = batch(1);
        let id = 0x0102030405060708;
        let (tx, mut rx) = oneshot::channel();
        f.sender.pending.lock().unwrap().insert(
            id,
            Pending {
                recipient: f.sender.authors[1],
                response: Some(tx),
            },
        );
        // An authentic self frame is not a reply from member 1.
        f.deliver(reply(id, &batch), None).await;
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        f.sender.pending.lock().unwrap().remove(&id);
        f.deliver(vec![RESPONSE_TAG; 8], None).await;
        assert_eq!(f.sender.rejected_messages(), 1);

        let net = QsSender::new(Arc::new(f.sender.clone()));
        for malformed in [true, false] {
            let digest = if malformed {
                *batch.digest()
            } else {
                HashValue::zero()
            };
            let mut call = net.request_batch(
                BatchRequest::new(Author::ZERO, 1, digest),
                Author::ZERO,
                Duration::from_secs(2),
            );
            assert!(futures::poll!(&mut call).is_pending());
            let mut wire = reply(request_id(&f.rx.recv().await.unwrap()), &batch);
            if malformed {
                wire.push(0); // matching peer and ID, non-canonical trailing byte
            }
            f.deliver(wire, None).await;
            assert!(call.await.is_err());
        }
        f.finish(2).await;
    }

    #[tokio::test]
    async fn blocked_reply_releases_credit_on_timeout_and_cancellation() {
        let mut f = Fixture::new();
        let batch = batch(1);
        let net = QsSender::new(Arc::new(f.sender.clone()));
        let _full = f
            .workers
            .decodes
            .clone()
            .acquire_many_owned(f.workers.decodes.available_permits() as u32)
            .await
            .unwrap();
        for cancel in [true, false] {
            let deadline = if cancel {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(50)
            };
            let mut call = net.request_batch(
                BatchRequest::new(Author::ZERO, 1, *batch.digest()),
                Author::ZERO,
                deadline,
            );
            assert!(futures::poll!(&mut call).is_pending());
            let wire = reply(request_id(&f.rx.recv().await.unwrap()), &batch);
            let len = wire.len();
            f.deliver(wire, None).await;
            if cancel {
                assert!(futures::poll!(&mut call).is_pending());
                assert_eq!(f.sender.shared.snapshot().leased_bytes, len);
                drop(call);
            } else {
                assert!(call.await.is_err());
            }
            assert_eq!(f.sender.shared.snapshot().leased_bytes, 0);
            assert!(f.sender.pending.lock().unwrap().is_empty());
        }
        f.finish(0).await;
    }
}
