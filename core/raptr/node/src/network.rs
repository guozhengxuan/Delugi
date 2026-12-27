//! Native consensus and QS messages over the common authenticated byte service.
//! RPC correlation is transport metadata; every response retains native types.
use anyhow::{anyhow, ensure, Result};
use crate::config::RotatingOmission;
use crate::profile;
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
use tokio::sync::{mpsc, oneshot};
#[path = "batch_admission.rs"]
mod batch_admission;
#[path = "network_fault.rs"]
mod fault;
pub use fault::PayloadFaultSnapshot;

#[derive(Serialize, Deserialize)]
enum QsWire {
    Message(QsMessage),
    Request { id: u64, request: BatchRequest },
    Response { id: u64, response: BatchResponse },
}

struct Pending {
    recipient: Author,
    response: oneshot::Sender<BatchResponse>,
}

struct RotatingBroadcast {
    schedule: RotatingOmission,
    observed_round: i64,
    last_restricted: Option<i64>,
}

#[derive(Clone)]
pub struct NativeSender {
    shared: Sender,
    batches: Arc<batch_admission::Admission>,
    authors: Arc<Vec<Author>>,
    own_id: NodeId,
    maximum_bytes: usize,
    maximum_rpcs: usize,
    pending: Arc<Mutex<BTreeMap<u64, Pending>>>,
    next_rpc: Arc<AtomicU64>,
    rejected: Arc<AtomicU64>,
    payload_fault: fault::PayloadFault,
    rotating: Option<Arc<Mutex<RotatingBroadcast>>>,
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
            own_id < authors.len() && maximum_rpcs > 0 && maximum_bytes > 0,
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
        let peer_bytes = shared.snapshot().transport.limits["retained_outbound_bytes_per_peer"];
        Ok(Self {
            batches: Arc::new(batch_admission::Admission::new(
                authors.len(),
                usize::try_from(peer_bytes)?,
            )),
            shared,
            authors: Arc::new(authors),
            own_id,
            maximum_bytes,
            maximum_rpcs,
            pending: Arc::new(Mutex::new(BTreeMap::new())),
            next_rpc: Arc::new(AtomicU64::new(1)),
            rejected: Arc::new(AtomicU64::new(0)),
            payload_fault: fault::PayloadFault::default(),
            rotating: None,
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

    pub fn batch_admission_snapshot(&self) -> serde_json::Value {
        self.batches.snapshot()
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
    ) -> Result<()> {
        ensure!(
            target < self.authors.len(),
            "native target outside committee"
        );
        ensure!(
            bytes.len() <= self.maximum_bytes,
            "native encoded payload exceeds configured envelope"
        );
        if self.omit(target, channel, bytes.len())? {
            return Ok(());
        }
        self.shared
            .send(u32::try_from(target)?, channel, bytes, accounting)
            .await
            .map_err(anyhow::Error::msg)?;
        Ok(())
    }

    async fn qs(&self, message: QsWire, targets: Vec<usize>) -> Result<()> {
        let bytes = shared_crypto_aptos::encode(&message)?;
        // Native repair replies are separated from initial dissemination. Exact
        // payload subranges are recorded by the native Batch encoding adapter.
        let accounting = match &message {
            QsWire::Request { .. } | QsWire::Response { .. } => ByteAccounting::repair(bytes.len()),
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
        if matches!(message, QsWire::Message(QsMessage::Batch(_))) {
            ensure!(
                bytes.len() <= self.maximum_bytes,
                "native batch exceeds configured envelope"
            );
            // Aptos consensus/src/network.rs:398-428 awaits local delivery,
            // then offers a shared encoding to each remote direct-send FIFO.
            drop(message);
            let batch = Arc::new(batch_admission::Batch { bytes, accounting });
            if targets.contains(&self.own_id) {
                self.batches
                    .local(&self.shared, self.own_id, &batch)
                    .await
                    .map_err(anyhow::Error::msg)?;
            }
            for target in targets {
                if target != self.own_id
                    && !self.omit(target, Channel::QuorumStore, batch.bytes.len())?
                {
                    self.batches
                        .remote(&self.shared, target, &batch)
                        .map_err(anyhow::Error::msg)?;
                }
            }
            return Ok(());
        }
        for target in targets {
            self.bytes(
                target,
                Channel::QuorumStore,
                bytes.clone(),
                accounting.clone(),
            )
            .await?;
        }
        Ok(())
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
                    response,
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
            if let Err(error) = self.qs(QsWire::Request { id, request }, vec![target]).await {
                self.fail(&error);
                return Err(error);
            }
            let response = shared_runtime_async::time::timeout(timeout, receive).await??;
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
            if !batches.is_empty() && fault.schedule.active_creator(round) == Some(self.own_id)
                && fault.last_restricted != Some(round) {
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
            self.qs_or_fail(QsWire::Message(QsMessage::Batch(BatchMsg::new(vec![batch]))), recipients).await;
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
    incoming: mpsc::Receiver<(ReceivedBytes<Channel>, ConsensusMessage, Option<std::time::Instant>)>,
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

/// All dispatch paths retain the raw-frame lease until native verification.
/// Split mode preserves FIFO within each class and bounds the additional
/// mailbox by the configured frame limit and existing shared byte permits.
/// Native QS keyed queues decide their own policy admission/drop behavior.
pub fn dispatch(
    incoming: Receiver,
    sender: NativeSender,
    verifier: Arc<Verifier>,
    qs: Inbound,
    capacity: usize,
    task_group: shared_runtime_async::TaskGroup,
    parallel: bool,
) -> Result<(ConsensusInbox, shared_runtime_async::Task<()>)> {
    ensure!(capacity > 0, "zero consensus inbox capacity");
    let (tx, rx) = mpsc::channel(capacity);
    let service = ConsensusInbox {
        sender: sender.clone(),
        incoming: rx,
    };
    let children = task_group.clone();
    let task = task_group.spawn(async move {
        let batch_sender = sender.clone();
        let _batch_pump = AbortOnDrop(children.spawn(async move {
            if let Err(err) = batch_sender.batches.run(&batch_sender.shared).await {
                batch_sender.fail(err);
            }
        }));
        let (forward, worker) = if parallel {
            let (send, recv) = mpsc::channel(capacity);
            let worker = children.spawn(dispatch_loop(
                Input::QuorumStore(recv),
                sender.clone(),
                verifier.clone(),
                qs.clone(),
                tx.clone(),
                children.clone(),
                None,
            ));
            (Some(send), Some(AbortOnDrop(worker)))
        } else {
            (None, None)
        };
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
        drop(worker);
    });
    Ok((service, task))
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

// Aborting the parent also stops the QS consumer. All tasks, including
// pending RPCs, remain owned and joined by the shared executor at shutdown.
struct AbortOnDrop(shared_runtime_async::Task<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
#[tokio::test]
async fn abort_full_qs_mailbox_releases_queued_and_pending_leases() {
    use raptr_shared_transport::{AsyncLimits, Auth, Context, Service};
    use shared_crypto::{Keypair, PublicKey, SecretKey};
    use shared_network::{Transport, TransportSettings};
    use shared_runtime_async::{Executor, Limits};

    let keys: Vec<_> = (1..=2)
        .map(|i| {
            let secret = SecretKey::from_bytes(&[i; 32]).unwrap();
            Arc::new(Keypair {
                public: PublicKey::from(&secret),
                secret,
            })
        })
        .collect();
    let auth = Auth::new(
        0,
        Context {
            instance: [3; 32],
            configuration: [4; 32],
        },
        keys.iter().map(|k| k.public).collect(),
        keys[0].clone(),
        128,
    )
    .unwrap()
    .with_split_streams(true);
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
        let (send, recv) = mpsc::channel(1);
        let _guard = AbortOnDrop(child.spawn(async move {
            let _input = Input::QuorumStore(recv);
            std::future::pending::<()>().await;
        }));
        send.try_send(first).unwrap();
        ready.send(()).unwrap();
        let _ = send.send(second).await;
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
enum Input {
    Shared(Receiver),
    QuorumStore(mpsc::Receiver<Leased>),
}
impl Input {
    async fn recv(&mut self) -> Result<Option<Leased>, String> {
        match self {
            Input::Shared(receiver) => receiver.recv().await.map(Some),
            Input::QuorumStore(receiver) => Ok(receiver.recv().await),
        }
    }
}

async fn dispatch_loop(
    mut incoming: Input,
    sender: NativeSender,
    verifier: Arc<Verifier>,
    qs: Inbound,
    tx: mpsc::Sender<(Leased, ConsensusMessage, Option<std::time::Instant>)>,
    children: shared_runtime_async::TaskGroup,
    forward: Option<mpsc::Sender<Leased>>,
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
        if let (Some(worker), Channel::QuorumStore) = (&forward, leased.frame.layer) {
            if worker.send(leased).await.is_err() {
                sender.fail("native QS verification mailbox closed");
                break;
            }
            continue;
        }
        // Measure once after the optional QS forward. The transport records
        // receipt before mailbox and scheduling delays, including self-send.
        let queue = match leased.frame.layer {
            Channel::Consensus => "consensus_dispatch_queue",
            Channel::QuorumStore => "qs_dispatch_queue",
        };
        raptr_qs::latency::role_finish(leased.frame.received_at, queue);
        let started = profile::now();
        let from = leased.frame.from as usize;
        if from >= sender.authors.len() {
            sender.fail("authenticated sender outside committee");
            break;
        }
        match leased.frame.layer {
            Channel::Consensus => {
                let message =
                    match raptr::rehost::decode(&leased.frame.payload, sender.maximum_bytes) {
                        Ok(message) => message,
                        Err(_) => continue,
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
                    continue;
                }
                profile::dispatch(consensus_kind(&message), false, leased.frame.received_at, started);
                if tx.try_send((leased, message, profile::now())).is_err() {
                    sender.fail("native consensus inbox envelope exhausted or closed");
                    break;
                }
            }
            Channel::QuorumStore => {
                let message = match shared_crypto_aptos::decode::<QsWire>(&leased.frame.payload)
                {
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
                        if requests.len() >= sender.maximum_rpcs {
                            sender.fail("inbound native RPC envelope exhausted");
                            break;
                        }
                        let qs = qs.clone();
                        let sender = sender.clone();
                        requests.push(children.spawn(async move {
                            // Preserve native request validation and signed NotFound.
                            if let Ok(response) = qs.request_batch(author, request).await {
                                sender
                                    .qs_or_fail(QsWire::Response { id, response }, vec![from])
                                    .await;
                            }
                            drop(leased);
                        }));
                    }
                    QsWire::Response { id, response } => {
                        let mut pending = sender.pending.lock().unwrap();
                        if pending.get(&id).map(|value| value.recipient) == Some(author) {
                            if let Some(pending) = pending.remove(&id) {
                                let _ = pending.response.send(response);
                            }
                        }
                    }
                }
            }
        }
    }
    for request in requests.iter() { request.abort(); }
    while requests.next().await.is_some() {}
}
