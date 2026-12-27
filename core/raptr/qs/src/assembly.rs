//! Native actor assembly with explicit node-owned transport, custody and mempool
//! services. EpochManager sizes proposal requests, InnerBuilder sizes QS actors.
use crate::{
    mempool::QuorumStoreRequest,
    network::NetworkSender,
    quorum_store::{
        batch_coordinator::BatchCoordinator,
        batch_generator::BatchGenerator,
        batch_requester::BatchRequester,
        batch_store::{BatchReader, BatchReaderImpl, BatchStore},
        network_listener::NetworkListener,
        proof_coordinator::ProofCoordinator,
        proof_manager::ProofManager,
        quorum_store_coordinator::{CoordinatorCommand, QuorumStoreCoordinator},
        quorum_store_db::QuorumStoreStorage,
        types::{BatchMsg, BatchRequest, BatchResponse},
    },
    round_manager::VerifiedEvent,
};
use anyhow::{ensure, Result};
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_config::config::QuorumStoreConfig;
use aptos_consensus_types::{
    common::Author,
    proof_of_store::{ProofCache, ProofOfStoreMsg, SignedBatchInfoMsg},
    request_response::GetPayloadCommand,
};
use aptos_crypto::bls12381::PrivateKey;
use aptos_types::{
    ledger_info::LedgerInfoWithSignatures, validator_signer::ValidatorSigner,
    validator_verifier::ValidatorVerifier,
};
use delugi_raptr_core::roles::{operation, role_finish, role_start};
use futures::{SinkExt, StreamExt};
use futures_channel::mpsc;
use shared_runtime_async::time::MissedTickBehavior;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::{mpsc as tokio_mpsc, oneshot, OwnedSemaphorePermit, Semaphore};

pub const REPAIR_REQUESTS_PER_PEER: usize = 100;
const MAX_CONCURRENT_PERSISTENCE: usize = 64;
const MAX_CONCURRENT_RETRIEVALS: usize = 4;

pub struct AssemblyConfig {
    pub epoch: u64,
    pub author: Author,
    pub config: QuorumStoreConfig,
    pub intra_consensus_channel_buffer_size: usize,
    pub num_validators: u64,
    pub last_committed_timestamp: u64,
    pub is_new_epoch: bool,
    pub broadcast_proofs: bool,
}

impl AssemblyConfig {
    // The pinned epoch_manager.rs creates this channel before building QS.
    // Its buffer is independent of QuorumStoreConfig::channel_size.
    fn payload_channel<T>(&self) -> (mpsc::Sender<T>, mpsc::Receiver<T>) {
        mpsc::channel(self.intra_consensus_channel_buffer_size)
    }
}

/// The native negative retrieval response is a signed ledger proof, not a
/// fabricated empty batch. The node supplies its actual latest ledger source.
pub trait LatestLedger: Send + Sync {
    fn latest(&self) -> Result<LedgerInfoWithSignatures>;
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Message {
    Batch(BatchMsg),
    SignedBatchInfo(SignedBatchInfoMsg),
    Proof(ProofOfStoreMsg),
}

#[derive(Debug)]
struct Retrieval {
    // Hold a credit until dequeue even when a remote timeout cancels the
    // waiting RPC. Aptos FIFO silently discards arrivals above capacity.
    _credit: OwnedSemaphorePermit,
    request: BatchRequest,
    response: oneshot::Sender<Result<BatchResponse>>,
}

fn retrieval_channel() -> (
    aptos_channel::Sender<Author, Retrieval>,
    aptos_channel::Receiver<Author, Retrieval>,
) {
    aptos_channel::new(
        QueueStyle::FIFO,
        REPAIR_REQUESTS_PER_PEER,
        Some(&crate::quorum_store::counters::BATCH_RETRIEVAL_TASK_MSGS),
    )
}

// SignedBatchInfoMsg::verify at the pinned revision checks the two size
// guards then calls SignedBatchInfo::verify in order. With timing disabled,
// and for invalid cardinalities, use the original envelope directly. For
// traced traffic move the original vector back intact, without cloning it.
fn verify_acks(
    msg: SignedBatchInfoMsg,
    sender: Author,
    max: usize,
    expiry_gap: u64,
    verifier: &ValidatorVerifier,
) -> Result<SignedBatchInfoMsg> {
    use aptos_types::validator_verifier::VerifyError;
    if role_start().is_none() {
        msg.verify(sender, max, expiry_gap, verifier)?;
        return Ok(msg);
    }
    operation("qs_ack_envelope", "qs_ack_envelope_rejected", || {
        let infos = msg.take();
        if infos.is_empty() || infos.len() > max {
            let msg = SignedBatchInfoMsg::new(infos);
            msg.verify(sender, max, expiry_gap, verifier)?;
            return Ok(msg);
        }
        for info in &infos {
            let status = info.signature_with_status();
            let checked = status.is_verified();
            let t = std::time::Instant::now();
            let result = info.verify(sender, expiry_gap, verifier);
            // Only the native verifier sets this bit after a real check.
            // Invalid sender, expiry and membership fail before any pairing.
            match &result {
                Ok(()) if !checked && status.is_verified() => role_finish(t, "qs_bls_verify_share"),
                Ok(()) if !checked => role_finish(t, "qs_ack_deferred"),
                Err(e)
                    if matches!(
                        e.downcast_ref::<VerifyError>(),
                        Some(VerifyError::InvalidMultiSignature)
                    ) =>
                {
                    role_finish(t, "qs_bls_verify_share_rejected")
                }
                _ => {}
            }
            result?;
        }
        Ok(SignedBatchInfoMsg::new(infos))
    })
}

#[derive(Clone)]
pub struct Inbound {
    epoch: u64,
    author: Author,
    config: QuorumStoreConfig,
    verifier: Arc<ValidatorVerifier>,
    proof_cache: ProofCache,
    messages: aptos_channel::Sender<Author, (Author, VerifiedEvent)>,
    retrieval: aptos_channel::Sender<Author, Retrieval>,
    retrieval_credits: Arc<BTreeMap<Author, Arc<Semaphore>>>,
}
impl Inbound {
    pub fn receive(&self, sender: Author, message: Message) -> Result<()> {
        self.receive_inner(sender, message, false)
    }
    /// Only the node's local self-send path may call this. Remote bytes always
    /// use `receive`, including bytes claiming the local author's identity.
    /// This preserves the native self-message verification exemption.
    pub fn receive_local(&self, message: Message) -> Result<()> {
        self.receive_inner(self.author, message, true)
    }
    fn receive_inner(&self, sender: Author, message: Message, local: bool) -> Result<()> {
        let event = match message {
            Message::Batch(msg) => {
                ensure!(msg.epoch()? == self.epoch, "batch epoch mismatch");
                if !local {
                    shared_crypto_aptos::native_validation(|| {
                        msg.verify(sender, self.config.receiver_max_num_batches)
                    })?;
                }
                VerifiedEvent::BatchMsg(Box::new(msg))
            }
            Message::SignedBatchInfo(msg) => {
                ensure!(msg.epoch()? == self.epoch, "signed batch epoch mismatch");
                let msg = if local {
                    msg
                } else {
                    shared_crypto_aptos::native_validation(|| {
                        verify_acks(
                            msg,
                            sender,
                            self.config.receiver_max_num_batches,
                            self.config.batch_expiry_gap_when_init_usecs,
                            &self.verifier,
                        )
                    })?
                };
                VerifiedEvent::SignedBatchInfo(Box::new(msg))
            }
            Message::Proof(msg) => {
                ensure!(msg.epoch()? == self.epoch, "proof epoch mismatch");
                if !local {
                    shared_crypto_aptos::native_validation(|| {
                        // Native proof verification may hit the proof cache.
                        // This duration is per envelope, not per BLS pairing.
                        operation("qs_proof_envelope", "qs_proof_envelope_rejected", || {
                            msg.verify(
                                self.config.receiver_max_num_batches,
                                &self.verifier,
                                &self.proof_cache,
                            )
                        })
                    })?;
                }
                VerifiedEvent::ProofOfStoreMsg(Box::new(msg))
            }
        };
        self.messages
            .push(sender, (sender, event))
            .map_err(|e| anyhow::anyhow!("QS inbound queue: {e:?}"))
    }
    pub async fn request_batch(
        &self,
        sender: Author,
        request: BatchRequest,
    ) -> Result<BatchResponse> {
        request.verify(sender)?;
        ensure!(request.epoch() == self.epoch, "retrieval epoch mismatch");
        let credit = self
            .retrieval_credits
            .get(&sender)
            .ok_or_else(|| anyhow::anyhow!("unknown repair peer"))?
            .clone()
            .acquire_owned()
            .await?;
        let (response, rx) = oneshot::channel();
        self.retrieval
            .push(
                sender,
                Retrieval {
                    request,
                    response,
                    _credit: credit,
                },
            )
            .map_err(|e| anyhow::anyhow!("QS retrieval queue: {e:?}"))?;
        rx.await.map_err(anyhow::Error::from)?
    }
}

pub struct Assembly {
    pub payload_requests: mpsc::Sender<GetPayloadCommand>,
    pub batch_reader: Arc<dyn BatchReader>,
    pub coordinator: mpsc::Sender<CoordinatorCommand>,
    pub inbound: Inbound,
    tasks: Vec<shared_runtime_async::Task<()>>,
    task_group: shared_runtime_async::TaskGroup,
    retrieval_task: shared_runtime_async::Task<()>,
}
impl Assembly {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        settings: AssemblyConfig,
        network: NetworkSender,
        storage: Arc<dyn QuorumStoreStorage>,
        verifier: Arc<ValidatorVerifier>,
        consensus_key: Arc<PrivateKey>,
        mempool: mpsc::Sender<QuorumStoreRequest>,
        mempool_timeout_ms: u64,
        proof_cache: ProofCache,
        ledger: Arc<dyn LatestLedger>,
        task_group: shared_runtime_async::TaskGroup,
    ) -> Result<Self> {
        let (payload_requests, payload_rx) = settings.payload_channel::<GetPayloadCommand>();
        let AssemblyConfig {
            epoch,
            author,
            config,
            intra_consensus_channel_buffer_size: _,
            num_validators,
            last_committed_timestamp,
            is_new_epoch,
            broadcast_proofs,
        } = settings;
        ensure!(
            config.channel_size > 0 && config.num_workers_for_remote_batches > 0,
            "native QS requires nonempty channels and remote workers"
        );
        let (coordinator, coordinator_rx) = mpsc::channel(config.channel_size);
        let (generator_tx, generator_rx) = tokio_mpsc::channel(config.channel_size);
        let (proof_tx, proof_rx) = tokio_mpsc::channel(config.channel_size);
        let (manager_tx, manager_rx) = tokio_mpsc::channel(config.channel_size);
        let (pressure_tx, pressure_rx) = tokio_mpsc::channel(config.channel_size);
        let (messages, messages_rx) =
            aptos_channel::new(QueueStyle::FIFO, config.channel_size, None);
        let mut worker_txs = Vec::new();
        let mut worker_rxs = Vec::new();
        for _ in 0..config.num_workers_for_remote_batches {
            let (tx, rx) = tokio_mpsc::channel(config.channel_size);
            worker_txs.push(tx);
            worker_rxs.push(rx);
        }
        let requester = BatchRequester::new(
            epoch,
            author,
            config.batch_request_num_peers,
            config.batch_request_retry_limit,
            config.batch_request_retry_interval_ms,
            config.batch_request_rpc_timeout_ms,
            network.clone(),
            verifier.clone(),
        );
        let store = Arc::new(BatchStore::new(
            epoch,
            is_new_epoch,
            last_committed_timestamp,
            storage.clone(),
            config.memory_quota,
            config.db_quota,
            config.batch_quota,
            ValidatorSigner::new(author, consensus_key),
            Duration::from_secs(60).as_micros() as u64,
            task_group.clone(),
        ));
        let batch_reader: Arc<dyn BatchReader> =
            Arc::new(BatchReaderImpl::new(store.clone(), requester));
        let mut tasks = Vec::new();
        tasks.push(
            task_group.spawn(
                QuorumStoreCoordinator::new(
                    author,
                    generator_tx.clone(),
                    worker_txs.clone(),
                    proof_tx.clone(),
                    manager_tx.clone(),
                    messages.clone(),
                )
                .start(coordinator_rx),
            ),
        );
        let mut interval = shared_runtime_async::time::interval(Duration::from_millis(
            config.batch_generation_poll_interval_ms as u64,
        ));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        tasks.push(
            task_group.spawn(
                BatchGenerator::new(
                    epoch,
                    author,
                    config.clone(),
                    storage,
                    store.clone(),
                    mempool,
                    mempool_timeout_ms,
                    task_group.clone(),
                )
                .start(network.clone(), generator_rx, pressure_rx, interval),
            ),
        );
        let persistence = Arc::new(Semaphore::new(MAX_CONCURRENT_PERSISTENCE));
        for rx in worker_rxs {
            tasks.push(
                task_group.spawn(
                    BatchCoordinator::new(
                        author,
                        network.clone(),
                        manager_tx.clone(),
                        generator_tx.clone(),
                        store.clone(),
                        config.receiver_max_batch_txns as u64,
                        config.receiver_max_batch_bytes as u64,
                        config.receiver_max_total_txns as u64,
                        config.receiver_max_total_bytes as u64,
                        config.batch_expiry_gap_when_init_usecs,
                        task_group.clone(),
                        persistence.clone(),
                    )
                    .start(rx),
                ),
            );
        }
        tasks.push(
            task_group.spawn(
                ProofCoordinator::new(
                    config.proof_timeout_ms,
                    author,
                    batch_reader.clone(),
                    generator_tx,
                    proof_cache.clone(),
                    broadcast_proofs,
                    config.batch_expiry_gap_when_init_usecs,
                )
                .start(proof_rx, network, verifier.clone()),
            ),
        );
        tasks.push(
            task_group.spawn(
                ProofManager::new(
                    author,
                    config.back_pressure.backlog_txn_limit_count,
                    config.back_pressure.backlog_per_validator_batch_limit_count * num_validators,
                    store.clone(),
                    config.allow_batches_without_pos_in_proposal,
                    config.batch_expiry_gap_when_init_usecs,
                    config.max_batches_per_pull,
                )
                .start(pressure_tx, payload_rx, manager_rx),
            ),
        );
        tasks
            .push(task_group.spawn(
                NetworkListener::new(messages_rx, proof_tx, worker_txs, manager_tx).start(),
            ));
        let retrieval_credits = Arc::new(
            verifier
                .get_ordered_account_addresses()
                .into_iter()
                .map(|author| (author, Arc::new(Semaphore::new(REPAIR_REQUESTS_PER_PEER))))
                .collect(),
        );
        let (retrieval, retrieval_rx) = retrieval_channel();
        // Independent digest reads can complete out of order. Each original
        // request retains its own reply channel and signed negative proof.
        let reads = task_group.clone();
        let retrieval_task = task_group.spawn(retrieval_rx.for_each_concurrent(
            MAX_CONCURRENT_RETRIEVALS,
            move |request| {
                let store = store.clone();
                let ledger = ledger.clone();
                let reads = reads.clone();
                async move {
                    let Retrieval {
                        _credit,
                        request,
                        response,
                    } = request;
                    drop(_credit);
                    if response.is_closed() {
                        return;
                    }
                    crate::quorum_store::counters::RECEIVED_BATCH_REQUEST_COUNT.inc();
                    let result = reads
                        .spawn_blocking(move || {
                            match store.get_batch_from_local(&request.digest()) {
                                Ok(value) => value.try_into().map(BatchResponse::Batch),
                                Err(_) => ledger.latest().map(BatchResponse::NotFound),
                            }
                        })
                        .await;
                    let _ = response.send(result.map_err(anyhow::Error::from).and_then(|v| v));
                }
            },
        ));
        Ok(Self {
            payload_requests,
            batch_reader,
            coordinator,
            inbound: Inbound {
                epoch,
                author,
                config,
                verifier,
                proof_cache,
                messages,
                retrieval,
                retrieval_credits,
            },
            tasks,
            retrieval_task,
            task_group,
        })
    }
    pub async fn shutdown(mut self) -> Result<()> {
        let (tx, rx) = futures_channel::oneshot::channel();
        self.coordinator
            .send(CoordinatorCommand::Shutdown(tx))
            .await?;
        rx.await?;
        for task in self.tasks {
            task.await?;
        }
        // Native retrieval service is epoch-owned. External cloned handles may
        // outlive shutdown, so explicitly close this service after pipeline ACK.
        self.retrieval_task.abort();
        let retrieval = self.retrieval_task.await;
        // Detached persistence/fetch descendants belong to the same group.
        // Running blocking work is joined, not detached, before custody closes.
        let joined = self.task_group.shutdown().await;
        match retrieval {
            Ok(()) => {}
            Err(e) if e.is_cancelled() => {}
            Err(e) => return Err(e.into()),
        }
        joined?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_config::config::ConsensusConfig;

    #[tokio::test]
    async fn admitted_repair_requests_are_fifo_and_cancelled_slots_stay_charged() -> Result<()> {
        use aptos_crypto::HashValue;

        let signer = ValidatorSigner::random(None);
        let author = signer.author();
        let (retrieval, mut rx) = retrieval_channel();
        let (messages, _events) = aptos_channel::new(QueueStyle::FIFO, 1, None);
        let credits = Arc::new(Semaphore::new(REPAIR_REQUESTS_PER_PEER));
        let node = Inbound {
            epoch: 1,
            author,
            config: QuorumStoreConfig::default(),
            verifier: Arc::new(ValidatorVerifier::new_single(author, signer.public_key())),
            proof_cache: ProofCache::builder().max_capacity(10).build(),
            messages,
            retrieval,
            retrieval_credits: Arc::new(BTreeMap::from([(author, credits.clone())])),
        };
        assert_eq!(REPAIR_REQUESTS_PER_PEER, 100);
        let mut calls = Vec::new();
        for i in 0..=REPAIR_REQUESTS_PER_PEER {
            let request = BatchRequest::new(author, 1, HashValue::new([i as u8; 32]));
            let mut call = Box::pin(node.request_batch(author, request));
            assert!(futures::poll!(&mut call).is_pending());
            calls.push(call);
        }
        assert_eq!(credits.available_permits(), 0);
        drop(calls.remove(0));
        assert_eq!(credits.available_permits(), 0);
        let cancelled = rx.next().await.unwrap();
        assert_eq!(cancelled.request.digest(), HashValue::zero());
        assert!(cancelled.response.is_closed());
        drop(cancelled);
        assert!(futures::poll!(calls.last_mut().unwrap()).is_pending());
        for (i, call) in calls.into_iter().enumerate() {
            let request = rx.next().await.unwrap();
            assert_eq!(
                request.request.digest(),
                HashValue::new([(i + 1) as u8; 32])
            );
            assert!(request
                .response
                .send(Err(anyhow::anyhow!("reply {}", i)))
                .is_ok());
            assert_eq!(call.await.unwrap_err().to_string(), format!("reply {}", i));
        }
        assert_eq!(credits.available_permits(), REPAIR_REQUESTS_PER_PEER);
        Ok(())
    }

    #[test]
    fn ack_verification_separates_deferred_checks_and_real_invalid_signatures() -> Result<()> {
        use aptos_consensus_types::proof_of_store::{BatchId, BatchInfo, SignedBatchInfo};
        use aptos_crypto::HashValue;
        use aptos_types::ledger_info::SignatureAggregator;

        let signer = ValidatorSigner::random(None);
        let author = signer.author();
        let mut verifier = ValidatorVerifier::new_single(author, signer.public_key());
        let info = BatchInfo::new(
            author,
            BatchId::new_for_test(1),
            1,
            0,
            HashValue::zero(),
            1,
            1,
            0,
        );
        let ack = || SignedBatchInfo::new(info.clone(), &signer).unwrap();
        let bad = || {
            let other = BatchInfo {
                epoch: 2,
                ..info.clone()
            };
            SignedBatchInfo::new_with_signature(info.clone(), author, signer.sign(&other).unwrap())
        };
        let one = |value| SignedBatchInfoMsg::new(vec![value]);
        crate::latency::start_roles();
        let checked = verify_acks(
            SignedBatchInfoMsg::new(vec![ack(), ack()]),
            author,
            2,
            1,
            &verifier,
        )?;
        assert!(checked
            .take()
            .iter()
            .all(|a| a.signature_with_status().is_verified()));
        assert!(verify_acks(one(bad()), author, 1, 1, &verifier).is_err());
        for (msg, sender, limit) in [
            (SignedBatchInfoMsg::new(vec![]), author, 2),
            (SignedBatchInfoMsg::new(vec![ack(), ack()]), author, 1),
            (one(ack()), Author::ZERO, 1),
        ] {
            let expected = msg.verify(sender, limit, 1, &verifier).unwrap_err();
            let observed = verify_acks(msg, sender, limit, 1, &verifier).unwrap_err();
            assert_eq!(expected.to_string(), observed.to_string());
        }
        verifier.set_optimistic_sig_verification_flag(true);
        let deferred = verify_acks(one(bad()), author, 1, 1, &verifier)?.take();
        let sig = deferred[0].signature_with_status();
        assert!(!sig.is_verified());
        let mut aggregate = SignatureAggregator::new(info.clone());
        aggregate.add_signature(author, sig);
        assert!(aggregate.aggregate_and_verify(&verifier).is_err());
        // The original invalid-share fallback marks this signer pessimistic.
        assert!(verify_acks(one(bad()), author, 1, 1, &verifier).is_err());
        let h = crate::latency::freeze_roles().unwrap();
        assert_eq!(h["qs_ack_deferred"][0], 1);
        assert_eq!(h["qs_bls_verify_share"][0], 2);
        assert_eq!(h["qs_bls_verify_share_rejected"][0], 2);
        assert_eq!(h["qs_ack_envelope"][0], 2);
        assert_eq!(h["qs_ack_envelope_rejected"][0], 5);
        Ok(())
    }

    #[test]
    fn proposal_requests_use_the_consensus_buffer_independently_of_qs_actors() {
        let mut settings = AssemblyConfig {
            epoch: 1,
            author: Author::ZERO,
            config: QuorumStoreConfig::default(),
            intra_consensus_channel_buffer_size: ConsensusConfig::default()
                .intra_consensus_channel_buffer_size,
            num_validators: 4,
            last_committed_timestamp: 0,
            is_new_epoch: true,
            broadcast_proofs: true,
        };
        assert_eq!(settings.intra_consensus_channel_buffer_size, 10);
        for (buffer, actor_capacity) in [(10, 5_000), (2, 1)] {
            settings.intra_consensus_channel_buffer_size = buffer;
            settings.config.channel_size = actor_capacity;
            let (mut tx, _rx) = settings.payload_channel::<()>();
            // futures mpsc grants one additional reserved slot per sender.
            for _ in 0..=buffer {
                tx.try_send(()).unwrap();
            }
            assert!(tx.try_send(()).unwrap_err().is_full());
        }
    }
}
