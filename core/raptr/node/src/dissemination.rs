//! Native Raptr manager's real Quorum Store integration, with explicit shared
//! application callbacks and bounded owned task lifetime. Native pull, prefix,
//! prefetch, repair, and commit-notification policies are preserved.
use crate::{
    config::BatchPolicy,
    network::NativeSender,
    output::{describe, Materializer},
};
use anyhow::{anyhow, Result};
use aptos_bitvec::BitVec;
use aptos_config::config::ConsensusConfig;
use aptos_consensus_types::{
    block::Block,
    common::{Author, Payload, PayloadFilter},
    payload::RaptrPayload,
    payload_pull_params::PayloadPullParameters,
    utils::PayloadTxnsSize,
};
use aptos_crypto::HashValue;
use aptos_types::transaction::SignedTransaction;
use futures::FutureExt;
use raptr::{
    framework::module_network::{match_event_type, ModuleId, ModuleNetworkService},
    raptr::{
        dissemination::{self, CommittedPayload, DisseminationLayer},
        types::{self, N_SUB_BLOCKS},
    },
};
use raptr_qs::{
    liveness::proposal_status_tracker::TOptQSPullParamsProvider,
    payload_client::user::UserPayloadClient, payload_manager::TPayloadManager,
};
use std::{
    collections::HashSet,
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime},
};

#[async_trait::async_trait]
pub trait NativeCommitSink: Send + Sync {
    /// The native callbacks are allowed to arrive out of order; this preserves
    /// the pinned mempool notification effect. Application output is separate.
    async fn native_commit(&self, transactions: &[SignedTransaction]) -> Result<()>;
}

#[derive(Clone)]
pub struct OwnedTasks {
    group: shared_runtime_async::TaskGroup,
}
impl OwnedTasks {
    fn new(group: shared_runtime_async::TaskGroup) -> Self {
        Self { group }
    }
    fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
        // Global provider owns this native detached body even when its result is unused.
        // Rejection latches the injected executor's terminal failure callback.
        drop(self.group.spawn(future));
    }
    pub async fn shutdown(self) -> Result<()> {
        self.group.shutdown().await?;
        Ok(())
    }
}

/// Shared by the live commit reader and the signed local pressure replay.
#[derive(Clone)]
pub(crate) struct CommittedFetch {
    pub(crate) manager: Arc<dyn TPayloadManager>,
    pub(crate) materializer: Materializer,
    pub(crate) sink: Arc<dyn NativeCommitSink>,
    pub(crate) materialization_delay: Duration,
}

impl CommittedFetch {
    pub(crate) async fn finish(
        &self,
        committed: CommittedPayload,
        voters: Option<BitVec>,
        reservation: delugi_raptr_core::Reservation,
    ) -> Result<()> {
        let payload = committed.payload.inner;
        let count = payload.as_raptr_payload().num_txns();
        let block = Block::new_for_dag(
            0,
            0,
            0,
            Vec::new(),
            payload,
            Author::ZERO,
            Vec::new(),
            HashValue::zero(),
            BitVec::with_num_bits(8),
            Vec::new(),
        );
        let (transactions, _) = self
            .manager
            .get_transactions(&block, voters)
            .await
            .map_err(|error| anyhow!("native payload retrieval: {error:?}"))?;
        anyhow::ensure!(
            transactions.len() == count,
            "native fetch transaction count mismatch"
        );
        // Native mempool notification precedes the added ordered application.
        self.sink.native_commit(&transactions).await?;
        if !self.materialization_delay.is_zero() {
            self.materializer.delay_started(transactions.len())?;
            shared_runtime_async::time::sleep(self.materialization_delay).await;
            self.materializer.delay_finished(transactions.len())?;
        }
        self.materializer.resolve(reservation, transactions)
    }
}

struct CommitGroup {
    payloads: Vec<CommittedPayload>,
    voters: Option<BitVec>,
}

pub struct NativeDissemination {
    commits: tokio::sync::mpsc::Sender<CommitGroup>,
    node_id: usize,
    payload_client: Arc<dyn UserPayloadClient>,
    config: ConsensusConfig,
    payload_manager: Arc<dyn TPayloadManager>,
    module_id: ModuleId,
    provider: Arc<dyn TOptQSPullParamsProvider>,
    authors: Arc<Vec<Author>>,
    status: NativeSender,
    batch_policy: BatchPolicy,
}

impl NativeDissemination {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        epoch: u64,
        node_id: usize,
        authors: Vec<Author>,
        config: ConsensusConfig,
        payload_client: Arc<dyn UserPayloadClient>,
        payload_manager: Arc<dyn TPayloadManager>,
        provider: Arc<dyn TOptQSPullParamsProvider>,
        mut module_network: ModuleNetworkService,
        status: NativeSender,
        materializer: Materializer,
        sink: Arc<dyn NativeCommitSink>,
        task_group: shared_runtime_async::TaskGroup,
        materialization_delay: Duration,
        batch_policy: BatchPolicy,
    ) -> Result<(Self, OwnedTasks)> {
        anyhow::ensure!(
            node_id < authors.len(),
            "invalid dissemination identity/task bound"
        );
        materializer.check_live_capacity()?;
        let authors = Arc::new(authors);
        let tasks = OwnedTasks::new(task_group);
        let module_id = module_network.module_id();
        let round_initial_timeout = Duration::from_millis(config.round_initial_timeout_ms);
        let module_payload_manager = payload_manager.clone();
        let module_authors = authors.clone();
        let module_tasks = tasks.clone();
        let module_status = status.clone();
        tasks.spawn(async move {
            loop {
                let (consensus_module, event) = module_network.recv().await;
                if match_event_type::<dissemination::ProposalReceived>(&event) {
                    let event = event
                        .as_any()
                        .downcast::<dissemination::ProposalReceived>()
                        .ok()
                        .unwrap();
                    let dissemination::ProposalReceived { round, payload, .. } = *event;
                    module_status.observe_round(round);
                    let block_author = module_authors.get(payload.author()).copied();
                    let module_sender = module_network.new_sender();
                    let manager = module_payload_manager.clone();
                    module_tasks.spawn(async move {
                        let (prefix, _) =
                            manager.available_prefix(payload.inner.as_raptr_payload(), 0);
                        if prefix == N_SUB_BLOCKS {
                            module_sender
                                .notify(
                                    consensus_module,
                                    dissemination::FullBlockAvailable { round },
                                )
                                .await;
                        } else if manager
                            .wait_for_payload(
                                &payload.inner,
                                block_author,
                                0,
                                round_initial_timeout,
                                false,
                            )
                            .await
                            .is_ok()
                        {
                            module_sender
                                .notify(
                                    consensus_module,
                                    dissemination::FullBlockAvailable { round },
                                )
                                .await;
                        }
                        // Pinned prototype uses timestamp0: expiry is not inferred
                        // from the local output observer or wall-clock age here.
                        manager.prefetch_payload_data(
                            &payload.inner,
                            block_author.unwrap(),
                            0,
                            None,
                        );
                    });
                } else if match_event_type::<dissemination::NewQCWithPayload>(&event) {
                    let event = event
                        .as_any()
                        .downcast::<dissemination::NewQCWithPayload>()
                        .ok()
                        .unwrap();
                    let dissemination::NewQCWithPayload { payload, qc } = *event;
                    let author = module_authors[payload.author()];
                    let voters: BitVec = qc.signer_ids().map(|id| id as u8).collect();
                    module_payload_manager.prefetch_payload_data(
                        &payload.inner,
                        author,
                        0,
                        Some(voters),
                    );
                } else if match_event_type::<dissemination::Kill>(&event) {
                    break;
                } else {
                    module_status.fail("unhandled native dissemination module event");
                    break;
                }
            }
        });
        // One ordered metadata reader, with room for one further native
        // notification. No per-callback waiter tasks can accumulate. Keep the
        // consensus event loop independent of ordinary retrieval latency.
        let (commits, mut pending) = tokio::sync::mpsc::channel::<CommitGroup>(1);
        let manager = payload_manager.clone();
        let worker_status = status.clone();
        let worker_authors = authors.clone();
        let workers = tasks.clone();
        tasks.spawn(async move {
            let status = worker_status;
            let tasks = workers;
            let fetcher = CommittedFetch {
                manager,
                materializer: materializer.clone(),
                sink,
                materialization_delay,
            };
            while let Some(CommitGroup { payloads, voters }) = pending.recv().await {
                let result = materializer
                    .start_group(
                        payloads,
                        |committed| describe(epoch, &worker_authors, committed),
                        |committed, reservation| {
                            let fetch = fetcher.clone();
                            let status = status.clone();
                            let voters = voters.clone();
                            tasks.spawn(async move {
                                let result = fetch.finish(committed, voters, reservation).await;
                                if let Err(error) = result {
                                    status.fail(error);
                                }
                            });
                        },
                    )
                    .await;
                if let Err(error) = result {
                    status.fail(error);
                    return;
                }
            }
        });
        Ok((
            Self {
                commits,
                node_id,
                payload_client,
                config,
                payload_manager,
                module_id,
                provider,
                authors,
                status,
                batch_policy,
            },
            tasks,
        ))
    }
}

impl DisseminationLayer for NativeDissemination {
    fn module_id(&self) -> ModuleId {
        self.module_id
    }
    async fn prepare_block(
        &self,
        round: types::Round,
        exclude: HashSet<types::BatchInfo>,
        exclude_authors: Option<BitVec>,
    ) -> types::Payload {
        let mut optqs = self.provider.get_params();
        if let Some(parameters) = optqs.as_mut() {
            match self.batch_policy {
                BatchPolicy::Native => {
                    if let Some(excluded) = exclude_authors {
                        for index in excluded.iter_ones() {
                            parameters.exclude_authors.insert(self.authors[index]);
                        }
                    }
                }
                BatchPolicy::WithoutAuthorExclusion => parameters.exclude_authors.clear(),
                BatchPolicy::ProofsOnly => {
                    parameters
                        .exclude_authors
                        .extend(self.authors.iter().copied());
                }
            }
        }
        raptr::latency::record(|| raptr::latency::EventKind::ProposalPullStarted {
            round,
            minimum_batch_age_us: optqs.as_ref().map(|params| params.minimum_batch_age_usecs),
            excluded_authors: self
                .authors
                .iter()
                .enumerate()
                .filter_map(|(i, a)| {
                    optqs
                        .as_ref()
                        .filter(|p| p.exclude_authors.contains(a))
                        .map(|_| i)
                })
                .collect(),
        });
        let payload = self
            .payload_client
            .pull(
                PayloadPullParameters {
                    max_poll_time: Duration::from_millis(self.config.quorum_store_poll_time_ms),
                    max_txns: PayloadTxnsSize::new(
                        self.config.max_sending_block_txns,
                        self.config.max_sending_block_bytes,
                    ),
                    max_txns_after_filtering: self.config.max_sending_block_txns,
                    soft_max_txns_after_filtering: self.config.max_sending_block_txns,
                    max_inline_txns: PayloadTxnsSize::new(
                        self.config.max_sending_inline_txns,
                        self.config.max_sending_inline_bytes,
                    ),
                    user_txn_filter: PayloadFilter::InQuorumStore(exclude),
                    pending_ordering: true,
                    pending_uncommitted_blocks: 0,
                    recent_max_fill_fraction: 0.0,
                    block_timestamp: aptos_infallible::duration_since_epoch(),
                    maybe_optqs_payload_pull_params: optqs,
                },
                async {}.boxed(),
            )
            .await
            .unwrap_or_else(|_| Payload::Raptr(RaptrPayload::new_empty()));
        let payload = types::Payload::new(round, self.node_id, payload);
        raptr::latency::record(|| raptr::latency::EventKind::ProposalPayloadSelected {
            round,
            proof_count: payload.poas().len(),
            batches: payload.all().map(raptr_qs::latency::key).collect(),
            subblock_sizes: shared_network::omission::publications_enabled()
                .then(|| payload.sub_blocks().map(Vec::len).collect()),
        });
        payload
    }
    async fn available_prefix(
        &self,
        payload: &types::Payload,
        cached: types::Prefix,
    ) -> (types::Prefix, BitVec) {
        self.payload_manager
            .available_prefix(payload.inner.as_raptr_payload(), cached)
    }
    async fn notify_commit(&self, _: Vec<types::Payload>, _: u64, _: Option<BitVec>) {
        self.status
            .fail("native application requires identified commit metadata");
    }
    async fn notify_commit_identified(
        &self,
        payloads: Vec<CommittedPayload>,
        _: u64,
        voters: Option<BitVec>,
    ) {
        // As in the pinned manager, notify QS for the entire committed
        // chain before scheduling payload retrieval. Our additional ordered
        // output channel may be full. It must not postpone QS retirement
        // and leave already committed proofs eligible for later proposals.
        self.payload_manager.notify_commit(
            aptos_infallible::duration_since_epoch()
                .saturating_sub(Duration::from_secs(1))
                .as_micros() as u64,
            payloads.iter().map(|p| p.payload.inner.clone()).collect(),
        );
        if self
            .commits
            .send(CommitGroup { payloads, voters })
            .await
            .is_err()
        {
            self.status.fail("native commit reader closed");
        }
    }
    fn check_payload(&self, payload: &types::Payload) -> Result<(), BitVec> {
        self.payload_manager
            .check_payload_availability(&payload.inner)
    }
    async fn set_first_committed_block_timestamp(&self, _: SystemTime) {}
}
