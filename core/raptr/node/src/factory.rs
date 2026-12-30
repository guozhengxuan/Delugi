use crate::{
    config::{self, Arm, Config, Keys, PROFILE},
    dissemination::NativeDissemination,
    network::{self, NativeSender},
    output::Materializer,
    timer::NativeTimer,
    workload::Workload,
};
use anyhow::{anyhow, ensure, Result};
use aptos_config::config::ConsensusConfig;
use aptos_consensus_types::proof_of_store::ProofCache;
use aptos_types::ledger_info::LedgerInfoWithSignatures;
use core_api::ProtocolFactory;
use delugi_raptr_core::Limits as OutputLimits;
use futures::StreamExt;
use raptr::{
    framework::{module_network::ModuleNetwork, Protocol},
    raptr::Metrics,
};
use raptr_qs::{
    assembly::{Assembly, AssemblyConfig, LatestLedger},
    liveness::proposal_status_tracker::{
        ExponentialWindowFailureTracker, LockedExponentialWindowFailureTracker,
        OptQSPullParamsProvider,
    },
    payload_client::user::quorum_store_client::QuorumStoreClient,
    payload_manager::{QuorumStoreCommitNotifier, QuorumStorePayloadManager},
    quorum_store::quorum_store_db::QuorumStoreDB,
};
use raptr_shared_transport::{AsyncLimits, Auth, Context, Service};
use serde_json::{json, Value};
use std::{fs, path::Path, sync::Arc, time::Duration};

// Match a4c98047 consensus/src/epoch_manager.rs:265–269. This cache only
// remembers verified (batch info, aggregate signature) pairs. Expiry forces
// re-verification and has no effect on the custody or expiry of batch data.
fn proof_cache(consensus: &ConsensusConfig) -> ProofCache {
    ProofCache::builder()
        .max_capacity(consensus.proof_cache_capacity)
        .initial_capacity(1_000)
        .time_to_live(Duration::from_secs(20))
        .build()
}

#[test]
fn proof_cache_respects_the_epoch_policy() {
    let mut consensus = ConsensusConfig::default();
    for capacity in [consensus.proof_cache_capacity, 42] {
        consensus.proof_cache_capacity = capacity;
        let policy = proof_cache(&consensus).policy();
        assert_eq!(policy.max_capacity(), Some(capacity));
        assert_eq!(policy.time_to_live(), Some(Duration::from_secs(20)));
    }
}

#[test]
fn cached_batch_still_rejects_a_different_aggregate() -> Result<()> {
    use aptos_consensus_types::proof_of_store::{BatchId, BatchInfo, ProofOfStore};
    use aptos_crypto::{bls12381, HashValue, Uniform};
    use aptos_types::{
        account_address::AccountAddress, validator_signer::ValidatorSigner,
        validator_verifier::ValidatorVerifier,
    };

    let author = AccountAddress::new([7; 32]);
    let key = bls12381::PrivateKey::generate(&mut rand::rngs::OsRng);
    let signer = ValidatorSigner::new(author, Arc::new(key));
    let verifier = ValidatorVerifier::new_single(author, signer.public_key());
    let batch = |id| {
        BatchInfo::new(
            author,
            BatchId::new_for_test(id),
            1,
            u64::MAX,
            HashValue::zero(),
            1,
            310,
            0,
        )
    };
    let signature = signer.sign(&batch(1))?;
    let wrong = signer.sign(&batch(2))?;
    let proof = |sig| -> Result<_> {
        let aggregate = verifier.aggregate_signatures(std::iter::once((&author, sig)))?;
        Ok(ProofOfStore::new(batch(1), aggregate))
    };
    let cache = proof_cache(&ConsensusConfig::default());
    let valid = proof(&signature)?;
    valid.verify(&verifier, &cache)?;
    let shared = cache.clone();
    assert!(shared.get(valid.info()).as_ref() == Some(valid.multi_signature()));
    assert!(proof(&wrong)?.verify(&verifier, &shared).is_err());
    assert!(cache.get(valid.info()).as_ref() == Some(valid.multi_signature()));
    Ok(())
}

pub struct RaptrFactory;
impl ProtocolFactory for RaptrFactory {
    fn name(&self) -> &'static str {
        "raptr"
    }
    fn generate_keys(&self, path: &Path, n: usize) -> Result<String, String> {
        config::generate_keys(path, n).map_err(|e| e.to_string())
    }
    fn run(&self, bytes: &[u8], id: u32) -> Result<(), String> {
        let config = Config::parse(bytes, id).map_err(|e| e.to_string())?;
        let cpus = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let (tokio_workers, rayon_workers) = config
            .scheduling
            .unwrap_or_default()
            .workers(cpus)
            .map_err(|e| e.to_string())?;
        shared_runtime_async::initialize_global_rayon(rayon_workers)?;
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        // Pinned Aptos crates/aptos-runtimes/src/lib.rs disables the LIFO
        // slot. Worker selection is separately bound into the signed profile.
        if config.scheduling.unwrap_or_default().disable_lifo_slot {
            builder.disable_lifo_slot();
        }
        let runtime = builder
            .worker_threads(tokio_workers)
            .max_blocking_threads(32)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime
            .block_on(run(Arc::new(config), bytes, id, cpus))
            .map_err(|e| format!("{e:#}"))
    }
    fn verify_archive(&self, bytes: &[u8], path: &Path) -> Result<String, String> {
        crate::verify::verify_archive(bytes, path).map_err(|e| format!("{e:#}"))
    }
    fn verify_ledger(&self, bytes: &[u8], path: &Path) -> Result<String, String> {
        crate::verify::verify_receipt(bytes, path).map_err(|e| format!("{e:#}"))
    }
}
struct FixedGenesis(LedgerInfoWithSignatures);
impl LatestLedger for FixedGenesis {
    fn latest(&self) -> Result<LedgerInfoWithSignatures> {
        Ok(self.0.clone())
    }
}
fn clock() -> Result<u64> {
    shared_runtime::monotonic_us().map_err(anyhow::Error::msg)
}

async fn wait_arm(config: &Config, configuration_sha256: &str) -> Result<Arm> {
    let timeout = shared_runtime_async::time::Instant::now() + Duration::from_secs(45);
    loop {
        match fs::read(&config.arm_path) {
            Ok(bytes) => {
                let arm: Arm = serde_json::from_slice(&bytes)?;
                ensure!(
                    arm.schema == 1
                        && arm.run_id == config.run_id
                        && arm.configuration_sha256 == configuration_sha256,
                    "arm identity mismatch"
                );
                let now = clock()?;
                ensure!(
                    arm.epoch_us > now && arm.epoch_us - now <= 10_000_000,
                    "arm epoch must be within next10seconds"
                );
                return Ok(arm);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        ensure!(
            shared_runtime_async::time::Instant::now() < timeout,
            "all-ready arm timeout"
        );
        shared_runtime_async::time::sleep(Duration::from_millis(1)).await;
    }
}
async fn until(deadline_us: u64) -> Result<()> {
    loop {
        let now = clock()?;
        if now >= deadline_us {
            return Ok(());
        }
        shared_runtime_async::time::sleep(Duration::from_micros(
            (deadline_us - now).min(1_000_000),
        ))
        .await;
    }
}
fn output_snapshot(s: delugi_raptr_core::Snapshot) -> Value {
    json!({"frozen":s.frozen,"published_sections":s.published_sections,"published_transactions":s.published_transactions,"pending_slices":s.pending_slices,"resolved_pending_slices":s.resolved_pending_slices,"pending_transactions":s.pending_transactions,"pending_payload_bytes":s.pending_payload_bytes})
}
fn file_record(path: &Path, name: &str) -> Result<Value> {
    use shared_crypto::{Digest, Sha256};
    use std::io::Read;
    let mut file = fs::File::open(path.join(name))?;
    let mut hash = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        bytes += n as u64;
    }
    Ok(json!({"name":name,"sha256":config::hex(hash.finalize().as_slice()),"bytes":bytes,"rows":1}))
}

// Retain the signed failure receipt and any earlier runtime error. A trace
// requested by the configuration must be complete and hashed before success.
fn bind_latency_trace(
    result: Result<()>,
    files: &mut Vec<Value>,
    trace: Result<Value>,
) -> Result<()> {
    match trace {
        Ok(record) => {
            files.push(record);
            result
        }
        Err(error) => {
            let diagnostic = format!("latency trace export failed: {error:#}");
            match result {
                Ok(()) => Err(anyhow!(diagnostic)),
                Err(previous) => Err(previous.context(diagnostic)),
            }
        }
    }
}

#[test]
fn missing_trace_forces_failure_and_preserves_runtime_diagnostics() {
    let mut files = vec![json!({"name":"output.jsonl"})];
    for previous in [Ok(()), Err(anyhow!("prior runtime error"))] {
        let failed_before = previous.is_err();
        let error =
            bind_latency_trace(previous, &mut files, Err(anyhow!("writer failed"))).unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("latency trace export failed: writer failed"));
        assert_eq!(diagnostic.contains("prior runtime error"), failed_before);
        assert_eq!(files.len(), 1);
    }
    let record = json!({"name":"latency-trace.json"});
    bind_latency_trace(Ok(()), &mut files, Ok(record.clone())).unwrap();
    assert_eq!(files[1], record);
}

async fn run(config: Arc<Config>, raw: &[u8], id: u32, cpus: usize) -> Result<()> {
    use shared_network::omission;
    let configuration_sha256 = config::digest(raw);
    let mut keys = Keys::load(&config.key_directory, id)?;
    ensure!(
        keys.authors.len() == config.addresses.len(),
        "config/key membership differs"
    );
    if omission::benchmark_requested() {
        config.validate_publication_benchmark()?;
        omission::init_benchmark(id as usize, config.addresses.len(), true)
            .map_err(anyhow::Error::msg)?;
        ensure!(
            omission::benchmark_enabled() && omission::publications_enabled(),
            "requested publication benchmark was not initialized"
        );
    } else {
        omission::init(
            id as usize,
            config.addresses.iter().all(|a| a.ip().is_loopback()),
        )
        .map_err(anyhow::Error::msg)?;
    }
    // Match the finite offered-load clock only. Preparation and drain never
    // count. Any controller-side warmup in a schema-2 load is part of that
    // clock and must be reflected in the shared schedule's relative offsets.
    omission::validate_window(0, config.measurement_duration_ms * 1000)
        .map_err(anyhow::Error::msg)?;
    let directory = config.output_directory.join(format!("node-{id}"));
    fs::create_dir(&directory)?; // A result directory is never reused or overwritten.
    let latency_trace = config
        .latency_trace
        .as_ref()
        .map(|settings| crate::latency::install(&directory, settings.max_events))
        .transpose()?;
    let committee = Arc::new(keys.committee.clone());
    let end_guard_seconds = if config.schema == 2 {
        55 + (config.measurement_duration_ms + config.drain_ms + 999) / 1000
    } else {
        180
    };
    let workload = Workload::prepare(config.clone(), committee, id, &keys.transport)?;
    config::write_json_new(
        &directory.join("workload-manifest.json"),
        &workload.manifest(&configuration_sha256)?,
        false,
    )?;
    let consensus = config.consensus.clone().unwrap_or_default();
    config::configure_runtime_verifier(&mut keys.verifier, &consensus)?;
    let qs_config = config.quorum_store.clone().unwrap_or_default();
    let limits = &config.limits;
    let context = Context {
        instance: config::unhex(&config.run_id)?
            .try_into()
            .map_err(|_| anyhow!("invalidrunID"))?,
        configuration: shared_crypto::sha256(&[raw, &keys.public_hash], None),
    };
    let pipeline = config.network_pipeline.unwrap_or_default();
    let auth = Auth::new(
        id,
        context,
        keys.transport_keys.clone(),
        keys.transport.clone(),
        limits.max_wire_bytes,
    )
    .map_err(anyhow::Error::msg)?
    .with_split_streams(pipeline.split_streams);
    let mut settings = shared_network::TransportSettings::default();
    if pipeline.split_streams {
        // Leave room for overlapping reconnects. Explicit limits below win.
        settings.max_reader_connections = settings
            .max_reader_connections
            .max(6 * (config.addresses.len() - 1));
    }
    settings.inbox_capacity = limits.inbox_frames;
    settings.max_inbox_bytes = limits.inbox_bytes;
    let settings = config
        .transport
        .apply(settings)
        .map_err(anyhow::Error::msg)?;
    let transport = shared_network::Transport::bind(id, auth, config.addresses.clone(), settings)
        .map_err(anyhow::Error::msg)?;
    let (mut service, shared_tx, shared_rx) = Service::start(
        transport,
        id,
        limits.max_wire_bytes,
        AsyncLimits {
            inbox_frames: limits.inbox_frames,
            inbox_bytes: limits.inbox_bytes,
            ..AsyncLimits::default()
        },
    )
    .map_err(anyhow::Error::msg)?;
    let mut sender = NativeSender::new(
        shared_tx,
        keys.authors.clone(),
        id as usize,
        limits.max_wire_bytes,
        limits.maximum_rpcs,
    )?;
    if let Some(schedule) = &config.rotating_omission {
        if schedule.creators.contains(&(id as usize)) {
            sender.configure_rotation(schedule.clone());
        }
    }
    if let Some(fault) = &config.payload_fault {
        if fault.node == id {
            sender.configure_payload_fault(fault.drop_initial_batch_messages)?;
        }
    }
    let failure_sender = sender.clone();
    let executor = shared_runtime_async::Executor::new(
        tokio::runtime::Handle::current(),
        shared_runtime_async::Limits {
            max_async_tasks: limits.max_async_tasks,
            max_blocking_tasks: limits.max_blocking_tasks,
        },
        move |error| failure_sender.fail(error),
    )?;
    let node_tasks = executor.group("node")?;
    let network_tasks = executor.group("network")?;
    if omission::publications_enabled() {
        ensure!(
            omission::benchmark_enabled()
                || config.deployment_profile.as_deref() == Some(config::FIGURE4_PROFILE),
            "legacy local publication tests require the explicit Figure 4 profile"
        );
        sender.configure_publications(network_tasks.clone());
    }
    let dl_group = executor.group("dissemination")?;
    let qs_group = executor.group("quorum-store")?;
    let (pool_tx, mut pool_rx) = futures_channel::mpsc::channel(limits.ingress_capacity);
    let cache = proof_cache(&consensus);
    let cache_policy = cache.policy();
    fs::create_dir(directory.join("db"))?;
    let storage = Arc::new(workload.observe_writes(
        QuorumStoreDB::open(directory.join("db"))?,
        node_tasks.clone(),
    ));
    let qs = Assembly::start(
        AssemblyConfig {
            epoch: config.epoch,
            intra_consensus_channel_buffer_size: consensus.intra_consensus_channel_buffer_size,
            author: keys.authors[id as usize],
            config: qs_config.clone(),
            num_validators: keys.authors.len() as u64,
            last_committed_timestamp: 0,
            is_new_epoch: true,
            broadcast_proofs: true,
        },
        raptr_qs::network::NetworkSender::new(Arc::new(sender.clone())),
        storage,
        keys.verifier.clone(),
        keys.consensus.clone(),
        pool_tx,
        consensus.mempool_txn_pull_timeout_ms,
        cache.clone(),
        Arc::new(FixedGenesis(keys.genesis.clone())),
        qs_group,
    )?;
    let payload_client = Arc::new(QuorumStoreClient::new(
        qs.payload_requests.clone(),
        consensus.quorum_store_pull_timeout_ms,
        consensus.wait_for_full_blocks_above_recent_fill_threshold,
        consensus.wait_for_full_blocks_above_pending_blocks,
    ));
    let manager = Arc::new(QuorumStorePayloadManager::new(
        qs.batch_reader.clone(),
        Box::new(QuorumStoreCommitNotifier::new(qs.coordinator.clone())),
        keys.authors.clone(),
        keys.verifier.address_to_validator_index().clone(),
    ));
    let tracker = Arc::new(LockedExponentialWindowFailureTracker::from(
        aptos_infallible::Mutex::new(ExponentialWindowFailureTracker::new(
            100,
            keys.authors.clone(),
        )),
    ));
    let provider = Arc::new(OptQSPullParamsProvider::new(
        qs_config.enable_opt_quorum_store,
        qs_config.opt_qs_minimum_batch_age_usecs,
        tracker.clone(),
    ));
    let (materializer, mut output) = Materializer::new(
        OutputLimits {
            max_slices: 100_000,
            max_sections: 900_000,
            max_batch_occurrences: 1_000_000,
            max_pending_transactions: limits.max_pending_transactions,
            max_pending_payload_bytes: limits.max_pending_payload_bytes,
        },
        limits.output_capacity,
    );
    let materializer = materializer.with_prechecks(workload.verified.clone());
    let mut modules = ModuleNetwork::new();
    let core_module = modules.register().await;
    let dl_module = modules.register().await;
    let (dl, dl_tasks) = NativeDissemination::new(
        config.epoch,
        id as usize,
        keys.authors.clone(),
        consensus.clone(),
        payload_client,
        manager,
        provider,
        dl_module,
        sender.clone(),
        materializer.clone(),
        Arc::new(workload.clone()),
        dl_group,
        Duration::from_millis(config.materialization_delay_ms),
        config.batch_policy,
    )?;
    let native_config = raptr::rehost::native_config(
        keys.authors.len(),
        Duration::from_millis(config.delta_ms),
        shared_runtime_async::time::Instant::now() + Duration::from_secs(end_guard_seconds),
    )?;
    let core = raptr::rehost::build_core(
        native_config,
        raptr::rehost::CommitteeKeys::new(keys.signer.clone(), keys.verifier.clone())?,
        dl,
        cache,
        Metrics {
            block_consensus_latency: None,
            batch_consensus_latency: None,
        },
        false,
        Some(tracker),
    )?;
    let verification_lanes = network::qs_lanes(
        pipeline, tokio::runtime::Handle::current().metrics().num_workers(),
        config.addresses.len(), limits.inbox_frames, sender.payload_fault_snapshot().is_some(),
    );
    let consensus_lanes = network::consensus_lanes(
        pipeline, tokio::runtime::Handle::current().metrics().num_workers(), limits.inbox_frames,
    );
    let (inbox, dispatcher) = network::dispatch(
        shared_rx,
        sender.clone(),
        core.verifier.clone(),
        qs.inbound.clone(),
        limits.inbox_frames,
        network_tasks,
        pipeline,
    )?;
    let snapshot = sender.shared().snapshot();
    config::write_json_new(
        &directory.join("effective-profile.json"),
        &json!({"schema":1,"profile":PROFILE,"network_pipeline":pipeline,"qs_verification_lanes":verification_lanes,"consensus_verification_lanes":consensus_lanes,"publication_workers":config.output_verification.unwrap_or_default().publication_workers(config.scheduling.unwrap_or_default()),"ingest_cache_transactions":config.output_verification.unwrap_or_default().cache_transactions(),"scheduling":config.scheduling.unwrap_or_default(),"output_verification":config.output_verification.unwrap_or_default().resolved(),"native_policy_commit":"a4c98047cf8aeae3571168d02fb7e343140d2948","batch_policy":config.batch_policy,"mempool_policy":config.effective_mempool_policy(),"rotating_omission":config.rotating_omission,"transport":snapshot.transport,"consensus":consensus,"quorum_store":qs_config,"crypto":"nativeBCS/BLS/SHA3; ordinaryEd25519outertransport","storage":"blob-lz4-pipelined-v1 Written WAL enabled syncfalse","available_cpus":cpus,"tokio_workers":tokio::runtime::Handle::current().metrics().num_workers(),"maximum_blocking_threads":32,"rayon_workers":rayon::current_num_threads(),"task_executor":"shared global queued-plus-running budgets; group-owned shutdown","endpoint_clock":"CLOCK_MONOTONIC; admission after successful enqueue/publication; verified contiguous application acceptance before diagnostic serialization","output_endpoint":crate::workload::OUTPUT_ENDPOINT,"latency_trace":config.latency_trace,"proof_cache_entries":cache_policy.max_capacity(),"proof_cache_ttl_seconds":cache_policy.time_to_live().map(|ttl| ttl.as_secs()),"native_end_guard_seconds":end_guard_seconds,"configured_delta_ms":config.delta_ms,"injected_delay_ms":0,"native_timer_multipliers":{"leader":4.0,"partial_qc":0.1,"fetch":2.0,"round_sync":15.0},"execution":"consensus-only, signed synthetic Script payload; no Aptos VM/state-sync; fixed quorum-signed genesis ledger","genesis_ledger_sha256":keys.committee.genesis_ledger_sha256,"committee_sha256":config::hex(&keys.public_hash),"materialization_delay_ms":config.materialization_delay_ms,"payload_fault":config.payload_fault,"limits":limits}),
        false,
    )?;
    config::write_json_new(
        &directory.join("ready.json"),
        &json!({"schema":1,"profile":PROFILE,"run_id":config.run_id,"configuration_sha256":configuration_sha256,"id":id,"pid":std::process::id(),"ready_us":clock()?}),
        false,
    )?;
    let start = async {
        let arm = wait_arm(&config, &configuration_sha256).await?;
        shared_network::omission::arm(arm.epoch_us);
        until(arm.epoch_us).await?;
        Ok::<_, anyhow::Error>(arm)
    };
    let arm = if config.effective_mempool_policy() == config::MempoolPolicy::BenchmarkFifo {
        // Assembly::start already drives periodic QS pulls. Serve the empty
        // FIFO while other nodes prepare, before the timed ingress begins.
        tokio::pin!(start);
        loop {
            tokio::select! {
                biased;
                result = &mut start => break result?,
                request = pool_rx.next() => {
                    let request = request.ok_or_else(|| anyhow!("QS closed before arm"))?;
                    workload.handle_pool_request(request)?;
                }
            }
        }
    } else {
        start.await?
    };
    let sample_transport = |target_us: u64| -> Result<Value> {
        let started_us = clock()?;
        let counters = sender.shared().snapshot().transport;
        let finished_us = clock()?;
        Ok(json!({"target_us":target_us,"sample_start_us":started_us,
                  "sample_end_us":finished_us,"counters":counters}))
    };
    let mut traffic_windows = if config.schema == 2 {
        Some(json!({"before":sample_transport(arm.epoch_us)?}))
    } else {
        None
    };
    shared_metrics::configure(true);
    if latency_trace.is_some() {
        crate::profile::start();
        raptr_qs::latency::start_roles();
    }
    let (mut ingress, pool_task) = workload.start(arm.epoch_us, pool_rx, node_tasks.clone())?;
    let (finish_tx, mut finish_rx) = tokio::sync::oneshot::channel::<()>();
    let consumer = workload.clone();
    let consumer_status = sender.clone();
    let publication_tasks = node_tasks.clone();
    let output_task = node_tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut finish_rx => {
                    // The workload is already frozen. Drain synchronously
                    // without scheduling any new blocking work.
                    while let Ok(section) = output.try_recv() {
                        consumer.publish_materialized(section)?;
                    }
                    return Ok::<(),anyhow::Error>(());
                },
                section = output.recv() => {
                    let Some(section) = section else { return Ok(()) };
                    if let Err(error) = consumer.publish_ordered(section, &publication_tasks).await {
                        consumer_status.fail(&error);
                        return Err(error);
                    }
                }
            }
        }
    });
    let mut protocol = node_tasks.spawn(Protocol::run(
        core.node,
        id as usize,
        inbox,
        core_module,
        NativeTimer::new(),
    ));
    let mut deadline_us = arm.epoch_us + (config.measurement_duration_ms + config.drain_ms) * 1000;
    let measurement_end = arm.epoch_us + config.measurement_duration_ms * 1000;
    let mut sampled_end = traffic_windows.is_none();
    let adaptive = config.schema == 2 && config.drain_ms == 5000;
    let mut ready = false;
    let mut next_check = measurement_end;
    let (mut result, protocol_finished) = loop {
        tokio::select! {
            biased;
            end=until(measurement_end), if !sampled_end => {
                if let Err(error)=end {break (Err(error),false);}
                traffic_windows.as_mut().unwrap()["after"] = sample_transport(measurement_end)?;
                sampled_end = true;
            },
            end=until(deadline_us)=>break (end,false),
            check=until(next_check), if adaptive && sampled_end => {
                check?;
                next_check = clock()? + 10_000;
                if !ready && workload.drained() {
                    fs::write(directory.join("drain.ready"), b"")?;
                    ready = true;
                }
                if ready && directory.join("drain.release").is_file() {
                    break (Ok(()), false);
                }
            },
            error=sender.failed()=>break (Err(anyhow!(error)),false),
            ended=&mut protocol=>break (Err(anyhow!("native protocol ended before observer deadline: {ended:?}")),true),
        }
    };
    ingress.stop();
    let (freeze_us, frozen, mut counts) = workload.freeze_archive()?;
    deadline_us = deadline_us.min(freeze_us);
    if !counts["ingress_error"].is_null() {
        result = Err(anyhow!(
            "independent ingress failed: {}",
            counts["ingress_error"]
        ));
    }
    let snapshot_completed_us = clock()?;
    let materialized = materializer.freeze();
    let frozen_latency = latency_trace.map(|(recorder, writer)| (recorder.freeze(), writer));
    let frozen_roles = raptr_qs::latency::freeze_roles();
    let frozen_profile = crate::profile::freeze();
    let transport = sender.shared().snapshot();
    if let Some(error) = &transport.terminal_error {
        // The shared status also carries native commit and materialization
        // errors. Preserve the originating subsystem in the recorded reason.
        result = Err(anyhow!("replica failed at observer freeze: {error}"));
    }
    let costs = shared_metrics::snapshot();
    let ingest = workload.freeze_ingest();
    let payload_fault = sender.payload_fault_snapshot();
    if !sender.publications_drained() {
        result = Err(anyhow!(
            "observer froze with deferred publications outstanding"
        ));
    }
    let executor_at_freeze = executor.snapshot();
    if let Err(error) = executor.check() {
        result = Err(error.into());
    }
    if !protocol_finished {
        protocol.abort();
        let _ = protocol.await;
    }
    if let Err(error) = dl_tasks.shutdown().await {
        result = Err(error);
    }
    // The native QS shutdown coordinator preserves save/ack worker ordering.
    match shared_runtime_async::time::timeout(Duration::from_secs(10), qs.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => result = Err(error),
        Err(_) => result = Err(anyhow!("native QS shutdown timeout")),
    }
    dispatcher.abort();
    let _ = dispatcher.await;
    pool_task.abort();
    let _ = pool_task.await;
    let _ = finish_tx.send(());
    match output_task.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => result = Err(e),
        Err(e) => result = Err(e.into()),
    }
    match shared_runtime_async::time::timeout(Duration::from_secs(10), executor.shutdown()).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => result = Err(error.into()),
        Err(_) => result = Err(anyhow!("shared task shutdown timeout; owned work remains")),
    }
    let executor_at_cleanup = executor.snapshot();
    service.shutdown();
    shared_network::omission::flush().map_err(anyhow::Error::msg)?;
    if let Some(windows) = traffic_windows.as_mut() {
        windows["after_shutdown"] = sample_transport(deadline_us)?;
    }
    let delays = materializer.delay_telemetry();
    let planned = workload.planned_file();
    drop(materializer);
    drop(workload);
    let mut files = frozen.write(&directory, config.limits.max_journal_bytes, &mut counts)?;
    if let Some(file) = planned {
        files.push(file);
        fs::remove_file(directory.join("prepared.spool"))?;
    }
    files.push(file_record(&directory, "workload-manifest.json")?);
    files.push(file_record(&directory, "effective-profile.json")?);
    let mut body = json!({"schema":1,"profile":PROFILE,"run_id":config.run_id,"configuration_sha256":configuration_sha256,"committee_sha256":config::hex(&keys.public_hash),"id":id,"epoch_us":arm.epoch_us,"deadline_us":deadline_us,"freeze_us":freeze_us,"snapshot_completed_us":snapshot_completed_us,"snapshot_copy_us":snapshot_completed_us.saturating_sub(freeze_us),"executor_at_freeze":executor_at_freeze,"executor_at_cleanup":executor_at_cleanup,"deadline_lateness_us":freeze_us.saturating_sub(deadline_us),"status":if result.is_ok(){"completed"}else{"failed"},"error":result.as_ref().err().map(|e|format!("{e:#}")),"files":files,"counts":counts,"transport":transport.transport,"traffic_windows":traffic_windows,"async_transport":{"leased_bytes":transport.leased_bytes,"maximum_leased_bytes":transport.maximum_leased_bytes,"pending_bytes":transport.pending_bytes,"maximum_pending_bytes":transport.maximum_pending_bytes,"maximum_extra_pending_bytes":transport.maximum_extra_pending_bytes,"self_frames":transport.self_frames,"inbound_frames":transport.inbound_frames,"terminal_error":transport.terminal_error},"output_snapshot":output_snapshot(materialized),"materializer":delays,"payload_fault":payload_fault,"metrics":costs,"ingest_verification":ingest});
    body["qs_verification_lanes"] = json!(verification_lanes);
    body["consensus_verification_lanes"] = json!(consensus_lanes);
    // Write a fail-closed, signed diagnostic before any potentially long
    // spill export. Publishing final.json here could trigger adaptive drain
    // and falsely imply a complete trace. Only a sealed receipt may do that.
    let pending = directory.join("final.pending.json");
    let traced = frozen_latency.is_some();
    if let Some((snapshot, writer)) = frozen_latency {
        body["status"] = json!("failed");
        if result.is_ok() {
            body["error"] = json!("latency trace export incomplete");
        }
        write_receipt(&pending, &keys, id, &body)?;
        let trace = writer
            .export(
                &directory,
                snapshot,
                json!({"run_id":config.run_id, "configuration_sha256":configuration_sha256,
                       "replica":id, "adapter_profile":frozen_profile, "role_timing":frozen_roles}),
            )
            .and_then(|()| file_record(&directory, "latency-trace.json"));
        result = bind_latency_trace(result, &mut files, trace);
        body["status"] = json!(if result.is_ok() {
            "completed"
        } else {
            "failed"
        });
        body["error"] = json!(result.as_ref().err().map(|e| format!("{e:#}")));
        body["files"] = Value::Array(files);
    }
    write_receipt(&directory.join("final.json"), &keys, id, &body)?;
    if traced {
        fs::remove_file(pending)?;
    }
    result
}

fn write_receipt(path: &Path, keys: &Keys, id: u32, body: &Value) -> Result<()> {
    let body_bcs = shared_crypto_aptos::encode(&serde_json::to_vec(&body)?)?;
    let mut signed = b"delugi-shared-observer-receipt-v1\0".to_vec();
    signed.extend_from_slice(&body_bcs);
    let signature = shared_crypto::sign_ed25519(
        &keys.transport,
        &signed,
        shared_metrics::Operation::ObserverReceiptSign,
    );
    config::write_json_new(
        path,
        &json!({"schema":1,"signer":id,"body":body,"body_bcs_hex":config::hex(&body_bcs),"signature_hex":config::hex(&signature)}),
        false,
    )
}
