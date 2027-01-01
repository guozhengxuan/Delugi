use anyhow::{ensure, Context as _, Result};
use aptos_config::config::{ConsensusConfig, QuorumStoreConfig};
use aptos_crypto::{bls12381, HashValue, Uniform};
use aptos_types::{
    account_address::AccountAddress,
    block_info::BlockInfo,
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    validator_signer::ValidatorSigner,
    validator_verifier::{ValidatorConsensusInfo, ValidatorVerifier},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

pub const PROFILE: &str = "raptr-shared-consensus-only-v1";
pub const FIGURE4_PROFILE: &str = "loopback-figure4-n20-v1";

/// Optional bounded observer; it never changes native protocol decisions.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatencyTraceConfig {
    pub max_events: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadConfig {
    pub counts: Vec<u64>,
    pub useful_bytes: usize,
    pub interval_us: u64,
    pub start_delay_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SustainedConfig {
    pub total_honest_input_tps: u64,
    pub honest_origins: Vec<u32>,
    pub spool_limit_bytes: u64,
}
/// Local conformance control: suppress original QS delivery at one receiver;
/// native consensus, custody signatures, and repair policy remain unchanged.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadFault {
    pub node: u32,
    pub drop_initial_batch_messages: u64,
}

/// Batch selection experiments on the native Raptr consensus core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchPolicy {
    #[default]
    Native,
    WithoutAuthorExclusion,
    ProofsOnly,
}

/// Workload adapter only. The pinned benchmark uses SimpleMempool, while
/// Retained keeps the historical exclusion-aware queue for paired controls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MempoolPolicy {
    #[default]
    BenchmarkFifo,
    Retained,
}

/// The faulty set is fixed. One member at a time restricts its first outgoing
/// batch per locally observed round to itself and the next scheduled proposer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotatingOmission {
    pub creators: Vec<usize>,
    pub first_round: i64,
    pub last_round: i64,
    pub rounds_per_turn: i64,
}
impl RotatingOmission {
    pub fn active_creator(&self, round: i64) -> Option<usize> {
        if !(self.first_round..=self.last_round).contains(&round) {
            return None;
        }
        let turn = ((round - self.first_round) / self.rounds_per_turn) as usize;
        Some(self.creators[turn % self.creators.len()])
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_wire_bytes: usize,
    pub inbox_frames: usize,
    pub inbox_bytes: usize,
    pub maximum_rpcs: usize,
    pub ingress_capacity: usize,
    pub max_pending_transactions: u64,
    pub max_pending_payload_bytes: u64,
    pub output_capacity: usize,
    pub max_journal_bytes: u64,
    pub max_async_tasks: usize,
    pub max_blocking_tasks: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_wire_bytes: 1024 * 1024,
            inbox_frames: 4096,
            inbox_bytes: 32 * 1024 * 1024,
            maximum_rpcs: 1024,
            ingress_capacity: 4096,
            max_pending_transactions: 100_000,
            max_pending_payload_bytes: 128 * 1024 * 1024,
            output_capacity: 4096,
            max_journal_bytes: 128 * 1024 * 1024,
            max_async_tasks: 100_000,
            max_blocking_tasks: 1024,
        }
    }
}
/// Independent controls for local comparisons with the original adapter.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkPipeline {
    pub split_streams: bool,
    pub parallel_verification: bool,
    /// Cap keyed QS workers. Omission sizes lanes from the runtime worker count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_qs_verification_lanes: Option<usize>,
}

impl NetworkPipeline {
    fn validate(self) -> Result<()> {
        if let Some(limit) = self.max_qs_verification_lanes {
            ensure!(
                self.parallel_verification && (1..=256).contains(&limit),
                "QS lanes require parallel verification and a limit in 1..=256"
            );
        }
        Ok(())
    }
}

#[test]
fn old_pipeline_serializes_unchanged_and_extra_qs_lanes_are_opt_in() {
    let old = serde_json::json!({"split_streams":true, "parallel_verification":true});
    let mut pipeline: NetworkPipeline = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(serde_json::to_value(pipeline).unwrap(), old);
    assert!(pipeline.validate().is_ok());
    for limit in [0, 257] {
        pipeline.max_qs_verification_lanes = Some(limit);
        assert!(pipeline.validate().is_err());
    }
    pipeline.max_qs_verification_lanes = Some(4);
    assert!(pipeline.validate().is_ok());
    pipeline.parallel_verification = false;
    assert!(pipeline.validate().is_err());
}

/// Client workload authentication only. Consensus and QS are independent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionAuthentication {
    #[default]
    FullyVerified,
    ConsensusOnly,
}

/// Workload identity checks only. This never changes native vote or proof verification.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutputVerification {
    pub parallel: bool,
    pub min_batch_txns: usize,
    /// The precheck is only an optimization. Misses use full verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_on_ingest: Option<bool>,
    /// Keep an ordered publication miss off the speculative Rayon queue.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prioritize_publication: Option<bool>,
    /// Independent retention cap for speculative, already checked transactions.
    /// Does not enlarge the materializer's unresolved transaction allowance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingest_cache_transactions: Option<u64>,
}

impl Default for OutputVerification {
    fn default() -> Self {
        Self {
            parallel: true,
            min_batch_txns: 64,
            verify_on_ingest: None,
            prioritize_publication: None,
            ingest_cache_transactions: None,
        }
    }
}

impl OutputVerification {
    pub(crate) fn resolved(mut self) -> Self {
        self.verify_on_ingest.get_or_insert(true);
        self.prioritize_publication.get_or_insert(true);
        self
    }

    pub(crate) fn cache_transactions(self) -> u64 {
        self.ingest_cache_transactions.unwrap_or(262_144)
    }

    // Publication's contribution to the dedicated verification pool.
    // The serial control still uses only one publication worker.
    pub(crate) fn publication_workers(self, scheduling: Scheduling) -> usize {
        if !scheduling.offload_publication || !self.resolved().prioritize_publication.unwrap() {
            return 0;
        }
        if self.parallel {
            scheduling.rayon_workers.unwrap_or(2).clamp(1, 2)
        } else {
            1
        }
    }
}

#[test]
fn publication_workers_require_priority_and_offload() {
    let policy = OutputVerification::default();
    let scheduling = Scheduling::default();
    assert_eq!(policy.publication_workers(scheduling), 2);
    assert_eq!(
        policy.publication_workers(Scheduling {
            offload_publication: false,
            ..scheduling
        }),
        0
    );
    assert_eq!(
        OutputVerification {
            prioritize_publication: Some(false),
            ..policy
        }
        .publication_workers(scheduling),
        0
    );
    assert_eq!(
        OutputVerification {
            parallel: false,
            ..policy
        }
        .publication_workers(scheduling),
        1
    );
}

/// Scheduling only. Protocol timers and batch eligibility are independent.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Scheduling {
    pub disable_lifo_slot: bool,
    pub offload_publication: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokio_workers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rayon_workers: Option<usize>,
}

impl Default for Scheduling {
    fn default() -> Self {
        Self {
            disable_lifo_slot: true,
            offload_publication: true,
            tokio_workers: None,
            rayon_workers: None,
        }
    }
}

impl Scheduling {
    pub(crate) fn workers(self, cpus: usize) -> Result<(usize, usize)> {
        ensure!(cpus > 0, "invalid available CPU count");
        let automatic = (cpus / 2).clamp(1, 4);
        let tokio = self.tokio_workers.unwrap_or(automatic);
        let rayon = self.rayon_workers.unwrap_or(automatic);
        ensure!(
            (1..=256).contains(&tokio) && (1..=256).contains(&rayon),
            "Raptr worker count must be in 1..=256"
        );
        Ok((tokio, rayon))
    }
}

#[test]
fn worker_counts_are_bounded_and_independently_configurable() {
    let automatic = Scheduling::default();
    for (cpus, workers) in [(1, 1), (4, 2), (8, 4), (64, 4)] {
        assert_eq!(automatic.workers(cpus).unwrap(), (workers, workers));
    }
    let mode: Scheduling =
        serde_json::from_str(r#"{"tokio_workers":2,"rayon_workers":6}"#).unwrap();
    assert_eq!(mode.workers(8).unwrap(), (2, 6));
    assert!(Scheduling {
        tokio_workers: Some(0),
        ..mode
    }
    .workers(8)
    .is_err());
    assert!(Scheduling {
        rayon_workers: Some(257),
        ..mode
    }
    .workers(8)
    .is_err());
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub transaction_authentication: TransactionAuthentication,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduling: Option<Scheduling>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_verification: Option<OutputVerification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_pipeline: Option<NetworkPipeline>,
    #[serde(
        default,
        skip_serializing_if = "shared_network::TransportConfig::is_empty"
    )]
    pub transport: shared_network::TransportConfig,
    pub schema: u32,
    pub epoch: u64,
    pub run_id: String,
    pub key_directory: PathBuf,
    pub addresses: Vec<SocketAddr>,
    /// Explicit opt-in for private deployments or the 20-node loopback experiment.
    /// Omitted configurations retain the accepted localhost-only contract.
    #[serde(default)]
    pub deployment_profile: Option<String>,
    pub output_directory: PathBuf,
    pub arm_path: PathBuf,
    pub delta_ms: u64,
    pub measurement_duration_ms: u64,
    pub drain_ms: u64,
    pub finite_workload: WorkloadConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sustained_workload: Option<SustainedConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub consensus: Option<ConsensusConfig>,
    #[serde(default)]
    pub quorum_store: Option<QuorumStoreConfig>,
    #[serde(default)]
    pub materialization_delay_ms: u64,
    #[serde(default)]
    pub payload_fault: Option<PayloadFault>,
    #[serde(default)]
    pub batch_policy: BatchPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mempool_policy: Option<MempoolPolicy>,
    #[serde(default)]
    pub rotating_omission: Option<RotatingOmission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_trace: Option<LatencyTraceConfig>,
}
impl Config {
    pub fn effective_mempool_policy(&self) -> MempoolPolicy {
        self.mempool_policy.unwrap_or_default()
    }

    /// Gate the opt-in publication benchmark after normal membership, address,
    /// finite load, and deployment-profile validation. The regular signed
    /// archive verifier never reads environment variables or alters a run.
    pub(crate) fn validate_publication_benchmark(&self) -> Result<()> {
        ensure!(
            self.schema == 2
                && self.sustained_workload.as_ref().is_some_and(|load| {
                    load.total_honest_input_tps > 0
                        && load.honest_origins.len() == self.addresses.len()
                })
                && self.batch_policy == BatchPolicy::Native
                && self.payload_fault.is_none()
                && self.rotating_omission.is_none()
                && self.materialization_delay_ms == 0,
            "publication benchmark requires native sustained load at every member without other fault injectors"
        );
        Ok(())
    }

    // Apply at startup, not historical replay. Earlier signed runs did not
    // declare their queue and could use the retained adapter with other limits.
    pub(crate) fn validate_pool_limits(&self) -> Result<()> {
        if self.effective_mempool_policy() == MempoolPolicy::BenchmarkFifo {
            // Preserve the original count guard. Before each FIFO removal,
            // the adapter also checks native BCS batch and total byte limits.
            let qs = self.quorum_store.clone().unwrap_or_default();
            ensure!(
                qs.sender_max_total_txns > 0
                    && qs.sender_max_total_txns
                        <= qs
                            .sender_max_batch_txns
                            .saturating_mul(qs.sender_max_num_batches),
                "FIFO pull must fit sender_max_batch_txns * sender_max_num_batches"
            );
        }
        Ok(())
    }

    pub fn parse(bytes: &[u8], id: u32) -> Result<Self> {
        let config: Self = serde_json::from_slice(bytes)?;
        if config.transaction_authentication == TransactionAuthentication::ConsensusOnly {
            // Figure 4's digest-only replay cannot enforce this contract.
            ensure!(
                config.schema == 2 && config.deployment_profile.as_deref() != Some(FIGURE4_PROFILE),
                "consensus-only transaction authentication requires full sustained replay"
            );
        }
        config.scheduling.unwrap_or_default().workers(1)?;
        config.network_pipeline.unwrap_or_default().validate()?;
        if let Some(qs) = &config.quorum_store {
            ensure!(
                qs.opt_qs_minimum_batch_age_usecs <= (1 << 30),
                "invalid optimistic batch minimum age"
            );
        }
        if let Some(consensus) = &config.consensus {
            ensure!(
                (1..=(1 << 30)).contains(&consensus.intra_consensus_channel_buffer_size),
                "invalid proposal request buffer size"
            );
        }
        if let Some(policy) = config.output_verification {
            ensure!(
                (1..=1_000_000).contains(&policy.min_batch_txns),
                "invalid output verification batch threshold"
            );
            ensure!(
                (1..=1_000_000).contains(&policy.cache_transactions()),
                "invalid verified ingest cache bound"
            );
        }
        let n = config.addresses.len();
        let l = &config.limits;
        let figure4 = config.deployment_profile.as_deref() == Some(FIGURE4_PROFILE);
        if figure4 {
            ensure!(
                config.schema == 2
                    && config.effective_mempool_policy() == MempoolPolicy::BenchmarkFifo
                    && config.payload_fault.is_none()
                    && config.rotating_omission.is_none(),
                "Figure 4 requires sustained FIFO load without other fault injectors"
            );
        }
        if let Some(schedule) = &config.rotating_omission {
            let distinct: BTreeSet<_> = schedule.creators.iter().copied().collect();
            ensure!(
                n >= 7 && !distinct.is_empty() && distinct.len() == schedule.creators.len()
                    && distinct.len() <= (n - 1) / 3 && distinct.iter().all(|id| *id < n)
                    && schedule.first_round >= 1 && schedule.first_round <= schedule.last_round
                    && schedule.rounds_per_turn > 0 && config.payload_fault.is_none()
                    && config.deployment_profile.is_none(),
                "invalid local rotating omission schedule"
            );
        }
        if let Some(trace) = &config.latency_trace {
            ensure!(
                (1..=1_000_000).contains(&trace.max_events),
                "invalid latency trace event bound"
            );
        }
        ensure!(
            ((config.schema == 1 && config.sustained_workload.is_none())
                || (config.schema == 2 && config.sustained_workload.is_some()))
                && config.epoch == 1
                && n >= 4
                && ((n <= 31 && (n - 1) % 3 == 0) || n == 50 || (figure4 && n == 20))
                && (id as usize) < n,
            "invalid finite replica membership/epoch/schema"
        );
        ensure!(
            config.addresses.iter().collect::<BTreeSet<_>>().len() == n,
            "duplicate peer address"
        );
        validate_addresses(&config.addresses, config.deployment_profile.as_deref())?;
        ensure!(unhex(&config.run_id)?.len() == 32, "run_id must be32 bytes");
        ensure!(
            config.finite_workload.counts.len() == n
                && config.finite_workload.useful_bytes <= 65536,
            "invalid workload size/membership"
        );
        ensure!(
            config
                .finite_workload
                .counts
                .iter()
                .try_fold(0_u64, |a, &v| a.checked_add(v))
                .context("workload count overflow")?
                <= if config.schema == 2 {
                    30_000_000
                } else {
                    100_000
                },
            "workload population exceeds selected envelope"
        );
        ensure!(
            config.schema == 2
                || config
                    .finite_workload
                    .counts
                    .iter()
                    .sum::<u64>()
                    .checked_mul(config.finite_workload.useful_bytes as u64 + 1024)
                    .context("prepared byte overflow")?
                    <= 128 * 1024 * 1024,
            "finite precomputed request envelope exceeds128MiB"
        );
        ensure!(
            config.delta_ms > 0
                && config.delta_ms <= 60_000
                && config.measurement_duration_ms > 0
                && config.measurement_duration_ms <= (if figure4 { 180_000 } else { 60_000 })
                && config.drain_ms <= (if figure4 { 21_000 } else { 60_000 })
                && config.materialization_delay_ms <= 60_000,
            "invalid finite timing bounds"
        );
        ensure!(
            l.max_wire_bytes > 0
                && l.max_wire_bytes <= 1024 * 1024
                && l.inbox_frames > 0
                && l.inbox_frames <= 100_000
                && l.inbox_bytes >= l.max_wire_bytes
                && l.inbox_bytes <= 128 * 1024 * 1024
                && l.maximum_rpcs > 0
                && l.maximum_rpcs <= 100_000
                && l.ingress_capacity > 0
                && l.ingress_capacity <= 100_000
                && l.output_capacity > 0
                && l.output_capacity <= 100_000
                && l.max_journal_bytes > 0
                && l.max_journal_bytes
                    <= if config.schema == 2 {
                        crate::verify::JOURNAL_LIMIT
                    } else {
                        512 * 1024 * 1024
                    },
            "invalid finite resource envelope"
        );
        ensure!(
            l.max_async_tasks > 0
                && l.max_async_tasks <= 1_000_000
                && l.max_blocking_tasks > 0
                && l.max_blocking_tasks <= 100_000,
            "invalid shared task envelope"
        );
        ensure!(
            l.max_pending_transactions > 0
                && l.max_pending_transactions <= 1_000_000
                && l.max_pending_payload_bytes > 0
                && l.max_pending_payload_bytes <= 1024 * 1024 * 1024,
            "invalid output envelope"
        );
        if let Some(s) = &config.sustained_workload {
            ensure!(
                s.total_honest_input_tps <= 500_000
                    && !s.honest_origins.is_empty()
                    && s.honest_origins.windows(2).all(|w| w[0] < w[1])
                    && s.honest_origins.iter().all(|&i| (i as usize) < n)
                    && s.spool_limit_bytes > 0
                    && s.spool_limit_bytes <= 16 * 1024 * 1024 * 1024
                    && config.finite_workload.start_delay_ms == 0
                    && config.finite_workload.interval_us == 0,
                "invalid sustained workload allocation/storage/schedule"
            );
            for origin in 0..n {
                let count = config
                    .rate_plan(origin as u32)?
                    .map(|p| p.count())
                    .unwrap_or(0);
                ensure!(
                    config.finite_workload.counts[origin] == count,
                    "counts differ from exact total honest rate"
                );
                let bytes = count
                    .checked_mul(3 * config.finite_workload.useful_bytes as u64 + 8192)
                    .context("spool size overflow")?;
                ensure!(
                    bytes <= s.spool_limit_bytes,
                    "prepared spool exceeds declared disk envelope"
                );
            }
        }
        for &count in &config.finite_workload.counts {
            if config.schema == 2 {
                break;
            }
            if count > 0 {
                let last = (count - 1)
                    .checked_mul(config.finite_workload.interval_us)
                    .and_then(|v| {
                        v.checked_add(config.finite_workload.start_delay_ms.checked_mul(1000)?)
                    })
                    .context("schedule overflow")?;
                ensure!(
                    last < config.measurement_duration_ms * 1000,
                    "arrival outside finite measurement interval"
                );
            }
        }
        if let Some(fault) = &config.payload_fault {
            ensure!(
                (fault.node as usize) < n
                    && fault.drop_initial_batch_messages > 0
                    && fault.drop_initial_batch_messages <= 1_000,
                "invalid finite missing-payload control"
            );
            ensure!(
                config.finite_workload.counts[fault.node as usize] == 0,
                "missing-payload receiver must not originate workload"
            );
        }
        Ok(config)
    }

    pub fn rate_plan(&self, origin: u32) -> Result<Option<shared_mempool::RatePlan>> {
        let Some(s) = &self.sustained_workload else {
            return Ok(None);
        };
        let Some(rank) = s.honest_origins.iter().position(|&i| i == origin) else {
            return Ok(None);
        };
        Ok(Some(
            shared_mempool::RatePlan::new(
                s.total_honest_input_tps,
                self.measurement_duration_ms * 1000,
                s.honest_origins.len() as u64,
                rank as u64,
                0,
            )
            .map_err(anyhow::Error::msg)?,
        ))
    }
    pub fn planned_offset_us(&self, origin: u32, sequence: u64) -> Result<u64> {
        if self.schema == 2 {
            return self
                .rate_plan(origin)?
                .and_then(|p| p.planned_us(sequence))
                .context("request outside sustained arrival plan");
        }
        self.finite_workload
            .start_delay_ms
            .checked_mul(1000)
            .and_then(|s| {
                sequence
                    .checked_mul(self.finite_workload.interval_us)?
                    .checked_add(s)
            })
            .context("arrival schedule overflow")
    }
}

fn validate_addresses(addresses: &[SocketAddr], profile: Option<&str>) -> Result<()> {
    let valid = match profile {
        None => addresses
            .iter()
            .all(|a| a.ip().is_loopback() && a.port() > 0),
        Some(FIGURE4_PROFILE) => {
            addresses.len() == 20
                && addresses.iter().all(|a| a.ip().is_loopback() && a.port() > 0)
        }
        Some("private-ipv4-n4-v1") => {
            addresses.len() == 4
                && addresses
                    .iter()
                    .map(|a| a.ip())
                    .collect::<BTreeSet<_>>()
                    .len()
                    == 4
                && addresses.iter().all(|a| match a {
                    SocketAddr::V4(v4) => v4.ip().is_private() && v4.port() > 0,
                    SocketAddr::V6(_) => false,
                })
        }
        Some("private-ipv4-n10-n50-v1" | "private-ipv4-3f1-v1") => {
            let n = addresses.len();
            let size_matches = if profile == Some("private-ipv4-3f1-v1") {
                (4..=31).contains(&n) && (n - 1) % 3 == 0
            } else {
                matches!(n, 10 | 50)
            };
            size_matches
                && addresses
                    .iter()
                    .map(|a| a.ip())
                    .collect::<BTreeSet<_>>()
                    .len()
                    == addresses.len()
                && addresses.iter().all(|a| match a {
                    SocketAddr::V4(v4) => v4.ip().is_private() && v4.port() > 0,
                    SocketAddr::V6(_) => false,
                })
        }
        Some(_) => false,
    };
    ensure!(
        valid,
        "peer addresses do not match the explicit local/private deployment profile"
    );
    Ok(())
}

#[cfg(test)]
mod deployment_tests {
    use super::*;

    #[test]
    fn hex_is_canonical_for_every_byte() {
        let bytes: Vec<_> = (0..=u8::MAX).collect();
        let reference: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&bytes), reference);
        assert_eq!(unhex(&reference).unwrap(), bytes);
    }

    #[test]
    fn runtime_verifier_honors_profile_and_rejects_invalid_aggregates() -> Result<()> {
        use aptos_types::ledger_info::{SignatureAggregator, SignatureWithStatus};

        let author = AccountAddress::new([1; 32]);
        let key = bls12381::PrivateKey::generate(&mut rand::rngs::OsRng);
        let signer = ValidatorSigner::new(author, Arc::new(key));
        let mut verifier = Arc::new(ValidatorVerifier::new_single(author, signer.public_key()));
        let ledger = |round| {
            LedgerInfo::new(
                BlockInfo::new(1, round, HashValue::zero(), HashValue::zero(), 0, 0, None),
                HashValue::zero(),
            )
        };
        let info = ledger(1);
        let mut profile = ConsensusConfig::default();
        assert!(profile.optimistic_sig_verification);
        for enabled in [false, true] {
            profile.optimistic_sig_verification = enabled;
            configure_runtime_verifier(&mut verifier, &profile)?;
            let signature = SignatureWithStatus::from(signer.sign(&info)?);
            verifier.optimistic_verify(author, &info, &signature)?;
            assert_eq!(signature.is_verified(), !enabled);
            let mut valid = SignatureAggregator::new(info.clone());
            valid.add_signature(author, &signature);
            valid.aggregate_and_verify(&verifier)?;
        }
        let bad = SignatureWithStatus::from(signer.sign(&ledger(2))?);
        assert!(verifier
            .optimistic_verify(AccountAddress::new([2; 32]), &info, &bad)
            .is_err());
        verifier.optimistic_verify(author, &info, &bad)?;
        let mut invalid = SignatureAggregator::new(info.clone());
        invalid.add_signature(author, &bad);
        assert!(invalid.aggregate_and_verify(&verifier).is_err());
        assert!(verifier.optimistic_verify(author, &info, &bad).is_err());
        let _in_use = verifier.clone();
        assert!(configure_runtime_verifier(&mut verifier, &profile).is_err());
        Ok(())
    }


    #[test]
    fn figure4_is_local_and_preserves_native_thresholds() {
        let mut peers: Vec<SocketAddr> = (0..20)
            .map(|i| format!("127.0.0.1:{}", 8000 + i).parse().unwrap())
            .collect();
        assert!(validate_addresses(&peers, Some(FIGURE4_PROFILE)).is_ok());
        assert!(validate_addresses(&peers[1..], Some(FIGURE4_PROFILE)).is_err());
        peers[0] = "10.1.0.1:8000".parse().unwrap();
        assert!(validate_addresses(&peers, Some(FIGURE4_PROFILE)).is_err());
        let config = raptr::rehost::native_config(
            20,
            std::time::Duration::from_millis(100),
            shared_runtime_async::time::Instant::now(),
        )
        .unwrap();
        assert_eq!(
            (config.f, config.quorum(), config.poa_quorum, config.storage_requirement),
            (6, 14, 14, 7)
        );
    }
    #[test]
    fn figure4_accepts_exact_run_bounds_only_with_explicit_profile() {
        use serde_json::json;
        let valid = json!({
            "schema": 2, "epoch": 1, "run_id": "00".repeat(32),
            "addresses": (8000..8020).map(|p| format!("127.0.0.1:{p}")).collect::<Vec<_>>(),
            "deployment_profile": FIGURE4_PROFILE,
            "key_directory": "keys", "output_directory": "out", "arm_path": "arm.json",
            "measurement_duration_ms": 180_000, "drain_ms": 21_000, "delta_ms": 200,
            "finite_workload": {"counts": vec![32_400; 20], "useful_bytes": 30,
                                "interval_us": 0, "start_delay_ms": 0},
            "sustained_workload": {"total_honest_input_tps": 3600,
                                   "honest_origins": (0..20).collect::<Vec<_>>(),
                                   "spool_limit_bytes": 300_000_000}
        });
        let parsed = Config::parse(&serde_json::to_vec(&valid).unwrap(), 19).unwrap();
        assert_eq!(
            parsed.effective_mempool_policy(),
            MempoolPolicy::BenchmarkFifo
        );
        for (name, bad) in [
            ("deployment_profile", json!(null)),
            ("mempool_policy", json!("retained")),
            ("measurement_duration_ms", json!(180_001)),
            ("drain_ms", json!(21_001)),
        ] {
            let mut changed = valid.clone();
            changed[name] = bad;
            assert!(Config::parse(&serde_json::to_vec(&changed).unwrap(), 0).is_err());
        }
    }

    #[test]
    fn fifty_member_sustained_envelope_accepts_five_million_requests() {
        use serde_json::json;
        let mut value = json!({
            "schema": 2, "epoch": 1, "run_id": "00".repeat(32),
            "addresses": (1..=50).map(|i| format!("10.0.0.{i}:8000")).collect::<Vec<_>>(),
            "deployment_profile": "private-ipv4-n10-n50-v1",
            "key_directory": "keys", "output_directory": "out", "arm_path": "arm.json",
            "measurement_duration_ms": 10_000, "drain_ms": 5000, "delta_ms": 2000,
            "finite_workload": {"counts": vec![100_000;50], "useful_bytes": 250,
                                "interval_us": 0, "start_delay_ms": 0},
            "sustained_workload": {"total_honest_input_tps": 500_000,
                                    "honest_origins": (0..50).collect::<Vec<_>>(),
                                    "spool_limit_bytes": 894_200_000}
        });
        Config::parse(&serde_json::to_vec(&value).unwrap(), 49).unwrap();
        value["sustained_workload"]["total_honest_input_tps"] = json!(500_001);
        value["finite_workload"]["counts"] = json!((0..50).map(|i| if i < 10 {
            100_001
        } else {
            100_000
        }).collect::<Vec<_>>());
        value["sustained_workload"]["spool_limit_bytes"] = json!(900_000_000);
        assert!(Config::parse(&serde_json::to_vec(&value).unwrap(), 49).is_err());
    }

    #[test]
    fn sustained_private_and_local_fault_runs_share_the_benchmark_fifo() -> Result<()> {
        use serde_json::json;
        let mut value = json!({
            "schema": 2, "epoch": 1, "run_id": "00".repeat(32),
            "addresses": (1..=4).map(|i| format!("10.0.0.{i}:8000")).collect::<Vec<_>>(),
            "deployment_profile": "private-ipv4-n4-v1",
            "key_directory": "keys", "output_directory": "out", "arm_path": "arm.json",
            "measurement_duration_ms": 1000, "drain_ms": 1000, "delta_ms": 100,
            "finite_workload": {"counts": [10,0,10,10], "useful_bytes": 32,
                                "interval_us": 0, "start_delay_ms": 0},
            "sustained_workload": {"total_honest_input_tps": 30, "honest_origins": [0,2,3],
                                   "spool_limit_bytes": 1_000_000}
        });
        let policy = |v: &serde_json::Value| -> Result<MempoolPolicy> {
            Ok(Config::parse(&serde_json::to_vec(v)?, 0)?.effective_mempool_policy())
        };
        assert_eq!(policy(&value)?, MempoolPolicy::BenchmarkFifo);
        value["deployment_profile"] = json!(null);
        value["addresses"] = json!((8000..8004)
            .map(|p| format!("127.0.0.1:{p}"))
            .collect::<Vec<_>>());
        value["payload_fault"] = json!({"node":1,"drop_initial_batch_messages":1});
        assert_eq!(policy(&value)?, MempoolPolicy::BenchmarkFifo);
        value["mempool_policy"] = json!("retained");
        assert_eq!(policy(&value)?, MempoolPolicy::Retained);
        value["mempool_policy"] = json!("benchmark_fifo");
        assert_eq!(policy(&value)?, MempoolPolicy::BenchmarkFifo);
        value["mempool_policy"] = json!("invalid");
        assert!(policy(&value).is_err());
        Ok(())
    }
    #[test]
    fn publication_benchmark_accepts_only_healthy_native_sustained_placements() -> Result<()> {
        use serde_json::json;
        for (n, profile) in [
            (4_u32, None),
            (4, Some("private-ipv4-n4-v1")),
            (10, Some("private-ipv4-n10-n50-v1")),
            (31, Some("private-ipv4-3f1-v1")),
            (50, Some("private-ipv4-n10-n50-v1")),
        ] {
            let addresses: Vec<_> = (0..n)
                .map(|i| {
                    if profile.is_some() {
                        format!("10.0.0.{}:8000", i + 1)
                    } else {
                        format!("127.0.0.1:{}", 8000 + i)
                    }
                })
                .collect();
            let value = json!({
                "schema": 2, "epoch": 1, "run_id": "00".repeat(32),
                "addresses": addresses, "deployment_profile": profile,
                "key_directory": "keys", "output_directory": "out", "arm_path": "arm.json",
                "measurement_duration_ms": 60_000, "drain_ms": 15_000, "delta_ms": 2000,
                "finite_workload": {"counts": vec![60; n as usize], "useful_bytes": 256,
                                    "interval_us": 0, "start_delay_ms": 0},
                "sustained_workload": {"total_honest_input_tps": n,
                                       "honest_origins": (0..n).collect::<Vec<_>>(),
                                       "spool_limit_bytes": 1_000_000}
            });
            let config = Config::parse(&serde_json::to_vec(&value)?, n - 1)?;
            config.validate_publication_benchmark()?;
            let mut invalid = config.clone();
            invalid.materialization_delay_ms = 1;
            assert!(invalid.validate_publication_benchmark().is_err());
            let mut invalid = config.clone();
            invalid.batch_policy = BatchPolicy::ProofsOnly;
            assert!(invalid.validate_publication_benchmark().is_err());
            let mut invalid = config.clone();
            invalid.payload_fault = Some(PayloadFault {
                node: 0,
                drop_initial_batch_messages: 1,
            });
            assert!(invalid.validate_publication_benchmark().is_err());
            let mut invalid = config.clone();
            invalid.sustained_workload.as_mut().unwrap().honest_origins.pop();
            assert!(invalid.validate_publication_benchmark().is_err());
            let mut invalid = config;
            invalid.schema = 1;
            invalid.sustained_workload = None;
            assert!(invalid.validate_publication_benchmark().is_err());
        }
        Ok(())
    }

    #[test]
    fn private_placement_is_explicit_and_has_distinct_hosts() {
        let peers: Vec<SocketAddr> = (1..=4)
            .map(|i| format!("10.0.0.{i}:8000").parse().unwrap())
            .collect();
        assert!(validate_addresses(&peers, None).is_err());
        assert!(validate_addresses(&peers, Some("private-ipv4-n4-v1")).is_ok());
        let mut bad = peers.clone();
        bad[3] = "10.0.0.1:8001".parse().unwrap();
        assert!(validate_addresses(&bad, Some("private-ipv4-n4-v1")).is_err());
        bad[3] = "8.8.8.8:8000".parse().unwrap();
        assert!(validate_addresses(&bad, Some("private-ipv4-n4-v1")).is_err());
        assert!(validate_addresses(&peers, Some("unknown")).is_err());
        let local = vec!["127.0.0.1:8000".parse().unwrap()];
        assert!(validate_addresses(&local, None).is_ok());
    }

    #[test]
    fn sustained_placement_obeys_native_committee_and_private_ip_limits() {
        for n in 3..=50 {
            let peers: Vec<SocketAddr> = (1..=n)
                .map(|i| format!("10.1.0.{i}:8000").parse().unwrap())
                .collect();
            assert_eq!(
                validate_addresses(&peers, Some("private-ipv4-3f1-v1")).is_ok(),
                (4..=31).contains(&n) && (n - 1) % 3 == 0
            );
        }
        let repeated = vec!["10.1.0.1:8000".parse().unwrap(); 7];
        assert!(validate_addresses(&repeated, Some("private-ipv4-3f1-v1")).is_err());
    }

    #[test]
    fn paper_placement_supports_exactly_ten_and_fifty_distinct_private_hosts() {
        for n in [10, 50] {
            let peers: Vec<SocketAddr> = (1..=n)
                .map(|i| format!("10.1.0.{i}:8000").parse().unwrap())
                .collect();
            assert!(validate_addresses(&peers, Some("private-ipv4-n10-n50-v1")).is_ok());
            assert!(validate_addresses(&peers, Some("private-ipv4-n4-v1")).is_err());
        }
        let peers = vec!["10.1.0.1:8000".parse().unwrap(); 50];
        assert!(validate_addresses(&peers, Some("private-ipv4-n10-n50-v1")).is_err());
    }
}
pub fn hex(bytes: &[u8]) -> String {
    // The output journal includes every signed transaction on every replica.
    // Avoid formatting and allocating a temporary string for each byte.
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 15) as usize] as char);
    }
    encoded
}
pub fn unhex(text: &str) -> Result<Vec<u8>> {
    ensure!(text.len() % 2 == 0 && text.is_ascii(), "invalid hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(Into::into))
        .collect()
}
pub fn digest(bytes: &[u8]) -> String {
    hex(&shared_crypto::sha256(&[bytes], None))
}
pub fn write_new(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if secret { 0o600 } else { 0o644 });
    }
    options.open(path)?.write_all(bytes)?;
    Ok(())
}
pub fn write_json_new(path: &Path, value: &impl Serialize, secret: bool) -> Result<()> {
    let mut b = serde_json::to_vec_pretty(value)?;
    b.push(b'\n');
    write_new(path, &b, secret)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Member {
    pub id: u32,
    pub author: String,
    pub consensus_public: String,
    pub transport_public: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Committee {
    pub schema: u32,
    pub epoch: u64,
    pub members: Vec<Member>,
    pub genesis_ledger_sha256: String,
}
#[derive(Serialize, Deserialize)]
struct Secret {
    schema: u32,
    id: u32,
    consensus_secret: String,
    transport_secret: String,
}
pub struct Keys {
    pub committee: Committee,
    pub authors: Vec<AccountAddress>,
    pub verifier: Arc<ValidatorVerifier>,
    pub signer: Arc<ValidatorSigner>,
    pub consensus: Arc<bls12381::PrivateKey>,
    pub transport: Arc<shared_crypto::Keypair>,
    pub transport_keys: Vec<shared_crypto::PublicKey>,
    pub genesis: LedgerInfoWithSignatures,
    pub public_hash: [u8; 32],
}

/// Configure the live verifier after strict genesis validation, before sharing
/// it with consensus and Quorum Store. Offline verifiers keep the strict default.
pub(crate) fn configure_runtime_verifier(
    verifier: &mut Arc<ValidatorVerifier>,
    consensus: &ConsensusConfig,
) -> Result<()> {
    Arc::get_mut(verifier)
        .context("validator verifier already shared at startup")?
        .set_optimistic_sig_verification_flag(consensus.optimistic_sig_verification);
    Ok(())
}

impl Keys {
    pub fn load(directory: &Path, id: u32) -> Result<Self> {
        let public_bytes = fs::read(directory.join("committee.json"))?;
        let committee: Committee = serde_json::from_slice(&public_bytes)?;
        ensure!(
            committee.schema == 1 && committee.epoch == 1,
            "unsupported key registry"
        );
        let secret: Secret =
            serde_json::from_slice(&fs::read(directory.join(format!("key-{id}.json")))?)?;
        ensure!(
            secret.schema == 1 && secret.id == id,
            "private identity mismatch"
        );
        let mut authors = vec![];
        let mut infos = vec![];
        let mut transport_keys = vec![];
        for (index, m) in committee.members.iter().enumerate() {
            ensure!(m.id as usize == index, "noncontiguous member registry");
            let author = AccountAddress::from_bytes(unhex(&m.author)?)?;
            let public = bls12381::PublicKey::try_from(unhex(&m.consensus_public)?.as_slice())?;
            transport_keys.push(shared_crypto::PublicKey::from_bytes(&unhex(
                &m.transport_public,
            )?)?);
            infos.push(ValidatorConsensusInfo::new(author, public, 1));
            authors.push(author);
        }
        ensure!(
            authors.iter().collect::<BTreeSet<_>>().len() == authors.len()
                && (id as usize) < authors.len(),
            "duplicate/missing author"
        );
        let verifier = Arc::new(ValidatorVerifier::new(infos));
        ensure!(
            verifier.get_ordered_account_addresses() == authors,
            "native index mapping changed"
        );
        let consensus = Arc::new(bls12381::PrivateKey::try_from(
            unhex(&secret.consensus_secret)?.as_slice(),
        )?);
        let signer = Arc::new(ValidatorSigner::new(
            authors[id as usize],
            consensus.clone(),
        ));
        ensure!(
            verifier.get_public_key(&signer.author()) == Some(signer.public_key()),
            "private/public validator key mismatch"
        );
        let secret = shared_crypto::SecretKey::from_bytes(&unhex(&secret.transport_secret)?)?;
        let transport = Arc::new(shared_crypto::Keypair {
            public: shared_crypto::PublicKey::from(&secret),
            secret,
        });
        ensure!(
            transport.public == transport_keys[id as usize],
            "private/public transport key mismatch"
        );
        let genesis_bytes = fs::read(directory.join("genesis-ledger.bcs"))?;
        ensure!(
            digest(&genesis_bytes) == committee.genesis_ledger_sha256,
            "genesis anchor hash mismatch"
        );
        let genesis: LedgerInfoWithSignatures = shared_crypto_aptos::decode(&genesis_bytes)?;
        shared_crypto_aptos::native_validation(|| genesis.verify_signatures(&verifier))?;
        ensure!(
            genesis.ledger_info().epoch() == committee.epoch
                && genesis.ledger_info().timestamp_usecs() == 0,
            "invalid fixed genesis anchor"
        );
        Ok(Self {
            committee,
            authors,
            verifier,
            signer,
            consensus,
            transport,
            transport_keys,
            genesis,
            public_hash: shared_crypto::sha256(&[&public_bytes], None),
        })
    }
}
pub fn generate_keys(directory: &Path, n: usize) -> Result<String> {
    ensure!(
        (n >= 4 && n <= 31 && (n - 1) % 3 == 0) || matches!(n, 20 | 50),
        "keys require n=3f+1 in4..31 or exactly n=20 or n=50"
    );
    fs::create_dir_all(directory)?;
    ensure!(
        !directory.join("committee.json").exists(),
        "key directory already initialized"
    );
    let mut rng = rand::rngs::OsRng;
    let mut signers = vec![];
    let mut members = vec![];
    for id in 0..n {
        let key = bls12381::PrivateKey::generate(&mut rng);
        let consensus_secret = hex(&key.to_bytes());
        let mut raw = [0; 32];
        rng.fill_bytes(&mut raw);
        let secret = shared_crypto::SecretKey::from_bytes(&raw)?;
        let public = shared_crypto::PublicKey::from(&secret);
        let author = AccountAddress::new(shared_crypto::sha256(
            &[b"raptr-shared-author-v1", &public.to_bytes()],
            None,
        ));
        let signer = Arc::new(ValidatorSigner::new(author, Arc::new(key)));
        members.push(Member {
            id: id as u32,
            author: hex(&author.into_bytes()),
            consensus_public: hex(&signer.public_key().to_bytes()),
            transport_public: hex(&public.to_bytes()),
        });
        write_json_new(
            &directory.join(format!("key-{id}.json")),
            &Secret {
                schema: 1,
                id: id as u32,
                consensus_secret,
                transport_secret: hex(&raw),
            },
            true,
        )?;
        signers.push(signer);
    }
    let verifier = ValidatorVerifier::new(
        signers
            .iter()
            .map(|s| ValidatorConsensusInfo::new(s.author(), s.public_key(), 1))
            .collect(),
    );
    let ledger = LedgerInfo::new(
        BlockInfo::new(1, 0, HashValue::zero(), HashValue::zero(), 0, 0, None),
        HashValue::zero(),
    );
    let signatures: Vec<_> = signers
        .iter()
        .map(|s| Ok((s.author(), shared_crypto_aptos::sign_validator(s, &ledger)?)))
        .collect::<Result<_>>()?;
    let anchor = LedgerInfoWithSignatures::new(
        ledger,
        verifier.aggregate_signatures(signatures.iter().map(|(a, s)| (a, s)))?,
    );
    shared_crypto_aptos::native_validation(|| anchor.verify_signatures(&verifier))?;
    let bytes = shared_crypto_aptos::encode(&anchor)?;
    write_new(&directory.join("genesis-ledger.bcs"), &bytes, false)?;
    write_json_new(
        &directory.join("committee.json"),
        &Committee {
            schema: 1,
            epoch: 1,
            members,
            genesis_ledger_sha256: digest(&bytes),
        },
        false,
    )?;
    Ok(serde_json::json!({"schema":1,"nodes":n,"committee":directory.join("committee.json"),"profile":PROFILE}).to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arm {
    pub schema: u32,
    pub run_id: String,
    pub configuration_sha256: String,
    pub epoch_us: u64,
}
