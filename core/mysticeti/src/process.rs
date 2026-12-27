//! Native Mysticeti-C process assembly, configurable launch/observer lifecycle,
//! signed replica receipts, and bounded multi-replica archive verification.

use crate::{
    provenance::ProvenanceReceipt,
    wal_replay::{
        decode_dlgcoh01_identity, replay_wal_file,
        sha2_or_blake::{sha256_bytes, sha256_hex, sha256_reader},
        MaterializedBatch, MaterializedOutput, DEFAULT_WAL_MAP_SIZE,
    },
};
use minibytes::Bytes;
use mysticeti_core::{
    block_store::BlockStore,
    committee::{Authority, Committee},
    config::{
        ClientParameters, ImportExport, NodeIdentifier, NodeParameters, NodePrivateConfig,
        NodePublicConfig, PortMode,
    },
    consensus::linearizer::{CommittedSubDag, Linearizer},
    crypto::{PublicKey, Signer},
    data::Data,
    metrics::Metrics,
    network::Network,
    syncer::CommitObserver,
    types::{AuthorityIndex, BlockReference, Stake, StatementBlock},
    validator::CustomValidator,
};
use parking_lot::Mutex;
use rand::{rngs::OsRng, SeedableRng};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufWriter, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

pub fn monotonic_us() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    assert_eq!(rc, 0, "CLOCK_MONOTONIC unavailable");
    (ts.tv_sec as u64) * 1_000_000 + (ts.tv_nsec as u64) / 1_000
}

fn wait_until_us(target_us: u64) {
    loop {
        let now = monotonic_us();
        if now >= target_us {
            break;
        }
        let sleep_us = (target_us - now).min(1_000);
        thread::sleep(Duration::from_micros(sleep_us));
    }
}

fn write_atomic_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("pending");
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    serde_json::to_writer_pretty(&mut f, value).map_err(|e| e.to_string())?;
    f.write_all(b"\n").map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeKeyFile {
    pub id: u32,
    pub public_key: String,
    pub secret_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InlineNodeSpec {
    pub id: u32,
    pub network_address: SocketAddr,
    #[serde(default)]
    pub metrics_address: Option<SocketAddr>,
    pub public_key: String,
    #[serde(default = "default_stake")]
    pub stake: Stake,
    pub key_path: PathBuf,
    pub storage_path: PathBuf,
    pub observer_dir: PathBuf,
}

fn default_stake() -> Stake {
    1
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ClientParametersOverride {
    pub load: Option<usize>,
    pub transaction_size: Option<usize>,
    pub initial_delay_ms: Option<u64>,
    pub batch_interval_ms: Option<u64>,
    pub max_transactions: Option<u64>,
    pub dlgcoh01_workload: Option<bool>,
    pub useful_bytes: Option<usize>,
}

impl ClientParametersOverride {
    pub fn apply(&self, mut base: ClientParameters) -> ClientParameters {
        if let Some(v) = self.load {
            base.load = v;
        }
        if let Some(v) = self.transaction_size {
            base.transaction_size = v;
        }
        if let Some(v) = self.initial_delay_ms {
            base.initial_delay = Duration::from_millis(v);
        }
        if let Some(v) = self.batch_interval_ms {
            base.batch_interval = Duration::from_millis(v);
        }
        if let Some(v) = self.max_transactions {
            base.max_transactions = Some(v);
        }
        if let Some(v) = self.dlgcoh01_workload {
            base.dlgcoh01_workload = v;
        }
        if let Some(v) = self.useful_bytes {
            base.useful_bytes = Some(v);
        }
        base
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeParametersOverride {
    pub wave_length: Option<u64>,
    pub preserve_upstream_fixed_wave_length: Option<bool>,
    pub leader_timeout_ms: Option<u64>,
    pub max_block_size: Option<usize>,
    pub shutdown_grace_period_ms: Option<u64>,
    pub number_of_leaders: Option<usize>,
    pub enable_pipelining: Option<bool>,
    pub consensus_only: Option<bool>,
    pub enable_synchronizer: Option<bool>,
    pub port_mode: Option<PortMode>,
    pub enable_metrics_server: Option<bool>,
    pub wal_fsync: Option<bool>,
    pub max_network_frame_bytes: Option<u32>,
    pub connection_channel_capacity: Option<usize>,
    pub max_block_requests_per_message: Option<usize>,
    pub retain_below_commit_rounds: Option<u64>,
    pub cleanup_interval_ms: Option<u64>,
    pub ping_interval_ms: Option<u64>,
    pub reconnect_delay_min_ms: Option<u64>,
    pub reconnect_delay_max_ms: Option<u64>,
}

impl NodeParametersOverride {
    pub fn apply(&self, mut base: NodeParameters) -> Result<NodeParameters, String> {
        if let Some(v) = self.wave_length {
            if v < 3 {
                return Err("wave_length must be >= 3".into());
            }
            base.wave_length = v;
        }
        if let Some(v) = self.preserve_upstream_fixed_wave_length {
            base.preserve_upstream_fixed_wave_length = v;
        }
        if let Some(v) = self.leader_timeout_ms {
            if v == 0 {
                return Err("leader_timeout_ms must be positive".into());
            }
            base.leader_timeout = Duration::from_millis(v);
        }
        if let Some(v) = self.max_block_size {
            if v == 0 {
                return Err("max_block_size must be positive".into());
            }
            base.max_block_size = v;
        }
        if let Some(v) = self.shutdown_grace_period_ms {
            base.shutdown_grace_period = Duration::from_millis(v);
        }
        if let Some(v) = self.number_of_leaders {
            if v == 0 {
                return Err("number_of_leaders must be positive".into());
            }
            base.number_of_leaders = v;
        }
        if let Some(v) = self.enable_pipelining {
            base.enable_pipelining = v;
        }
        if let Some(v) = self.consensus_only {
            if !v {
                return Err("Mysticeti-C requires consensus_only = true".into());
            }
            base.consensus_only = v;
        }
        if let Some(v) = self.enable_synchronizer {
            base.enable_synchronizer = v;
        }
        if let Some(v) = self.port_mode {
            base.port_mode = v;
        }
        if let Some(v) = self.enable_metrics_server {
            base.enable_metrics_server = v;
        }
        if let Some(v) = self.wal_fsync {
            base.wal_fsync = v;
        }
        if let Some(v) = self.max_network_frame_bytes {
            base.max_network_frame_bytes = v;
        }
        if let Some(v) = self.connection_channel_capacity {
            base.connection_channel_capacity = v;
        }
        if let Some(v) = self.max_block_requests_per_message {
            base.max_block_requests_per_message = v;
        }
        if let Some(v) = self.retain_below_commit_rounds {
            base.retain_below_commit_rounds = v;
        }
        if let Some(v) = self.cleanup_interval_ms {
            base.cleanup_interval = Duration::from_millis(v);
        }
        if let Some(v) = self.ping_interval_ms {
            base.ping_interval = Duration::from_millis(v);
        }
        if let Some(v) = self.reconnect_delay_min_ms {
            base.reconnect_delay_min = Duration::from_millis(v);
        }
        if let Some(v) = self.reconnect_delay_max_ms {
            base.reconnect_delay_max = Duration::from_millis(v);
        }
        Ok(base)
    }
}

/// Unified launch configuration supporting BOTH native YAML genesis files AND inline JSON specs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MysticetiConfig {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub benchmark_process: bool,
    #[serde(default = "default_run_id")]
    pub run_id: String,
    #[serde(default)]
    pub nodes: Vec<InlineNodeSpec>,
    #[serde(default)]
    pub committee_path: Option<PathBuf>,
    #[serde(default)]
    pub public_config_path: Option<PathBuf>,
    #[serde(default)]
    pub private_config_paths: Vec<PathBuf>,
    #[serde(default)]
    pub client_parameter_paths: Vec<PathBuf>,
    #[serde(default)]
    pub client_parameters_path: Option<PathBuf>,
    #[serde(default)]
    pub per_authority_client_parameters: Vec<ClientParametersOverride>,
    #[serde(default)]
    pub client_override: ClientParametersOverride,
    #[serde(default)]
    pub parameters_override: NodeParametersOverride,
    #[serde(default)]
    pub observer_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub cohort_paths: Vec<PathBuf>,
    #[serde(default)]
    pub active: Option<Vec<u32>>,
    #[serde(default)]
    pub arm_path: Option<PathBuf>,
    #[serde(default = "default_duration_us")]
    pub duration_us: u64,
    #[serde(default = "default_drain_us")]
    pub drain_us: u64,
}

fn default_schema() -> String {
    "mysticeti-c-local-v1".to_owned()
}
fn default_protocol() -> String {
    "mysticeti-c".to_owned()
}
fn default_run_id() -> String {
    "00".repeat(32)
}
fn default_duration_us() -> u64 {
    2_000_000
}
fn default_drain_us() -> u64 {
    1_000_000
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ArmDocument {
    run_id: String,
    epoch_us: u64,
    #[serde(default)]
    measurement_end_us: Option<u64>,
    freeze_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutputRow {
    pub run_id: String,
    pub ordinal: u64,
    pub anchor_slot: String,
    pub block_slot: String,
    pub exact_batch_id: String,
    pub payload_bytes: usize,
    pub request_ids: Vec<String>,
    pub observed_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicaLedgerBody {
    pub configuration_sha256: String,
    pub schema: String,
    pub provenance: ProvenanceReceipt,
    pub run_id: String,
    pub replica: u32,
    pub public_key: String,
    pub wal_path: String,
    pub wal_bytes: u64,
    pub wal_sha256: String,
    pub output_jsonl_sha256: String,
    pub committed_anchors: Vec<String>,
    pub batches: Vec<MaterializedBatch>,
    pub outputs: Vec<MaterializedOutput>,
    pub tcp_written_bytes: u64,
    pub tcp_read_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedReplicaLedger {
    pub body: ReplicaLedgerBody,
    pub body_sha256: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchiveIndex {
    pub schema: String,
    pub run_id: String,
    #[serde(default)]
    pub config_sha256: Option<String>,
    pub observers: Vec<u32>,
    #[serde(default)]
    pub ledger_paths: BTreeMap<String, PathBuf>,
}

struct RecordingCommitObserver {
    run_id: String,
    linearizer: Linearizer,
    writer: Option<BufWriter<File>>,
    state: Arc<Mutex<RecordedObserverState>>,
}

#[derive(Default)]
struct RecordedObserverState {
    ordinal: u64,
    output_index: u64,
    committed_anchors: Vec<String>,
    batches: Vec<MaterializedBatch>,
    outputs: Vec<MaterializedOutput>,
}

impl CommitObserver for RecordingCommitObserver {
    fn handle_commit(
        &mut self,
        block_store: &BlockStore,
        committed_leaders: Vec<Data<StatementBlock>>,
    ) -> Vec<CommittedSubDag> {
        let committed = self.linearizer.handle_commit(block_store, committed_leaders);
        if committed.is_empty() {
            return committed;
        }
        let now_us = monotonic_us();
        let mut guard = self.state.lock();
        for subdag in &committed {
            let anchor_slot = format!("{}:{}", subdag.anchor.round, subdag.anchor.authority);
            guard.committed_anchors.push(anchor_slot.clone());
            for block in &subdag.blocks {
                let bref = block.reference();
                let exact_batch_id = hex::encode(bincode::serialize(bref).unwrap());
                let block_slot = format!("{}:{}", bref.round, bref.authority);
                let mut payload_bytes = 0usize;
                let mut req_ids = Vec::new();
                for (_, tx) in block.shared_transactions() {
                    payload_bytes += tx.data().len();
                    if let Some((origin, sequence, useful_bytes, request_id)) =
                        decode_dlgcoh01_identity(tx.data(), bref.author_or_authority())
                    {
                        req_ids.push(request_id.clone());
                        let out_idx = guard.output_index;
                        guard.outputs.push(MaterializedOutput {
                            output_index: out_idx,
                            exact_batch_id: exact_batch_id.clone(),
                            origin,
                            sequence,
                            useful_bytes,
                            request_id,
                        });
                    }
                    guard.output_index += 1;
                }
                guard.batches.push(MaterializedBatch {
                    exact_batch_id: exact_batch_id.clone(),
                    slot: block_slot.clone(),
                    payload_bytes,
                });
                let row = OutputRow {
                    run_id: self.run_id.clone(),
                    ordinal: guard.ordinal,
                    anchor_slot: anchor_slot.clone(),
                    block_slot,
                    exact_batch_id,
                    payload_bytes,
                    request_ids: req_ids,
                    observed_us: now_us,
                };
                guard.ordinal += 1;
                if let Some(w) = &mut self.writer {
                    serde_json::to_writer(&mut *w, &row).expect("write output.jsonl");
                    w.write_all(b"\n").expect("newline");
                }
            }
        }
        if let Some(w) = &mut self.writer {
            w.flush().expect("flush output.jsonl");
        }
        committed
    }

    fn aggregator_state(&self) -> Bytes {
        Bytes::default()
    }

    fn recover_committed(&mut self, committed: HashSet<BlockReference>, _state: Option<Bytes>) {
        self.linearizer.committed = committed;
    }
}

trait BlockRefAuthorityExt {
    fn author_or_authority(&self) -> u64;
}
impl BlockRefAuthorityExt for BlockReference {
    fn author_or_authority(&self) -> u64 {
        self.authority
    }
}

impl MysticetiConfig {
    pub fn committee_and_pubkeys(&self) -> Result<(Arc<Committee>, Vec<[u8; 32]>), String> {
        if let Some(cpath) = &self.committee_path {
            let c = Committee::load(cpath).map_err(|e| format!("load committee: {e}"))?;
            let n = c.len();
            let mut pks = Vec::with_capacity(n);
            for i in 0..n {
                let pk = c
                    .get_public_key(i as AuthorityIndex)
                    .ok_or("missing authority public key")?;
                pks.push(pk.to_bytes());
            }
            Ok((Arc::new(c), pks))
        } else {
            if self.nodes.len() < 4 {
                return Err("Mysticeti-C committee requires at least 4 nodes".into());
            }
            let mut auths = Vec::with_capacity(self.nodes.len());
            let mut pks = Vec::with_capacity(self.nodes.len());
            for (idx, n) in self.nodes.iter().enumerate() {
                if n.id as usize != idx {
                    return Err("nodes must be ordered 0..N-1".into());
                }
                let raw = hex::decode(&n.public_key).map_err(|e| e.to_string())?;
                let bytes: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| "public_key must be 32 bytes".to_owned())?;
                let pk = PublicKey::try_from_bytes(bytes).map_err(|e| e.to_string())?;
                pks.push(bytes);
                auths.push(Authority::new(n.stake.max(1), pk));
            }
            Ok((Committee::new(auths), pks))
        }
    }

    pub fn build_public_config(&self) -> Result<NodePublicConfig, String> {
        let mut pub_cfg = if let Some(ppath) = &self.public_config_path {
            NodePublicConfig::load(ppath).map_err(|e| format!("load public-config: {e}"))?
        } else {
            let mut identifiers = Vec::with_capacity(self.nodes.len());
            for n in &self.nodes {
                let raw = hex::decode(&n.public_key).map_err(|e| e.to_string())?;
                let bytes: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| "public_key must be 32 bytes".to_owned())?;
                let pk = PublicKey::try_from_bytes(bytes).map_err(|e| e.to_string())?;
                let metrics_addr = n
                    .metrics_address
                    .unwrap_or_else(|| SocketAddr::new(n.network_address.ip(), 0));
                identifiers.push(NodeIdentifier {
                    public_key: pk,
                    network_address: n.network_address,
                    metrics_address: metrics_addr,
                });
            }
            let mut params = NodeParameters::default();
            params.port_mode = PortMode::ExplicitSigned;
            params.enable_metrics_server = false;
            // At the pinned revision true makes sync_strategy return early.
            params.enable_synchronizer = false;
            params.reconnect_delay_min = Duration::from_millis(25);
            params.reconnect_delay_max = Duration::from_millis(75);
            NodePublicConfig {
                identifiers,
                parameters: params,
            }
        };
        pub_cfg.parameters = self.parameters_override.apply(pub_cfg.parameters)?;
        if !pub_cfg.parameters.consensus_only {
            return Err("Mysticeti-C enforces consensus_only = true".into());
        }
        Ok(pub_cfg)
    }

    pub fn build_private_config(&self, id: u32) -> Result<NodePrivateConfig, String> {
        let idx = id as usize;
        if !self.private_config_paths.is_empty() {
            let path = self
                .private_config_paths
                .get(idx)
                .ok_or("replica id outside private_config_paths")?;
            let cfg = NodePrivateConfig::load(path)
                .map_err(|e| format!("load private-config-{id}: {e}"))?;
            fs::create_dir_all(&cfg.storage_path).map_err(|e| e.to_string())?;
            Ok(cfg)
        } else {
            let node = self
                .nodes
                .get(idx)
                .ok_or("replica id outside inline nodes")?;
            let key_doc: NodeKeyFile = serde_json::from_slice(
                &fs::read(&node.key_path).map_err(|e| format!("read key_path: {e}"))?,
            )
            .map_err(|e| e.to_string())?;
            let sk_vec = hex::decode(&key_doc.secret_key).map_err(|e| e.to_string())?;
            let sk: [u8; 32] = sk_vec
                .try_into()
                .map_err(|_| "secret_key must be 32 bytes".to_owned())?;
            fs::create_dir_all(&node.storage_path).map_err(|e| e.to_string())?;
            Ok(NodePrivateConfig::new(
                id as AuthorityIndex,
                Signer::from_bytes(sk),
                node.storage_path.clone(),
            ))
        }
    }

    pub fn build_client_parameters(&self, id: u32) -> Result<ClientParameters, String> {
        let mut base = if let Some(per_path) = self.client_parameter_paths.get(id as usize) {
            ClientParameters::load(per_path).map_err(|e| format!("load client-parameters-{id}: {e}"))?
        } else if let Some(cpath) = &self.client_parameters_path {
            ClientParameters::load(cpath).map_err(|e| format!("load client-parameters: {e}"))?
        } else {
            let mut cp = ClientParameters::default();
            cp.initial_delay = Duration::ZERO;
            cp.batch_interval = Duration::from_millis(50);
            cp.load = 40;
            cp.dlgcoh01_workload = true;
            cp.useful_bytes = Some(32);
            cp.transaction_size = 72;
            cp
        };
        base = self.client_override.apply(base);
        if let Some(per_auth) = self.per_authority_client_parameters.get(id as usize) {
            base = per_auth.apply(base);
        }
        Ok(base)
    }

    pub fn observer_dir_for(&self, id: u32) -> Result<PathBuf, String> {
        let idx = id as usize;
        if let Some(p) = self.observer_dirs.get(idx) {
            Ok(p.clone())
        } else if let Some(n) = self.nodes.get(idx) {
            Ok(n.observer_dir.clone())
        } else {
            Err(format!("missing observer_dir for replica {id}"))
        }
    }
}

pub fn keygen(directory: &Path, nodes: usize) -> Result<Value, String> {
    if nodes < 4 || nodes > 128 {
        return Err("Mysticeti-C keygen requires 4 <= nodes <= 128".into());
    }
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let mut rng = rand::rngs::StdRng::from_rng(OsRng).map_err(|e| e.to_string())?;
    let mut authorities = Vec::with_capacity(nodes);
    let mut identifiers = Vec::with_capacity(nodes);
    let mut public_keys = Vec::with_capacity(nodes);
    let mut inline_nodes = Vec::with_capacity(nodes);
    let mut private_paths = Vec::with_capacity(nodes);
    let mut observer_dirs = Vec::with_capacity(nodes);

    for i in 0..nodes {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rng, &mut seed);
        let signer = Signer::from_bytes(seed);
        let pk = signer.public_key();
        let pk_hex = hex::encode(pk.to_bytes());
        let sk_hex = hex::encode(signer.to_bytes());
        public_keys.push(pk_hex.clone());

        let key_path = directory.join(format!("node-{i}.json"));
        let key_doc = NodeKeyFile {
            id: i as u32,
            public_key: pk_hex.clone(),
            secret_key: sk_hex,
        };
        write_atomic_json(&key_path, &key_doc)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        }

        let storage_path = directory.join(format!("storage-{i}"));
        fs::create_dir_all(&storage_path).map_err(|e| e.to_string())?;
        let obs_dir = directory.join(format!("observer-{i}"));
        observer_dirs.push(obs_dir.clone());

        let priv_cfg = NodePrivateConfig::new(i as AuthorityIndex, signer, storage_path.clone());
        let priv_path = directory.join(NodePrivateConfig::default_filename(i as AuthorityIndex));
        priv_cfg.print(&priv_path).map_err(|e| e.to_string())?;
        private_paths.push(priv_path);

        let net_addr: SocketAddr = format!("127.0.0.1:{}", 18500 + i).parse().unwrap();
        let met_addr: SocketAddr = format!("127.0.0.1:{}", 18700 + i).parse().unwrap();
        authorities.push(Authority::new(1, pk.clone()));
        identifiers.push(NodeIdentifier {
            public_key: pk,
            network_address: net_addr,
            metrics_address: met_addr,
        });
        inline_nodes.push(InlineNodeSpec {
            id: i as u32,
            network_address: net_addr,
            metrics_address: Some(met_addr),
            public_key: pk_hex,
            stake: 1,
            key_path,
            storage_path,
            observer_dir: obs_dir,
        });
    }

    let committee = Committee::new(authorities);
    let committee_path = directory.join(Committee::DEFAULT_FILENAME);
    committee
        .print(&committee_path)
        .map_err(|e| e.to_string())?;

    let mut params = NodeParameters::default();
    params.port_mode = PortMode::ExplicitSigned;
    params.enable_metrics_server = false;
    params.enable_synchronizer = false;
    params.reconnect_delay_min = Duration::from_millis(25);
    params.reconnect_delay_max = Duration::from_millis(75);
    let pub_cfg = NodePublicConfig {
        identifiers,
        parameters: params,
    };
    let public_config_path = directory.join(NodePublicConfig::DEFAULT_FILENAME);
    pub_cfg
        .print(&public_config_path)
        .map_err(|e| e.to_string())?;

    let mut client_params = ClientParameters::default();
    client_params.initial_delay = Duration::ZERO;
    client_params.batch_interval = Duration::from_millis(50);
    client_params.load = 40;
    client_params.dlgcoh01_workload = true;
    client_params.useful_bytes = Some(32);
    client_params.transaction_size = 72;
    let client_params_path = directory.join("client-parameters.yaml");
    client_params
        .print(&client_params_path)
        .map_err(|e| e.to_string())?;

    let sample_cfg = MysticetiConfig {
        schema: default_schema(),
        protocol: "mysticeti-c".to_owned(),
        benchmark_process: false,
        run_id: "00".repeat(32),
        nodes: inline_nodes,
        committee_path: Some(committee_path.clone()),
        public_config_path: Some(public_config_path.clone()),
        private_config_paths: private_paths,
        client_parameter_paths: vec![client_params_path.clone(); nodes],
        client_parameters_path: Some(client_params_path),
        per_authority_client_parameters: Vec::new(),
        client_override: ClientParametersOverride::default(),
        parameters_override: NodeParametersOverride::default(),
        observer_dirs,
        cohort_paths: Vec::new(),
        active: Some((0..nodes as u32).collect()),
        arm_path: None,
        duration_us: default_duration_us(),
        drain_us: default_drain_us(),
    };
    write_atomic_json(&directory.join("config.json"), &sample_cfg)?;

    Ok(json!({
        "protocol": "mysticeti-c",
        "nodes": nodes,
        "public_keys": public_keys,
        "committee_path": committee_path,
        "public_config_path": public_config_path,
    }))
}

fn evidence_configuration_sha256(config: &MysticetiConfig) -> Result<String, String> {
    let mut artifact_hashes = Vec::new();
    let files = config.committee_path.iter()
        .chain(config.public_config_path.iter())
        .chain(config.client_parameters_path.iter())
        .chain(config.client_parameter_paths.iter());
    for path in files {
        let file = File::open(path).map_err(|e| format!("read public configuration {}: {e}", path.display()))?;
        artifact_hashes.push(sha256_reader(file)?);
    }
    let encoded = serde_json::to_vec(&(config, artifact_hashes)).map_err(|e| e.to_string())?;
    Ok(sha256_hex(&encoded))
}

fn finalize_replica_receipt(
    config: &MysticetiConfig,
    id: u32,
    signer: &Signer,
    pubkeys: &[[u8; 32]],
    wal_path: &Path,
    obs_dir: &Path,
    tcp_written_bytes: u64,
    tcp_read_bytes: u64,
) -> Result<SignedReplicaLedger, String> {
    let wal_report = replay_wal_file(wal_path, pubkeys, None, DEFAULT_WAL_MAP_SIZE)?;
    let output_jsonl_path = obs_dir.join("output.jsonl");
    let output_jsonl_sha256 = if output_jsonl_path.exists() {
        sha256_reader(File::open(&output_jsonl_path).map_err(|e| e.to_string())?)?
    } else {
        sha256_hex(b"")
    };
    let body = ReplicaLedgerBody {
        configuration_sha256: evidence_configuration_sha256(config)?,
        schema: "mysticeti-c-ledger-v2".to_owned(),
        provenance: ProvenanceReceipt::default(),
        run_id: config.run_id.clone(),
        replica: id,
        public_key: hex::encode(signer.public_key().to_bytes()),
        wal_path: wal_path.to_string_lossy().into_owned(),
        wal_bytes: wal_report.boundary_bytes,
        wal_sha256: wal_report.wal_sha256,
        output_jsonl_sha256,
        committed_anchors: wal_report.committed_anchors,
        batches: wal_report.batches,
        outputs: wal_report.outputs,
        tcp_written_bytes,
        tcp_read_bytes,
    };
    let canonical = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let body_digest = sha256_bytes(&canonical);
    let sig = signer.sign_message(&body_digest);
    let signed = SignedReplicaLedger {
        body,
        body_sha256: hex::encode(body_digest),
        signature_hex: hex::encode(sig),
    };
    write_atomic_json(&obs_dir.join("ledger.json"), &signed)?;
    write_atomic_json(&obs_dir.join("final.json"), &signed)?;
    Ok(signed)
}

pub fn run(config: MysticetiConfig, id: u32) -> Result<(), String> {
    if config.benchmark_process {
        return exec_native_benchmark_process(&config, id);
    }
    let (committee, pubkeys) = config.committee_and_pubkeys()?;
    if (id as usize) >= committee.len() {
        return Err(format!("replica id {id} out of range {}", committee.len()));
    }
    let pub_cfg = config.build_public_config()?;
    let priv_cfg = config.build_private_config(id)?;
    let receipt_signer = priv_cfg.keypair.clone_signer();
    let wal_path = priv_cfg.wal();
    let obs_dir = config.observer_dir_for(id)?;
    fs::create_dir_all(&obs_dir).map_err(|e| e.to_string())?;

    if let Some(cohort) = config.cohort_paths.get(id as usize) {
        std::env::set_var("BENCHMARK_COHORT_PATH", cohort);
    }

    let is_active = config
        .active
        .as_ref()
        .map(|a| a.contains(&id))
        .unwrap_or(true);

    write_atomic_json(
        &obs_dir.join("ready.json"),
        &json!({
            "schema": 1,
            "protocol": "mysticeti-c",
            "run_id": config.run_id,
            "id": id,
            "active": is_active,
            "pid": std::process::id(),
            "ready_us": monotonic_us(),
        }),
    )?;

    let freeze_us = if let Some(arm_path) = &config.arm_path {
        let guard = monotonic_us() + 120_000_000;
        while !arm_path.is_file() {
            if monotonic_us() >= guard {
                return Err("timed out waiting for arm_path".into());
            }
            thread::sleep(Duration::from_millis(2));
        }
        let arm: ArmDocument = serde_json::from_slice(
            &fs::read(arm_path).map_err(|e| format!("read arm_path: {e}"))?,
        )
        .map_err(|e| e.to_string())?;
        if arm.run_id != config.run_id {
            return Err("arm.run_id does not match config.run_id".into());
        }
        wait_until_us(arm.epoch_us);
        arm.freeze_us
    } else {
        monotonic_us() + config.duration_us + config.drain_us
    };

    if !is_active {
        // Inactive / silent leader neither binds consensus traffic nor signs/votes.
        File::create(obs_dir.join("output.jsonl")).map_err(|e| e.to_string())?;
        File::create(&wal_path).map_err(|e| e.to_string())?;
        wait_until_us(freeze_us);
        finalize_replica_receipt(
            &config,
            id,
            &receipt_signer,
            &pubkeys,
            &wal_path,
            &obs_dir,
            0,
            0,
        )?;
        return Ok(());
    }

    let mut client_params = config.build_client_parameters(id)?;
    if client_params.max_transactions.is_none() && config.duration_us > 0 {
        let planned = ((client_params.load as u128 * config.duration_us as u128) / 1_000_000)
            .max(1) as u64;
        client_params.max_transactions = Some(planned);
    }

    let output_file = File::create(obs_dir.join("output.jsonl")).map_err(|e| e.to_string())?;
    let state = Arc::new(Mutex::new(RecordedObserverState::default()));
    let run_id_clone = config.run_id.clone();
    let state_clone = state.clone();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;

    let (tcp_written, tcp_read) = rt.block_on(async move {
        let validator = CustomValidator::start_with_observer(
            id as AuthorityIndex,
            committee,
            pub_cfg,
            priv_cfg,
            client_params,
            None,
            None,
            move |_c, _tx_time, _m| RecordingCommitObserver {
                run_id: run_id_clone,
                linearizer: Linearizer::new(),
                writer: Some(BufWriter::new(output_file)),
                state: state_clone,
            },
        )
        .await
        .map_err(|e| format!("start Mysticeti-C validator {id}: {e}"))?;

        let now = monotonic_us();
        if freeze_us > now {
            tokio::time::sleep(Duration::from_micros(freeze_us - now)).await;
        }
        let written = validator.metrics().benchmark_tcp_written_bytes.get();
        let read = validator.metrics().benchmark_tcp_read_bytes.get();
        let _syncer = validator.stop().await;
        Ok::<(u64, u64), String>((written, read))
    })?;

    finalize_replica_receipt(
        &config,
        id,
        &receipt_signer,
        &pubkeys,
        &wal_path,
        &obs_dir,
        tcp_written,
        tcp_read,
    )?;
    Ok(())
}

/// Run an in-process wire-framed (`MeteredStream<DuplexStream>`) Mysticeti-C cluster,
/// writing real native WALs, `output.jsonl`, and signed `ledger.json` / `archive.json`.
pub async fn run_duplex_framed_cluster(
    config: &MysticetiConfig,
    run_duration: Duration,
) -> Result<Vec<SignedReplicaLedger>, String> {
    let (committee, pubkeys) = config.committee_and_pubkeys()?;
    let pub_cfg = config.build_public_config()?;
    let n = committee.len();
    let active_set: HashSet<usize> = match &config.active {
        Some(list) => list.iter().map(|&x| x as usize).collect(),
        None => (0..n).collect(),
    };

    let mut metrics_vec = Vec::with_capacity(n);
    for _ in 0..n {
        let reg = prometheus::Registry::new();
        let (m, _) = Metrics::new(&reg, Some(&committee));
        metrics_vec.push(m);
    }
    let mut networks: Vec<Option<Network>> = Network::from_duplex_mesh(
        n,
        &pub_cfg.parameters,
        &metrics_vec,
        Some(&active_set),
    )
    .into_iter()
    .map(Some)
    .collect();

    let mut running = Vec::new();
    let mut signers_and_dirs = Vec::new();
    for i in 0..n {
        let id = i as u32;
        let priv_cfg = config.build_private_config(id)?;
        let signer = priv_cfg.keypair.clone_signer();
        let wal_path = priv_cfg.wal();
        let obs_dir = config.observer_dir_for(id)?;
        fs::create_dir_all(&obs_dir).map_err(|e| e.to_string())?;
        let output_file = File::create(obs_dir.join("output.jsonl")).map_err(|e| e.to_string())?;

        if !active_set.contains(&i) {
            File::create(&wal_path).map_err(|e| e.to_string())?;
            signers_and_dirs.push((id, signer, wal_path, obs_dir, None));
            continue;
        }

        let client_params = config.build_client_parameters(id)?;
        let state = Arc::new(Mutex::new(RecordedObserverState::default()));
        let run_id_clone = config.run_id.clone();
        let validator = CustomValidator::start_with_observer(
            id as AuthorityIndex,
            committee.clone(),
            pub_cfg.clone(),
            priv_cfg,
            client_params,
            Some(metrics_vec[i].clone()),
            networks[i].take(),
            move |_c, _t, _m| RecordingCommitObserver {
                run_id: run_id_clone,
                linearizer: Linearizer::new(),
                writer: Some(BufWriter::new(output_file)),
                state,
            },
        )
        .await
        .map_err(|e| format!("start duplex validator {id}: {e}"))?;
        running.push((id, validator));
        signers_and_dirs.push((id, signer, wal_path, obs_dir, Some(i)));
    }

    tokio::time::sleep(run_duration).await;

    let mut byte_stats = BTreeMap::new();
    for (id, validator) in running {
        let w = validator.metrics().benchmark_tcp_written_bytes.get();
        let r = validator.metrics().benchmark_tcp_read_bytes.get();
        let _ = validator.stop().await;
        byte_stats.insert(id, (w, r));
    }

    let mut ledgers = Vec::with_capacity(n);
    for (id, signer, wal_path, obs_dir, _) in signers_and_dirs {
        let (w, r) = byte_stats.get(&id).copied().unwrap_or((0, 0));
        let signed = finalize_replica_receipt(
            &config,
            id,
            &signer,
            &pubkeys,
            &wal_path,
            &obs_dir,
            w,
            r,
        )?;
        ledgers.push(signed);
    }
    Ok(ledgers)
}

fn exec_native_benchmark_process(config: &MysticetiConfig, id: u32) -> Result<(), String> {
    let idx = id as usize;
    let committee_path = config
        .committee_path
        .as_ref()
        .ok_or("benchmark_process requires committee_path")?;
    let public_config_path = config
        .public_config_path
        .as_ref()
        .ok_or("benchmark_process requires public_config_path")?;
    let private_config_path = config
        .private_config_paths
        .get(idx)
        .ok_or("benchmark_process requires private_config_paths[id]")?;
    let client_params_path = config
        .client_parameter_paths
        .get(idx)
        .or(config.client_parameters_path.as_ref())
        .ok_or("benchmark_process requires client_parameter_paths[id] or client_parameters_path")?;

    let exe = std::env::current_exe().map_err(|e| format!("locate Mysticeti-C CLI: {e}"))?;
    let sibling = exe.parent().ok_or("missing CLI parent directory")?.join("mysticeti-c-native");
    let metadata = fs::symlink_metadata(&sibling)
        .map_err(|e| format!("expected installed native sibling {}: {e}", sibling.display()))?;
    if !metadata.is_file() {
        return Err(format!("native sibling is not a regular file: {}", sibling.display()));
    }

    let mut cmd = std::process::Command::new(&sibling);
    cmd.arg("run")
        .arg("--authority")
        .arg(id.to_string())
        .arg("--committee-path")
        .arg(committee_path)
        .arg("--public-config-path")
        .arg(public_config_path)
        .arg("--private-config-path")
        .arg(private_config_path)
        .arg("--client-parameters-path")
        .arg(client_params_path);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        return Err(format!("exec {} failed: {err}", sibling.display()));
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status().map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("mysticeti-c-native exited with {status}"))
        }
    }
}

pub fn verify_workload_ledger(
    config: &MysticetiConfig,
    ledger: &SignedReplicaLedger,
) -> Result<Value, String> {
    if ledger.body.schema != "mysticeti-c-ledger-v2" {
        return Err(format!("unexpected ledger schema {}", ledger.body.schema));
    }
    if ledger.body.run_id != config.run_id {
        return Err("ledger run_id mismatch against configuration".into());
    }
    let (committee, pubkeys) = config.committee_and_pubkeys()?;
    let id = ledger.body.replica;
    if (id as usize) >= committee.len() {
        return Err("ledger replica outside committee".into());
    }
    if ledger.body.configuration_sha256 != evidence_configuration_sha256(config)? {
        return Err("signed ledger configuration digest mismatch".into());
    }
    let expected_pk = pubkeys[id as usize];
    if ledger.body.public_key != hex::encode(expected_pk) {
        return Err("ledger public_key mismatch against committee".into());
    }

    let canonical = serde_json::to_vec(&ledger.body).map_err(|e| e.to_string())?;
    let body_digest = sha256_bytes(&canonical);
    if hex::encode(body_digest) != ledger.body_sha256 {
        return Err("ledger body_sha256 mismatch".into());
    }
    let sig_vec = hex::decode(&ledger.signature_hex).map_err(|e| e.to_string())?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "ledger signature must be 64 bytes".to_owned())?;
    let pk = PublicKey::try_from_bytes(expected_pk).map_err(|e| e.to_string())?;
    pk.verify_message(&body_digest, &sig_bytes)
        .map_err(|e| format!("invalid replica ledger signature: {e}"))?;

    let journal = config.observer_dir_for(id)?.join("output.jsonl");
    let actual = sha256_reader(File::open(&journal).map_err(|e| format!("read {}: {e}", journal.display()))?)?;
    if actual != ledger.body.output_jsonl_sha256 {
        return Err("output journal differs from signed ledger digest".into());
    }

    // Independently replay the referenced binary native WAL!
    let wal_path = Path::new(&ledger.body.wal_path);
    let wal_report = replay_wal_file(
        wal_path,
        &pubkeys,
        Some(ledger.body.wal_bytes),
        DEFAULT_WAL_MAP_SIZE,
    )?;
    if wal_report.wal_sha256 != ledger.body.wal_sha256 {
        return Err("WAL SHA-256 differs from signed ledger receipt".into());
    }
    if wal_report.committed_anchors != ledger.body.committed_anchors
        || wal_report.batches != ledger.body.batches
        || wal_report.outputs != ledger.body.outputs
    {
        return Err("independent WAL replay outputs/batches differ from signed ledger".into());
    }

    Ok(json!({
        "status": "verified",
        "protocol": "mysticeti-c",
        "run_id": ledger.body.run_id,
        "replica": id,
        "wal_sha256": wal_report.wal_sha256,
        "native_blocks_verified": wal_report.native_blocks_verified,
        "committed_anchors": wal_report.committed_anchors.len(),
        "batches": wal_report.batches.len(),
        "outputs": wal_report.outputs.len(),
        "tcp_written_bytes": ledger.body.tcp_written_bytes,
    }))
}

pub fn verify_workload_archive(config: &MysticetiConfig, index_path: &Path) -> Result<Value, String> {
    let bytes = serde_json::to_vec(config).map_err(|e| e.to_string())?;
    verify_workload_archive_with_config_digest(config, index_path, &sha256_hex(&bytes))
}

pub(crate) fn verify_workload_archive_with_config_digest(
    config: &MysticetiConfig,
    index_path: &Path,
    configuration_digest: &str,
) -> Result<Value, String> {
    let raw = fs::read(index_path).map_err(|e| e.to_string())?;
    if raw.len() > 4 * 1024 * 1024 {
        return Err("archive index exceeds 4 MiB".into());
    }
    let index: ArchiveIndex = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if let Some(expected) = &index.config_sha256 {
        if expected != configuration_digest {
            return Err("archive index configuration byte hash mismatch".into());
        }
    }
    if index.schema != "mysticeti-c-archive-v1" {
        return Err(format!("unexpected archive schema {}", index.schema));
    }
    if index.run_id != config.run_id {
        return Err("archive run_id mismatch".into());
    }
    let (committee, _) = config.committee_and_pubkeys()?;
    let n = committee.len() as u32;
    let active: Vec<u32> = config.active.clone().unwrap_or_else(|| (0..n).collect());
    let observed: HashSet<u32> = index.observers.iter().copied().collect();
    if active.is_empty() || active.iter().any(|id| *id >= n || !observed.contains(id))
        || active.iter().collect::<HashSet<_>>().len() != active.len()
        || observed.len() != index.observers.len() || observed.iter().any(|id| *id >= n)
    {
        return Err("archive must include each active observer once and only valid committee ids".into());
    }

    let mut observer_summaries = serde_json::Map::new();
    let mut batch_sequences: Vec<(u32, Vec<String>)> = Vec::new();
    let mut request_sequences: Vec<(u32, Vec<String>)> = Vec::new();

    for &obs_id in &index.observers {
        let ledger_path = if let Some(p) = index.ledger_paths.get(&obs_id.to_string()) {
            p.clone()
        } else {
            config.observer_dir_for(obs_id)?.join("ledger.json")
        };
        let signed: SignedReplicaLedger = serde_json::from_slice(
            &fs::read(&ledger_path).map_err(|e| format!("read {}: {e}", ledger_path.display()))?,
        )
        .map_err(|e| e.to_string())?;
        if signed.body.replica != obs_id {
            return Err(format!("index observer {obs_id} does not match signed authority {}", signed.body.replica));
        }
        let summary = verify_workload_ledger(config, &signed)?;
        let is_active = config
            .active
            .as_ref()
            .map(|a| a.contains(&obs_id))
            .unwrap_or(true);
        if is_active {
            batch_sequences.push((
                obs_id,
                signed
                    .body
                    .batches
                    .iter()
                    .map(|b| b.exact_batch_id.clone())
                    .collect(),
            ));
            request_sequences.push((
                obs_id,
                signed
                    .body
                    .outputs
                    .iter()
                    .map(|o| o.request_id.clone())
                    .collect(),
            ));
        }
        observer_summaries.insert(obs_id.to_string(), summary);
    }

    // Verify cross-replica common-prefix safety across all active observers!
    let common_batches = if let Some((_, longest)) =
        batch_sequences.iter().max_by_key(|(_, seq)| seq.len())
    {
        let min_len = batch_sequences
            .iter()
            .map(|(_, seq)| seq.len())
            .min()
            .unwrap_or(0);
        for (obs_id, seq) in &batch_sequences {
            if &longest[..seq.len()] != seq.as_slice() {
                return Err(format!(
                    "Mysticeti-C safety violation: observer {obs_id} batch prefix diverges"
                ));
            }
        }
        min_len
    } else {
        0
    };

    let common_requests = if let Some((_, longest)) =
        request_sequences.iter().max_by_key(|(_, seq)| seq.len())
    {
        let min_len = request_sequences
            .iter()
            .map(|(_, seq)| seq.len())
            .min()
            .unwrap_or(0);
        for (obs_id, seq) in &request_sequences {
            if &longest[..seq.len()] != seq.as_slice() {
                return Err(format!(
                    "Mysticeti-C safety violation: observer {obs_id} ordered request prefix diverges"
                ));
            }
        }
        min_len
    } else {
        0
    };

    Ok(json!({
        "status": "verified",
        "protocol": "mysticeti-c",
        "run_id": index.run_id,
        "verified_observers": index.observers,
        "common_batch_prefix_length": common_batches,
        "common_request_prefix_length": common_requests,
        "observers": observer_summaries,
    }))
}
