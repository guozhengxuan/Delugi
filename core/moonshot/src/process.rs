//! Local process runner, monotonic epoch/freeze lifecycle, authenticated TCP & in-memory
//! execution, signed observer evidence, and independent archive/ledger verification for
//! Commit Moonshot (`--protocol commit-moonshot`).

use crate::{
    consensus::{
        CommitProof, CommittedBlockEvent, MoonshotEngine, OutboundEnvelope, OutboundTarget,
        ProposalBudget, ProposalSelection, StepOutcome,
    },
    dissemination::{Dissemination, Forwarder, ForwardingStats, Layout},
    provenance::MoonshotProvenance,
    transport::{
        InMemoryAuthenticatedEndpoint, MoonshotChannel, MoonshotEndpoint, MoonshotWireAuth,
        FRAME_OVERHEAD_BYTES, MAX_PAYLOAD_BYTES,
    },
    types::{
        hex_decode, hex_decode_32, hex_encode, sha256, Block, CommitQC, Committee, Digest, NodeId,
        PrepareQC, Sig64, TimeoutCertificate, ValidatorKeypair, View, WireMessage,
    },
};
use serde::{ser::SerializeSeq, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use shared_network::{TransportConfig, TransportSettings};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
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

fn sleep_until_us(target_us: u64) {
    loop {
        let now = monotonic_us();
        if now >= target_us {
            break;
        }
        thread::sleep(Duration::from_micros((target_us - now).min(1_000)));
    }
}

fn write_atomic_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("pending");
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let f = options
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    // Buffer evidence bytes. One write per JSON token is costly for inline payloads.
    let mut f = BufWriter::new(f);
    serde_json::to_writer(&mut f, value).map_err(|e| e.to_string())?;
    f.write_all(b"\n").map_err(|e| e.to_string())?;
    f.flush().map_err(|e| e.to_string())?;
    f.get_ref().sync_all().map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

// Hash exactly the durable bytes, including delimiters and trailing newlines.
// All validators can enter finalization at once on a single host.
pub(crate) fn file_sha256(path: &Path) -> Result<String, String> {
    let mut reader = BufReader::with_capacity(128 * 1024, File::open(path).map_err(|e| e.to_string())?);
    let mut hash = Sha256::new();
    loop {
        let bytes = reader.fill_buf().map_err(|e| e.to_string())?;
        if bytes.is_empty() {
            return Ok(hex_encode(&hash.finalize()));
        }
        hash.update(bytes);
        let count = bytes.len();
        reader.consume(count);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeKeyDocument {
    pub id: NodeId,
    pub public_key: String,
    pub secret_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MoonshotNodeEntry {
    pub id: NodeId,
    pub address: SocketAddr,
    pub public_key: String,
    pub key_path: PathBuf,
    pub ingress_path: PathBuf,
    #[serde(default)]
    pub ingress_sha256: String,
    pub observer_dir: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MoonshotConfig {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub run_id: String,
    pub nodes: Vec<MoonshotNodeEntry>,
    pub active: Vec<NodeId>,
    pub arm_path: PathBuf,
    #[serde(default = "default_delta_ms")]
    pub delta_ms: u64,
    #[serde(default = "default_view_timeout_multiplier")]
    pub view_timeout_multiplier: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_block_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_block_txs: Option<usize>,
    #[serde(default, skip_serializing_if = "Dissemination::is_local")]
    pub dissemination: Dissemination,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_interval_ms: Option<u64>,
    #[cfg(feature = "simpleit-lanes")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<crate::lane::LaneConfig>,
    #[serde(default = "default_useful_bytes")]
    pub useful_bytes: usize,
    #[serde(default = "default_duration_us")]
    pub duration_us: u64,
    #[serde(default = "default_drain_us")]
    pub drain_us: u64,
    #[serde(default = "default_total_rate")]
    pub total_rate: u64,
    #[serde(default)]
    pub transport: TransportConfig,
    #[serde(default = "default_max_wire_bytes")]
    pub max_wire_bytes: usize,
}

fn default_schema() -> String {
    "commit-moonshot-local-v1".to_owned()
}
fn default_protocol() -> String {
    "commit-moonshot".to_owned()
}
fn default_delta_ms() -> u64 {
    100
}
fn default_view_timeout_multiplier() -> u64 {
    3
}
fn default_useful_bytes() -> usize {
    32
}
fn default_duration_us() -> u64 {
    1_000_000
}
fn default_drain_us() -> u64 {
    1_500_000
}
fn default_total_rate() -> u64 {
    100
}
fn default_max_wire_bytes() -> usize {
    4 * 1024 * 1024
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArmFile {
    pub run_id: String,
    pub epoch_us: u64,
    #[serde(default)]
    pub measurement_end_us: u64,
    pub freeze_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IngressRow {
    pub origin: u32,
    pub sequence: u64,
    pub offset_us: u64,
    pub request_id: String,
    pub payload_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputRow {
    pub run_id: String,
    pub ordinal: u64,
    pub view: View,
    pub block_id: String,
    pub request_ids: Vec<String>,
    pub observed_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<ProposalSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validated_proposal_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_us: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommittedEvidenceRecord<B = Block, P = CommitProof> {
    pub ordinal: u64,
    pub block_id: String,
    pub block: B,
    pub raw_block_bincode_hex: String,
    pub proof: P,
    pub raw_proof_bincode_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetainedEvidenceArchive<Records = Vec<CommittedEvidenceRecord>> {
    pub schema: String,
    pub run_id: String,
    pub observer: NodeId,
    pub committee_public_keys: Vec<String>,
    pub genesis_id: String,
    pub committed_blocks: Records,
    pub retained_prepare_qcs: Vec<PrepareQC>,
    pub retained_commit_qcs: Vec<CommitQC>,
    pub retained_timeout_certificates: Vec<TimeoutCertificate>,
}

// Same v1 schema as the owned replay structures. Generate the redundant raw
// encodings only while serializing their record, after the timed interval.
struct EvidenceRecords<'a>(&'a [(Block, CommitProof)]);

impl Serialize for EvidenceRecords<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;
        let mut records = serializer.serialize_seq(Some(self.0.len()))?;
        for (ordinal, (block, proof)) in self.0.iter().enumerate() {
            records.serialize_element(&CommittedEvidenceRecord {
                ordinal: ordinal as u64,
                block_id: hex_encode(&block.id),
                raw_block_bincode_hex: hex_encode(&bincode::serialize(block).map_err(S::Error::custom)?),
                raw_proof_bincode_hex: hex_encode(&proof.encode_bincode().map_err(S::Error::custom)?),
                block,
                proof,
            })?;
        }
        records.end()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofClassCounts {
    pub explicit: u64,
    pub chained: u64,
    pub ancestor_of_explicit: u64,
    pub ancestor_of_chained: u64,
}

impl ProofClassCounts {
    fn record(&mut self, proof: &CommitProof) {
        match proof {
            CommitProof::Explicit { .. } => self.explicit += 1,
            CommitProof::Chained { .. } => self.chained += 1,
            CommitProof::AncestorOfExplicit { .. } => self.ancestor_of_explicit += 1,
            CommitProof::AncestorOfChained { .. } => self.ancestor_of_chained += 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcSummary {
    pub view: View,
    pub signers: Vec<NodeId>,
    pub highest_locked_view: View,
}

impl From<&TimeoutCertificate> for TcSummary {
    fn from(tc: &TimeoutCertificate) -> Self {
        Self {
            view: tc.view,
            signers: tc.timeouts.iter().map(|t| t.voter).collect(),
            highest_locked_view: tc.highest_qc().view,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficSample {
    pub target_us: u64,
    pub sample_start_us: u64,
    pub sample_end_us: u64,
    pub counters: shared_network::TransportSnapshot<MoonshotChannel>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Measurements {
    // Exactly the accepted prefix of the signed configuration's ingress file.
    pub admitted_us: Vec<u64>,
    pub traffic_windows: BTreeMap<String, TrafficSample>,
    // Keep the exact signed representation of older receipts when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_timing: Option<BTreeMap<String, Vec<u64>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarding: Option<ForwardingStats>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FinalReceiptBody {
    pub schema: String,
    pub provenance: MoonshotProvenance,
    pub run_id: String,
    pub observer: NodeId,
    pub active: bool,
    pub public_key: String,
    pub config_sha256: String,
    pub arm_sha256: String,
    pub output_sha256: String,
    pub evidence_sha256: String,
    pub blocks: u64,
    pub unique_requests: u64,
    pub proof_counts: ProofClassCounts,
    pub timeout_certificates: Vec<TcSummary>,
    pub finalized_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurements: Option<Measurements>,
    #[cfg(feature = "simpleit-lanes")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane_metrics: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedFinalReceipt {
    pub body: FinalReceiptBody,
    pub body_sha256: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchiveVerifyIndex {
    pub schema: String,
    pub run_id: String,
    #[serde(default)]
    pub config_sha256: String,
    #[serde(default)]
    pub arm_sha256: String,
    pub observers: Vec<NodeId>,
}

impl MoonshotConfig {
    pub fn proposal_budget(&self) -> Result<ProposalBudget, String> {
        // A scheduled request has a 52-byte identity and a bincode u64 length.
        self.budget_for_entry(self.useful_bytes.saturating_add(60))
    }

    fn budget_for_entry(&self, item: usize) -> Result<ProposalBudget, String> {
        let n = self.nodes.len();
        // Largest fallback envelope: fixed fields, lock QC and n timeouts,
        // each with a high QC. Forwarded certificates may have all n votes.
        let reserve = 252 + 212 * n + 76 * n * n;
        if !(64 * 1024..=MAX_PAYLOAD_BYTES).contains(&self.max_wire_bytes) {
            return Err("Moonshot max_wire_bytes outside transport limits".into());
        }
        let available = self.max_wire_bytes.saturating_sub(reserve);
        match (self.max_block_txs, self.max_block_bytes) {
            (Some(_), Some(_)) => Err("select only one of max_block_bytes and max_block_txs".into()),
            (Some(count), _) if count == 0 || count > available / item => {
                Err("max_block_txs must be positive and fit the fallback wire budget".into())
            }
            (Some(count), None) => Ok(ProposalBudget::Transactions(count)),
            (None, bytes) => {
                let limit = bytes.unwrap_or(1024 * 1024);
                if limit < item || limit > available {
                    return Err(format!("max_block_bytes must be in {item}..={available}"));
                }
                Ok(ProposalBudget::SerializedBytes(limit))
            }
        }
    }

    pub fn build_committee(&self) -> Result<Committee, String> {
        self.proposal_budget()?;
        Layout::from_config(self)?;
        #[cfg(feature = "simpleit-lanes")]
        crate::lane::validate_config(self)?;
        let mut pks = Vec::with_capacity(self.nodes.len());
        for (idx, n) in self.nodes.iter().enumerate() {
            if n.id as usize != idx {
                return Err("nodes must be ordered 0..N-1".into());
            }
            pks.push(hex_decode_32(&n.public_key)?);
        }
        Committee::new(pks)
    }

    pub fn view_timeout_us(&self) -> u64 {
        self.delta_ms
            .max(1)
            .saturating_mul(self.view_timeout_multiplier.max(1))
            .saturating_mul(1_000)
    }
}

pub fn keygen(directory: &Path, nodes: usize) -> Result<Value, String> {
    Committee::fault_bound(nodes)?;
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let mut public_keys = Vec::with_capacity(nodes);
    for i in 0..nodes {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
        let kp = ValidatorKeypair::from_seed(i as NodeId, seed)?;
        let pk_hex = hex_encode(&kp.public_bytes());
        let sk_hex = hex_encode(&kp.secret_bytes());
        let key_path = directory.join(format!("node-{i}.json"));
        write_atomic_json(
            &key_path,
            &NodeKeyDocument {
                id: i as NodeId,
                public_key: pk_hex.clone(),
                secret_key: sk_hex,
            },
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        public_keys.push(pk_hex);
    }
    #[cfg(feature = "simpleit-lanes")]
    if std::env::var("MOONSHOT_SIMPLEIT_DEALER").as_deref() == Ok("1") {
        let members = public_keys.iter().map(|k| hex_decode_32(k)).collect::<Result<Vec<_>,_>>()?;
        crate::lane_auth::generate(directory, &members)?;
    }
    Ok(json!({ "public_keys": public_keys }))
}

fn load_keypair(node: &MoonshotNodeEntry) -> Result<ValidatorKeypair, String> {
    let raw = fs::read(&node.key_path)
        .map_err(|e| format!("read key_path {}: {e}", node.key_path.display()))?;
    let doc: NodeKeyDocument = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if doc.id != node.id {
        return Err("key_path node id mismatch".into());
    }
    let seed = hex_decode_32(&doc.secret_key)?;
    let kp = ValidatorKeypair::from_seed(node.id, seed)?;
    if hex_encode(&kp.public_bytes()) != node.public_key {
        return Err("key_path public key does not match config node public_key".into());
    }
    Ok(kp)
}

fn load_ingress(node: &MoonshotNodeEntry) -> Result<Vec<(u64, Vec<u8>)>, String> {
    if !node.ingress_path.exists() {
        if !node.ingress_sha256.is_empty() {
            return Err(format!(
                "missing declared ingress_path {}",
                node.ingress_path.display()
            ));
        }
        return Ok(Vec::new());
    }
    let raw = fs::read(&node.ingress_path).map_err(|e| e.to_string())?;
    if !node.ingress_sha256.is_empty() && hex_encode(&sha256(&raw)) != node.ingress_sha256 {
        return Err("ingress_path SHA-256 mismatch against config".into());
    }
    let mut items = Vec::new();
    let mut previous_offset = 0;
    for (lineno, line) in BufReader::new(&raw[..]).lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let row: IngressRow = serde_json::from_str(&line)
            .map_err(|e| format!("ingress line {}: {e}", lineno + 1))?;
        if row.origin != node.id || row.sequence != items.len() as u64 || row.offset_us < previous_offset {
            return Err("ingress requires ordered contiguous local sequences".into());
        }
        previous_offset = row.offset_us;
        let payload = hex_decode(&row.payload_hex)?;
        if hex_encode(&sha256(&payload)) != row.request_id {
            return Err(format!(
                "ingress line {} request_id != SHA256(payload)",
                lineno + 1
            ));
        }
        items.push((row.offset_us, payload));
    }
    Ok(items)
}

fn admit_due(
    engine: &mut MoonshotEngine,
    schedule: &mut [(u64, Vec<u8>)],
    arm: &ArmFile,
    admitted_us: &mut Vec<u64>,
    now: u64,
    #[cfg(feature = "simpleit-lanes")] lanes: &mut Option<crate::lane::Pool>,
    mut forwarding: Option<&mut Forwarder>,
    ep: &mut MoonshotEndpoint,
) -> Result<(), String> {
    if now >= arm.measurement_end_us {
        return Ok(());
    }
    while let Some((offset, bytes)) = schedule.get_mut(admitted_us.len()) {
        if arm.epoch_us.saturating_add(*offset) > now {
            break;
        }
        // Retain the original bytes only until successful local admission.
        // Never expose an upcoming or expired request to another leader.
        #[cfg(feature = "simpleit-lanes")]
        if let Some(pool) = lanes {
            // Leave the due request on the schedule until there is room.
            // No admission timestamp or output credit for refused work.
            if pool.full() {
                break;
            }
            let accepted = monotonic_us();
            if accepted >= arm.measurement_end_us {
                break;
            }
            pool.queue.push_back((accepted, std::mem::take(bytes)));
            pool.peak_queued = pool.peak_queued.max(pool.queue.len());
            admitted_us.push(accepted);
            continue;
        }
        let tx = if forwarding.is_some() { bytes.clone() } else { std::mem::take(bytes) };
        let admitted = engine.enqueue_if(tx, || {
            let accepted = monotonic_us();
            (accepted < arm.measurement_end_us).then_some(accepted)
        });
        match admitted {
            Some(at) => {
                admitted_us.push(at);
                if let Some(sender) = forwarding.as_deref_mut() {
                    sender.admitted(&std::mem::take(bytes), at, ep)?;
                }
            }
            None if monotonic_us() >= arm.measurement_end_us => break,
            None => return Err("duplicate Moonshot workload request".into()),
        }
    }
    Ok(())
}

fn sample_traffic(
    samples: &mut BTreeMap<String, TrafficSample>,
    ep: &MoonshotEndpoint,
    phase: &str,
    target_us: u64,
) {
    let sample_start_us = monotonic_us();
    if let Some(counters) = ep.snapshot() {
        samples.insert(phase.to_owned(), TrafficSample {
            target_us,
            sample_start_us,
            sample_end_us: monotonic_us(),
            counters,
        });
    }
}

fn wait_for_arm(arm_path: &Path, expected_run_id: &str) -> Result<(ArmFile, String), String> {
    let deadline = monotonic_us() + 180_000_000;
    while !arm_path.is_file() {
        if monotonic_us() >= deadline {
            return Err(format!("timed out waiting for arm_path {}", arm_path.display()));
        }
        thread::sleep(Duration::from_millis(2));
    }
    let raw = fs::read(arm_path).map_err(|e| e.to_string())?;
    let arm: ArmFile = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if arm.run_id != expected_run_id {
        return Err("arm.run_id does not match config.run_id".into());
    }
    if arm.freeze_us <= arm.epoch_us {
        return Err("arm.freeze_us must exceed arm.epoch_us".into());
    }
    Ok((arm, hex_encode(&sha256(&raw))))
}

fn dispatch_outbound(
    self_id: NodeId,
    committee_size: usize,
    endpoint: &mut MoonshotEndpoint,
    envelopes: &[OutboundEnvelope],
) -> Result<(), String> {
    for env in envelopes {
        let channel = MoonshotChannel::for_message(&env.message);
        let bytes = bincode::serialize(&env.message).map_err(|e| e.to_string())?;
        match env.target {
            OutboundTarget::Broadcast => {
                for peer in 0..committee_size as NodeId {
                    if peer != self_id {
                        endpoint.send(peer, channel, bytes.clone())?;
                    }
                }
            }
            OutboundTarget::Peer(peer) => {
                if peer != self_id && (peer as usize) < committee_size {
                    endpoint.send(peer, channel, bytes)?;
                }
            }
        }
    }
    Ok(())
}

fn record_committed_events(
    run_id: &str,
    committed: Vec<CommittedBlockEvent>,
    proof_counts: &mut ProofClassCounts,
    evidence_records: &mut Vec<(Block, CommitProof)>,
    #[cfg(feature = "simpleit-lanes")] lanes: &mut Option<crate::lane::Pool>,
    output_writer: &mut BufWriter<File>,
) -> Result<(), String> {
    #[cfg(feature = "simpleit-lanes")]
    let committed = match lanes {
        Some(pool) => pool.expand(committed)?,
        None => committed,
    };
    if committed.is_empty() {
        return Ok(());
    }
    // Preserve the existing output endpoint. The engine has verified the proof,
    // delivered all block bodies and applied transaction hashes. The following
    // loop only prepares diagnostic identifiers and serialized evidence.
    let observed_us = monotonic_us();
    for ev in committed {
        proof_counts.record(&ev.proof);
        let row = OutputRow {
            run_id: run_id.to_owned(),
            ordinal: evidence_records.len() as u64,
            view: ev.block.view,
            block_id: hex_encode(&ev.block.id),
            request_ids: ev.transaction_ids.iter().map(|h| hex_encode(h)).collect(),
            observed_us,
            selection: ev.selection,
            proposal_us: ev.proposal_us,
            validated_proposal_us: ev.validated_proposal_us,
            commit_us: ev.commit_us,
        };
        serde_json::to_writer(&mut *output_writer, &row).map_err(|e| e.to_string())?;
        output_writer.write_all(b"\n").map_err(|e| e.to_string())?;
        // Keep the same unmodified bodies and proofs. Redundant archive
        // encodings are only consumed after shutdown and can be large.
        evidence_records.push((ev.block, ev.proof));
    }
    output_writer.flush().map_err(|e| e.to_string())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_replica_with_endpoint(
    config: &MoonshotConfig,
    config_sha256: &str,
    id: NodeId,
    committee: Committee,
    keypair: ValidatorKeypair,
    mut endpoint: Option<MoonshotEndpoint>,
) -> Result<SignedFinalReceipt, String> {
    let node_entry = config
        .nodes
        .get(id as usize)
        .ok_or("replica id out of bounds")?;
    fs::create_dir_all(&node_entry.observer_dir).map_err(|e| e.to_string())?;
    let is_active = config.active.contains(&id);

    let mut ingress_schedule = if is_active {
        load_ingress(node_entry)?
    } else {
        Vec::new()
    };
    #[cfg(feature = "simpleit-lanes")]
    let mut lanes = if config.dissemination == Dissemination::Simpleit {
        crate::lane::initialize(config, Some(id))?;
        let layout = Layout::from_config(config)?.ok_or("missing lane schedule")?;
        layout.validate_schedule(id, &ingress_schedule)?;
        let mut pool = crate::lane::Pool::new(config, &committee, id, Some(keypair.clone()))?;
        pool.start_verifiers()?;
        Some(pool)
    } else {
        None
    };
    let mut forwarding = if is_active && config.dissemination == Dissemination::Shared {
        Layout::from_config(config)?.map(|layout| {
            layout.validate_schedule(id, &ingress_schedule)?;
            Ok::<_, String>(Forwarder::new(layout, id, committee.n))
        }).transpose()?
    } else {
        None
    };
    // Hand-written ingress can differ from the campaign's declared item size.
    // Even the legacy count limit must leave room for the largest entries.
    let largest_payload = ingress_schedule.iter().map(|(_, tx)| tx.len()).max().unwrap_or(0);
    let budget = config.budget_for_entry(largest_payload + std::mem::size_of::<u64>())?;

    write_atomic_json(
        &node_entry.observer_dir.join("ready.json"),
        &json!({
            "schema": 1,
            "protocol": "commit-moonshot",
            "run_id": config.run_id,
            "id": id,
            "active": is_active,
            "pid": std::process::id(),
            "ready_us": monotonic_us(),
        }),
    )?;

    let (arm, arm_sha256) = wait_for_arm(&config.arm_path, &config.run_id)?;
    if arm.measurement_end_us <= arm.epoch_us
        || arm.measurement_end_us.checked_sub(arm.epoch_us) != Some(config.duration_us)
        || arm.freeze_us.checked_sub(arm.measurement_end_us) != Some(config.drain_us)
    {
        return Err("Moonshot arm does not match measurement and drain durations".into());
    }
    // Capture identities before enqueue moves each payload into the engine.
    let drain_ids = (config.drain_us == 5_000_000).then(|| {
        ingress_schedule.iter().map(|(_, tx)| sha256(tx)).collect::<Vec<_>>()
    });
    let mut admitted_us = Vec::with_capacity(ingress_schedule.len());
    let mut traffic_windows = BTreeMap::new();
    let output_path = node_entry.observer_dir.join("output.jsonl");
    let evidence_path = node_entry.observer_dir.join("evidence.json");
    let mut output_writer =
        BufWriter::new(File::create(&output_path).map_err(|e| e.to_string())?);

    let mut proof_counts = ProofClassCounts::default();
    let mut evidence_records = Vec::new();
    let mut engine = MoonshotEngine::with_budget(id, committee.clone(), keypair.clone(), budget);
    engine.trace_origin_stages(monotonic_us);
    #[cfg(feature = "simpleit-lanes")]
    if let Some(pool) = &lanes {
        engine.lane_cut = Some(pool.latest.clone());
    }
    if !config.dissemination.is_local() {
        engine.trace_remote_proposals();
    }

    if !is_active {
        // Inactive / silent node never proposes, votes, or signs protocol messages.
        sleep_until_us(arm.freeze_us);
    } else {
        let ep = endpoint
            .as_mut()
            .ok_or("active replica requires initialized transport endpoint")?;
        sleep_until_us(arm.epoch_us);

        sample_traffic(&mut traffic_windows, ep, "before", arm.epoch_us);
        let mut sampled_end = false;
        admit_due(&mut engine, &mut ingress_schedule, &arm, &mut admitted_us, monotonic_us(),
                  #[cfg(feature = "simpleit-lanes")] &mut lanes,
                  forwarding.as_mut(), ep)?;

        let view_timeout_us = config.view_timeout_us();
        let mut view_deadline_us = monotonic_us().saturating_add(view_timeout_us);
        let init_step: StepOutcome = engine.start_view_1();
        if init_step.reset_view_timer_for.is_some() {
            view_deadline_us = monotonic_us().saturating_add(view_timeout_us);
        }
        record_committed_events(
            &config.run_id,
            init_step.committed,
            &mut proof_counts,
            &mut evidence_records,
            #[cfg(feature = "simpleit-lanes")] &mut lanes,
            &mut output_writer,
        )?;
        dispatch_outbound(id, committee.n, ep, &init_step.outbound)?;

        let mut cutoff = arm.freeze_us;
        let mut next_check = arm.measurement_end_us;
        let mut checked = 0;
        let mut ready = false;
        loop {
            let now = monotonic_us();
            if now >= arm.freeze_us {
                break;
            }
            if !sampled_end && now >= arm.measurement_end_us {
                sample_traffic(&mut traffic_windows, ep, "after", arm.measurement_end_us);
                sampled_end = true;
            }
            // Close the previous batch before adding new arrivals. A zero-drain
            // cutoff can leave a partial batch, visible as admitted minus sent.
            if let Some(sender) = &mut forwarding {
                if (sampled_end || now >= sender.deadline()) && monotonic_us() < arm.freeze_us {
                    sender.flush(ep)?;
                }
            }
            if let Some(ids) = &drain_ids {
                if now >= next_check {
                    next_check = now + 10_000;
                    let delivered = engine.committed_requests();
                    #[cfg(feature = "simpleit-lanes")]
                    let delivered = lanes.as_ref().map_or(delivered, |pool| &pool.delivered);
                    while checked < admitted_us.len() && delivered.contains(&ids[checked]) {
                        checked += 1;
                    }
                    if !ready && checked == admitted_us.len() {
                        fs::write(node_entry.observer_dir.join("drain.ready"), b"")
                            .map_err(|e| e.to_string())?;
                        ready = true;
                    }
                    if ready && node_entry.observer_dir.join("drain.release").is_file() {
                        cutoff = now.min(arm.freeze_us);
                        break;
                    }
                }
            }
            admit_due(&mut engine, &mut ingress_schedule, &arm, &mut admitted_us, now,
                      #[cfg(feature = "simpleit-lanes")] &mut lanes,
                      forwarding.as_mut(), ep)?;
            #[cfg(feature = "simpleit-lanes")]
            if let Some(pool) = &mut lanes {
                pool.tick(now, arm.measurement_end_us, ep)?;
                engine.lane_cut.as_mut().unwrap().clone_from(&pool.latest);
                let mut step = StepOutcome::default();
                while let Some((peer, msg)) = pool.ready() {
                    if let Ok(next) = engine.on_message(peer, msg) {
                        if next.reset_view_timer_for.is_some() {
                            view_deadline_us = monotonic_us().saturating_add(view_timeout_us);
                        }
                        step.committed.extend(next.committed);
                        step.outbound.extend(next.outbound);
                    }
                }
                // Also retry any previously committed cut blocked on a body.
                record_committed_events(&config.run_id, step.committed, &mut proof_counts,
                    &mut evidence_records, &mut lanes, &mut output_writer)?;
                dispatch_outbound(id, committee.n, ep, &step.outbound)?;
            }
            ep.retry_deferred()?;

            let now = monotonic_us();
            if now >= arm.freeze_us {
                break;
            }
            if now >= view_deadline_us {
                let expired_view = engine.current_view;
                let tstep = engine.on_view_timeout(expired_view);
                view_deadline_us = monotonic_us().saturating_add(view_timeout_us);
                record_committed_events(
                    &config.run_id,
                    tstep.committed,
                    &mut proof_counts,
                    &mut evidence_records,
                    #[cfg(feature = "simpleit-lanes")] &mut lanes,
                    &mut output_writer,
                )?;
                dispatch_outbound(id, committee.n, ep, &tstep.outbound)?;
                continue;
            }

            #[cfg(feature = "simpleit-lanes")]
            let input_blocked = lanes.as_ref().is_some_and(|pool| pool.full());
            #[cfg(not(feature = "simpleit-lanes"))]
            let input_blocked = false;
            let next_ingress_us = if sampled_end || input_blocked {
                arm.freeze_us
            } else {
                ingress_schedule
                    .get(admitted_us.len())
                    .map_or(arm.measurement_end_us, |(off, _)| arm.epoch_us.saturating_add(*off))
                    .min(arm.measurement_end_us)
            };
            let wake_us = arm
                .freeze_us
                .min(view_deadline_us)
                .min(next_ingress_us)
                .min(forwarding.as_ref().map_or(u64::MAX, Forwarder::deadline))
                .min(now.saturating_add(5_000));
            // Poll queued consensus work even with due forwarding timers.
            let wait_dur = if wake_us <= now {
                Duration::ZERO
            } else {
                Duration::from_micros((wake_us - now).max(100))
            };

            if let Ok(frame) = ep.recv_timeout(wait_dur) {
                let mut frames = vec![frame];
                while frames.len() < 64 {
                    if let Some(more) = ep.try_recv() {
                        frames.push(more);
                    } else {
                        break;
                    }
                }
                for received in frames {
                    if monotonic_us() >= arm.freeze_us {
                        break;
                    }
                    if received.layer == MoonshotChannel::Dissemination {
                        #[cfg(feature = "simpleit-lanes")]
                        if let Some(pool) = &mut lanes {
                            pool.receive(received.from, &received.payload, ep)?;
                        }
                        if let Some(pool) = &mut forwarding {
                            pool.receive(received.from, &received.payload, &mut engine);
                        }
                        continue;
                    }
                    if let Ok(wire_msg) = bincode::deserialize::<WireMessage>(&received.payload) {
                        if received.layer != MoonshotChannel::for_message(&wire_msg) {
                            continue;
                        }
                        #[cfg(feature = "simpleit-lanes")]
                        let wire_msg = if let Some(pool) = &mut lanes {
                            let Some(msg) = pool.gate(received.from, wire_msg, &engine.genesis.id) else {
                                continue;
                            };
                            engine.lane_cut.as_mut().unwrap().clone_from(&pool.latest);
                            msg
                        } else {
                            wire_msg
                        };
                        if let Ok(step) = engine.on_message(received.from, wire_msg) {
                            if step.reset_view_timer_for.is_some() {
                                view_deadline_us =
                                    monotonic_us().saturating_add(view_timeout_us);
                            }
                            record_committed_events(
                                &config.run_id,
                                step.committed,
                                &mut proof_counts,
                                &mut evidence_records,
                                #[cfg(feature = "simpleit-lanes")] &mut lanes,
                                &mut output_writer,
                            )?;
                            dispatch_outbound(id, committee.n, ep, &step.outbound)?;
                        }
                    }
                }
            }
        }
        if !sampled_end {
            sample_traffic(&mut traffic_windows, ep, "after", arm.measurement_end_us);
        }
        #[cfg(feature = "simpleit-lanes")]
        if let Some(pool) = &mut lanes {
            pool.stop_verifiers()?;
        }
        ep.shutdown();
        sample_traffic(&mut traffic_windows, ep, "after_shutdown", cutoff);
    }

    output_writer.flush().map_err(|e| e.to_string())?;
    drop(output_writer);

    let retained_tcs = engine.retained_tcs();
    let tc_summaries = retained_tcs.iter().map(TcSummary::from).collect();

    let unique_requests = engine.committed_requests().len() as u64;
    #[cfg(feature = "simpleit-lanes")]
    let unique_requests = lanes.as_ref().map_or(unique_requests, |p| p.delivered.len() as u64);
    let role_timing = is_active.then(|| engine.role_timing());
    let retained_prepare_qcs = engine.retained_prepare_qcs();
    let retained_commit_qcs = engine.retained_commit_qcs();
    let genesis_id = hex_encode(&engine.genesis.id);
    drop(engine);
    let blocks = evidence_records.len() as u64;
    let evidence_doc = RetainedEvidenceArchive {
        schema: "commit-moonshot-evidence-v1".to_owned(),
        run_id: config.run_id.clone(),
        observer: id,
        committee_public_keys: committee
            .public_keys_bytes
            .iter()
            .map(|pk| hex_encode(pk))
            .collect(),
        genesis_id,
        committed_blocks: EvidenceRecords(&evidence_records),
        retained_prepare_qcs,
        retained_commit_qcs,
        retained_timeout_certificates: retained_tcs,
    };
    write_atomic_json(&evidence_path, &evidence_doc)?;
    drop(evidence_doc);
    drop(evidence_records);

    let body = FinalReceiptBody {
        schema: "commit-moonshot-final-v1".to_owned(),
        provenance: MoonshotProvenance::default(),
        run_id: config.run_id.clone(),
        observer: id,
        active: is_active,
        public_key: hex_encode(&keypair.public_bytes()),
        config_sha256: config_sha256.to_owned(),
        arm_sha256,
        output_sha256: file_sha256(&output_path)?,
        evidence_sha256: file_sha256(&evidence_path)?,
        blocks,
        unique_requests,
        proof_counts,
        timeout_certificates: tc_summaries,
        finalized_us: monotonic_us(),
        #[cfg(feature = "simpleit-lanes")]
        lane_metrics: lanes.as_ref().map(|p| p.save(&node_entry.observer_dir)).transpose()?,
        measurements: Some(Measurements {
            admitted_us,
            traffic_windows,
            role_timing,
            forwarding: forwarding.map(|sender| sender.stats),
        }),
    };
    let canonical = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let body_digest = sha256(&canonical);
    let sig = keypair.sign(&body_digest);
    let signed = SignedFinalReceipt {
        body,
        body_sha256: hex_encode(&body_digest),
        signature_hex: hex_encode(&sig.0),
    };
    write_atomic_json(&node_entry.observer_dir.join("final.json"), &signed)?;
    Ok(signed)
}

pub fn run(config_bytes: &[u8], id: NodeId) -> Result<(), String> {
    let config: MoonshotConfig = serde_json::from_slice(config_bytes)
        .map_err(|e| format!("invalid Commit Moonshot config JSON: {e}"))?;
    let config_sha256 = hex_encode(&sha256(config_bytes));
    let committee = config.build_committee()?;
    let node_entry = config
        .nodes
        .get(id as usize)
        .ok_or("replica id outside committee")?;
    let keypair = load_keypair(node_entry)?;
    let is_active = config.active.contains(&id);

    let endpoint = if is_active {
        let mut settings = TransportSettings::default();
        settings.reconnect_delay = Duration::from_millis(10);
        settings.connect_timeout = Duration::from_millis(250);
        settings.io_timeout = Duration::from_millis(100);
        // The transport requires one maximum signed frame per peer. Explicit
        // overrides still go through its normal bind-time checks.
        settings.max_outstanding_bytes = settings.max_outstanding_bytes
            .max((config.max_wire_bytes + FRAME_OVERHEAD_BYTES) * (committee.n - 1));
        settings = config.transport.apply(settings)?;
        let auth = MoonshotWireAuth::new(
            Arc::new(committee.clone()),
            keypair.clone(),
            config.max_wire_bytes,
        );
        let addresses: Vec<SocketAddr> = config.nodes.iter().map(|n| n.address).collect();
        let mut bind_addr = node_entry.address;
        if bind_addr.ip().is_unspecified() {
            bind_addr.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let net = shared_network::Transport::bind_at(id, auth, addresses, bind_addr, settings)?;
        Some(MoonshotEndpoint::Tcp(net))
    } else {
        None
    };

    run_replica_with_endpoint(&config, &config_sha256, id, committee, keypair, endpoint)?;
    Ok(())
}

/// Run a multi-threaded 4-validator cluster over `InMemoryAuthenticatedEndpoint` (exercising exact
/// Ed25519 frame authentication, monotonic `arm_path`, scheduled JSONL ingress, view timers, and
/// `final.json` / `output.jsonl` / `evidence.json` emission inside sandboxed tests).
pub fn run_in_memory_cluster(config_bytes: &[u8]) -> Result<Vec<SignedFinalReceipt>, String> {
    let config: MoonshotConfig = serde_json::from_slice(config_bytes).map_err(|e| e.to_string())?;
    let config_sha256 = hex_encode(&sha256(config_bytes));
    let committee = Arc::new(config.build_committee()?);
    #[cfg(feature = "simpleit-lanes")]
    if config.lanes.is_some() {
        return Err("Simple-IT lane signers require independent processes".into());
    }
    let mut keypairs = Vec::with_capacity(committee.n);
    for n in &config.nodes {
        keypairs.push(load_keypair(n)?);
    }
    let mut mesh = InMemoryAuthenticatedEndpoint::build_mesh(
        committee.clone(), &keypairs, &config.active, config.max_wire_bytes,
    );

    let mut handles = Vec::with_capacity(committee.n);
    for i in 0..committee.n as NodeId {
        let cfg = config.clone();
        let csha = config_sha256.clone();
        let comm = (*committee).clone();
        let kp = keypairs[i as usize].clone();
        let ep = mesh.remove(&i).map(MoonshotEndpoint::InMemory);
        handles.push(thread::spawn(move || {
            run_replica_with_endpoint(&cfg, &csha, i, comm, kp, ep)
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        out.push(h.join().map_err(|_| "replica thread panicked".to_owned())??);
    }
    Ok(out)
}

fn verify_single_observer(
    config: &MoonshotConfig,
    committee: &Committee,
    expected_config_sha256: &str,
    expected_arm_sha256: Option<&str>,
    obs_id: NodeId,
) -> Result<(Value, Vec<Digest>, Vec<Digest>), String> {
    let node_entry = config
        .nodes
        .get(obs_id as usize)
        .ok_or("observer id outside committee")?;
    let obs_dir = &node_entry.observer_dir;
    let final_raw = fs::read(obs_dir.join("final.json"))
        .map_err(|e| format!("read observer {obs_id} final.json: {e}"))?;
    let signed: SignedFinalReceipt =
        serde_json::from_slice(&final_raw).map_err(|e| e.to_string())?;

    if signed.body.schema != "commit-moonshot-final-v1"
        || signed.body.run_id != config.run_id
        || signed.body.observer != obs_id
        || signed.body.active != config.active.contains(&obs_id)
        || signed.body.provenance != MoonshotProvenance::default()
    {
        return Err(format!("observer {obs_id} final.json identity mismatch"));
    }
    if !expected_config_sha256.is_empty() && signed.body.config_sha256 != expected_config_sha256 {
        return Err(format!("observer {obs_id} config_sha256 mismatch"));
    }
    if let Some(arm_sha) = expected_arm_sha256 {
        if !arm_sha.is_empty() && signed.body.arm_sha256 != arm_sha {
            return Err(format!("observer {obs_id} arm_sha256 mismatch"));
        }
    }
    if signed.body.public_key != node_entry.public_key {
        return Err(format!("observer {obs_id} public_key mismatch"));
    }

    let canonical = serde_json::to_vec(&signed.body).map_err(|e| e.to_string())?;
    let body_digest = sha256(&canonical);
    if hex_encode(&body_digest) != signed.body_sha256 {
        return Err(format!("observer {obs_id} body_sha256 mismatch"));
    }
    let sig_vec = hex_decode(&signed.signature_hex)?;
    let sig_arr: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "final.json signature must be 64 bytes".to_owned())?;
    committee.verify_sig(obs_id, &body_digest, &Sig64(sig_arr))?;

    let output_raw = fs::read(obs_dir.join("output.jsonl")).map_err(|e| e.to_string())?;
    if hex_encode(&sha256(&output_raw)) != signed.body.output_sha256 {
        return Err(format!("observer {obs_id} output.jsonl SHA-256 mismatch"));
    }
    let evidence_raw = fs::read(obs_dir.join("evidence.json")).map_err(|e| e.to_string())?;
    if hex_encode(&sha256(&evidence_raw)) != signed.body.evidence_sha256 {
        return Err(format!("observer {obs_id} evidence.json SHA-256 mismatch"));
    }
    let evidence: RetainedEvidenceArchive =
        serde_json::from_slice(&evidence_raw).map_err(|e| e.to_string())?;
    drop(evidence_raw);
    if evidence.schema != "commit-moonshot-evidence-v1"
        || evidence.run_id != config.run_id || evidence.observer != obs_id
    {
        return Err("Moonshot evidence identity mismatch".into());
    }

    let genesis = Block::genesis();
    if evidence.genesis_id != hex_encode(&genesis.id) {
        return Err("evidence genesis_id mismatch".into());
    }
    let expected_pks: Vec<String> = committee
        .public_keys_bytes
        .iter()
        .map(|pk| hex_encode(pk))
        .collect();
    if evidence.committee_public_keys != expected_pks {
        return Err("evidence committee_public_keys mismatch against config".into());
    }

    let active_set: HashSet<NodeId> = config.active.iter().copied().collect();

    // Verify all retained QCs and TCs, and confirm no inactive validator signed!
    for pqc in &evidence.retained_prepare_qcs {
        pqc.verify(committee, &genesis.id)?;
        for &(voter, _) in &pqc.votes {
            if !active_set.contains(&voter) {
                return Err(format!("inactive validator {voter} signed PrepareQC"));
            }
        }
    }
    for cqc in &evidence.retained_commit_qcs {
        cqc.verify(committee)?;
        for &(voter, _) in &cqc.votes {
            if !active_set.contains(&voter) {
                return Err(format!("inactive validator {voter} signed CommitQC"));
            }
        }
    }
    for tc in &evidence.retained_timeout_certificates {
        tc.verify(committee, &genesis.id)?;
        for t in &tc.timeouts {
            if !active_set.contains(&t.voter) {
                return Err(format!("inactive validator {} signed TimeoutMsg", t.voter));
            }
        }
    }

    // Parse output.jsonl and cross-verify 1-to-1 against committed blocks & proofs in evidence.json!
    let mut output_rows = Vec::new();
    for line in BufReader::new(&output_raw[..]).lines() {
        let line = line.map_err(|e| e.to_string())?;
        if !line.trim().is_empty() {
            let row: OutputRow = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            output_rows.push(row);
        }
    }
    drop(output_raw);
    if output_rows.len() != evidence.committed_blocks.len()
        || output_rows.len() as u64 != signed.body.blocks
    {
        return Err("output.jsonl block count differs from evidence.json / final.json".into());
    }

    let mut known_blocks: BTreeMap<Digest, &Block> = BTreeMap::new();
    known_blocks.insert(genesis.id, &genesis);
    let mut prev_block_id = genesis.id;
    let mut prev_height = 0u64;
    let mut block_ids_ordered = Vec::with_capacity(output_rows.len());
    let mut unique_req_ordered = Vec::new();
    let mut unique_req_set = HashSet::new();
    let budget = config.proposal_budget()?;
    let shared = Layout::from_config(config)?.filter(|_| config.dissemination == Dissemination::Shared);
    #[cfg(feature = "simpleit-lanes")]
    let mut replay = crate::lane::Pool::replay(
        config, committee, obs_id, signed.body.lane_metrics.as_ref(),
    )?;
    let forwarding = signed.body.measurements.as_ref().and_then(|m| m.forwarding.as_ref());
    if forwarding.is_some() != (shared.is_some() && signed.body.active) {
        return Err("signed forwarding mode differs from Moonshot configuration".into());
    }

    for (idx, (row, ev)) in output_rows
        .iter()
        .zip(evidence.committed_blocks.iter())
        .enumerate()
    {
        if row.ordinal != idx as u64 || ev.ordinal != idx as u64 || row.run_id != config.run_id {
            return Err("non-contiguous output ordinal or run_id mismatch".into());
        }
        ev.block.verify_well_formed(committee)?;
        if !budget.fits(&ev.block.transactions) {
            return Err(format!("committed block at ordinal {idx} exceeds proposal budget"));
        }
        let block_bytes = bincode::serialize(&ev.block).map_err(|e| e.to_string())?;
        if hex_decode(&ev.raw_block_bincode_hex)? != block_bytes {
            return Err(format!("raw_block_bincode_hex mismatch at ordinal {idx}"));
        }
        let decoded_proof =
            CommitProof::decode_bincode(&hex_decode(&ev.raw_proof_bincode_hex)?)
                .map_err(|e| format!("invalid raw_proof_bincode_hex at ordinal {idx}: {e}"))?;
        if decoded_proof != ev.proof {
            return Err(format!("raw_proof_bincode_hex mismatch at ordinal {idx}"));
        }
        if !active_set.contains(&ev.block.proposer) {
            return Err(format!(
                "inactive validator {} proposed committed block",
                ev.block.proposer
            ));
        }
        if ev.block.parent_id != prev_block_id || ev.block.height != prev_height + 1 {
            return Err(format!(
                "broken ancestor-first chain continuity at ordinal {idx}"
            ));
        }
        let bid_hex = hex_encode(&ev.block.id);
        if row.block_id != bid_hex || ev.block_id != bid_hex || row.view != ev.block.view {
            return Err("output.jsonl vs evidence.json block metadata mismatch".into());
        }
        let own = ev.block.proposer == obs_id;
        if !own && (row.selection.is_some() || row.proposal_us.is_some()
            || (config.dissemination.is_local() && row.commit_us.is_some())) {
            return Err("leader timestamps on another validator's block".into());
        }
        if let Some(layout) = &shared {
            if !ev.block.transactions.iter().all(|tx| layout.valid_inline(tx)) {
                return Err("noncanonical shared Moonshot block payload".into());
            }
        }
        if !config.dissemination.is_local() && !matches!(row.commit_us, Some(c) if c <= row.observed_us) {
            return Err("missing or invalid shared Moonshot commit clock".into());
        }
        if let Some(verified) = row.validated_proposal_us {
            if own || config.dissemination.is_local() || !matches!(row.commit_us, Some(c) if verified <= c) {
                return Err("invalid Moonshot remote proposal clock".into());
            }
        }
        if let Some(selection) = row.selection {
            if !matches!((row.proposal_us, row.commit_us),
                (Some(p), Some(c)) if selection.start_us <= p && p <= c && c <= row.observed_us)
                || selection.pending < ev.block.transactions.len()
            {
                return Err("invalid leader selection counters or clock".into());
            }
        }
        // Certified cuts can expand one proposal entry into many requests. Replay
        // the authenticated batches instead of hashing the cut descriptors.
        #[cfg(feature = "simpleit-lanes")]
        let materialized = match replay.as_mut() {
            Some(pool) => Some(pool.apply(&ev.block)?.ok_or("missing certified Moonshot batch")?),
            None => None,
        };
        #[cfg(not(feature = "simpleit-lanes"))]
        let materialized: Option<Vec<Digest>> = None;
        if let Some(ids) = materialized {
            if ids.len() != row.request_ids.len() {
                return Err("Moonshot lane output count differs from replay".into());
            }
            for (hash, rid) in ids.into_iter().zip(&row.request_ids) {
                if hex_encode(&hash) != *rid || !unique_req_set.insert(hash) {
                    return Err("incorrect or duplicate Moonshot lane output".into());
                }
                unique_req_ordered.push(hash);
            }
        } else {
            if row.request_ids.len() != ev.block.transactions.len() {
                return Err("output.jsonl request_ids != SHA256(block.transactions)".into());
            }
            for (tx, rid) in ev.block.transactions.iter().zip(&row.request_ids) {
                let hash = sha256(tx);
                if hex_encode(&hash) != *rid {
                    return Err("output.jsonl request_ids != SHA256(block.transactions)".into());
                }
                if unique_req_set.insert(hash) {
                    unique_req_ordered.push(hash);
                }
            }
        }
        known_blocks.insert(ev.block.id, &ev.block);
        prev_block_id = ev.block.id;
        prev_height = ev.block.height;
        block_ids_ordered.push(ev.block.id);
    }

    // Second pass over proofs: verify every retained child & anchor block body, recomputed IDs,
    // direct parent links, contiguous heights (`height + 1`), certificate quorums/views/subjects,
    // and active-validator membership.
    let mut proof_counts = ProofClassCounts::default();
    for ev in &evidence.committed_blocks {
        proof_counts.record(&ev.proof);
        match &ev.proof {
            CommitProof::Explicit { commit_qc } => {
                if commit_qc.block_id != ev.block.id || commit_qc.view != ev.block.view {
                    return Err("Explicit CommitQC does not match block id or view".into());
                }
                verify_commit_qc_active(commit_qc, committee, &active_set)?;
            }
            CommitProof::AncestorOfExplicit {
                anchor_block_id,
                anchor_block,
                anchor_chain,
                commit_qc,
            } => {
                verify_anchor_chain(
                    committee,
                    &active_set,
                    &ev.block,
                    anchor_block_id,
                    anchor_block,
                    anchor_chain,
                    &known_blocks,
                )?;
                if commit_qc.block_id != anchor_block.id || commit_qc.view != anchor_block.view {
                    return Err("AncestorOfExplicit CommitQC anchor id or view mismatch".into());
                }
                verify_commit_qc_active(commit_qc, committee, &active_set)?;
            }
            CommitProof::Chained {
                parent_qc,
                child_block,
                child_qc,
            } => {
                verify_chained_pair(
                    committee,
                    &genesis.id,
                    &active_set,
                    &ev.block,
                    parent_qc,
                    child_block,
                    child_qc,
                )?;
            }
            CommitProof::AncestorOfChained {
                anchor_block_id,
                anchor_block,
                anchor_chain,
                parent_qc,
                child_block,
                child_qc,
            } => {
                verify_anchor_chain(
                    committee,
                    &active_set,
                    &ev.block,
                    anchor_block_id,
                    anchor_block,
                    anchor_chain,
                    &known_blocks,
                )?;
                verify_chained_pair(
                    committee,
                    &genesis.id,
                    &active_set,
                    anchor_block,
                    parent_qc,
                    child_block,
                    child_qc,
                )?;
            }
        }
    }

    #[cfg(feature = "simpleit-lanes")]
    if let Some(pool) = replay {
        pool.finish(signed.body.blocks)?;
    }
    if unique_req_set.len() as u64 != signed.body.unique_requests {
        return Err("unique_requests count mismatch in final.json".into());
    }
    let timeouts: Vec<_> = evidence.retained_timeout_certificates.iter().map(TcSummary::from).collect();
    if proof_counts != signed.body.proof_counts || timeouts != signed.body.timeout_certificates {
        return Err("signed proof or timeout summaries disagree with verified evidence".into());
    }

    let mut obs_json = json!({
        "output_sha256": signed.body.output_sha256,
        "evidence_sha256": signed.body.evidence_sha256,
        "blocks": signed.body.blocks,
        "unique_requests": signed.body.unique_requests,
        "active": signed.body.active,
        "proof_counts": signed.body.proof_counts,
        "timeout_certificates": signed.body.timeout_certificates,
    });
    if let Some(measurements) = &signed.body.measurements {
        let samples = &measurements.admitted_us;
        if let Some(stats) = &measurements.forwarding {
            if stats.sent_requests > samples.len() as u64 || stats.sent_batches > stats.sent_requests
                || (stats.sent_batches == 0) != (stats.sent_requests == 0)
            {
                return Err("inconsistent signed Moonshot forwarding counts".into());
            }
        }
        if samples.windows(2).any(|w| w[1] < w[0]) || (!signed.body.active && !samples.is_empty()) {
            return Err("invalid observer admission sequence".into());
        }
        // These bind the collected bytes to replay without returning a potentially
        // large list of timestamps over the controller's JSON control channel.
        obs_json["final_sha256"] = json!(hex_encode(&sha256(&final_raw)));
        obs_json["verified_proof_summaries"] = json!(true);
        obs_json["admitted"] = json!(samples.len());
    }
    Ok((obs_json, block_ids_ordered, unique_req_ordered))
}

fn verify_prepare_qc_active(
    qc: &PrepareQC,
    committee: &Committee,
    genesis_id: &Digest,
    active_set: &HashSet<NodeId>,
) -> Result<(), String> {
    if qc.view == 0 {
        return Err("commit proof PrepareQC cannot have view 0".into());
    }
    qc.verify(committee, genesis_id)?;
    for &(voter, _) in &qc.votes {
        if !active_set.contains(&voter) {
            return Err(format!("inactive validator {voter} signed proof PrepareQC"));
        }
    }
    Ok(())
}

fn verify_commit_qc_active(
    cqc: &CommitQC,
    committee: &Committee,
    active_set: &HashSet<NodeId>,
) -> Result<(), String> {
    cqc.verify(committee)?;
    for &(voter, _) in &cqc.votes {
        if !active_set.contains(&voter) {
            return Err(format!("inactive validator {voter} signed proof CommitQC"));
        }
    }
    Ok(())
}

fn verify_anchor_chain(
    committee: &Committee,
    active_set: &HashSet<NodeId>,
    start_block: &Block,
    anchor_block_id: &Digest,
    anchor_block: &Block,
    anchor_chain: &[Block],
    known_blocks: &BTreeMap<Digest, &Block>,
) -> Result<(), String> {
    if anchor_chain.is_empty() {
        return Err("ancestor commit proof has empty anchor_chain".into());
    }
    anchor_block.verify_well_formed(committee)?;
    if anchor_block.id != *anchor_block_id {
        return Err("anchor_block.id does not match anchor_block_id".into());
    }
    if anchor_chain.last() != Some(anchor_block) {
        return Err("anchor_chain does not terminate at anchor_block".into());
    }
    let mut prev_id = start_block.id;
    let mut prev_height = start_block.height;
    for step_blk in anchor_chain {
        step_blk.verify_well_formed(committee)?;
        if !active_set.contains(&step_blk.proposer) {
            return Err(format!(
                "inactive validator {} proposed proof anchor_chain block",
                step_blk.proposer
            ));
        }
        if step_blk.parent_id != prev_id {
            return Err("anchor_chain broken parent_id link".into());
        }
        if step_blk.height != prev_height + 1 {
            return Err("anchor_chain broken height + 1 progression".into());
        }
        if let Some(committed_copy) = known_blocks.get(&step_blk.id) {
            if *committed_copy != step_blk {
                return Err("anchor_chain block differs from committed ledger block".into());
            }
        } else {
            return Err("anchor_chain block missing from committed observer prefix".into());
        }
        prev_id = step_blk.id;
        prev_height = step_blk.height;
    }
    Ok(())
}

fn verify_chained_pair(
    committee: &Committee,
    genesis_id: &Digest,
    active_set: &HashSet<NodeId>,
    anchor: &Block,
    parent_qc: &PrepareQC,
    child_block: &Block,
    child_qc: &PrepareQC,
) -> Result<(), String> {
    anchor.verify_well_formed(committee)?;
    if parent_qc.block_id != anchor.id || parent_qc.view != anchor.view {
        return Err("Chained parent_qc subject or view does not match anchor block".into());
    }
    verify_prepare_qc_active(parent_qc, committee, genesis_id, active_set)?;

    // Recomputes `child_block.compute_id() == child_block.id` and checks proposer == leader(view).
    child_block.verify_well_formed(committee)?;
    if !active_set.contains(&child_block.proposer) {
        return Err(format!(
            "inactive validator {} proposed Chained child_block",
            child_block.proposer
        ));
    }
    if child_qc.block_id != child_block.id || child_qc.view != child_block.view {
        return Err("Chained child_qc subject or view does not match child_block".into());
    }
    if parent_qc.view + 1 != child_qc.view {
        return Err("Chained 2-QC views are not consecutive (parent_qc.view + 1 != child_qc.view)".into());
    }
    if child_block.parent_id != anchor.id {
        return Err("Chained child_block.parent_id does not directly extend parent/anchor block".into());
    }
    if child_block.height != anchor.height + 1 {
        return Err("Chained child_block.height != parent/anchor height + 1".into());
    }
    verify_prepare_qc_active(child_qc, committee, genesis_id, active_set)?;
    Ok(())
}

// Prefix agreement is transitive. A longer compatible trace subsumes all
// previously checked observers. Keep exact ordered digests in both comparisons.
fn check_prefix(
    longest: &mut Vec<Digest>,
    candidate: Vec<Digest>,
    id: NodeId,
    error: &str,
) -> Result<(), String> {
    let common = longest.len().min(candidate.len());
    if longest[..common] != candidate[..common] {
        return Err(format!("Commit Moonshot safety violation: observer {id} {error}"));
    }
    if candidate.len() > longest.len() {
        *longest = candidate;
    }
    Ok(())
}

pub fn verify_workload_archive(config_bytes: &[u8], index_path: &Path) -> Result<Value, String> {
    let config: MoonshotConfig = serde_json::from_slice(config_bytes).map_err(|e| e.to_string())?;
    let actual_config_sha = hex_encode(&sha256(config_bytes));
    let committee = config.build_committee()?;
    #[cfg(feature = "simpleit-lanes")]
    crate::lane::initialize(&config, None)?;

    let raw_idx = fs::read(index_path).map_err(|e| e.to_string())?;
    let index: ArchiveVerifyIndex = serde_json::from_slice(&raw_idx).map_err(|e| e.to_string())?;
    if index.schema != "commit-moonshot-archive-v1" {
        return Err(format!("unexpected archive schema {}", index.schema));
    }
    if index.run_id != config.run_id {
        return Err("archive run_id mismatch against config".into());
    }
    if !index.config_sha256.is_empty() && index.config_sha256 != actual_config_sha {
        return Err("archive config_sha256 does not match --config file".into());
    }
    if !index.arm_sha256.is_empty() && config.arm_path.is_file() {
        let arm_raw = fs::read(&config.arm_path).map_err(|e| e.to_string())?;
        if hex_encode(&sha256(&arm_raw)) != index.arm_sha256 {
            return Err("archive arm_sha256 does not match arm_path".into());
        }
    }

    let mut observers_map = serde_json::Map::new();
    let mut longest_blocks = Vec::new();
    let mut longest_requests = Vec::new();

    for &obs_id in &index.observers {
        let (summary, blks, reqs) = verify_single_observer(
            &config,
            &committee,
            &index.config_sha256,
            if index.arm_sha256.is_empty() {
                None
            } else {
                Some(index.arm_sha256.as_str())
            },
            obs_id,
        )?;
        if config.active.contains(&obs_id) {
            check_prefix(&mut longest_blocks, blks, obs_id, "committed diverging block chain")?;
            check_prefix(&mut longest_requests, reqs, obs_id, "emitted diverging request prefix")?;
        }
        observers_map.insert(obs_id.to_string(), summary);
    }

    Ok(json!({
        "run_id": index.run_id,
        "verified_observers": index.observers,
        "observers": observers_map,
    }))
}

pub fn verify_workload_ledger(config_bytes: &[u8], final_path: &Path) -> Result<Value, String> {
    let config: MoonshotConfig = serde_json::from_slice(config_bytes).map_err(|e| e.to_string())?;
    let committee = config.build_committee()?;
    #[cfg(feature = "simpleit-lanes")]
    crate::lane::initialize(&config, None)?;
    let raw = fs::read(final_path).map_err(|e| e.to_string())?;
    let signed: SignedFinalReceipt = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let (summary, _, _) =
        verify_single_observer(&config, &committee, "", None, signed.body.observer)?;
    Ok(summary)
}

#[cfg(test)]
mod archive_tests {
    use super::*;

    #[test]
    fn streamed_records_preserve_exact_owned_json_and_canonical_bodies() {
        let mut rows = Vec::new();
        let mut owned = Vec::new();
        for ordinal in 0..2 {
            let block = Block::new(ordinal + 1, ordinal + 1, [0; 32], 0, vec![vec![255; 65536]]);
            let proof = CommitProof::Explicit {
                commit_qc: CommitQC {
                    view: block.view,
                    block_id: block.id,
                    votes: vec![(0, Sig64::default())],
                },
            };
            owned.push(CommittedEvidenceRecord {
                ordinal,
                block_id: hex_encode(&block.id),
                raw_block_bincode_hex: hex_encode(&bincode::serialize(&block).unwrap()),
                raw_proof_bincode_hex: hex_encode(&proof.encode_bincode().unwrap()),
                block: block.clone(),
                proof: proof.clone(),
            });
            rows.push((block, proof));
        }
        for count in 0..=rows.len() {
            let bytes = serde_json::to_vec(&EvidenceRecords(&rows[..count])).unwrap();
            assert_eq!(bytes, serde_json::to_vec(&owned[..count]).unwrap());
            let decoded: Vec<CommittedEvidenceRecord> = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(decoded.len(), count);
        }
    }

    #[test]
    fn prefix_check_compares_every_extension_and_shorter_observer() {
        let mut longest = Vec::new();
        let ordered = [[1; 32], [2; 32], [3; 32]];
        for n in [0, 1, 3, 2, 3] {
            check_prefix(&mut longest, ordered[..n].to_vec(), 0, "divergence").unwrap();
        }
        assert_eq!(longest, ordered);
        for bad in [vec![[0; 32]], vec![[1; 32], [2; 32], [4; 32], [5; 32]]] {
            assert!(check_prefix(&mut longest, bad, 1, "divergence").is_err());
        }
        assert_eq!(longest, ordered);
    }
}
