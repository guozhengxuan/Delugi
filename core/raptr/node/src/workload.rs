//! Finite consensus-only application endpoint. Native signed transactions carry
//! an authenticated experiment identity; no Aptos VM execution is claimed.
pub(crate) mod authorization;
pub(crate) mod ingest;
#[cfg(test)]
mod replica_stress;

use crate::{
    archive::{Journal, Outputs, Rows, Slots},
    config::{self, Committee, Config, MempoolPolicy},
    dissemination::NativeCommitSink,
    output::Materialized,
    profile,
};
use anyhow::{anyhow, ensure, Result};
use aptos_consensus_types::common::{TransactionInProgress, TransactionSummary};
use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use aptos_types::{
    account_address::AccountAddress,
    chain_id::ChainId,
    transaction::{
        authenticator::{AuthenticationKey, TransactionAuthenticator},
        RawTransaction, Script, SignedTransaction, TransactionPayload,
    },
};
use delugi_raptr_core::{PublishedSection, SectionKind};
use futures::StreamExt;
use raptr_qs::mempool::{QuorumStoreRequest, QuorumStoreResponse};
use raptr_qs::quorum_store::batch_generator::batch_layout;
use rayon::prelude::*;
use serde::{ser::SerializeMap, Deserialize, Serialize, Serializer};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Request {
    domain: String,
    run_id: String,
    origin: u32,
    sequence: u64,
    useful: Vec<u8>,
}

/// Logical verified FIFO application acceptance, before diagnostic formatting.
/// Older journals used the same append_us field after JSON construction.
pub const OUTPUT_ENDPOINT: &str = "verified_contiguous_application_acceptance_v2";

impl config::TransactionAuthentication {
    pub fn endpoint(self) -> &'static str {
        match self {
            Self::FullyVerified => OUTPUT_ENDPOINT,
            Self::ConsensusOnly => "manifest_contiguous_application_acceptance_v1",
        }
    }
}

/// Immutable signer identity. Speculative application checks in ingest.rs
/// are bound to the full verified descriptor and the payload it authenticates.
struct Origin {
    public: Ed25519PublicKey,
    sender: AccountAddress,
    offset: usize,
}

impl Origin {
    fn new(member: &config::Member, offset: usize) -> Result<Self> {
        let public =
            Ed25519PublicKey::try_from(config::unhex(&member.transport_public)?.as_slice())?;
        let sender = shared_crypto_aptos::native_hashing(|| {
            AuthenticationKey::ed25519(&public).account_address()
        });
        Ok(Self {
            public,
            sender,
            offset,
        })
    }
}

enum CheckedTransaction {
    Verified(AcceptedTransaction),
    Ineligible(Box<SignedTransaction>),
}

struct AcceptedTransaction {
    native_bcs: Vec<u8>,
    origin: u32,
    sequence: u64,
    request_id: String,
    first_seen: bool,
    own_credit: bool,
}

#[derive(Serialize)]
struct JournalTransaction {
    eligible: bool,
    first_seen: bool,
    native_transaction_bcs_hex: String,
    origin: Option<u32>,
    own_credit: bool,
    request_id: String,
    sequence: Option<u64>,
}

#[derive(Serialize)]
struct JournalBatch {
    first_occurrence: bool,
    key: Value,
    native_info_bcs_hex: String,
    transactions: Vec<JournalTransaction>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Row {
    pub sequence: u64,
    pub request_id: String,
    pub native_transaction_hash: String,
    pub useful_bytes: usize,
    pub planned_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancelled_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation_event: Option<u64>,
    pub admitted_us: Option<u64>,
    pub rejected_us: Option<u64>,
    pub rejection: Option<String>,
    pub own_batch_ready_us: Option<u64>,
    pub first_materialized_us: Option<u64>,
    pub admission_event: Option<u64>,
    pub rejection_event: Option<u64>,
    pub first_materialized_event: Option<u64>,
}
pub(crate) const FIFO_ADAPTER: &str = "aptos-node-simple-mempool-fifo-v1";

/// The pinned benchmark wires aptos-node/src/mempool.rs::SimpleMempool
/// (a4c98047, lines 54–83, 210–293, SHA-256
/// 6af3a816b3015346b42b934c01782ece36ed9579a79dfbd8d88c026d275cf168).
/// The shared observer replaces HTTP replies and timestamp callbacks. Pulling
/// consumes the FIFO and tracks only the origin identity until notification.
/// Keep the shared harness's bounded admission and independent output observer.
#[derive(Default)]
struct BenchmarkPool {
    ready: VecDeque<SignedTransaction>,
    // Keep the canonical hash along with the upstream sender and sequence.
    // This adapter has no Aptos VM, and a foreign transaction with a copied
    // sender and sequence must not free the bounded ingress credit.
    pending: HashSet<TransactionSummary>,
    notified_commits: u64,
    notified_rejections: u64,
    pulled: u64,
    pre_epoch_pulls: u64,
    cancelled_pulls: u64,
    returned_transactions: u64,
    requeued_transactions: u64,
}

enum Pool {
    Retained(BTreeMap<TransactionSummary, SignedTransaction>),
    Benchmark(BenchmarkPool),
}

impl Pool {
    fn new(config: &Config) -> Self {
        match config.effective_mempool_policy() {
            MempoolPolicy::BenchmarkFifo => Self::Benchmark(BenchmarkPool::default()),
            MempoolPolicy::Retained => Self::Retained(BTreeMap::new()),
        }
    }

    fn insert(&mut self, tx: SignedTransaction) {
        match self {
            Self::Retained(pool) => {
                pool.insert(summary(&tx), tx);
            }
            Self::Benchmark(pool) => pool.ready.push_back(tx),
        }
    }

    fn pull(
        &mut self,
        max_txns: u64,
        max_bytes: u64,
        return_non_full: bool,
        exclude: &BTreeMap<TransactionSummary, TransactionInProgress>,
    ) -> Result<Vec<SignedTransaction>> {
        let pool = match self {
            Self::Benchmark(pool) => {
                // SimpleMempool ignores the byte hint, fullness and exclusion
                // map. Native QS supplies the count limit for each pull.
                let count = max_txns.min(pool.ready.len() as u64) as usize;
                let mut batch = Vec::with_capacity(count);
                for tx in pool.ready.drain(..count) {
                    ensure!(
                        pool.pending.insert(summary(&tx)),
                        "duplicate pending benchmark transaction"
                    );
                    batch.push(tx);
                }
                pool.pulled += count as u64;
                return Ok(batch);
            }
            Self::Retained(pool) => pool,
        };
        let mut batch = vec![];
        let mut bytes = 0_u64;
        let mut full = false;
        for (key, tx) in pool.iter() {
            if exclude.contains_key(key) {
                continue;
            }
            let size = shared_crypto_aptos::encode(tx)?.len() as u64;
            if batch.len() as u64 >= max_txns
                || bytes.checked_add(size).map_or(true, |v| v > max_bytes)
            {
                full = true;
                break;
            }
            bytes += size;
            batch.push(tx.clone());
        }
        if !return_non_full && !full && (batch.len() as u64) < max_txns && bytes < max_bytes {
            batch.clear();
        }
        Ok(batch)
    }

    fn reject(&mut self, key: &TransactionSummary) -> bool {
        match self {
            Self::Retained(pool) => pool.remove(key).is_some(),
            Self::Benchmark(pool) => {
                let removed = pool.pending.remove(key);
                pool.notified_rejections += u64::from(removed);
                removed
            }
        }
    }

    fn commit(&mut self, key: &TransactionSummary) -> bool {
        match self {
            Self::Retained(pool) => pool.remove(key).is_some(),
            Self::Benchmark(pool) => {
                // Duplicate and out-of-order callbacks cannot release credit twice.
                let removed = pool.pending.remove(key);
                pool.notified_commits += u64::from(removed);
                removed
            }
        }
    }
}

// Sustained plans are immutable on disk. Record outcomes under the
// admission lock, then join by sequence in the freeze pass. Never seek,
// deserialize or rewrite a plan row while holding the live mutex.
#[derive(Clone, Copy)]
enum Disposition {
    Admitted,
    AtCapacity,
    MailboxFull,
    Cancelled,
}

#[derive(Clone, Copy)]
struct Admission {
    offered: u64,
    prepared: Option<u64>,
    finished: u64,
    event: u64,
    outcome: Disposition,
}

impl Admission {
    fn apply(self, row: &mut Row, sustained: bool) -> Result<()> {
        ensure!(
            self.event != 0
                && row.admitted_us.is_none()
                && row.rejected_us.is_none()
                && row.cancelled_us.is_none()
                && row.admission_event.is_none()
                && row.rejection_event.is_none()
                && row.cancellation_event.is_none()
                && row.rejection.is_none()
                && row.offered_us.is_none()
                && row.prepared_us.is_none(),
            "duplicate or inconsistent admission"
        );
        if sustained {
            row.offered_us = Some(self.offered);
            row.prepared_us = self.prepared;
        }
        match self.outcome {
            Disposition::Admitted => {
                row.admitted_us = Some(self.finished);
                row.admission_event = Some(self.event);
            }
            Disposition::Cancelled => {
                row.cancelled_us = Some(self.finished);
                row.cancellation_event = Some(self.event);
                row.rejection = Some(
                    "offer crossed the measurement cutoff; tentative enqueue discarded".into(),
                );
            }
            Disposition::AtCapacity | Disposition::MailboxFull => {
                row.rejected_us = Some(self.finished);
                row.rejection_event = Some(self.event);
                row.rejection = Some(
                    if matches!(self.outcome, Disposition::AtCapacity) {
                        "aggregate ingress/pool envelope exhausted"
                    } else {
                        "ingress mailbox full or closed"
                    }
                    .into(),
                );
            }
        }
        Ok(())
    }
}

// Under 96 MiB per origin even at the largest sustained spool size.
const _: () = assert!(std::mem::size_of::<Option<Admission>>() <= 48);

// Event zero is reserved. Config::parse bounds count * (8192 + 3*size)
// by 16 GiB, so even the largest plan adds less than 32 MiB per origin.
#[derive(Default)]
struct CompletionIndex(Vec<(u64, u64)>);

impl CompletionIndex {
    fn record(&mut self, index: usize, timestamp: u64, event: u64) -> Result<()> {
        let slot = self
            .0
            .get_mut(index)
            .context("completion outside local plan")?;
        ensure!(
            slot.1 == 0 && event != 0,
            "duplicate or invalid completion event"
        );
        *slot = (timestamp, event);
        Ok(())
    }

    fn apply(&self, index: usize, row: &mut Row) -> Result<()> {
        let &(timestamp, event) = self.0.get(index).context("missing completion slot")?;
        ensure!(
            row.sequence == index as u64
                && row.first_materialized_us.is_none()
                && row.first_materialized_event.is_none(),
            "inconsistent admission spool"
        );
        if event != 0 {
            ensure!(
                row.admitted_us.is_some_and(|t| t <= timestamp)
                    && row.admission_event.is_some_and(|id| id < event),
                "completion before admission"
            );
            row.first_materialized_us = Some(timestamp);
            row.first_materialized_event = Some(event);
        }
        Ok(())
    }
}

struct State {
    rows: Rows<Row>,
    admissions: Vec<Option<Admission>>,
    completions: CompletionIndex,
    // One bit per planned LOCAL sequence. Admission is immutable once the
    // receipt is written. Later commits/rejections only affect pool credit.
    admitted: Seen,
    pool: Pool,
    retained: usize,
    frozen: bool,
    journal_bytes: u64,
    seen: Seen,
    native_commits: u64,
    native_commit_transactions: u64,
    deadline_us: u64,
    offer_deadline_us: u64,
    epoch_us: u64,
    sustained: bool,
    error: Option<String>,
    next_event: u64,
    pending_outputs: usize,
    unadmitted_first_outputs: u64,
}
struct Seen {
    bits: Vec<u64>,
    count: usize,
}
impl Seen {
    fn new(count: usize) -> Self {
        Self {
            bits: vec![0; (count + 63) / 64],
            count: 0,
        }
    }
    fn contains(&self, index: usize) -> bool {
        self.bits[index / 64] & (1u64 << (index % 64)) != 0
    }
    fn insert(&mut self, index: usize) {
        if !self.contains(index) {
            self.bits[index / 64] |= 1u64 << (index % 64);
            self.count += 1;
        }
    }
    fn len(&self) -> usize {
        self.count
    }
}

#[cfg(test)]
fn admit(
    state: &mut State,
    capacity: usize,
    sequence: u64,
    enqueue: impl FnOnce() -> Result<(), ()>,
    now: impl FnMut() -> u64,
) -> Result<()> {
    admit_prepared(state, capacity, sequence, None, enqueue, now)
}

/// Admission linearizes only after the nonblocking offer succeeds and before
/// the deadline. The caller holds the same lock as the native pool consumer.
fn admit_prepared(
    state: &mut State,
    capacity: usize,
    sequence: u64,
    offered_us: Option<u64>,
    enqueue: impl FnOnce() -> Result<(), ()>,
    mut now: impl FnMut() -> u64,
) -> Result<()> {
    if state.frozen || state.error.is_some() {
        return Ok(());
    }
    let index = usize::try_from(sequence)?;
    ensure!(index < state.rows.len(), "offer outside manifest");
    let receipt = if matches!(state.rows, Rows::Disk(..)) {
        let slot = state
            .admissions
            .get_mut(index)
            .context("missing admission slot")?;
        ensure!(slot.is_none(), "duplicate offer");
        Some(slot)
    } else {
        None
    };
    let prepared = if state.sustained && offered_us.is_some() {
        Some(now())
    } else {
        None
    };
    let begun = now();
    let cutoff = if state.sustained {
        state.offer_deadline_us
    } else {
        state.deadline_us
    };
    if begun >= cutoff && !state.sustained {
        return Ok(());
    }
    let mut outcome = if begun >= cutoff {
        Disposition::Cancelled
    } else if state.retained >= capacity {
        Disposition::AtCapacity
    } else if enqueue().is_err() {
        Disposition::MailboxFull
    } else {
        Disposition::Admitted
    };
    let finished_us = now();
    if finished_us >= cutoff {
        if !state.sustained {
            return Ok(());
        }
        outcome = Disposition::Cancelled;
    }
    let admission = Admission {
        offered: offered_us.unwrap_or(begun),
        prepared,
        finished: finished_us,
        event: state.next_event,
        outcome,
    };
    if let Some(slot) = receipt {
        *slot = Some(admission);
    } else {
        let mut row = state.rows.read(index)?;
        admission.apply(&mut row, state.sustained)?;
        state.rows.write(index, row)?;
    }
    if matches!(outcome, Disposition::Admitted) {
        state.admitted.insert(index);
        state.retained += 1;
        state.pending_outputs += 1;
    }
    state.next_event += 1;
    Ok(())
}

#[derive(Clone)]
pub struct Workload {
    manifests_verified: bool,
    config: Arc<Config>,
    origins: Arc<Vec<Origin>>,
    id: u32,
    transactions: Arc<Prepared>,
    planned_file: Option<Value>,
    state: Arc<Mutex<State>>,
    pub(crate) verified: Option<Arc<Mutex<ingest::Cache>>>,
    ingest_jobs: Arc<tokio::sync::Semaphore>,
    // At most one spare publication worker can help split an ingest batch.
    // A foreground job can always run, even with every ingest slot occupied.
    ingest_split: Arc<tokio::sync::Semaphore>,
    publication_pool: Option<Arc<rayon::ThreadPool>>,
    // Publication and freeze always take this gate before state. Pool pulls
    // and admission need only state, even during verification and journal I/O.
    publication: Arc<Mutex<Outputs>>,
}
enum Prepared {
    Memory(Vec<SignedTransaction>),
    Disk(Mutex<Slots>),
}
impl Prepared {
    fn len(&self) -> usize {
        match self {
            Self::Memory(v) => v.len(),
            Self::Disk(s) => s.lock().unwrap().len() as usize,
        }
    }
    fn get(&self, index: usize) -> Result<SignedTransaction> {
        match self {
            Self::Memory(v) => v.get(index).cloned().context("prepared request absent"),
            Self::Disk(s) => Ok(shared_crypto_aptos::decode(
                &s.lock().unwrap().read(index as u64)?,
            )?),
        }
    }
}

fn clock() -> u64 {
    shared_runtime::monotonic_us().expect("host monotonic clock")
}

// The ingress worker sleeps against Instant. Its elapsed time can drift from
// CLOCK_MONOTONIC, which defines both the signed schedule and the journal.
// Wait before preparing the transaction and record the real observation.
fn wait_for_offer(
    planned_us: u64,
    mut now: impl FnMut() -> u64,
    mut sleep: impl FnMut(Duration),
) -> u64 {
    loop {
        let observed = now();
        if observed >= planned_us {
            return observed;
        }
        sleep(Duration::from_micros(planned_us - observed));
    }
}

// The common worker uses Instant, whereas both request journals and the
// admission cutoff use CLOCK_MONOTONIC. Rebase for every sustained offer so
// drift cannot accumulate over a long run. The worker handles cancellation
// and long sleeps. The short final wait never publishes an early offer.
fn ingress_wakeup(planned: u64, journal_now: u64, worker_elapsed: u64) -> u64 {
    worker_elapsed.saturating_add(planned.saturating_sub(journal_now).saturating_sub(300))
}

fn pace_ingress(left: Duration) {
    // A single sleep for the full remainder can overshoot a sub-ms period.
    // Avoid spinning for longer than 40 us, even on a coarse timer.
    if left > Duration::from_micros(40) {
        std::thread::sleep(left / 2);
    } else {
        std::hint::spin_loop();
    }
}

fn summary(tx: &SignedTransaction) -> TransactionSummary {
    TransactionSummary::new(
        tx.sender(),
        tx.sequence_number(),
        shared_crypto_aptos::native_hashing(|| tx.committed_hash()),
    )
}
fn useful(run: &str, origin: u32, seq: u64, len: usize) -> Vec<u8> {
    let seed = shared_crypto::sha256(
        &[
            b"finite-native-raptr-useful-v1",
            run.as_bytes(),
            &origin.to_le_bytes(),
            &seq.to_le_bytes(),
        ],
        None,
    );
    (0..len).map(|i| seed[i % 32]).collect()
}
fn request(config: &Config, origin: u32, sequence: u64) -> Request {
    Request {
        domain: "delugi-shared-finite-workload-v1".into(),
        run_id: config.run_id.clone(),
        origin,
        sequence,
        useful: useful(
            &config.run_id,
            origin,
            sequence,
            config.finite_workload.useful_bytes,
        ),
    }
}
pub fn identify(
    config: &Config,
    committee: &Committee,
    tx: &SignedTransaction,
) -> Result<(u32, u64, String)> {
    // Independent archive replay reconstructs the signer from the manifest.
    let body = parse_request(config, tx)?;
    let member = committee
        .members
        .get(body.origin as usize)
        .context("unknown request origin")?;
    verify_request(tx, &body, &Origin::new(member, 0)?)?;
    Ok((
        body.origin,
        body.sequence,
        config::digest(&shared_crypto_aptos::encode(tx)?),
    ))
}

fn parse_request(config: &Config, tx: &SignedTransaction) -> Result<Request> {
    let script = match tx.payload() {
        TransactionPayload::Script(script) => script,
        _ => return Err(anyhow!("foreign transaction payload")),
    };
    let body: Request = shared_crypto_aptos::decode(script.code())?;
    ensure!(
        config
            .finite_workload
            .counts
            .get(body.origin as usize)
            .is_some_and(|&count| body.sequence < count),
        "request outside finite manifest"
    );
    ensure!(
        body == request(config, body.origin, body.sequence)
            && script.ty_args().is_empty()
            && script.args().is_empty(),
        "foreign/noncanonical request"
    );
    Ok(body)
}

fn verify_request(tx: &SignedTransaction, body: &Request, origin: &Origin) -> Result<()> {
    check_envelope(tx, body, origin)?;
    shared_crypto_aptos::workload_validation(|| tx.verify_signature())
}

fn check_envelope(tx: &SignedTransaction, body: &Request, origin: &Origin) -> Result<()> {
    ensure!(
        matches!(tx.authenticator_ref(),TransactionAuthenticator::Ed25519{public_key,..} if public_key==&origin.public),
        "request signer differs from assigned origin"
    );
    ensure!(
        tx.sender() == origin.sender
            && tx.sequence_number() == body.sequence
            && tx.chain_id() == ChainId::test()
            && tx.max_gas_amount() == 1_000_000
            && tx.gas_unit_price() == 1
            && tx.expiration_timestamp_secs() == u64::MAX,
        "noncanonical native transaction envelope"
    );
    Ok(())
}

impl Workload {
    pub fn prepare(
        config: Arc<Config>,
        committee: Arc<Committee>,
        id: u32,
        key: &shared_crypto::Keypair,
    ) -> Result<Self> {
        config.validate_pool_limits()?;
        ensure!(
            committee.members.len() == config.finite_workload.counts.len(),
            "workload and committee sizes differ"
        );
        let mut population = 0usize;
        let mut origins = Vec::with_capacity(committee.members.len());
        for (member, &count) in committee.members.iter().zip(&config.finite_workload.counts) {
            origins.push(Origin::new(member, population)?);
            population = population
                .checked_add(usize::try_from(count)?)
                .context("request count overflow")?;
        }
        let private = Ed25519PrivateKey::try_from(key.secret.to_bytes().as_slice())?;
        let public = Ed25519PublicKey::from(&private);
        let sender = shared_crypto_aptos::native_hashing(|| {
            AuthenticationKey::ed25519(&public).account_address()
        });
        ensure!(
            sender == origins[id as usize].sender,
            "wrong ingress signer"
        );
        let count = config.finite_workload.counts[id as usize];
        let directory = config.output_directory.join(format!("node-{id}"));
        let mut transactions = if let Some(s) = &config.sustained_workload {
            Prepared::Disk(Mutex::new(Slots::create(
                &directory.join("prepared.spool"),
                count,
                config.finite_workload.useful_bytes + 1024,
                s.spool_limit_bytes,
            )?))
        } else {
            Prepared::Memory(vec![])
        };
        let mut rows = if let Some(s) = &config.sustained_workload {
            Rows::disk(
                &directory.join("requests.spool"),
                count,
                s.spool_limit_bytes,
            )?
        } else {
            Rows::Memory(vec![])
        };
        let mut planned = if config.schema == 2 {
            Some(Journal::create(
                &directory.join("planned.jsonl"),
                config
                    .sustained_workload
                    .as_ref()
                    .unwrap()
                    .spool_limit_bytes,
            )?)
        } else {
            None
        };
        for sequence in 0..config.finite_workload.counts[id as usize] {
            let payload = shared_crypto_aptos::encode(&request(&config, id, sequence))?;
            let raw = RawTransaction::new_script(
                sender,
                sequence,
                Script::new(payload, vec![], vec![]),
                1_000_000,
                1,
                u64::MAX,
                ChainId::test(),
            );
            let tx = shared_crypto_aptos::workload_signing(|| raw.sign(&private, public.clone()))?
                .into_inner();
            if sequence == 0 {
                // Every signed synthetic transaction has the same BCS width
                // for a given configuration. Reject impossible limits before
                // arming instead of spinning on the FIFO head forever.
                let qs = config.quorum_store.clone().unwrap_or_default();
                ensure!(
                    batch_layout(&qs, std::iter::once(&tx)) == [1],
                    "signed transaction cannot fit in a native QS batch"
                );
            }
            let (_, _, request_id) = identify(&config, &committee, &tx)?;
            let row = Row {
                sequence,
                request_id,
                native_transaction_hash: config::hex(
                    shared_crypto_aptos::native_hashing(|| tx.committed_hash()).as_ref(),
                ),
                useful_bytes: config.finite_workload.useful_bytes,
                planned_us: config.planned_offset_us(id, sequence)?,
                offered_us: None,
                prepared_us: None,
                cancelled_us: None,
                cancellation_event: None,
                admitted_us: None,
                rejected_us: None,
                rejection: None,
                own_batch_ready_us: None,
                first_materialized_us: None,
                admission_event: None,
                rejection_event: None,
                first_materialized_event: None,
            };
            if let Some(j) = &mut planned {
                j.append(&json!({"sequence":sequence,"request_id":row.request_id,
                "native_transaction_bcs_hex":config::hex(&shared_crypto_aptos::encode(&tx)?),"useful_bytes":config.finite_workload.useful_bytes}))?;
            }
            match &mut rows {
                Rows::Memory(v) => v.push(row),
                Rows::Disk(..) => rows.write(sequence as usize, row)?,
            };
            match &mut transactions {
                Prepared::Memory(v) => v.push(tx),
                Prepared::Disk(s) => s
                    .lock()
                    .unwrap()
                    .write(sequence, &shared_crypto_aptos::encode(&tx)?)?,
            };
        }
        let planned_file = planned.map(Journal::finish).transpose()?;
        let output = if config.schema == 2 {
            Outputs::Disk(Journal::output(
                &directory.join("output.jsonl"),
                config.limits.max_journal_bytes,
            )?)
        } else {
            Outputs::Memory(vec![])
        };
        let sustained = config.schema == 2;
        let pool = Pool::new(&config);
        let policy = config.output_verification.unwrap_or_default().resolved();
        let workers = policy.publication_workers(config.scheduling.unwrap_or_default());
        let ingest_workers = ingest::job_limit(&config)?;
        // Pool the existing verification CPU budgets. Each owned ingest task
        // submits just its current batch, never its waiting FIFO. Any idle
        // worker can help a foreground miss without touching consensus Rayon.
        let share = workers > 0 && policy.parallel && policy.verify_on_ingest.unwrap();
        let publication_pool = if workers == 0 {
            None
        } else {
            Some(Arc::new(
                rayon::ThreadPoolBuilder::new()
                    .num_threads(workers + if share { ingest_workers } else { 0 })
                    .thread_name(|index| format!("raptr-pub-{index}"))
                    .build()?,
            ))
        };
        Ok(Self {
            publication_pool,
            ingest_split: Arc::new(tokio::sync::Semaphore::new(usize::from(
                share && workers > 1,
            ))),
            ingest_jobs: Arc::new(tokio::sync::Semaphore::new(ingest_workers)),
            verified: policy
                .verify_on_ingest
                .unwrap()
                .then(|| Arc::new(Mutex::new(ingest::Cache::new(ingest_workers)))),
            config,
            manifests_verified: false,
            origins: Arc::new(origins),
            id,
            transactions: Arc::new(transactions),
            planned_file,
            publication: Arc::new(Mutex::new(output)),
            state: Arc::new(Mutex::new(State {
                admitted: Seen::new(rows.len()),
                admissions: vec![None; if sustained { rows.len() } else { 0 }],
                completions: CompletionIndex(vec![(0, 0); if sustained { rows.len() } else { 0 }]),
                rows,
                pool,
                retained: 0,
                frozen: false,
                journal_bytes: 0,
                seen: Seen::new(population),
                native_commits: 0,
                native_commit_transactions: 0,
                deadline_us: 0,
                offer_deadline_us: 0,
                epoch_us: 0,
                sustained,
                error: None,
                next_event: 1,
                pending_outputs: 0,
                unadmitted_first_outputs: 0,
            })),
        })
    }
    pub fn manifest(&self, configuration_sha256: &str) -> Result<Value> {
        let mut m = json!({"schema":self.config.schema,"profile":config::PROFILE,"run_id":self.config.run_id,
            "configuration_sha256":configuration_sha256,"origin":self.id});
        if let Some(file) = &self.planned_file {
            m["planned_file"] = file.clone();
        } else {
            m["requests"]=Value::Array((0..self.transactions.len()).map(|sequence| {
                let tx=self.transactions.get(sequence)?;let bytes=shared_crypto_aptos::encode(&tx)?;
                Ok(json!({"sequence":sequence,"request_id":config::digest(&bytes),"native_transaction_bcs_hex":config::hex(&bytes),"useful_bytes":self.config.finite_workload.useful_bytes}))
            }).collect::<Result<Vec<_>>>()?);
        }
        Ok(m)
    }
    pub fn planned_file(&self) -> Option<Value> {
        self.planned_file.clone()
    }
    /// Serve native QS from readiness onward. A timed-out oneshot returns
    /// ownership of the unsent batch. Restore it before releasing the lock so
    /// no other pull or commit can observe an intermediate pending state.
    pub(crate) fn handle_pool_request(&self, request: QuorumStoreRequest) -> Result<()> {
        let (mut state, _held) = profile::lock(&self.state, "pool_request");
        match request {
            QuorumStoreRequest::GetBatchRequest(max_txns, max_bytes, non_full, exclude, reply) => {
                if state.epoch_us == 0 {
                    if let Pool::Benchmark(pool) = &mut state.pool {
                        pool.pre_epoch_pulls += 1;
                    }
                }
                // SimpleMempool consumes its entire FIFO response. Plan the
                // exact QS prefix before removal so a byte split or batch-count
                // ceiling never strands the unsent tail in pending.
                let max_txns = if let Pool::Benchmark(pool) = &state.pool {
                    let qs = self.config.quorum_store.clone().unwrap_or_default();
                    let prefix = pool.ready.iter().take(max_txns as usize);
                    batch_layout(&qs, prefix).into_iter().sum::<usize>() as u64
                } else {
                    max_txns
                };
                let batch = state.pool.pull(max_txns, max_bytes, non_full, &exclude)?;
                let response = reply.send(Ok(QuorumStoreResponse::GetBatchResponse(batch)));
                if let (
                    Pool::Benchmark(pool),
                    Err(Ok(QuorumStoreResponse::GetBatchResponse(batch))),
                ) = (&mut state.pool, response)
                {
                    pool.cancelled_pulls += 1;
                    pool.returned_transactions += batch.len() as u64;
                    pool.pulled -= batch.len() as u64;
                    for tx in batch.into_iter().rev() {
                        ensure!(
                            pool.pending.remove(&summary(&tx)),
                            "cancelled admission missing from pending tracker"
                        );
                        pool.ready.push_front(tx);
                        pool.requeued_transactions += 1;
                    }
                }
            }
            QuorumStoreRequest::RejectNotification(rejected, reply) => {
                for rejected in rejected {
                    let key = TransactionSummary::new(
                        rejected.sender,
                        rejected.sequence_number,
                        rejected.hash,
                    );
                    if state.pool.reject(&key) {
                        state.retained -= 1;
                    }
                }
                let _ = reply.send(Ok(QuorumStoreResponse::CommitResponse()));
            }
        }
        Ok(())
    }
    /// Arm the independent shared ingress worker only after every process is ready.
    pub fn start(
        &self,
        epoch_us: u64,
        mut requests: futures_channel::mpsc::Receiver<QuorumStoreRequest>,
        task_group: shared_runtime_async::TaskGroup,
    ) -> Result<(
        shared_mempool::Worker,
        shared_runtime_async::Task<Result<()>>,
    )> {
        let now = clock();
        ensure!(now >= epoch_us, "ingress armed before epoch");
        let local_epoch = Instant::now()
            .checked_sub(Duration::from_micros(now - epoch_us))
            .context("local monotonic epoch mapping failed")?;
        let count = self.transactions.len() as u64;
        let schedule_config = self.config.clone();
        let origin = self.id;
        let offer_plan = self.config.rate_plan(origin)?;
        {
            let mut state = self.state.lock().unwrap();
            state.deadline_us =
                epoch_us + (self.config.measurement_duration_ms + self.config.drain_ms) * 1000;
            state.epoch_us = epoch_us;
            state.offer_deadline_us = epoch_us + self.config.measurement_duration_ms * 1000;
            if !state.sustained {
                for index in 0..state.rows.len() {
                    let mut row = state.rows.read(index)?;
                    row.planned_us =
                        epoch_us + self.config.planned_offset_us(self.id, row.sequence)?;
                    state.rows.write(index, row)?;
                }
            }
        }
        let owner = self.clone();
        let capacity = self.config.limits.ingress_capacity;
        let (worker, rx, _finished) = shared_mempool::Worker::start(
            capacity,
            count,
            local_epoch,
            move |seq| {
                let offset = schedule_config
                    .planned_offset_us(origin, seq)
                    .expect("validated arrival plan");
                if offer_plan.is_some() {
                    ingress_wakeup(
                        epoch_us + offset,
                        clock(),
                        local_epoch.elapsed().as_micros() as u64,
                    )
                } else {
                    offset
                }
            },
            move |seq, tx| {
                // Preparing the independent arrival is outside the admission
                // endpoint. The pool cannot inspect a tentative enqueue until
                // this same lock publishes its successful admission.
                let offered = match &offer_plan {
                    Some(plan) => {
                        let offset = plan.planned_us(seq).expect("validated arrival plan");
                        wait_for_offer(epoch_us + offset, clock, pace_ingress)
                    }
                    None => clock(),
                };
                let prepared = owner.transactions.get(seq as usize);
                let (mut state, _held) = profile::lock(&owner.state, "admission");
                let outcome = (|| -> Result<()> {
                    let prepared = prepared?;
                    admit_prepared(
                        &mut state,
                        capacity,
                        seq,
                        Some(offered),
                        || tx.try_send((seq, prepared)).map_err(|_| ()),
                        clock,
                    )?;
                    Ok(())
                })();
                if let Err(e) = outcome {
                    state.error = Some(format!("{e:#}"));
                }
            },
        );
        let owner = self.clone();
        let task = task_group.spawn(async move {
            let mut tick = shared_runtime_async::time::interval(Duration::from_millis(1));
            loop {
                // Admission receipts are published under this same lock before
                // the native pool can see the corresponding transaction.
                {
                    let (mut state, _held) = profile::lock(&owner.state, "pool_transfer");
                    while let Ok((seq, tx)) = rx.try_recv() {
                        // An enqueue that crossed the observation deadline was
                        // tentative only; it must never enter the native pool.
                        if !state.frozen && state.admitted.contains(seq as usize) {
                            state.pool.insert(tx);
                        }
                    }
                }
                tokio::select! {
                    _=tick.tick()=>{},
                    req=requests.next()=>match req {
                        None=>break,
                        Some(request) => owner.handle_pool_request(request)?,
                    }
                }
            }
            Ok(())
        });
        Ok((worker, task))
    }
    /// The single output consumer awaits each section before dequeuing the
    /// next. The executor owns the blocking job and enforces the existing
    /// task limit. Queue time includes any delay until the job starts.
    pub(crate) async fn publish_ordered(
        &self,
        materialized: Materialized,
        tasks: &shared_runtime_async::TaskGroup,
    ) -> Result<()> {
        if !self
            .config
            .scheduling
            .unwrap_or_default()
            .offload_publication
            || materialized.is_empty()
        {
            return self.publish_materialized(materialized);
        }
        let consumer = self.clone();
        let queued = profile::now();
        tasks
            .spawn_blocking(move || {
                // Keep the task owned, joined and charged in the shared
                // executor. Nested par_iter work stays on this replica's
                // publication pool even when speculative verification is busy.
                let publish = || {
                    profile::elapsed("publication", "blocking_queue", queued);
                    consumer.publish_materialized(materialized)
                };
                match &consumer.publication_pool {
                    Some(pool) => pool.install(publish),
                    None => publish(),
                }
            })
            .await?
    }

    fn check_output(&self, tx: SignedTransaction) -> Result<CheckedTransaction> {
        // Validate every occurrence before any deduplication. An invalid
        // transaction still occupies its original place in the evidence.
        let authorized = self.config.transaction_authentication
            == config::TransactionAuthentication::ConsensusOnly;
        ensure!(
            !authorized || self.manifests_verified,
            "workload authorizations are incomplete"
        );
        let identity = parse_request(&self.config, &tx).and_then(|body| {
            let origin = self
                .origins
                .get(body.origin as usize)
                .context("unknown request origin")?;
            if authorized {
                check_envelope(&tx, &body, origin)?;
            } else {
                verify_request(&tx, &body, origin)?;
            }
            Ok((body.origin, body.sequence))
        });
        let Ok((origin, sequence)) = identity else {
            // An ineligible transaction needs encoding only for the journal.
            // Keep that work after the application acceptance timestamp.
            return Ok(CheckedTransaction::Ineligible(Box::new(tx)));
        };
        // Keep the exact bytes hashed for the request ID until the diagnostic
        // hex conversion after acceptance. Drop the larger native transaction.
        let native_bcs = shared_crypto_aptos::encode(&tx)?;
        Ok(CheckedTransaction::Verified(AcceptedTransaction {
            request_id: config::digest(&native_bcs),
            native_bcs,
            origin,
            sequence,
            first_seen: false,
            own_credit: false,
        }))
    }

    fn check_transactions(
        &self,
        transactions: Vec<SignedTransaction>,
        retired: Option<&std::sync::atomic::AtomicBool>,
        policy: config::OutputVerification,
    ) -> Result<Vec<CheckedTransaction>> {
        let started = profile::now();
        let parallel = policy.parallel && transactions.len() >= policy.min_batch_txns;
        let min_chunk = if retired.is_some() {
            // Only one split for the single spare permit. Indexed parallel
            // iteration preserves every transaction's native position.
            (transactions.len() / 2).max(32)
        } else {
            32
        };
        let check = |tx| {
            // Only speculative checks can be superseded. A foreground miss
            // always verifies every occurrence from the authenticated payload.
            if let Some(flag) = retired {
                ensure!(
                    !flag.load(std::sync::atomic::Ordering::Relaxed),
                    "superseded precheck"
                );
            }
            self.check_output(tx)
        };
        let checked = if parallel {
            transactions
                .into_par_iter()
                .with_min_len(min_chunk)
                .map(check)
                .collect::<Result<_>>()
        } else {
            transactions.into_iter().map(check).collect::<Result<_>>()
        };
        profile::elapsed(
            if retired.is_some() {
                "ingest"
            } else {
                "publication"
            },
            if parallel {
                "parallel_batch"
            } else {
                "serial_batch"
            },
            started,
        );
        checked
    }

    // Direct calls have no proof of native payload validation. Never consult
    // the preverification cache for these, even with matching descriptors.
    pub fn publish(&self, section: PublishedSection<SignedTransaction>) -> Result<()> {
        self.publish_observed(section, clock, |bytes| Ok(config::hex(bytes)))
    }
    pub(crate) fn publish_materialized(&self, section: Materialized) -> Result<()> {
        self.publish_inner(
            section.into_section(),
            self.verified.as_deref(),
            clock,
            |bytes| Ok(config::hex(bytes)),
        )
    }
    fn publish_observed(
        &self,
        section: PublishedSection<SignedTransaction>,
        now: impl FnMut() -> u64,
        diagnostic_hex: impl Fn(&[u8]) -> Result<String> + Sync,
    ) -> Result<()> {
        self.publish_inner(section, None, now, diagnostic_hex)
    }
    fn publish_inner(
        &self,
        section: impl Into<ingest::Section>,
        verified: Option<&Mutex<ingest::Cache>>,
        mut now: impl FnMut() -> u64,
        diagnostic_hex: impl Fn(&[u8]) -> Result<String> + Sync,
    ) -> Result<()> {
        let app_processing_start_us = now();
        let section = section.into();
        section.check_owner(verified)?;
        let mut journal = self.publication.lock().unwrap();
        {
            let state = self.state.lock().unwrap();
            if state.frozen || app_processing_start_us >= state.deadline_us {
                return Ok(());
            }
        }
        // Request identity and signature depend only on immutable inputs. Do
        // the full check before taking the admission lock. Eligibility and
        // ordering still linearize together at the timestamp below.
        let validation = profile::now();
        let policy = self
            .config
            .output_verification
            .unwrap_or_default()
            .resolved();
        // A claim on prefix release may sit in the FIFO past freeze. Count
        // published hits and misses over exactly the same journaled sections.
        let misses = std::sync::atomic::AtomicU64::new(0);
        let check_batch = |batch: ingest::Batch| -> Result<_> {
            // Only the authenticated materializer can supply a checked batch.
            // Recheck the cache for late results before full verification.
            let transactions = match batch.payload {
                ingest::Payload::Checked(checked) => checked,
                ingest::Payload::Native(raw) => {
                    match verified.and_then(|cache| ingest::Cache::take(cache, &batch.info)) {
                        Some(checked) => checked,
                        None => {
                            misses
                                .fetch_add(raw.len() as u64, std::sync::atomic::Ordering::Relaxed);
                            self.check_transactions(raw, None, policy)?
                        }
                    }
                }
            };
            Ok((batch.info, batch.first_occurrence, transactions))
        };
        // One indexed join for multiple qualifying batches preserves native
        // wire order for the sequential credit pass below.
        let parallel_section = policy.parallel
            && section
                .batches
                .iter()
                .filter(|batch| {
                    matches!(&batch.payload, ingest::Payload::Native(raw)
                    if raw.len() >= policy.min_batch_txns)
                })
                .nth(1)
                .is_some();
        let mut accepted_batches: Vec<_> = if parallel_section {
            section
                .batches
                .into_par_iter()
                .map(check_batch)
                .collect::<Result<_>>()?
        } else {
            section
                .batches
                .into_iter()
                .map(check_batch)
                .collect::<Result<_>>()?
        };
        profile::elapsed("publication", "identify", validation);
        let (mut state, held) = profile::lock(&self.state, "publication");
        let credit = profile::now();
        let mut occurrences = 0u64;
        let mut completed = vec![];
        let mut new_ids = BTreeSet::new();
        let mut unadmitted = 0_u64;
        for (_, _, transactions) in &mut accepted_batches {
            occurrences += transactions.len() as u64;
            for checked in transactions {
                let CheckedTransaction::Verified(tx) = checked else {
                    continue;
                };
                let (origin, seq) = (tx.origin, tx.sequence);
                let index = self.origins[origin as usize].offset + seq as usize;
                tx.first_seen = !state.seen.contains(index) && new_ids.insert(index);
                if origin == self.id && tx.first_seen {
                    tx.own_credit = state.admitted.contains(seq as usize);
                    if tx.own_credit {
                        completed.push(seq as usize);
                    } else {
                        unadmitted += 1;
                    }
                }
            }
        }
        let append_us = now();
        profile::elapsed("publication", "credit", credit);
        // Historical aggregate includes identification, lock wait and credit.
        profile::elapsed("publication", "validate_and_credit", validation);
        if append_us >= state.deadline_us {
            return Ok(());
        }
        // Reserve the event before allowing later admissions. No other output
        // or freeze can observe tentative credits. A journal failure aborts
        // publication without mutating the deduplication set or credit rows.
        let event = state.next_event;
        state.next_event += 1;
        let prior_bytes = state.journal_bytes;
        drop(state);
        drop(held);
        let diagnostics = profile::now();
        // Only immutable diagnostic construction may run in parallel, after
        // the common acceptance stamp. Preserve input order and collect all
        // errors before appending a byte or committing any credits.
        let encode = |(info, first_occurrence, accepted): (
            delugi_raptr_core::BatchInfo,
            bool,
            Vec<CheckedTransaction>,
        )|
         -> Result<JournalBatch> {
            let mut transactions = Vec::with_capacity(accepted.len());
            for checked in accepted {
                transactions.push(match checked {
                    CheckedTransaction::Verified(tx) => JournalTransaction {
                        native_transaction_bcs_hex: diagnostic_hex(&tx.native_bcs)?,
                        request_id: tx.request_id,
                        origin: Some(tx.origin),
                        sequence: Some(tx.sequence),
                        eligible: true,
                        first_seen: tx.first_seen,
                        own_credit: tx.own_credit,
                    },
                    CheckedTransaction::Ineligible(tx) => {
                        let bytes = shared_crypto_aptos::encode(tx.as_ref())?;
                        JournalTransaction {
                            native_transaction_bcs_hex: diagnostic_hex(&bytes)?,
                            request_id: config::digest(&bytes),
                            origin: None,
                            sequence: None,
                            eligible: false,
                            first_seen: false,
                            own_credit: false,
                        }
                    }
                });
            }
            let key = &info.key;
            Ok(JournalBatch {
                key: json!({"epoch":key.epoch,"author":config::hex(&key.author),"nonce":key.nonce,
                            "id":key.id,"digest":config::hex(&key.digest)}),
                native_info_bcs_hex: config::hex(&info.to_native_bcs()),
                first_occurrence,
                transactions,
            })
        };
        let batches: Vec<_> = if policy.parallel
            && self.publication_pool.is_some()
            && accepted_batches.len() > 1
            && accepted_batches
                .iter()
                .map(|(_, _, tx)| tx.len())
                .sum::<usize>()
                >= 4096
        {
            accepted_batches
                .into_par_iter()
                .map(encode)
                .collect::<Result<_>>()?
        } else {
            accepted_batches
                .into_iter()
                .map(encode)
                .collect::<Result<_>>()?
        };
        let kind = match section.kind {
            SectionKind::Proofs => json!({"kind":"proofs"}),
            SectionKind::SubBlock(index) => json!({"kind":"sub_block","index":index}),
        };
        // Serialize each transaction once. Stamp the row after its payload
        // has been constructed and before I/O. Charge the actual encoded
        // length plus one newline, including every timestamp digit.
        // A retained post-stall section can span tens of MiB. Reserve
        // once using the first transaction in each batch as a size hint.
        // All limits still apply to the finished encoding, not the hint.
        let hint = batches.iter().fold(1024usize, |n, b| {
            let per_tx = b.transactions.first().map_or(0, |tx| {
                tx.native_transaction_bcs_hex.len().saturating_add(256)
            });
            n.saturating_add(1024)
                .saturating_add(per_tx.saturating_mul(b.transactions.len()))
        });
        let mut bytes = Vec::with_capacity(hint.min(64 << 20));
        let mut writer = serde_json::Serializer::new(&mut bytes);
        let mut output = writer.serialize_map(Some(10))?;
        output.serialize_entry("schema", &1)?;
        output.serialize_entry("ordinal", &section.ordinal)?;
        output.serialize_entry("event", &event)?;
        output.serialize_entry("append_us", &append_us)?;
        output.serialize_entry(
            "timing_contract",
            self.config.transaction_authentication.endpoint(),
        )?;
        output.serialize_entry("app_processing_start_us", &app_processing_start_us)?;
        output.serialize_entry("block", &json!({"epoch":section.block.epoch,"round":section.block.round,
            "author":config::hex(&section.block.author),"digest":config::hex(&section.block.digest)}))?;
        output.serialize_entry("section", &kind)?;
        output.serialize_entry("batches", &batches)?;
        output.serialize_entry("journal_constructed_us", &now())?;
        output.end()?;
        profile::elapsed("publication", "construct", diagnostics);
        let journal_bytes = prior_bytes
            .checked_add(bytes.len() as u64)
            .and_then(|n| n.checked_add(1))
            .context("journal byte overflow")?;
        ensure!(
            journal_bytes <= self.config.limits.max_journal_bytes,
            "cumulative application journal byte envelope exhausted: max_journal_bytes={} prior={} requested={}",
            self.config.limits.max_journal_bytes, prior_bytes, journal_bytes
        );
        let append = profile::now();
        journal.push_encoded(bytes)?;
        profile::elapsed("publication", "append", append);
        // Never publish a credit before journal append succeeds. Admission
        // and freeze observe the same atomic section as the finite path.
        let (mut state, committed) = profile::lock(&self.state, "publication_commit");
        for &sequence in &completed {
            if state.sustained {
                state.completions.record(sequence, append_us, event)?;
            } else {
                let mut row = state.rows.read(sequence)?;
                row.first_materialized_us = Some(append_us);
                row.first_materialized_event = Some(event);
                state.rows.write(sequence, row)?;
            }
        }
        state.journal_bytes = journal_bytes;
        for index in new_ids {
            state.seen.insert(index);
        }
        state.unadmitted_first_outputs += unadmitted;
        state.pending_outputs -= completed.len();
        drop(state);
        drop(committed);
        if let Some(cache) = verified {
            let misses = misses.into_inner();
            cache
                .lock()
                .unwrap()
                .published(occurrences - misses, misses);
        }
        Ok(())
    }
    pub fn drained(&self) -> bool {
        self.state.lock().unwrap().pending_outputs == 0
    }
    pub fn freeze_archive(&self) -> Result<(u64, Frozen, Value)> {
        let mut journal = self.publication.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        state.frozen = true;
        let freeze_us = clock();
        let rows = std::mem::replace(&mut state.rows, Rows::Memory(vec![]));
        let output = std::mem::replace(&mut *journal, Outputs::Memory(vec![]));
        let mut counts = json!({"planned":rows.len(),"scheduled":rows.len(),"output_sections":output.len(),
            "unique_eligible_output":state.seen.len(),"unique_recognized_output":state.seen.len(),
            "unadmitted_first_outputs":state.unadmitted_first_outputs,"native_commit_callbacks":state.native_commits,
            "native_commit_transactions":state.native_commit_transactions,"retained_admitted_transactions":state.retained,
            "ingress_error":state.error});
        if let Pool::Benchmark(pool) = &state.pool {
            // A successful admission may still be in the bounded ingress
            // mailbox at freeze. It remains part of the admitted population.
            let in_ingress = state
                .retained
                .checked_sub(pool.ready.len() + pool.pending.len())
                .context("FIFO occupancy exceeds retained admissions")?;
            counts["benchmark_mempool"] = json!({
                "adapter": FIFO_ADAPTER, "in_ingress": in_ingress,
                "notified_commits": pool.notified_commits,
                "notified_rejections": pool.notified_rejections,
                "queued": pool.ready.len(), "pulled": pool.pulled, "pending": pool.pending.len(),
                "pre_epoch_pulls": pool.pre_epoch_pulls, "cancelled_pulls": pool.cancelled_pulls,
                "returned_transactions": pool.returned_transactions,
                "requeued_transactions": pool.requeued_transactions
            });
        }
        Ok((
            freeze_us,
            Frozen {
                rows,
                admissions: std::mem::take(&mut state.admissions),
                completions: std::mem::take(&mut state.completions),
                output,
                epoch_us: state.epoch_us,
                sustained: state.sustained,
            },
            counts,
        ))
    }
    // Compatibility helper for the accepted finite in-memory fixtures.
    pub fn freeze(&self) -> (u64, Vec<Row>, Vec<Value>, Value) {
        let (time, mut frozen, mut counts) = self.freeze_archive().expect("finite freeze");
        frozen.account(&mut counts).expect("finite accounting");
        match (frozen.rows, frozen.output) {
            (Rows::Memory(r), Outputs::Memory(o)) => (time, r, o, counts),
            _ => panic!("sustained archives must stream to disk"),
        }
    }
}

pub struct Frozen {
    rows: Rows<Row>,
    admissions: Vec<Option<Admission>>,
    completions: CompletionIndex,
    output: Outputs,
    epoch_us: u64,
    sustained: bool,
}
impl Frozen {
    fn account(&mut self, counts: &mut Value) -> Result<()> {
        self.visit(counts, |_| Ok(()))
    }
    fn visit(
        &mut self,
        counts: &mut Value,
        mut record: impl FnMut(Row) -> Result<()>,
    ) -> Result<()> {
        let (mut admitted, mut rejected, mut cancelled, mut completed) = (0u64, 0u64, 0u64, 0u64);
        for index in 0..self.rows.len() {
            let mut row = self.rows.read(index)?;
            if self.sustained {
                if let Some(receipt) = self
                    .admissions
                    .get(index)
                    .context("missing admission record")?
                {
                    receipt.apply(&mut row, true)?;
                }
                self.completions.apply(index, &mut row)?;
            }
            admitted += u64::from(row.admitted_us.is_some());
            rejected += u64::from(row.rejected_us.is_some());
            cancelled += u64::from(row.cancelled_us.is_some());
            completed += u64::from(row.first_materialized_us.is_some());
            record(row)?;
        }
        let offered = admitted + rejected + cancelled;
        for (key, value) in [
            ("admitted", admitted),
            ("rejected", rejected),
            ("cancelled", cancelled),
            ("completed", completed),
            ("origin_completed", completed),
            ("unfinished", admitted - completed),
            ("offered", offered),
            ("unoffered", self.rows.len() as u64 - offered),
            ("scheduled_not_offered", self.rows.len() as u64 - offered),
        ] {
            counts[key] = value.into();
        }
        Ok(())
    }
    pub fn write(
        mut self,
        directory: &std::path::Path,
        limit: u64,
        counts: &mut Value,
    ) -> Result<Vec<Value>> {
        let mut journal = Journal::create(&directory.join("requests.jsonl"), limit)?;
        let (sustained, epoch) = (self.sustained, self.epoch_us);
        self.visit(counts, |mut row| {
            if sustained {
                row.planned_us = row
                    .planned_us
                    .checked_add(epoch)
                    .context("row clock overflow")?;
            }
            journal.append(&row)?;
            Ok(())
        })?;
        let requests = journal.finish()?;
        self.rows.remove()?;
        Ok(vec![
            requests,
            self.output.finish(&directory.join("output.jsonl"), limit)?,
        ])
    }
}
use anyhow::Context as _;
#[async_trait::async_trait]
impl NativeCommitSink for Workload {
    async fn native_commit(&self, transactions: &[SignedTransaction]) -> Result<()> {
        // Only this origin's signed transactions can enter its pool. Skip
        // foreign senders before hashing, but still require the full native
        // summary (including hash) for every release. This does not affect
        // verification or application delivery of any remote transaction.
        let sender = self.origins[self.id as usize].sender;
        let local: Vec<_> = transactions
            .iter()
            .filter(|tx| tx.sender() == sender)
            .map(summary)
            .collect();
        let (mut state, _held) = profile::lock(&self.state, "commit_callback");
        state.native_commits += 1;
        state.native_commit_transactions += transactions.len() as u64;
        for key in &local {
            if state.pool.commit(key) {
                state.retained -= 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use delugi_raptr_core::PublishedBatch;

    #[test]
    fn sustained_wakeup_tracks_the_journal_even_with_clock_drift() {
        let target = 45_000_000;
        for elapsed in [44_998_500, 44_999_000, 44_999_500] {
            assert_eq!(
                ingress_wakeup(target, target - 1_000, elapsed),
                elapsed + 700
            );
            assert_eq!(ingress_wakeup(target, target - 20, elapsed), elapsed);
            assert_eq!(ingress_wakeup(target, target + 1, elapsed), elapsed);
        }
    }

    #[test]
    fn sustained_offers_wait_on_journal_clock_and_retain_lateness() {
        let mut times = [523, 992, 1_011].into_iter();
        let mut waits = Vec::new();
        let observed = wait_for_offer(
            1_000,
            || times.next().unwrap(),
            |duration| waits.push(duration.as_micros()),
        );
        assert_eq!(waits, [477, 8]);
        assert_eq!(observed, 1_011);
        for ready in [1_000, 1_132] {
            assert_eq!(
                wait_for_offer(1_000, || ready, |_| panic!("already due")),
                ready
            );
        }
    }

    struct PublicationFixture {
        root: std::path::PathBuf,
        workload: Workload,
        author: aptos_consensus_types::common::Author,
    }
    impl PublicationFixture {
        fn new() -> Result<Self> {
            Self::with_count(1)
        }
        fn with_count(count: u64) -> Result<Self> {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "raptr-output-boundary-{}-{}-{}",
                std::process::id(),
                clock(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&root)?;
            config::generate_keys(&root.join("keys"), 4)?;
            let keys = config::Keys::load(&root.join("keys"), 0)?;
            let raw = serde_json::to_vec(&json!({"schema":1,"epoch":1,"run_id":"11".repeat(32),
                "key_directory":root.join("keys"),"addresses":["127.0.0.1:29001","127.0.0.1:29002","127.0.0.1:29003","127.0.0.1:29004"],
                "output_directory":root,"arm_path":root.join("arm.json"),"delta_ms":100,"measurement_duration_ms":1000,"drain_ms":0,
                "finite_workload":{"counts":[count,0,0,0],"useful_bytes":32,"interval_us":1,"start_delay_ms":0}}))?;
            let workload = Workload::prepare(
                Arc::new(Config::parse(&raw, 0)?),
                Arc::new(keys.committee.clone()),
                0,
                &keys.transport,
            )?;
            workload.state.lock().unwrap().deadline_us = 100;
            Ok(Self {
                root,
                workload,
                author: keys.authors[0],
            })
        }
        fn admit(&self) -> Result<()> {
            let mut times = [10, 11].into_iter();
            admit(
                &mut self.workload.state.lock().unwrap(),
                1,
                0,
                || Ok(()),
                || times.next().unwrap(),
            )
        }
        fn section(&self, ordinal: usize) -> Result<PublishedSection<SignedTransaction>> {
            use aptos_consensus_types::proof_of_store::BatchId;
            use delugi_raptr_core::{BatchInfo, BlockId, PublishedBatch};
            use raptr_qs::quorum_store::types::Batch;
            let tx = self.workload.transactions.get(0)?;
            let batch = Batch::new(
                BatchId::new_for_test(1),
                vec![tx.clone()],
                1,
                u64::MAX,
                self.author,
                0,
            );
            let info =
                BatchInfo::from_native_bcs(&shared_crypto_aptos::encode(batch.batch_info())?)
                    .map_err(|e| anyhow!("fixture native batch: {e:?}"))?;
            Ok(PublishedSection {
                ordinal,
                block: BlockId {
                    epoch: 1,
                    round: 1,
                    author: self.author.into_bytes(),
                    digest: [9; 32],
                },
                kind: SectionKind::Proofs,
                batches: vec![PublishedBatch {
                    info,
                    first_occurrence: ordinal == 0,
                    transactions: vec![tx],
                }],
            })
        }
    }
    impl Drop for PublicationFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    fn stored(
        batch: &PublishedBatch<SignedTransaction>,
    ) -> Result<raptr_qs::quorum_store::types::PersistedValue> {
        let native: aptos_consensus_types::proof_of_store::BatchInfo =
            shared_crypto_aptos::decode(&batch.info.to_native_bcs())?;
        Ok(shared_crypto_aptos::decode(&shared_crypto_aptos::encode(
            &(native, Some(&batch.transactions)),
        )?)?)
    }

    #[tokio::test]
    async fn private_origins_verify_the_entire_relay_before_readiness() -> Result<()> {
        let fixture = PublicationFixture::with_count(2)?;
        let root = &fixture.root;
        let mut cfg = (*fixture.workload.config).clone();
        cfg.deployment_profile = Some("private-ipv4-n4-v1".into());
        cfg.addresses = (1..=4)
            .map(|i| format!("10.0.0.{i}:8000").parse().unwrap())
            .collect();
        cfg.schema = 2;
        cfg.transaction_authentication = config::TransactionAuthentication::ConsensusOnly;
        cfg.finite_workload.interval_us = 0;
        cfg.sustained_workload = Some(config::SustainedConfig {
            total_honest_input_tps: 2,
            honest_origins: vec![0],
            spool_limit_bytes: 1_048_576,
        });
        let raw = serde_json::to_vec(&cfg)?;
        let hash = config::digest(&raw);
        let cfg = Arc::new(Config::parse(&raw, 0)?);
        let mut peers = Vec::new();
        let dir = |id| root.join(format!("node-{id}"));
        for id in 0..4 {
            std::fs::create_dir(dir(id))?;
            let keys = config::Keys::load(&root.join("keys"), id)?;
            let workload = Workload::prepare(
                cfg.clone(),
                Arc::new(keys.committee.clone()),
                id,
                &keys.transport,
            )?;
            peers.push((workload, keys));
        }
        let relay = async {
            let mut signatures = Vec::new();
            for id in 0..4 {
                let path = dir(id).join("authorization.json");
                while !path.exists() {
                    tokio::task::yield_now().await;
                }
                assert!(!dir(id).join("workload-manifest.json").exists());
                let proof: Value = serde_json::from_slice(&std::fs::read(path)?)?;
                assert_eq!(proof["origin"], id);
                assert_eq!(proof["configuration_sha256"], hash);
                signatures.push(proof["finite_request_authorization_hex"].clone());
            }
            for id in 0..4 {
                config::write_json_new(
                    &dir(id).join("authorizations.json"),
                    &json!(signatures),
                    false,
                )?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let publish = futures::future::try_join_all(
            peers.iter_mut().map(|(w, k)| w.publish_manifest(k, &hash)),
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::try_join!(publish, relay)
        })
        .await??;
        let (w, keys) = &peers[1];
        assert!(w.manifests_verified);
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(dir(1).join("workload-manifest.json"))?)?;
        let verify = |m: &Value, h: &str| {
            authorization::verify(
                &cfg,
                m,
                h,
                &config::hex(&keys.public_hash),
                &keys.committee,
                1,
            )
        };
        verify(&manifest, &hash)?;
        assert!(verify(&manifest, &"ff".repeat(32)).is_err());
        let mut bad = manifest.clone();
        let field = "finite_request_authorizations_hex";
        bad[field].as_array_mut().unwrap().swap(0, 3);
        assert!(verify(&bad, &hash).is_err());
        bad[field][0] = manifest[field][0].clone();
        assert!(verify(&bad, &hash).is_err());
        bad[field].as_array_mut().unwrap().pop();
        assert!(verify(&bad, &hash).is_err());
        bad[field] = Value::Null;
        assert!(verify(&bad, &hash).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn consensus_only_requires_all_origins_and_keeps_strict_replay() -> Result<()> {
        use config::TransactionAuthentication::{ConsensusOnly, FullyVerified};
        let fixture = PublicationFixture::with_count(2)?;
        let root = &fixture.root;
        let mut config = (*fixture.workload.config).clone();
        assert_eq!(config.transaction_authentication, FullyVerified);
        config.transaction_authentication = ConsensusOnly;
        assert!(Config::parse(&serde_json::to_vec(&config)?, 0).is_err());
        config.schema = 2;
        config.finite_workload.interval_us = 0;
        config.sustained_workload = Some(config::SustainedConfig {
            total_honest_input_tps: 2,
            honest_origins: vec![0],
            spool_limit_bytes: 1_048_576,
        });
        let raw = serde_json::to_vec(&config)?;
        let hash = config::digest(&raw);
        let config = Arc::new(Config::parse(&raw, 0)?);
        let tx = fixture.workload.transactions.get(0)?;
        let mut peers = Vec::new();
        for id in 0..4 {
            std::fs::create_dir(root.join(format!("node-{id}")))?;
            let keys = config::Keys::load(&root.join("keys"), id)?;
            let workload = Workload::prepare(
                config.clone(),
                Arc::new(keys.committee.clone()),
                id,
                &keys.transport,
            )?;
            assert!(workload.check_output(tx.clone()).is_err());
            peers.push((workload, keys));
        }
        futures::future::try_join_all(peers.iter_mut().map(|(w, k)| w.publish_manifest(k, &hash)))
            .await?;
        let (w, keys) = &peers[1];
        assert!(matches!(
            w.check_output(tx.clone())?,
            CheckedTransaction::Verified(_)
        ));
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(root.join("node-0/workload-manifest.json"))?)?;
        let verify = |m: &Value, h: &str, id: u32| {
            authorization::verify(
                &config,
                m,
                h,
                &config::hex(&keys.public_hash),
                &keys.committee,
                id,
            )
        };
        verify(&manifest, &hash, 0)?;
        assert!(verify(&manifest, &"ab".repeat(32), 0).is_err());
        assert!(verify(&manifest, &hash, 1).is_err());
        let mut bad = manifest.clone();
        bad["finite_request_authorization_hex"] = json!("00".repeat(64));
        assert!(verify(&bad, &hash, 0).is_err());
        let TransactionAuthenticator::Ed25519 {
            public_key,
            signature,
        } = fixture.workload.transactions.get(1)?.authenticator()
        else {
            panic!("expected Ed25519")
        };
        let wrong_sig = SignedTransaction::new(
            tx.clone().into_raw_transaction(),
            public_key,
            signature.clone(),
        );
        // A signed generator authorizes the content. Only the offline gate
        // validates the individual signature on the received native bytes.
        assert!(matches!(
            w.check_output(wrong_sig.clone())?,
            CheckedTransaction::Verified(_)
        ));
        assert!(identify(&config, &keys.committee, &wrong_sig).is_err());
        let wrong_key = Ed25519PublicKey::try_from(keys.transport.public.as_bytes().as_slice())?;
        let foreign = SignedTransaction::new(tx.into_raw_transaction(), wrong_key, signature);
        assert!(matches!(
            w.check_output(foreign)?,
            CheckedTransaction::Ineligible(_)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn freeze_releases_speculation_and_preserves_native_storage() -> Result<()> {
        use raptr_qs::quorum_store::quorum_store_db::{QuorumStoreDB, QuorumStoreStorage};
        let fixture = PublicationFixture::new()?;
        let w = &fixture.workload;
        let batch = stored(&fixture.section(0)?.batches[0])?;
        w.preverify(batch.clone())?;
        let executor = shared_runtime_async::Executor::new(
            tokio::runtime::Handle::current(),
            shared_runtime_async::Limits::default(),
            |_| {},
        )?;
        let db = w.observe_writes(
            QuorumStoreDB::open(fixture.root.join("db"))?,
            executor.group("ingest")?,
        );
        let _ = w.freeze_archive()?;
        let cutoff = w.freeze_ingest().unwrap();
        assert_eq!(cutoff["cached_transactions"], 1);
        assert_eq!(w.ingest_statistics().unwrap()["cached_transactions"], 0);
        // Model a late check completing after the snapshot.
        w.preverify(batch.clone())?;
        db.save_batch(batch.clone())?;
        assert_eq!(db.get_batch(batch.digest())?, Some(batch));
        drop(db);
        assert_eq!(executor.shutdown().await?.joined_blocking, 0);
        assert_eq!(w.ingest_statistics().unwrap()["cached_transactions"], 0);
        Ok(())
    }

    #[tokio::test]
    async fn publication_supersedes_only_matching_speculation_and_still_verifies() -> Result<()> {
        use aptos_consensus_types::proof_of_store::BatchId;
        use raptr_qs::quorum_store::{
            quorum_store_db::{QuorumStoreDB, QuorumStoreStorage},
            types::Batch,
        };
        let fixture = PublicationFixture::with_count(2)?;
        let w = &fixture.workload;
        let mut config = (*w.config).clone();
        config.scheduling = Some(config::Scheduling {
            rayon_workers: Some(4),
            ..Default::default()
        });
        assert_eq!(ingest::job_limit(&config)?, 4);
        config.limits.max_blocking_tasks = 8;
        assert_eq!(ingest::job_limit(&config)?, 2);
        config.output_verification = Some(config::OutputVerification {
            parallel: false,
            ..Default::default()
        });
        assert_eq!(ingest::job_limit(&config)?, 1);
        let executor = shared_runtime_async::Executor::new(
            tokio::runtime::Handle::current(),
            shared_runtime_async::Limits::default(),
            |_| {},
        )?;
        let db = w.observe_writes(
            QuorumStoreDB::open(fixture.root.join("db"))?,
            executor.group("ingest")?,
        );
        let held = w
            .ingest_jobs
            .try_acquire_many(w.ingest_jobs.available_permits() as u32)?;
        // The native batch authenticates these bytes, but the signature
        // belongs to another request. A pending check confers no eligibility.
        let TransactionAuthenticator::Ed25519 {
            public_key,
            signature,
        } = w.transactions.get(1)?.authenticator()
        else {
            unreachable!()
        };
        let bad = SignedTransaction::new(
            w.transactions.get(0)?.into_raw_transaction(),
            public_key,
            signature,
        );
        let mut section = fixture.section(0)?;
        let batch = &mut section.batches[0];
        let native = Batch::new(
            BatchId::new_for_test(1),
            vec![bad.clone()],
            1,
            u64::MAX,
            fixture.author,
            0,
        );
        batch.transactions = vec![bad];
        batch.info = delugi_raptr_core::BatchInfo::from_native_bcs(&shared_crypto_aptos::encode(
            native.batch_info(),
        )?)
        .unwrap();
        db.save_batch(stored(batch)?)?;
        let cache = w.verified.as_ref().unwrap();
        let mut different = batch.info.clone();
        different.expiration -= 1;
        let running = cache.lock().unwrap().begin(&batch.info);
        assert!(ingest::Cache::take(cache, &different).is_none());
        assert!(!running.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(w.ingest_statistics().unwrap()["superseded_batches"], 0);
        w.publish_inner(section, Some(cache), || 21, |b| Ok(config::hex(b)))?;
        assert!(running.load(std::sync::atomic::Ordering::Relaxed));
        assert!(w
            .check_transactions(
                vec![w.transactions.get(0)?],
                Some(&running),
                Default::default()
            )
            .is_err());
        drop(running);
        let stats = w.ingest_statistics().unwrap();
        assert_eq!(stats["superseded_batches"], 1);
        assert_eq!(stats["hit_batches"], 0);
        drop(held);
        db.save_batch(stored(&fixture.section(1)?.batches[0])?)?;
        drop(db);
        assert_eq!(executor.shutdown().await?.joined_blocking, 1);
        assert_eq!(w.ingest_statistics().unwrap()["checked_batches"], 1);
        let (_, _, output, counts) = w.freeze();
        assert_eq!(counts["unique_eligible_output"], 0);
        assert_eq!(
            output[0]["batches"][0]["transactions"][0]["eligible"],
            false
        );
        Ok(())
    }

    #[tokio::test]
    async fn synchronized_batch_burst_waits_without_spawning_more_blocking_workers() -> Result<()> {
        use raptr_qs::quorum_store::quorum_store_db::{QuorumStoreDB, QuorumStoreStorage};
        let fixture = PublicationFixture::new()?;
        let w = &fixture.workload;
        let executor = shared_runtime_async::Executor::new(
            tokio::runtime::Handle::current(),
            shared_runtime_async::Limits::default(),
            |_| {},
        )?;
        let db = w.observe_writes(
            QuorumStoreDB::open(fixture.root.join("db"))?,
            executor.group("ingest")?,
        );
        let batch = stored(&fixture.section(0)?.batches[0])?;
        let slots = w.ingest_jobs.available_permits() as u32;
        assert!((1..=4).contains(&slots));
        let held = w.ingest_jobs.try_acquire_many(slots)?;
        for _ in 0..65 {
            db.save_batch(batch.clone())?;
        }
        let stats = w.ingest_statistics().unwrap();
        assert_eq!(stats["queued_batches"], 64);
        assert_eq!(stats["peak_waiting_batches"], 64);
        assert_eq!(stats["skipped_batches"], 1);
        assert_eq!(stats["skipped_queue_batches"], 1);
        assert_eq!(stats["skipped_bytes_batches"], 0);
        assert_eq!(stats["skipped_transactions"], 1);
        assert_eq!(stats["checked_batches"], 0);
        // Model an active worker draining the FIFO. The checks are speculative
        // and may never publish or affect the actual committed output.
        drop(held);
        db.save_batch(batch)?;
        drop(db);
        assert_eq!(executor.shutdown().await?.joined_blocking, 1);
        assert_eq!(w.ingest_statistics().unwrap()["checked_batches"], 65);
        assert_eq!(w.ingest_jobs.available_permits(), slots as usize);
        Ok(())
    }

    #[tokio::test]
    async fn successful_native_storage_starts_owned_checks_without_publishing() -> Result<()> {
        use raptr_qs::quorum_store::quorum_store_db::{QuorumStoreDB, QuorumStoreStorage};
        let fixture = PublicationFixture::new()?;
        let w = &fixture.workload;
        fixture.admit()?;
        let executor = shared_runtime_async::Executor::new(
            tokio::runtime::Handle::current(),
            shared_runtime_async::Limits::default(),
            |_| {},
        )?;
        let db = w.observe_writes(
            QuorumStoreDB::open(fixture.root.join("db"))?,
            executor.group("ingest")?,
        );
        let section = fixture.section(0)?;
        let batch = stored(&section.batches[0])?;
        db.save_batch(batch.clone())?;
        assert_eq!(db.get_batch(batch.digest())?, Some(batch));
        tokio::time::timeout(Duration::from_secs(5), async {
            while w.ingest_statistics().unwrap()["checked_batches"] != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        drop(db);
        assert_eq!(executor.shutdown().await?.joined_blocking, 1);
        assert!(!w.drained());
        let (materializer, mut receiver) = crate::output::Materializer::new(
            delugi_raptr_core::Limits {
                max_slices: 1,
                max_sections: 1,
                max_batch_occurrences: 1,
                max_pending_transactions: 1,
                max_pending_payload_bytes: 1024,
            },
            1,
        );
        let ticket = materializer
            .reserve(delugi_raptr_core::CommitSlice {
                block: section.block,
                include_proofs: true,
                proofs: vec![section.batches[0].info.clone()],
                sub_blocks: vec![],
            })?
            .unwrap();
        materializer.resolve(
            ticket,
            section.batches.into_iter().next().unwrap().transactions,
        )?;
        let verified = receiver.try_recv()?.into_section();
        w.publish_inner(
            verified,
            w.verified.as_deref(),
            || 23,
            |bytes| Ok(config::hex(bytes)),
        )?;
        assert_eq!(w.ingest_statistics().unwrap()["hit_batches"], 1);
        assert!(w.drained());
        Ok(())
    }

    #[test]
    fn queued_checks_survive_cache_pressure_without_early_credit() -> Result<()> {
        let fixture = PublicationFixture::with_count(2)?;
        let keys = config::Keys::load(&fixture.root.join("keys"), 0)?;
        let run = |handoff: bool| -> Result<_> {
            let mut config = (*fixture.workload.config).clone();
            config.limits.max_pending_transactions = 1;
            config.output_verification = Some(config::OutputVerification {
                ingest_cache_transactions: Some(1),
                ..Default::default()
            });
            let w = Workload::prepare(
                Arc::new(config),
                Arc::new(keys.committee.clone()),
                0,
                &keys.transport,
            )?;
            {
                let mut state = w.state.lock().unwrap();
                state.deadline_us = 100;
                admit(&mut state, 2, 0, || Ok(()), || 10)?;
            }
            let (m, mut rx) = crate::output::Materializer::new(
                delugi_raptr_core::Limits {
                    max_slices: 1,
                    max_sections: 1,
                    max_batch_occurrences: 1,
                    max_pending_transactions: 1,
                    max_pending_payload_bytes: 1024,
                },
                1,
            );
            let m = if handoff {
                m.with_prechecks(w.verified.clone())
            } else {
                m
            };
            let section = fixture.section(0)?;
            let batch = &section.batches[0];
            w.preverify(stored(batch)?)?;
            let ticket = m
                .reserve(delugi_raptr_core::CommitSlice {
                    block: section.block,
                    include_proofs: true,
                    proofs: vec![batch.info.clone()],
                    sub_blocks: vec![],
                })?
                .unwrap();
            // A cache hit cannot authenticate a substituted payload.
            assert!(m.resolve(ticket, vec![w.transactions.get(1)?]).is_err());
            assert_eq!(w.ingest_statistics().unwrap()["hit_batches"], 0);
            assert!(rx.try_recv().is_err());
            m.resolve(ticket, batch.transactions.clone())?;
            let mut newer = fixture.section(1)?;
            newer.batches[0].info.expiration -= 1;
            w.preverify(stored(&newer.batches[0])?)?;
            assert_eq!(
                w.state.lock().unwrap().rows.read(0)?.first_materialized_us,
                None
            );
            let queued = rx.try_recv()?.into_section();
            if handoff {
                assert!(queued
                    .check_owner(fixture.workload.verified.as_deref())
                    .is_err());
                assert!(matches!(
                    &queued.batches[0].payload,
                    ingest::Payload::Checked(_)
                ));
            }
            w.publish_inner(
                queued,
                w.verified.as_deref(),
                || 21,
                |bytes| Ok(config::hex(bytes)),
            )?;
            let stats = w.ingest_statistics().unwrap();
            assert_eq!(stats["early_hit_batches"], u64::from(handoff));
            assert_eq!(stats["late_hit_batches"], 0);
            assert_eq!(stats["miss_batches"], u64::from(!handoff));
            assert_eq!(stats["evicted_batches"], u64::from(!handoff));
            assert_eq!(stats["evicted_transactions"], u64::from(!handoff));
            assert_eq!(stats["cached_transactions"], 1);
            let (_, rows, output, counts) = w.freeze();
            assert_eq!(rows[0].first_materialized_us, Some(21));
            assert_eq!(counts["origin_completed"], 1);
            Ok(serde_json::to_vec(&(rows, output, counts))?)
        };
        assert_eq!(run(false)?, run(true)?);
        Ok(())
    }

    #[test]
    fn early_claim_and_expired_fallback_are_not_published_checks() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        let w = &fixture.workload;
        let released = ingest::Section::prepare(fixture.section(0)?, w.verified.as_ref());
        w.preverify(stored(&fixture.section(1)?.batches[0])?)?;
        let later = ingest::Section::prepare(fixture.section(1)?, w.verified.as_ref());
        let mut stamps = [99, 100].into_iter();
        w.publish_inner(
            released,
            w.verified.as_deref(),
            || stamps.next().unwrap(),
            |_| panic!("late check must not publish"),
        )?;
        drop(later);
        let stats = w.ingest_statistics().unwrap();
        assert_eq!(stats["early_hit_transactions"], 1);
        assert_eq!(stats["miss_transactions"], 1);
        assert_eq!(stats["published_hit_transactions"], 0);
        assert_eq!(stats["published_miss_transactions"], 0);
        Ok(())
    }

    #[test]
    fn late_ingest_result_is_claimed_once_and_duplicates_still_check() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        let w = &fixture.workload;
        fixture.admit()?;
        let queued = ingest::Section::prepare(fixture.section(0)?, w.verified.as_ref());
        assert_eq!(w.ingest_statistics().unwrap()["miss_batches"], 0);
        w.preverify(stored(&fixture.section(0)?.batches[0])?)?;
        w.publish_inner(
            queued,
            w.verified.as_deref(),
            || 21,
            |bytes| Ok(config::hex(bytes)),
        )?;
        let duplicate = ingest::Section::prepare(fixture.section(1)?, w.verified.as_ref());
        w.publish_inner(
            duplicate,
            w.verified.as_deref(),
            || 22,
            |bytes| Ok(config::hex(bytes)),
        )?;
        let stats = w.ingest_statistics().unwrap();
        assert_eq!(stats["early_hit_batches"], 0);
        assert_eq!(stats["late_hit_batches"], 1);
        assert_eq!(stats["miss_batches"], 1);
        assert_eq!(stats["published_hit_transactions"], 1);
        assert_eq!(stats["published_miss_transactions"], 1);
        let (_, rows, output, counts) = w.freeze();
        assert_eq!(rows[0].first_materialized_us, Some(21));
        assert_eq!(counts["origin_completed"], 1);
        assert_eq!(
            output[1]["batches"][0]["transactions"][0]["first_seen"],
            false
        );
        Ok(())
    }

    #[test]
    fn ingest_checks_bind_full_descriptor_and_native_payload_before_credit() -> Result<()> {
        let mut fixture = PublicationFixture::with_count(2)?;
        let config = Arc::make_mut(&mut fixture.workload.config);
        config.limits.max_pending_transactions = 1;
        config.output_verification = Some(config::OutputVerification {
            ingest_cache_transactions: Some(1),
            ..Default::default()
        });
        let w = &fixture.workload;
        fixture.admit()?;
        let section = fixture.section(0)?;
        let batch = &section.batches[0];
        w.preverify(stored(batch)?)?;
        assert!(!w.drained());
        let mut other = fixture.section(0)?;
        other.batches[0].transactions[0] = w.transactions.get(1)?;
        assert!(w.preverify(stored(&other.batches[0])?).is_err());
        let mut changed = batch.info.clone();
        changed.expiration -= 1;
        let cache = w.verified.as_ref().unwrap();
        assert!(ingest::Cache::take(cache, &changed).is_none());
        changed = batch.info.clone();
        changed.key.digest[0] ^= 1;
        assert!(ingest::Cache::take(cache, &changed).is_none());
        // A public caller has no proof of payload validation. Even with an
        // authentic descriptor it must never consume a cached identity.
        w.publish_observed(other, || 20, |bytes| Ok(config::hex(bytes)))?;
        assert!(!w.drained());
        w.publish_inner(
            section,
            w.verified.as_deref(),
            || 21,
            |bytes| Ok(config::hex(bytes)),
        )?;
        assert!(w.drained());
        assert_eq!(w.ingest_statistics().unwrap()["hit_transactions"], 1);
        // A duplicate and an evicted entry both fall back to full verification.
        let again = fixture.section(2)?;
        assert!(ingest::Cache::take(cache, &again.batches[0].info).is_none());
        w.preverify(stored(&again.batches[0])?)?;
        let mut renewed = fixture.section(2)?;
        renewed.batches[0].info.expiration -= 1;
        w.preverify(stored(&renewed.batches[0])?)?;
        assert_eq!(w.ingest_statistics().unwrap()["evicted_batches"], 1);
        w.publish_inner(
            again,
            w.verified.as_deref(),
            || 22,
            |bytes| Ok(config::hex(bytes)),
        )?;
        let (_, rows, output, counts) = w.freeze();
        assert_eq!(counts["origin_completed"], 1);
        assert_eq!(rows[0].first_materialized_us, Some(21));
        assert_eq!(output[0]["batches"][0]["transactions"][0]["sequence"], 1);
        assert_eq!(
            output[2]["batches"][0]["transactions"][0]["first_seen"],
            false
        );
        Ok(())
    }

    #[tokio::test]
    async fn ordered_publication_joins_blocking_work_and_credits_once() -> Result<()> {
        for offload in [true, false] {
            let mut fixture = PublicationFixture::new()?;
            Arc::make_mut(&mut fixture.workload.config).scheduling = Some(config::Scheduling {
                offload_publication: offload,
                ..Default::default()
            });
            fixture.admit()?;
            fixture.workload.state.lock().unwrap().deadline_us = u64::MAX;
            let executor = shared_runtime_async::Executor::new(
                tokio::runtime::Handle::current(),
                shared_runtime_async::Limits::default(),
                |_| {},
            )?;
            let group = executor.group("output")?;
            for ordinal in 0..2 {
                fixture
                    .workload
                    .publish_ordered(Materialized::fixture(fixture.section(ordinal)?), &group)
                    .await?;
            }
            assert_eq!(
                executor.shutdown().await?.joined_blocking,
                if offload { 2 } else { 0 }
            );
            let (_, rows, output, counts) = fixture.workload.freeze();
            assert_eq!(output.len(), 2);
            assert_eq!(counts["origin_completed"], 1);
            assert_eq!(counts["unique_recognized_output"], 1);
            assert_eq!(
                rows[0].first_materialized_us,
                output[0]["append_us"].as_u64()
            );
        }
        Ok(())
    }

    #[test]
    fn queued_publication_cannot_credit_after_freeze() -> Result<()> {
        let mut fixture = PublicationFixture::new()?;
        Arc::make_mut(&mut fixture.workload.config).scheduling = Some(config::Scheduling {
            offload_publication: true,
            ..Default::default()
        });
        fixture.admit()?;
        fixture.workload.state.lock().unwrap().deadline_us = u64::MAX;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()?;
        let executor = shared_runtime_async::Executor::new(
            runtime.handle().clone(),
            shared_runtime_async::Limits::default(),
            |_| {},
        )?;
        let group = executor.group("output")?;
        runtime.block_on(async {
            // Keep the only blocking worker busy until freeze has taken
            // ownership of the input ledger and journal.
            let (release, wait) = std::sync::mpsc::channel();
            let busy = group.spawn_blocking(move || wait.recv());
            let queued = fixture
                .workload
                .publish_ordered(Materialized::fixture(fixture.section(0)?), &group);
            tokio::pin!(queued);
            assert!(futures::poll!(&mut queued).is_pending());
            let (_, rows, output, counts) = fixture.workload.freeze();
            release.send(())?;
            queued.await?;
            busy.await??;
            assert_eq!(executor.shutdown().await?.joined_blocking, 2);
            assert!(output.is_empty());
            assert_eq!(rows[0].first_materialized_us, None);
            assert_eq!(counts["origin_completed"], 0);
            assert_eq!(counts["unfinished"], 1);
            Ok(())
        })
    }

    #[test]
    fn parallel_publication_matches_serial_with_invalid_and_repeated_requests() -> Result<()> {
        use aptos_consensus_types::proof_of_store::BatchId;
        use delugi_raptr_core::{BatchInfo, PublishedBatch};
        use raptr_qs::quorum_store::types::Batch;

        let fixture = PublicationFixture::with_count(128)?;
        let keys = config::Keys::load(&fixture.root.join("keys"), 0)?;
        let prepared = &fixture.workload.transactions;
        let TransactionAuthenticator::Ed25519 {
            public_key,
            signature,
        } = prepared.get(1)?.authenticator()
        else {
            panic!("fixture must use an individual signature");
        };
        let invalid = SignedTransaction::new(
            prepared.get(0)?.into_raw_transaction(),
            public_key,
            signature,
        );
        assert!(invalid.verify_signature().is_err());
        let invalid_bytes = shared_crypto_aptos::encode(&invalid)?;
        let make_batch = |id, transactions: Vec<SignedTransaction>| -> Result<_> {
            let batch = Batch::new(
                BatchId::new_for_test(id),
                transactions.clone(),
                1,
                u64::MAX,
                fixture.author,
                0,
            );
            Ok(PublishedBatch {
                info: BatchInfo::from_native_bcs(&shared_crypto_aptos::encode(batch.batch_info())?)
                    .map_err(|e| anyhow!("test batch: {e:?}"))?,
                first_occurrence: true,
                transactions,
            })
        };
        #[derive(Clone, Copy, PartialEq)]
        enum CacheCase {
            Direct,
            AllHits,
            Mixed,
            Cold,
        }
        let run = |parallel, case, priority, busy: bool| -> Result<_> {
            let ingest = case != CacheCase::Direct;
            let mut config = (*fixture.workload.config).clone();
            config.scheduling = Some(config::Scheduling {
                offload_publication: true,
                ..Default::default()
            });
            config.output_verification = Some(config::OutputVerification {
                parallel,
                min_batch_txns: 64,
                prioritize_publication: priority,
                ..Default::default()
            });
            let workload = Workload::prepare(
                Arc::new(config),
                Arc::new(keys.committee.clone()),
                0,
                &keys.transport,
            )?;
            {
                let mut state = workload.state.lock().unwrap();
                state.deadline_us = 100;
                for sequence in 0..128 {
                    admit(&mut state, 128, sequence, || Ok(()), || 10)?;
                }
            }
            let mut txs = vec![invalid.clone()];
            for i in 0..128 {
                txs.push(prepared.get(i)?);
            }
            txs.push(prepared.get(0)?);
            // Two large batches exercise both levels of indexed parallel
            // verification. Repeat credentials across the small batch too.
            let mut repeats = (0..128)
                .rev()
                .map(|i| prepared.get(i))
                .collect::<Result<Vec<_>>>()?;
            repeats.push(invalid.clone());
            let mut section = fixture.section(0)?;
            section.batches = vec![
                make_batch(1, txs)?,
                make_batch(2, vec![prepared.get(127)?, invalid.clone()])?,
                make_batch(3, repeats)?,
            ];
            let mut stamps = [20, 21, 25].into_iter();
            let section = if case == CacheCase::Mixed {
                // An early hit, a late hit and a full fallback within the
                // same ordered section, including invalid signatures.
                workload.preverify(stored(&section.batches[0])?)?;
                let late = stored(&section.batches[1])?;
                let prepared = ingest::Section::prepare(section, workload.verified.as_ref());
                workload.preverify(late)?;
                prepared
            } else if case == CacheCase::Cold {
                // A completely cold cache forces both large batches to miss.
                ingest::Section::prepare(section, workload.verified.as_ref())
            } else {
                if ingest {
                    for batch in &section.batches {
                        workload.preverify(stored(batch)?)?;
                    }
                }
                section.into()
            };
            // Hold a real slot to exercise priority even without a running DB.
            let _job = busy.then(|| workload.ingest_jobs.try_acquire().unwrap());
            workload.publish_inner(
                section,
                if ingest {
                    workload.verified.as_deref()
                } else {
                    None
                },
                || stamps.next().unwrap(),
                |bytes| Ok(config::hex(bytes)),
            )?;
            if case == CacheCase::Mixed {
                let stats = workload.ingest_statistics().unwrap();
                assert_eq!(stats["early_hit_batches"], 1);
                assert_eq!(stats["late_hit_batches"], 1);
                assert_eq!(stats["miss_batches"], 1);
                assert_eq!(stats["published_hit_transactions"], 132);
                assert_eq!(stats["published_miss_transactions"], 129);
            } else if case == CacheCase::Cold {
                assert_eq!(workload.ingest_statistics().unwrap()["miss_batches"], 3);
            } else if ingest {
                assert_eq!(workload.ingest_statistics().unwrap()["hit_batches"], 3);
            }
            assert!(workload.drained());
            let (_, rows, output, counts) = workload.freeze();
            assert_eq!(counts["origin_completed"], 128);
            let first = &output[0]["batches"][0]["transactions"];
            assert_eq!(first[0]["eligible"], false);
            assert_eq!(first[0]["request_id"], config::digest(&invalid_bytes));
            assert_eq!(first[1]["own_credit"], true);
            assert_eq!(
                first[1]["request_id"],
                identify(&workload.config, &keys.committee, &prepared.get(0)?)?.2
            );
            assert_eq!(first[129]["first_seen"], false);
            assert_eq!(
                output[0]["batches"][1]["transactions"][0]["own_credit"],
                false
            );
            let repeated = output[0]["batches"][2]["transactions"].as_array().unwrap();
            assert_eq!(repeated.len(), 129);
            for (i, tx) in repeated[..128].iter().enumerate() {
                assert_eq!(tx["sequence"], 127 - i);
                assert_eq!(tx["eligible"], true);
                assert_eq!(tx["first_seen"], false);
                assert_eq!(tx["own_credit"], false);
            }
            assert_eq!(repeated[128], first[0]);
            assert!(rows.iter().all(|r| r.first_materialized_us == Some(21)));
            Ok(serde_json::to_vec(&(rows, output, counts))?)
        };
        let reference = run(false, CacheCase::Direct, None, false)?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
        for case in [CacheCase::Direct, CacheCase::AllHits] {
            assert_eq!(reference, pool.install(|| run(true, case, None, false))?);
        }
        for case in [CacheCase::Mixed, CacheCase::Cold] {
            for (priority, busy) in [(Some(false), true), (Some(true), true), (None, false)] {
                assert_eq!(reference, pool.install(|| run(true, case, priority, busy))?);
            }
        }
        Ok(())
    }

    #[test]
    fn publication_endpoint_precedes_diagnostics_even_when_diagnostics_cross_deadline() -> Result<()>
    {
        let fixture = PublicationFixture::new()?;
        fixture.admit()?;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let stamps = [20, 21, 180];
        fixture.workload.publish_observed(
            fixture.section(0)?,
            || {
                let i = calls.fetch_add(1, Ordering::SeqCst);
                stamps[i]
            },
            |tx| {
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    2,
                    "diagnostic encoding must follow acceptance timestamp"
                );
                Ok(config::hex(tx))
            },
        )?;
        let (_, rows, output, counts) = fixture.workload.freeze();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(rows[0].first_materialized_us, Some(21));
        assert_eq!(rows[0].first_materialized_event, Some(2));
        assert_eq!(output[0]["append_us"], 21);
        assert_eq!(output[0]["app_processing_start_us"], 20);
        assert_eq!(output[0]["journal_constructed_us"], 180);
        assert_eq!(output[0]["timing_contract"], OUTPUT_ENDPOINT);
        assert_eq!(counts["origin_completed"], 1);
        assert_eq!(counts["unique_recognized_output"], 1);
        Ok(())
    }

    #[test]
    fn diagnostics_allow_admission_without_reordering_output_or_allowing_freeze() -> Result<()> {
        let fixture = PublicationFixture::with_count(2)?;
        fixture.admit()?;
        let mut times = [20, 21, 25].into_iter();
        fixture.workload.publish_observed(
            fixture.section(0)?,
            || times.next().unwrap(),
            |tx| {
                assert!(fixture.workload.publication.try_lock().is_err());
                let mut state = fixture
                    .workload
                    .state
                    .try_lock()
                    .expect("admission blocked");
                assert_eq!(state.pending_outputs, 1);
                assert_eq!(state.seen.len(), 0);
                let mut times = [22, 23].into_iter();
                admit(&mut state, 2, 1, || Ok(()), || times.next().unwrap())?;
                Ok(config::hex(tx))
            },
        )?;
        let (_, rows, output, _) = fixture.workload.freeze();
        assert_eq!(output[0]["event"], 2);
        assert_eq!(rows[0].first_materialized_event, Some(2));
        assert_eq!(rows[1].admission_event, Some(3));
        assert_eq!(rows[1].admitted_us, Some(23));
        assert!(rows[1].first_materialized_us.is_none());
        Ok(())
    }

    #[test]
    fn expired_publication_does_not_encode_or_credit() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        fixture.admit()?;
        let mut stamps = [99, 100].into_iter();
        fixture.workload.publish_observed(
            fixture.section(0)?,
            || stamps.next().unwrap(),
            |_| panic!("expired application output must not construct diagnostics"),
        )?;
        let (_, rows, output, counts) = fixture.workload.freeze();
        assert!(output.is_empty());
        assert!(rows[0].first_materialized_us.is_none());
        assert_eq!(counts["unique_recognized_output"], 0);
        Ok(())
    }

    #[test]
    fn journal_limit_rejects_a_whole_section_before_credit() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        fixture.admit()?;
        fixture.workload.state.lock().unwrap().journal_bytes =
            fixture.workload.config.limits.max_journal_bytes;
        let mut times = [20, 21, 22].into_iter();
        let result = fixture.workload.publish_observed(
            fixture.section(0)?,
            || times.next().unwrap(),
            |bytes| Ok(config::hex(bytes)),
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("journal byte envelope"));
        let (_, rows, output, counts) = fixture.workload.freeze();
        assert!(output.is_empty());
        assert!(rows[0].first_materialized_us.is_none());
        assert_eq!(counts["unique_recognized_output"], 0);
        Ok(())
    }

    #[test]
    fn failed_diagnostic_construction_does_not_partially_credit_publication() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        fixture.admit()?;
        let mut stamps = [20, 21].into_iter();
        let result = fixture.workload.publish_observed(
            fixture.section(0)?,
            || stamps.next().unwrap(),
            |_| Err(anyhow!("injected diagnostic failure")),
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("injected diagnostic failure"));
        let (_, rows, output, counts) = fixture.workload.freeze();
        assert!(output.is_empty());
        assert!(rows[0].first_materialized_us.is_none());
        assert_eq!(counts["unique_recognized_output"], 0);
        Ok(())
    }

    #[test]
    fn publication_preplay_and_repeated_output_never_gain_retroactive_credit() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        let mut stamps = [20, 21, 22].into_iter();
        fixture.workload.publish_observed(
            fixture.section(0)?,
            || stamps.next().unwrap(),
            |bytes| Ok(config::hex(bytes)),
        )?;
        let mut admission = [24, 25].into_iter();
        admit(
            &mut fixture.workload.state.lock().unwrap(),
            1,
            0,
            || Ok(()),
            || admission.next().unwrap(),
        )?;
        let mut stamps = [30, 31, 32].into_iter();
        fixture.workload.publish_observed(
            fixture.section(1)?,
            || stamps.next().unwrap(),
            |bytes| Ok(config::hex(bytes)),
        )?;
        let (_, rows, output, counts) = fixture.workload.freeze();
        assert_eq!(rows[0].admitted_us, Some(25));
        assert!(rows[0].first_materialized_us.is_none());
        assert_eq!(
            output[0]["batches"][0]["transactions"][0]["first_seen"],
            true
        );
        assert_eq!(
            output[1]["batches"][0]["transactions"][0]["first_seen"],
            false
        );
        assert_eq!(
            output[0]["batches"][0]["transactions"][0]["own_credit"],
            false
        );
        assert_eq!(
            output[1]["batches"][0]["transactions"][0]["own_credit"],
            false
        );
        assert_eq!(counts["origin_completed"], 0);
        assert_eq!(counts["unadmitted_first_outputs"], 1);
        Ok(())
    }

    #[test]
    fn figure4_pulls_fifo_once_then_tracks_pending_until_commit() -> Result<()> {
        let fixture = PublicationFixture::with_count(3)?;
        let mut config = (*fixture.workload.config).clone();
        config.deployment_profile = Some(config::FIGURE4_PROFILE.into());
        let mut pool = Pool::new(&config);
        let first = summary(&fixture.workload.transactions.get(2)?);
        let excluded = BTreeMap::from([(first.clone(), TransactionInProgress::new(1))]);
        for index in [2, 0, 1] {
            pool.insert(fixture.workload.transactions.get(index)?);
        }
        assert!(!pool.commit(&first));
        assert!(pool.pull(0, 0, false, &excluded)?.is_empty());
        let batch = pool.pull(2, 0, false, &excluded)?;
        assert_eq!(batch.len(), 2);
        assert_eq!(
            (batch[0].sequence_number(), batch[1].sequence_number()),
            (2, 0)
        );
        let last = pool.pull(450, 0, false, &excluded)?;
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].sequence_number(), 1);
        assert!(pool.pull(450, u64::MAX, true, &excluded)?.is_empty());
        assert!(pool.commit(&first));
        assert!(!pool.commit(&first));
        let Pool::Benchmark(state) = pool else {
            panic!("expected benchmark FIFO")
        };
        assert_eq!(
            (state.ready.len(), state.pulled, state.pending.len()),
            (0, 3, 2)
        );
        Ok(())
    }

    #[test]
    fn cancelled_pulls_restore_the_default_fifo_without_poisoning_ingress() -> Result<()> {
        fn request(
            limit: u64,
        ) -> (
            QuorumStoreRequest,
            futures::channel::oneshot::Receiver<Result<QuorumStoreResponse>>,
        ) {
            let (reply, rx) = futures::channel::oneshot::channel();
            (
                QuorumStoreRequest::GetBatchRequest(limit, u64::MAX, true, BTreeMap::new(), reply),
                rx,
            )
        }
        let fixture = PublicationFixture::with_count(4)?;
        let workload = &fixture.workload;
        // A stale empty request must not stop the first admission.
        let (empty, cancelled) = request(450);
        drop(cancelled);
        workload.handle_pool_request(empty)?;
        let (warm, mut live) = request(450);
        workload.handle_pool_request(warm)?;
        let response = live.try_recv()?.unwrap()?;
        assert!(matches!(response, QuorumStoreResponse::GetBatchResponse(v) if v.is_empty()));
        {
            let mut state = workload.state.lock().unwrap();
            assert!(state.error.is_none());
            state.epoch_us = 1;
            for seq in 0..4 {
                admit(&mut state, 4, seq, || Ok(()), || 10)?;
                state.pool.insert(workload.transactions.get(seq as usize)?);
            }
        }
        let (first, mut rx) = request(1);
        workload.handle_pool_request(first)?;
        let response = rx.try_recv()?.unwrap()?;
        assert!(matches!(response, QuorumStoreResponse::GetBatchResponse(v) if v.len() == 1));
        let (unsent, cancelled) = request(2);
        drop(cancelled);
        workload.handle_pool_request(unsent)?;
        {
            let state = workload.state.lock().unwrap();
            assert!(state.error.is_none());
            assert_eq!(state.retained, 4);
            let Pool::Benchmark(pool) = &state.pool else {
                unreachable!()
            };
            assert_eq!((pool.pre_epoch_pulls, pool.cancelled_pulls), (2, 2));
            assert_eq!(
                (pool.returned_transactions, pool.requeued_transactions),
                (2, 2)
            );
            assert_eq!(
                (pool.ready.len(), pool.pending.len(), pool.pulled),
                (3, 1, 1)
            );
        }
        let (retry, mut rx) = request(450);
        workload.handle_pool_request(retry)?;
        let QuorumStoreResponse::GetBatchResponse(v) = rx.try_recv()?.unwrap()? else {
            panic!("missing FIFO response")
        };
        assert_eq!(
            v.iter().map(|tx| tx.sequence_number()).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        Ok(())
    }

    #[test]
    fn byte_limited_fifo_returns_every_transaction_once_in_order() -> Result<()> {
        let mut fixture = PublicationFixture::with_count(5)?;
        let w = &mut fixture.workload;
        let tx = w.transactions.get(0)?;
        let one =
            aptos_consensus_types::common::BatchPayload::new(fixture.author, vec![tx.clone()])
                .num_bytes();
        let config = Arc::make_mut(&mut w.config);
        let qs = config.quorum_store.get_or_insert_with(Default::default);
        qs.sender_max_batch_bytes = one;
        qs.sender_max_total_bytes = 2 * one;
        qs.sender_max_num_batches = 2;
        qs.sender_max_total_txns = 5;
        qs.sender_max_batch_txns = 5;
        for i in 0..5 {
            w.state.lock().unwrap().pool.insert(w.transactions.get(i)?);
        }
        let mut seen = Vec::new();
        for expected in [2, 2, 1, 0] {
            let (reply, mut rx) = futures::channel::oneshot::channel();
            w.handle_pool_request(QuorumStoreRequest::GetBatchRequest(
                5,
                u64::MAX,
                true,
                BTreeMap::new(),
                reply,
            ))?;
            let QuorumStoreResponse::GetBatchResponse(batch) = rx.try_recv()?.unwrap()? else {
                anyhow::bail!("missing FIFO response");
            };
            assert_eq!(batch.len(), expected);
            seen.extend(batch.iter().map(|tx| tx.sequence_number()));
        }
        assert_eq!(seen, vec![0, 1, 2, 3, 4]);
        let mut cfg = (*w.config).clone();
        cfg.quorum_store.as_mut().unwrap().sender_max_batch_bytes = one - 1;
        let keys = config::Keys::load(&fixture.root.join("keys"), 0)?;
        assert!(
            Workload::prepare(Arc::new(cfg), Arc::new(keys.committee), 0, &keys.transport).is_err()
        );
        Ok(())
    }

    #[test]
    fn publication_pool_runs_nested_work_on_dedicated_workers() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        let w = &fixture.workload;
        let pool = w.publication_pool.as_ref().unwrap();
        assert_eq!(
            pool.current_num_threads(),
            2 + ingest::job_limit(&w.config)?
        );
        let names: Vec<_> = pool.install(|| {
            (0..128usize)
                .into_par_iter()
                .map(|_| std::thread::current().name().unwrap().to_owned())
                .collect()
        });
        assert!(names.iter().all(|name| name.starts_with("raptr-pub-")));
        assert_eq!(
            w.config
                .output_verification
                .unwrap_or_default()
                .cache_transactions(),
            262_144
        );
        assert_eq!(w.config.limits.max_pending_transactions, 100_000);
        Ok(())
    }

    #[test]
    fn fifo_configuration_preserves_native_batch_split_capacity() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        let mut config = (*fixture.workload.config).clone();
        assert_eq!(
            config.effective_mempool_policy(),
            MempoolPolicy::BenchmarkFifo
        );
        config.validate_pool_limits()?;
        let qs = config.quorum_store.get_or_insert_with(Default::default);
        qs.sender_max_total_txns = 500;
        qs.sender_max_batch_txns = 100;
        qs.sender_max_num_batches = 4;
        assert!(config.validate_pool_limits().is_err());
        config.quorum_store.as_mut().unwrap().sender_max_num_batches = 5;
        config.validate_pool_limits()?;
        Ok(())
    }

    #[tokio::test]
    async fn fifo_commit_releases_once_without_crediting_or_retrying_pending_transactions(
    ) -> Result<()> {
        let fixture = PublicationFixture::with_count(5)?;
        let workload = &fixture.workload;
        let transactions = {
            let mut state = workload.state.lock().unwrap();
            for seq in 0..5 {
                admit(&mut state, 4, seq, || Ok(()), || 10)?;
                if seq < 3 {
                    state.pool.insert(workload.transactions.get(seq as usize)?);
                }
            }
            // Three in the pool, one still in the mailbox, fifth rejected.
            let batch = state.pool.pull(3, 0, false, &BTreeMap::new())?;
            assert_eq!(batch.len(), 3);
            let mut foreign = summary(&batch[0]);
            foreign.hash = aptos_crypto::HashValue::zero();
            assert!(!state.pool.reject(&foreign));
            batch
        };
        let foreign = PublicationFixture::new()?;
        let other_sender = foreign.workload.transactions.get(0)?;
        assert_ne!(other_sender.sender(), transactions[0].sender());
        let mut bytes = shared_crypto_aptos::encode(&transactions[0])?;
        *bytes.last_mut().unwrap() ^= 1;
        let altered: SignedTransaction = shared_crypto_aptos::decode(&bytes)?;
        assert_eq!(altered.sender(), transactions[0].sender());
        assert_eq!(altered.sequence_number(), transactions[0].sequence_number());
        assert_ne!(summary(&altered), summary(&transactions[0]));
        workload
            .native_commit(&[
                other_sender,
                altered,
                transactions[2].clone(),
                transactions[2].clone(),
            ])
            .await?;
        // An empty exclusion map after proof expiry does not revive a
        // successfully handed-off transaction. Its admission remains pending.
        {
            let mut state = workload.state.lock().unwrap();
            assert!(state
                .pool
                .pull(100, u64::MAX, true, &BTreeMap::new())?
                .is_empty());
            assert_eq!(state.retained, 3);
            assert_eq!(state.admitted.len(), 4);
            assert!(state.admitted.contains(2));
            assert!(!state.admitted.contains(4));
        }
        let (_, rows, output, counts) = workload.freeze();
        assert!(output.is_empty());
        assert!(rows[4].rejected_us.is_some());
        assert_eq!(counts["admitted"], 4);
        assert_eq!(counts["unfinished"], 4);
        assert_eq!(counts["origin_completed"], 0);
        assert_eq!(counts["native_commit_transactions"], 4);
        let fifo = &counts["benchmark_mempool"];
        assert_eq!(fifo["in_ingress"], 1);
        assert_eq!(fifo["queued"], 0);
        assert_eq!(fifo["pulled"], 3);
        assert_eq!(fifo["pending"], 2);
        assert_eq!(fifo["notified_commits"], 1);
        Ok(())
    }

    #[test]
    fn retained_control_preserves_transactions_and_obeys_qs_hints() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        let mut control = (*fixture.workload.config).clone();
        control.mempool_policy = Some(MempoolPolicy::Retained);
        let mut pool = Pool::new(&control);
        let tx = fixture.workload.transactions.get(0)?;
        let key = summary(&tx);
        pool.insert(tx);
        let empty = BTreeMap::new();
        let excluded = BTreeMap::from([(key.clone(), TransactionInProgress::new(1))]);
        assert!(pool.pull(1, u64::MAX, true, &excluded)?.is_empty());
        assert!(pool.pull(1, 0, true, &empty)?.is_empty());
        assert!(pool.pull(2, u64::MAX, false, &empty)?.is_empty());
        assert_eq!(pool.pull(1, u64::MAX, true, &empty)?.len(), 1);
        assert_eq!(pool.pull(1, u64::MAX, true, &empty)?.len(), 1);
        assert!(pool.commit(&key));
        assert!(pool.pull(1, u64::MAX, true, &empty)?.is_empty());
        Ok(())
    }

    #[test]
    fn frozen_completion_requires_unique_credit_after_admission() -> Result<()> {
        let mut slots = CompletionIndex(vec![(0, 0)]);
        let mut row = fixture_state().rows.read(0)?;
        slots.apply(0, &mut row)?;
        assert_eq!(row.first_materialized_us, None);
        assert!(slots.record(1, 11, 3).is_err());
        assert!(slots.record(0, 11, 0).is_err());
        slots.record(0, 11, 3)?;
        assert!(slots.record(0, 12, 4).is_err());
        assert!(slots.apply(0, &mut row).is_err());
        row.admitted_us = Some(12);
        row.admission_event = Some(1);
        assert!(slots.apply(0, &mut row).is_err());
        row.admitted_us = Some(11);
        row.admission_event = Some(3);
        assert!(slots.apply(0, &mut row).is_err());
        row.admission_event = Some(2);
        slots.apply(0, &mut row)?;
        assert_eq!(
            (row.first_materialized_us, row.first_materialized_event),
            (Some(11), Some(3))
        );
        assert!(slots.apply(0, &mut row).is_err());
        Ok(())
    }

    fn fixture_state() -> State {
        State {
            admissions: vec![],
            completions: CompletionIndex::default(),
            rows: Rows::Memory(vec![Row {
                sequence: 0,
                request_id: String::new(),
                native_transaction_hash: String::new(),
                useful_bytes: 0,
                planned_us: 10,
                offered_us: None,
                prepared_us: None,
                cancelled_us: None,
                cancellation_event: None,
                admitted_us: None,
                rejected_us: None,
                rejection: None,
                own_batch_ready_us: None,
                first_materialized_us: None,
                admission_event: None,
                rejection_event: None,
                first_materialized_event: None,
            }]),
            pool: Pool::Retained(BTreeMap::new()),
            retained: 0,
            frozen: false,
            journal_bytes: 0,
            seen: Seen::new(1),
            admitted: Seen::new(1),
            native_commits: 0,
            native_commit_transactions: 0,
            deadline_us: 100,
            offer_deadline_us: 100,
            epoch_us: 0,
            sustained: false,
            error: None,
            next_event: 1,
            pending_outputs: 0,
            unadmitted_first_outputs: 0,
        }
    }
    #[test]
    fn admission_records_success_endpoint_and_rejection_without_retroactive_credit() {
        let mut state = fixture_state();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let mut times = [10, 11].into_iter();
        admit(
            &mut state,
            1,
            0,
            || tx.try_send(7).map_err(|_| ()),
            || times.next().unwrap(),
        )
        .unwrap();
        assert_eq!(rx.try_recv().unwrap(), 7);
        assert_eq!(state.rows.read(0).unwrap().admitted_us, Some(11));
        assert_eq!(state.rows.read(0).unwrap().admission_event, Some(1));
        assert_eq!(state.retained, 1);
        let mut rejected = fixture_state();
        let mut times = [10, 13].into_iter();
        admit(&mut rejected, 1, 0, || Err(()), || times.next().unwrap()).unwrap();
        assert_eq!(rejected.rows.read(0).unwrap().rejected_us, Some(13));
        assert!(rejected.rows.read(0).unwrap().admission_event.is_none());
        assert_eq!(rejected.retained, 0);
    }
    #[test]
    fn deadline_crossing_enqueue_has_no_admission_or_event_and_frozen_never_offers() {
        let mut state = fixture_state();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let mut times = [99, 100].into_iter();
        admit(
            &mut state,
            1,
            0,
            || tx.try_send(7).map_err(|_| ()),
            || times.next().unwrap(),
        )
        .unwrap();
        assert_eq!(rx.try_recv().unwrap(), 7); // tentative bytes exist, membership does not
        assert!(state.rows.read(0).unwrap().admitted_us.is_none());
        assert!(state.rows.read(0).unwrap().rejection_event.is_none());
        assert_eq!((state.retained, state.next_event), (0, 1));
        state.frozen = true;
        admit(
            &mut state,
            1,
            0,
            || panic!("frozen workload offered"),
            || 99,
        )
        .unwrap();
        assert_eq!(state.next_event, 1);
    }
    #[test]
    fn prepared_admission_publishes_the_bit_only_for_a_written_successful_offer() -> Result<()> {
        for (capacity, end, accepted) in [(0, 12, false), (1, 100, false), (1, 12, true)] {
            let mut state = fixture_state();
            state.sustained = true;
            let mut times = [10, 11, end].into_iter();
            admit_prepared(
                &mut state,
                capacity,
                0,
                Some(9),
                || Ok(()),
                || times.next().unwrap(),
            )?;
            let row = state.rows.read(0)?;
            assert_eq!((row.offered_us, row.prepared_us), (Some(9), Some(10)));
            assert_eq!(state.admitted.contains(0), accepted);
            assert_eq!(state.pending_outputs, usize::from(accepted));
            assert_eq!(row.admitted_us, accepted.then_some(end));
            assert_eq!(row.rejected_us, (capacity == 0).then_some(end));
            assert_eq!(row.cancelled_us, (end == 100).then_some(end));
        }
        Ok(())
    }

    #[test]
    fn sustained_cutoff_crossing_is_cancelled_and_cannot_enter_pool() {
        let mut state = fixture_state();
        state.sustained = true;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let mut times = [99, 100].into_iter();
        admit(
            &mut state,
            1,
            0,
            || tx.try_send(7).map_err(|_| ()),
            || times.next().unwrap(),
        )
        .unwrap();
        assert_eq!(rx.try_recv().unwrap(), 7);
        let row = state.rows.read(0).unwrap();
        assert_eq!(row.offered_us, Some(99));
        assert_eq!(row.cancelled_us, Some(100));
        assert!(row.admitted_us.is_none());
        assert!(row.rejected_us.is_none());
        assert_eq!(row.cancellation_event, Some(1));
        assert_eq!(state.retained, 0);
    }

    #[test]
    fn disk_admissions_join_original_events_before_completion() -> Result<()> {
        let fixture = PublicationFixture::new()?;
        let mut state = fixture_state();
        let mut row = state.rows.read(0)?;
        let mut disk = Rows::disk(&fixture.root.join("plan"), 5, 1 << 20)?;
        for index in 0..5 {
            row.sequence = index as u64;
            disk.write(index, row.clone())?;
        }
        state.rows = disk;
        state.sustained = true;
        state.admissions = vec![None; 5];
        state.completions = CompletionIndex(vec![(0, 0); 5]);
        state.admitted = Seen::new(5);
        for (index, time, capacity) in [(0, 20, 2), (1, 30, 1), (2, 40, 2), (3, 100, 2)] {
            let mut clock = [time - 2, time - 1, time].into_iter();
            admit_prepared(
                &mut state,
                capacity,
                index,
                Some(time - 3),
                || if index == 2 { Err(()) } else { Ok(()) },
                || clock.next().unwrap(),
            )?;
            // No sustained offer rewrites the immutable plan on disk.
            assert_eq!(state.rows.read(index as usize)?.offered_us, None);
        }
        assert!(admit(&mut state, 2, 0, || unreachable!(), || 21).is_err());
        assert_eq!(state.admitted.len(), 1);
        state.completions.record(0, 105, 5)?;
        let mut frozen = Frozen {
            rows: state.rows,
            admissions: state.admissions,
            completions: state.completions,
            output: Outputs::Memory(vec![]),
            epoch_us: 0,
            sustained: true,
        };
        let mut counts = json!({});
        let mut rows = vec![];
        frozen.visit(&mut counts, |row| {
            rows.push(row);
            Ok(())
        })?;
        assert_eq!(
            (rows[0].offered_us, rows[0].prepared_us, rows[0].admitted_us),
            (Some(17), Some(18), Some(20))
        );
        assert_eq!(
            (rows[0].admission_event, rows[0].first_materialized_event),
            (Some(1), Some(5))
        );
        assert_eq!(rows[0].first_materialized_us, Some(105));
        assert_eq!(rows[1].rejection_event, Some(2));
        assert_eq!(
            rows[1].rejection.as_deref(),
            Some("aggregate ingress/pool envelope exhausted")
        );
        assert_eq!(rows[2].rejection_event, Some(3));
        assert_eq!(
            rows[2].rejection.as_deref(),
            Some("ingress mailbox full or closed")
        );
        assert_eq!(
            (rows[3].cancelled_us, rows[3].cancellation_event),
            (Some(100), Some(4))
        );
        assert!(rows[4].offered_us.is_none());
        for (k, v) in [
            ("admitted", 1),
            ("completed", 1),
            ("rejected", 2),
            ("cancelled", 1),
            ("unoffered", 1),
        ] {
            assert_eq!(counts[k], v);
        }
        frozen.rows.write(0, rows[0].clone())?;
        assert!(frozen.account(&mut counts).is_err());
        Ok(())
    }

    #[test]
    fn sustained_spools_stream_every_planned_identity_including_unoffered_tail() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "raptr-stream-fixture-{}-{}",
            std::process::id(),
            clock()
        ));
        std::fs::create_dir(&root)?;
        config::generate_keys(&root.join("keys"), 4)?;
        std::fs::create_dir(root.join("node-0"))?;
        let keys = config::Keys::load(&root.join("keys"), 0)?;
        let raw = serde_json::to_vec(&json!({"schema":2,"epoch":1,"run_id":"01".repeat(32),
            "key_directory":root.join("keys"),"addresses":["127.0.0.1:21001","127.0.0.1:21002","127.0.0.1:21003","127.0.0.1:21004"],
            "output_directory":root,"arm_path":root.join("arm.json"),"delta_ms":100,"measurement_duration_ms":1000,"drain_ms":0,
            "finite_workload":{"counts":[4,0,0,3],"useful_bytes":32,"interval_us":0,"start_delay_ms":0},
            "sustained_workload":{"total_honest_input_tps":7,"honest_origins":[0,3],"spool_limit_bytes":1048576}}))?;
        let c = Arc::new(Config::parse(&raw, 0)?);
        let w = Workload::prepare(c, Arc::new(keys.committee.clone()), 0, &keys.transport)?;
        assert!(matches!(&*w.transactions, Prepared::Disk(..)));
        assert!(matches!(&w.state.lock().unwrap().rows, Rows::Disk(..)));
        let manifest = w.manifest(&config::digest(&raw))?;
        assert!(manifest.get("requests").is_none());
        assert_eq!(manifest["planned_file"]["rows"], 4);
        let (_, archive, mut counts) = w.freeze_archive()?;
        archive.write(&root.join("node-0"), 1048576, &mut counts)?;
        assert_eq!(counts["unoffered"], 4);
        assert_eq!(counts["offered"], 0);
        let rows = std::fs::read_to_string(root.join("node-0/requests.jsonl"))?;
        let planned = rows
            .lines()
            .map(|l| serde_json::from_str::<Row>(l).unwrap().planned_us)
            .collect::<Vec<_>>();
        assert_eq!(planned, vec![0, 285714, 571428, 857142]);
        drop(w);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
    #[test]
    fn publication_journal_bound_matches_actual_serialized_row_at_digit_boundaries() -> Result<()> {
        for timestamp in [0, 9, 10, 99, 100, u64::MAX] {
            let fixture = PublicationFixture::new()?;
            let mut stamps = [0, 0, timestamp].into_iter();
            fixture.workload.publish_observed(
                fixture.section(0)?,
                || stamps.next().unwrap(),
                |bytes| Ok(config::hex(bytes)),
            )?;
            let bytes = fixture.workload.state.lock().unwrap().journal_bytes;
            let (_, _, output, _) = fixture.workload.freeze();
            assert_eq!(output[0]["journal_constructed_us"], timestamp);
            assert_eq!(bytes, serde_json::to_vec(&output[0])?.len() as u64 + 1);
        }
        Ok(())
    }
}
