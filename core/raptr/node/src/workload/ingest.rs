//! Speculative, bounded application checks after native QS persistence.
//! Neither a failed check nor cache pressure can skip normal publication checks.
//! Speculate across batches on owned blocking tasks, never by fanning out
//! each of those tasks onto the Rayon pool used by consensus.
use super::{CheckedTransaction, Workload};
use crate::{config, output::NativeBatchVerifier, profile};
use anyhow::{anyhow, ensure, Result};
use aptos_types::transaction::SignedTransaction;
use delugi_raptr_core::{BatchInfo, BatchPayloadVerifier, BlockId, PublishedSection, SectionKind};
use raptr_qs::quorum_store::{quorum_store_db::QuorumStoreDB, types::PersistedValue};
use shared_runtime_async::TaskGroup;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

// The full fixed-width descriptor includes the author-bound native payload
// digest. Never index by a transaction ID, BatchId, or claimed digest alone.
type Key = [u8; 120];
const MAX_ENTRIES: usize = 16_384;
// Bytes held by queued + running speculative checks. The checked cache
// separately obeys the configured transaction and payload limits.
const MAX_JOB_BYTES: u64 = 64 << 20;
// Enough room for two synchronized n=31 author waves without tying up
// further executor slots. Jobs in this FIFO also hold their byte permits.
const MAX_WAITING_BATCHES: usize = 64;

struct PendingCheck {
    info: BatchInfo,
    value: PersistedValue,
    queued: Option<std::time::Instant>,
    bytes: OwnedSemaphorePermit,
}

pub(super) fn job_limit(config: &config::Config) -> Result<usize> {
    let cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let (_, width) = config.scheduling.unwrap_or_default().workers(cpus)?;
    let parallel = config.output_verification.unwrap_or_default().parallel;
    Ok((config.limits.max_blocking_tasks / 4)
        .min(16)
        .min(if parallel { width } else { 1 }))
}

struct Entry {
    generation: u64,
    payload_bytes: u64,
    checked: Vec<CheckedTransaction>,
}

#[derive(Default, serde::Serialize)]
struct Stats {
    worker_limit: usize,
    superseded_batches: u64,
    superseded_running_batches: u64,
    checked_batches: u64,
    skipped_batches: u64,
    skipped_queue_batches: u64,
    skipped_bytes_batches: u64,
    skipped_transactions: u64,
    queued_batches: u64,
    peak_waiting_batches: usize,
    failed_checks: u64,
    evicted_batches: u64,
    evicted_transactions: u64,
    hit_batches: u64,
    hit_transactions: u64,
    // Claims, not application credits. Early claims can still be queued
    // behind another section at the measurement cutoff.
    early_hit_batches: u64,
    early_hit_transactions: u64,
    late_hit_batches: u64,
    late_hit_transactions: u64,
    miss_batches: u64,
    miss_transactions: u64,
    // These two counts advance together, only after the journal append.
    published_hit_transactions: u64,
    published_miss_transactions: u64,
    cached_payload_bytes: u64,
    cached_transactions: u64,
}

#[derive(Default)]
pub(crate) struct Cache {
    closed: bool,
    waiting: VecDeque<PendingCheck>,
    // One token per owned job, including duplicate descriptors. The worker
    // retires its own token on completion under the same lock as insertion.
    running: Vec<(Key, Weak<AtomicBool>)>,
    entries: HashMap<Key, Entry>,
    // Stale positions from consumed entries occupy at most MAX_ENTRIES slots.
    order: VecDeque<(Key, u64)>,
    stats: Stats,
}

// Exactly one representation of each batch crosses the bounded output channel.
// An early hit replaces the native vector with the already checked data.
pub(super) enum Payload {
    Native(Vec<SignedTransaction>),
    Checked(Vec<CheckedTransaction>),
}

pub(super) struct Batch {
    pub info: BatchInfo,
    pub first_occurrence: bool,
    pub payload: Payload,
}

pub(crate) struct Section {
    pub ordinal: usize,
    pub(super) block: BlockId,
    pub(super) kind: SectionKind,
    pub(super) batches: Vec<Batch>,
    owner: Option<Weak<Mutex<Cache>>>,
}

impl Section {
    pub(crate) fn is_empty(&self) -> bool {
        self.batches.is_empty()
    }

    // A cache can be supplied only after the output contract has validated
    // every payload. Ingest may finish while a section waits in the channel.
    pub(crate) fn prepare(
        section: PublishedSection<SignedTransaction>,
        cache: Option<&Arc<Mutex<Cache>>>,
    ) -> Self {
        let batches = section
            .batches
            .into_iter()
            .map(|batch| {
                let checked = cache.and_then(|c| c.lock().unwrap().claim(&batch.info, true));
                let payload = match checked {
                    Some(checked) => Payload::Checked(checked),
                    None => Payload::Native(batch.transactions),
                };
                Batch {
                    info: batch.info,
                    first_occurrence: batch.first_occurrence,
                    payload,
                }
            })
            .collect();
        Self {
            ordinal: section.ordinal,
            block: section.block,
            kind: section.kind,
            batches,
            owner: cache.map(Arc::downgrade),
        }
    }

    // Checked identities depend on immutable, workload-specific signers.
    pub(super) fn check_owner(&self, cache: Option<&Mutex<Cache>>) -> Result<()> {
        if let Some(owner) = &self.owner {
            ensure!(
                cache.is_some_and(|c| std::ptr::eq(owner.as_ptr(), c)),
                "materialized section belongs to another workload"
            );
        }
        Ok(())
    }
}

impl From<PublishedSection<SignedTransaction>> for Section {
    fn from(section: PublishedSection<SignedTransaction>) -> Self {
        Self::prepare(section, None)
    }
}

impl Cache {
    pub(super) fn published(&mut self, hits: u64, misses: u64) {
        self.stats.published_hit_transactions += hits;
        self.stats.published_miss_transactions += misses;
    }

    pub(super) fn new(workers: usize) -> Self {
        let mut cache = Self::default();
        cache.stats.worker_limit = workers;
        cache
    }

    fn remove(&mut self, key: &Key) -> Option<Vec<CheckedTransaction>> {
        let entry = self.entries.remove(key)?;
        self.stats.cached_payload_bytes -= entry.payload_bytes;
        self.stats.cached_transactions -= entry.checked.len() as u64;
        Some(entry.checked)
    }

    pub(super) fn take(cache: &Mutex<Self>, info: &BatchInfo) -> Option<Vec<CheckedTransaction>> {
        let mut guard = cache.lock().unwrap();
        let result = guard.claim(info, false);
        if result.is_none() {
            // Publication will verify its own authenticated payload in full.
            // Never wait for another Rayon task or use a partial result.
            let key = info.to_native_bcs();
            for (running, retired) in &guard.running {
                if *running == key {
                    if let Some(token) = retired.upgrade() {
                        token.store(true, Ordering::Relaxed);
                    }
                }
            }
            if let Some(index) = guard.waiting.iter().position(|job| &job.info == info) {
                let retired = guard.waiting.remove(index);
                guard.stats.superseded_batches += 1;
                drop(guard);
                drop(retired);
            }
        }
        result
    }

    pub(super) fn begin(&mut self, info: &BatchInfo) -> Arc<AtomicBool> {
        // An executor rejection can drop the closure before its first poll.
        self.running.retain(|(_, token)| token.strong_count() != 0);
        let token = Arc::new(AtomicBool::new(false));
        self.running
            .push((info.to_native_bcs(), Arc::downgrade(&token)));
        token
    }

    fn claim(&mut self, info: &BatchInfo, early: bool) -> Option<Vec<CheckedTransaction>> {
        let result = self.remove(&info.to_native_bcs());
        if result.is_some() {
            self.stats.hit_batches += 1;
            self.stats.hit_transactions += info.num_txns;
            if early {
                self.stats.early_hit_batches += 1;
                self.stats.early_hit_transactions += info.num_txns;
            } else {
                self.stats.late_hit_batches += 1;
                self.stats.late_hit_transactions += info.num_txns;
            }
        } else if !early {
            self.stats.miss_batches += 1;
            self.stats.miss_transactions += info.num_txns;
        }
        result
    }

    fn insert(
        &mut self,
        info: BatchInfo,
        checked: Vec<CheckedTransaction>,
        limits: &config::Limits,
        max_transactions: u64,
    ) {
        // A verification already in flight can finish after the cutoff.
        if self.closed {
            return;
        }
        self.stats.checked_batches += 1;
        let key = info.to_native_bcs();
        if self.entries.contains_key(&key)
            || info.num_txns > max_transactions
            || info.num_bytes > limits.max_pending_payload_bytes
        {
            return;
        }
        while self.order.len() >= MAX_ENTRIES
            || self.stats.cached_transactions + info.num_txns > max_transactions
            || self.stats.cached_payload_bytes + info.num_bytes > limits.max_pending_payload_bytes
        {
            let (old, generation) = self.order.pop_front().expect("nonempty bounded cache");
            if self
                .entries
                .get(&old)
                .is_some_and(|e| e.generation == generation)
            {
                let removed = self.remove(&old).expect("current cache generation");
                self.stats.evicted_batches += 1;
                self.stats.evicted_transactions += removed.len() as u64;
            }
        }
        let generation = self.stats.checked_batches;
        self.order.push_back((key, generation));
        self.stats.cached_transactions += info.num_txns;
        self.stats.cached_payload_bytes += info.num_bytes;
        self.entries.insert(
            key,
            Entry {
                generation,
                payload_bytes: info.num_bytes,
                checked,
            },
        );
    }
}

impl Workload {
    pub(crate) fn observe_writes(&self, db: QuorumStoreDB, tasks: TaskGroup) -> QuorumStoreDB {
        if self.verified.is_none() {
            return db;
        }
        // Keep shared blocking capacity for persistence, fetching and publication.
        // Bound the actual encoded size, independently of untrusted metadata.
        let limits = &self.config.limits;
        let bytes = Arc::new(Semaphore::new(
            limits.max_pending_payload_bytes.min(MAX_JOB_BYTES) as usize,
        ));
        let worker = self.clone();
        db.observe_writes(move |value, size| {
            let info = descriptor(&value);
            let mut cache = worker.verified.as_ref().unwrap().lock().unwrap();
            if cache.closed {
                return;
            }
            let Ok(info) = info else {
                cache.stats.failed_checks += 1;
                return;
            };
            let data = u32::try_from(size)
                .ok()
                .and_then(|n| bytes.clone().try_acquire_many_owned(n).ok());
            let Some(bytes) = data else {
                cache.stats.skipped_batches += 1;
                cache.stats.skipped_bytes_batches += 1;
                cache.stats.skipped_transactions += info.num_txns;
                return;
            };
            let check = PendingCheck {
                info,
                value,
                queued: profile::now(),
                bytes,
            };
            let Ok(job) = worker.ingest_jobs.clone().try_acquire_owned() else {
                if cache.stats.worker_limit > 0 && cache.waiting.len() < MAX_WAITING_BATCHES {
                    cache.waiting.push_back(check);
                    cache.stats.queued_batches += 1;
                    cache.stats.peak_waiting_batches =
                        cache.stats.peak_waiting_batches.max(cache.waiting.len());
                } else {
                    // Never block QS persistence. Publication always verifies
                    // independently if a completed check is unavailable.
                    cache.stats.skipped_batches += 1;
                    cache.stats.skipped_queue_batches += 1;
                    cache.stats.skipped_transactions += check.info.num_txns;
                }
                return;
            };
            let token = cache.begin(&check.info);
            drop(cache);
            let workload = worker.clone();
            drop(tasks.spawn_blocking(move || workload.drain_checks(check, job, token)));
        })
    }

    fn drain_checks(
        &self,
        mut check: PendingCheck,
        job: OwnedSemaphorePermit,
        mut token: Arc<AtomicBool>,
    ) {
        loop {
            profile::elapsed("ingest", "queue", check.queued);
            let start = profile::now();
            let result = self.verify_stored(&check.info, check.value, &token);
            profile::elapsed("ingest", "validation", start);
            drop(check.bytes);
            let mut cache = self.verified.as_ref().unwrap().lock().unwrap();
            cache
                .running
                .retain(|(_, id)| id.as_ptr() != Arc::as_ptr(&token));
            if token.load(Ordering::Relaxed) {
                cache.stats.superseded_running_batches += 1;
            } else if let Ok(checked) = result {
                self.cache_checked(&mut cache, check.info, checked);
            } else {
                cache.stats.failed_checks += 1;
            }
            let Some(next) = cache.waiting.pop_front() else {
                // Hand the slot back *under the same lock* as enqueue. A
                // producer cannot strand a job behind the final retiring task.
                drop(job);
                return;
            };
            token = cache.begin(&next.info);
            check = next;
        }
    }

    #[cfg(test)]
    pub(super) fn preverify(&self, stored: PersistedValue) -> Result<()> {
        let info = descriptor(&stored)?;
        let checked = self.verify_stored(&info, stored, &AtomicBool::new(false))?;
        self.cache_checked(
            &mut self.verified.as_ref().unwrap().lock().unwrap(),
            info,
            checked,
        );
        Ok(())
    }

    fn verify_stored(
        &self,
        info: &BatchInfo,
        stored: PersistedValue,
        retired: &AtomicBool,
    ) -> Result<Vec<CheckedTransaction>> {
        let (_, payload) = stored.unpack();
        let payload = payload.ok_or_else(|| anyhow!("missing QS payload"))?;
        let facts = NativeBatchVerifier
            .inspect(&info.key.author, &payload)
            .map_err(|error| anyhow!("invalid QS payload: {error:?}"))?;
        ensure!(
            facts.digest == info.key.digest
                && facts.num_txns == info.num_txns
                && facts.num_bytes == info.num_bytes,
            "stored batch does not match native descriptor"
        );
        let mut policy = self.config.output_verification.unwrap_or_default();
        match &self.publication_pool {
            Some(pool) if policy.parallel => pool.install(|| {
                // Never queue the whole drain loop on the pool. Release the
                // worker at each batch boundary so an ordered miss can use it.
                let spare = (payload.len() >= policy.min_batch_txns)
                    .then(|| self.ingest_split.try_acquire().ok())
                    .flatten();
                policy.parallel = spare.is_some();
                self.check_transactions(payload, Some(retired), policy)
            }),
            _ => {
                policy.parallel = false;
                self.check_transactions(payload, Some(retired), policy)
            }
        }
    }

    fn cache_checked(&self, cache: &mut Cache, info: BatchInfo, checked: Vec<CheckedTransaction>) {
        cache.insert(
            info,
            checked,
            &self.config.limits,
            self.config
                .output_verification
                .unwrap_or_default()
                .cache_transactions(),
        );
    }

    // Called only after the application and materializer have frozen. Keep
    // the cutoff counters, release unused payloads outside the cache lock
    // and let native QS persistence and owned task shutdown finish normally.
    pub(crate) fn freeze_ingest(&self) -> Option<serde_json::Value> {
        let cache = self.verified.as_ref()?;
        let retired = {
            let mut guard = cache.lock().unwrap();
            std::mem::replace(
                &mut *guard,
                Cache {
                    closed: true,
                    ..Cache::default()
                },
            )
        };
        Some(serde_json::json!(retired.stats))
    }

    #[cfg(test)]
    pub(crate) fn ingest_statistics(&self) -> Option<serde_json::Value> {
        self.verified
            .as_ref()
            .map(|cache| serde_json::json!(cache.lock().unwrap().stats))
    }
}

fn descriptor(stored: &PersistedValue) -> Result<BatchInfo> {
    BatchInfo::from_native_bcs(&shared_crypto_aptos::encode(stored.batch_info())?)
        .map_err(|error| anyhow!("invalid QS descriptor: {error:?}"))
}
