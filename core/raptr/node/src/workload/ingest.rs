//! Speculative, bounded application checks after native QS persistence.
//! Neither a failed check nor cache pressure can skip normal publication checks.
//! Ingest uses the shared executor. Publication has its own priority pool.
use super::{CheckedTransaction, Workload};
use crate::{config, output::NativeBatchVerifier, profile};
use anyhow::{anyhow, ensure, Result};
use aptos_types::transaction::SignedTransaction;
use delugi_raptr_core::{BatchInfo, BatchPayloadVerifier, BlockId, PublishedSection, SectionKind};
use raptr_qs::quorum_store::{quorum_store_db::QuorumStoreDB, types::PersistedValue};
use shared_runtime_async::TaskGroup;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::Semaphore;

// The full fixed-width descriptor includes the author-bound native payload
// digest. Never index by a transaction ID, BatchId, or claimed digest alone.
type Key = [u8; 120];
const MAX_ENTRIES: usize = 16_384;
// Bytes held by queued + running speculative checks. The checked cache
// separately obeys the configured transaction and payload limits.
const MAX_JOB_BYTES: u64 = 64 << 20;

pub(super) fn job_limit(limits: &config::Limits) -> usize {
    (limits.max_blocking_tasks / 4).min(16)
}

struct Entry {
    generation: u64,
    payload_bytes: u64,
    checked: Vec<CheckedTransaction>,
}

#[derive(Default, serde::Serialize)]
struct Stats {
    checked_batches: u64,
    skipped_batches: u64,
    failed_checks: u64,
    evicted_batches: u64,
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
    cached_payload_bytes: u64,
    cached_transactions: u64,
}

#[derive(Default)]
pub(crate) struct Cache {
    closed: bool,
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
    fn remove(&mut self, key: &Key) -> Option<Vec<CheckedTransaction>> {
        let entry = self.entries.remove(key)?;
        self.stats.cached_payload_bytes -= entry.payload_bytes;
        self.stats.cached_transactions -= entry.checked.len() as u64;
        Some(entry.checked)
    }

    pub(super) fn take(&mut self, info: &BatchInfo) -> Option<Vec<CheckedTransaction>> {
        self.claim(info, false)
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
                self.remove(&old);
                self.stats.evicted_batches += 1;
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
        let jobs = self.ingest_jobs.clone();
        let bytes = Arc::new(Semaphore::new(
            limits.max_pending_payload_bytes.min(MAX_JOB_BYTES) as usize,
        ));
        let worker = self.clone();
        db.observe_writes(move |value, size| {
            if worker.verified.as_ref().unwrap().lock().unwrap().closed {
                return;
            }
            let permit = jobs.clone().try_acquire_owned().ok().and_then(|job| {
                let data = bytes
                    .clone()
                    .try_acquire_many_owned(size.try_into().ok()?)
                    .ok()?;
                Some((job, data))
            });
            let Some(permit) = permit else {
                worker
                    .verified
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .stats
                    .skipped_batches += 1;
                return;
            };
            let workload = worker.clone();
            let start = profile::now();
            drop(tasks.spawn_blocking(move || {
                let _permit = permit;
                profile::elapsed("ingest", "queue", start);
                let started = profile::now();
                if workload.preverify(value).is_err() {
                    workload
                        .verified
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap()
                        .stats
                        .failed_checks += 1;
                }
                profile::elapsed("ingest", "validation", started);
            }));
        })
    }

    pub(super) fn preverify(&self, stored: PersistedValue) -> Result<()> {
        let (native, payload) = stored.unpack();
        let payload = payload.ok_or_else(|| anyhow!("missing QS payload"))?;
        let info = BatchInfo::from_native_bcs(&shared_crypto_aptos::encode(&native)?)
            .map_err(|error| anyhow!("invalid QS descriptor: {error:?}"))?;
        let facts = NativeBatchVerifier
            .inspect(&info.key.author, &payload)
            .map_err(|error| anyhow!("invalid QS payload: {error:?}"))?;
        ensure!(
            facts.digest == info.key.digest
                && facts.num_txns == info.num_txns
                && facts.num_bytes == info.num_bytes,
            "stored batch does not match native descriptor"
        );
        let checked = self.check_transactions(
            payload,
            "ingest",
            self.config.output_verification.unwrap_or_default(),
        )?;
        self.verified.as_ref().unwrap().lock().unwrap().insert(
            info,
            checked,
            &self.config.limits,
            self.config
                .output_verification
                .unwrap_or_default()
                .cache_transactions(),
        );
        Ok(())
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
