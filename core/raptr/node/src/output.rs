//! Canonical application output from real native commit metadata and fetches.
use crate::workload::ingest;
use anyhow::{anyhow, Result};
use aptos_consensus_types::common::{Author, BatchPayload};
use aptos_crypto::hash::CryptoHash;
use aptos_types::{account_address::AccountAddress, transaction::SignedTransaction};
use delugi_raptr_core::{
    self as output, BatchPayloadVerifier, CommitSlice, OutputContract, Reservation,
};
use raptr::raptr::dissemination::CommittedPayload;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};
use tokio::sync::{mpsc, Notify};

pub fn describe(
    epoch: u64,
    authors: &[Author],
    committed: &CommittedPayload,
) -> Result<CommitSlice> {
    let payload = &committed.payload;
    let author = authors
        .get(payload.author())
        .ok_or_else(|| anyhow!("committed author outside committee"))?;
    let batch =
        |batch: &aptos_consensus_types::proof_of_store::BatchInfo| -> Result<output::BatchInfo> {
            Ok(
                output::BatchInfo::from_native_bcs(&shared_crypto_aptos::encode(batch)?)
                    .map_err(|error| anyhow!("native BatchInfo compatibility: {error:?}"))?,
            )
        };
    Ok(CommitSlice {
        block: output::BlockId {
            epoch,
            digest: *committed.block_digest.as_ref(),
            round: payload.round(),
            author: author.into_bytes(),
        },
        include_proofs: committed.include_proofs,
        proofs: payload
            .poas()
            .iter()
            .map(|proof| batch(proof.info()))
            .collect::<Result<_>>()?,
        sub_blocks: payload
            .inner
            .as_raptr_payload()
            .numbered_sub_blocks()
            .map(|(index, pointer)| {
                Ok((
                    index,
                    pointer
                        .batch_summary
                        .iter()
                        .map(batch)
                        .collect::<Result<_>>()?,
                ))
            })
            .collect::<Result<_>>()?,
    })
}

pub struct NativeBatchVerifier;
impl BatchPayloadVerifier<SignedTransaction> for NativeBatchVerifier {
    fn inspect(
        &self,
        author: &[u8; 32],
        transactions: &[SignedTransaction],
    ) -> Result<output::PayloadFacts, output::Error> {
        // A BCS struct is its fields in declaration order. The borrowed tuple is
        // exactly BatchPayload { author, txns }; the native OnceCell is skipped.
        // This avoids cloning SignedTransaction objects solely to validate them.
        let bytes = shared_crypto_aptos::encode(&(AccountAddress::new(*author), transactions))
            .map_err(|_| output::Error::VerificationFailed)?;
        let digest =
            shared_crypto_aptos::hash_encoded::<<BatchPayload as CryptoHash>::Hasher>(&bytes);
        Ok(output::PayloadFacts {
            digest: *digest.as_ref(),
            num_txns: transactions.len() as u64,
            num_bytes: bytes.len() as u64,
        })
    }
}

/// Constructible only after OutputContract verifies the exact native payload
/// against *every* descriptor. The cache may trust only this sealed path.
pub struct Materialized(ingest::Section);
impl Materialized {
    pub(crate) fn into_section(self) -> ingest::Section {
        self.0
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn fixture(section: output::PublishedSection<SignedTransaction>) -> Self {
        Self(section.into())
    }
}

#[derive(Clone)]
pub struct Materializer {
    inner: Arc<Mutex<OutputContract<SignedTransaction>>>,
    published: mpsc::Sender<Materialized>,
    // One bounded mailbox permit per section. Publication follows reservation
    // order, independently of the order in which fetches finish.
    permits: Arc<Mutex<VecDeque<Option<mpsc::OwnedPermit<Materialized>>>>>,
    released: Arc<Notify>,
    prechecks: Option<Arc<Mutex<ingest::Cache>>>,
    delay: Arc<Mutex<DelayTelemetry>>,
    // Used only with the optional observer, under the inner contract lock.
    pending_trace: Arc<Mutex<BTreeMap<output::Ticket, Vec<output::Section>>>>,
}

#[derive(Clone, Default, serde::Serialize)]
pub struct DelayTelemetry {
    pub pending_capacity_waits: u64,
    pub pending_capacity_wait_us: u64,
    pub peak_pending_transactions: u64,
    pub peak_pending_payload_bytes: u64,
    pub peak_reserved_output_slots: usize,
    pub delay_started_count: u64,
    pub delay_finished_count: u64,
    pub delayed_transactions_started: u64,
    pub delayed_transactions_finished: u64,
    pub first_delay_start_us: Option<u64>,
    pub first_delay_finish_us: Option<u64>,
    pub late_reservations_discarded: u64,
    pub late_resolutions_discarded: u64,
    pub late_transactions_discarded: u64,
}
impl Materializer {
    pub fn new(
        limits: output::Limits,
        output_capacity: usize,
    ) -> (Self, mpsc::Receiver<Materialized>) {
        let (published, receiver) = mpsc::channel(output_capacity);
        (
            Self {
                inner: Arc::new(Mutex::new(OutputContract::new(limits))),
                published,
                permits: Arc::default(),
                released: Arc::default(),
                prechecks: None,
                delay: Arc::new(Mutex::new(DelayTelemetry::default())),
                pending_trace: Arc::new(Mutex::new(BTreeMap::new())),
            },
            receiver,
        )
    }
    pub(crate) fn with_prechecks(mut self, cache: Option<Arc<Mutex<ingest::Cache>>>) -> Self {
        self.prechecks = cache;
        self
    }
    /// Validate live nodes before starting consensus. Archive verification
    /// can still read old runs configured with smaller publication channels.
    pub(crate) fn check_live_capacity(&self) -> Result<()> {
        let minimum = output::N_SUB_BLOCKS + 1;
        anyhow::ensure!(
            self.published.max_capacity() >= minimum,
            "output_capacity must be at least {minimum} for a full native commit"
        );
        Ok(())
    }

    /// Nonblocking variant for synchronous users and contract tests.
    pub fn reserve(&self, slice: CommitSlice) -> Result<Option<Reservation>> {
        self.try_reserve(slice, &mut Vec::new())
            .map_err(|error| anyhow!("native output reservation: {error:?}"))
    }

    fn try_reserve(
        &self,
        slice: CommitSlice,
        slots: &mut Vec<mpsc::OwnedPermit<Materialized>>,
    ) -> Result<Option<Reservation>, output::Error> {
        let mut inner = self.inner.lock().unwrap();
        if inner.snapshot().frozen {
            self.delay.lock().unwrap().late_reservations_discarded += 1;
            return Ok(None);
        }
        let count = slice.sub_blocks.len() + usize::from(slice.include_proofs);
        let sections = output::latency::enabled()
            .then(|| slice.canonical_sections())
            .transpose()?;
        let reservation = inner.reserve(slice)?;
        if !reservation.duplicate {
            let mut permits = self.permits.lock().unwrap();
            if slots.is_empty() {
                permits.extend((0..count).map(|_| None));
            } else {
                debug_assert_eq!(slots.len(), count);
                permits.extend(slots.drain(..).map(Some));
            }
            if let Some(sections) = sections {
                self.pending_trace
                    .lock()
                    .unwrap()
                    .insert(reservation.ticket, sections);
            }
            let snapshot = inner.snapshot();
            let mut stats = self.delay.lock().unwrap();
            stats.peak_pending_transactions = stats
                .peak_pending_transactions
                .max(snapshot.pending_transactions);
            stats.peak_pending_payload_bytes = stats
                .peak_pending_payload_bytes
                .max(snapshot.pending_payload_bytes);
            stats.peak_reserved_output_slots = stats
                .peak_reserved_output_slots
                .max(self.published.max_capacity() - self.published.capacity());
        }
        Ok(Some(reservation))
    }

    /// Schedule in native commit order. A single notification may cover
    /// multiple ancestors whose combined size exceeds the pending budget.
    /// Start each fetch immediately: waiting on the entire group first would
    /// strand the very reservations needed to make progress.
    pub(crate) async fn start_group<T>(
        &self,
        payloads: Vec<T>,
        describe: impl Fn(&T) -> Result<CommitSlice>,
        mut launch: impl FnMut(T, Reservation),
    ) -> Result<()> {
        for payload in payloads {
            let Some(reservation) = self.reserve_ready(describe(&payload)?).await? else {
                break;
            };
            launch(payload, reservation);
        }
        Ok(())
    }

    /// The single commit reader starts each admitted fetch before asking for
    /// more space. Every wakeup rechecks both limits under the contract lock.
    pub(crate) async fn reserve_ready(&self, slice: CommitSlice) -> Result<Option<Reservation>> {
        let count = slice.sub_blocks.len() + usize::from(slice.include_proofs);
        anyhow::ensure!(
            count <= self.published.max_capacity(),
            "one commit slice needs {count} sections, output_capacity={}",
            self.published.max_capacity()
        );
        // The single reader is the only consumer of free permits. A duplicate
        // must not wait behind an original that already owns the last slot.
        if self.published.capacity() < count {
            let inner = self.inner.lock().unwrap();
            if !inner.snapshot().frozen {
                if let Some(existing) = inner.duplicate_reservation(&slice) {
                    return Ok(Some(existing));
                }
            }
        }
        let mut slots = Vec::with_capacity(count);
        let mut waited = None;
        loop {
            // notify_waiters reaches a Notified created before the state check,
            // even if not yet polled. Never sleep holding the contract lock.
            let changed = self.released.notified();
            if self.snapshot().frozen {
                self.delay.lock().unwrap().late_reservations_discarded += 1;
                return Ok(None);
            }
            if slots.len() != count {
                tokio::select! {
                    permit = self.published.clone().reserve_owned() => {
                        slots.push(permit.map_err(|_| anyhow!("application output consumer closed"))?);
                    }
                    _ = changed => {}
                }
                continue;
            }
            match self.try_reserve(slice.clone(), &mut slots) {
                Err(output::Error::CapacityLimit {
                    pending,
                    additional,
                    limit,
                    ..
                }) if pending > 0 && additional <= limit => {
                    if waited.is_none() {
                        self.delay.lock().unwrap().pending_capacity_waits += 1;
                        waited = Some(std::time::Instant::now());
                    }
                    changed.await;
                }
                Err(error) => return Err(anyhow!("native output reservation: {error:?}")),
                Ok(value) => {
                    if let Some(start) = waited {
                        self.delay.lock().unwrap().pending_capacity_wait_us +=
                            start.elapsed().as_micros() as u64;
                    }
                    return Ok(value);
                }
            }
        }
    }
    pub fn resolve(
        &self,
        reservation: Reservation,
        transactions: Vec<SignedTransaction>,
    ) -> Result<()> {
        if reservation.duplicate {
            return Ok(());
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.snapshot().frozen {
            let mut telemetry = self.delay.lock().unwrap();
            telemetry.late_resolutions_discarded += 1;
            telemetry.late_transactions_discarded += transactions.len() as u64;
            return Ok(());
        }
        inner
            .resolve_native_fetch(reservation.ticket, transactions, &NativeBatchVerifier)
            .map_err(|error| anyhow!("native output payload validation: {error:?}"))?;
        if output::latency::enabled() {
            if let Some(sections) = self
                .pending_trace
                .lock()
                .unwrap()
                .remove(&reservation.ticket)
            {
                for section in sections {
                    output::latency::record(|| output::latency::EventKind::PayloadReady {
                        round: section.block.round,
                        digest: section.block.digest,
                        section: section.kind,
                    });
                }
            }
        }
        // Serialize publication under the same lock as FIFO release. Concurrent
        // fetch completions must not reverse two already-ready output groups.
        let ready = inner.take_ready();
        if !ready.is_empty() {
            self.released.notify_waiters();
        }
        for section in ready {
            output::latency::record(|| output::latency::EventKind::PrefixReleased {
                round: section.block.round,
                digest: section.block.digest,
                section: section.kind,
            });
            let message = Materialized(ingest::Section::prepare(section, self.prechecks.as_ref()));
            let slot = self
                .permits
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| anyhow!("missing reserved output slot"))?;
            if let Some(slot) = slot {
                anyhow::ensure!(
                    !self.published.is_closed(),
                    "application output consumer closed"
                );
                slot.send(message);
                continue;
            }
            self.published
                .try_send(message)
                .map_err(|error| match error {
                    mpsc::error::TrySendError::Full(section) => anyhow!(
                        "application output_capacity={} exhausted at section {}",
                        self.published.max_capacity(),
                        section.0.ordinal
                    ),
                    mpsc::error::TrySendError::Closed(_) => {
                        anyhow!("application output consumer closed")
                    }
                })?;
        }
        Ok(())
    }
    pub fn freeze(&self) -> output::Snapshot {
        let snapshot = self.inner.lock().unwrap().freeze();
        self.released.notify_waiters();
        self.permits.lock().unwrap().clear();
        snapshot
    }
    pub fn snapshot(&self) -> output::Snapshot {
        self.inner.lock().unwrap().snapshot()
    }
    pub fn delay_started(&self, transactions: usize) -> Result<()> {
        let mut telemetry = self.delay.lock().unwrap();
        let now = shared_runtime::monotonic_us().map_err(anyhow::Error::msg)?;
        telemetry.delay_started_count += 1;
        telemetry.delayed_transactions_started += transactions as u64;
        telemetry.first_delay_start_us.get_or_insert(now);
        Ok(())
    }
    pub fn delay_finished(&self, transactions: usize) -> Result<()> {
        let mut telemetry = self.delay.lock().unwrap();
        let now = shared_runtime::monotonic_us().map_err(anyhow::Error::msg)?;
        telemetry.delay_finished_count += 1;
        telemetry.delayed_transactions_finished += transactions as u64;
        telemetry.first_delay_finish_us.get_or_insert(now);
        Ok(())
    }
    pub fn delay_telemetry(&self) -> DelayTelemetry {
        self.delay.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_consensus_types::proof_of_store::{BatchId, BatchInfo};
    use aptos_crypto::{ed25519::Ed25519PrivateKey, PrivateKey, SigningKey, Uniform};
    use aptos_types::{
        chain_id::ChainId,
        transaction::{RawTransaction, Script, TransactionPayload},
    };
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn observer_freeze_excludes_late_commits_and_keeps_live_errors_fatal() {
        let (materializer, mut rx) = Materializer::new(
            output::Limits {
                max_slices: 1,
                max_sections: 1,
                max_batch_occurrences: 1,
                max_pending_transactions: 1,
                max_pending_payload_bytes: 1024,
            },
            1,
        );
        let slice = CommitSlice {
            block: output::BlockId {
                epoch: 1,
                round: 1,
                digest: [1; 32],
                author: [0; 32],
            },
            include_proofs: true,
            proofs: vec![],
            sub_blocks: vec![],
        };
        let original = materializer.reserve(slice.clone()).unwrap().unwrap();
        let mut next = slice.clone();
        next.block.round = 2;
        next.block.digest = [2; 32];
        assert!(materializer
            .reserve(next.clone())
            .unwrap_err()
            .to_string()
            .contains("Capacity"));
        let cut = materializer.freeze();
        assert!(materializer.reserve(next).unwrap().is_none());
        materializer.resolve(original, vec![]).unwrap();
        let after = materializer.snapshot();
        assert_eq!(cut.pending_slices, after.pending_slices);
        assert_eq!(after.published_sections, 0);
        assert!(rx.try_recv().is_err());
        let telemetry = materializer.delay_telemetry();
        assert_eq!(telemetry.late_reservations_discarded, 1);
        assert_eq!(telemetry.late_resolutions_discarded, 1);
    }

    #[test]
    fn full_publication_queue_reports_exact_limit_and_ordinal() -> Result<()> {
        let (materializer, _receiver) = Materializer::new(
            output::Limits {
                max_slices: 2,
                max_sections: 2,
                max_batch_occurrences: 1,
                max_pending_transactions: 1,
                max_pending_payload_bytes: 1024,
            },
            1,
        );
        let publish = |round| {
            let slice = CommitSlice {
                block: output::BlockId {
                    epoch: 1,
                    round,
                    digest: [round as u8; 32],
                    author: [0; 32],
                },
                include_proofs: true,
                proofs: vec![],
                sub_blocks: vec![],
            };
            let reservation = materializer.reserve(slice)?.unwrap();
            materializer.resolve(reservation, vec![])
        };
        publish(1)?;
        assert!(publish(2)
            .unwrap_err()
            .to_string()
            .contains("output_capacity=1 exhausted at section 1"));
        Ok(())
    }

    fn transaction(size: usize) -> SignedTransaction {
        let key = Ed25519PrivateKey::generate(&mut StdRng::seed_from_u64(81));
        let raw = RawTransaction::new(
            AccountAddress::new([3; 32]),
            9,
            TransactionPayload::Script(Script::new(vec![7; size], vec![], vec![])),
            100,
            1,
            5000,
            ChainId::test(),
        );
        let signature = key.sign(&raw).unwrap();
        SignedTransaction::new(raw, key.public_key(), signature)
    }
    #[test]
    fn borrowed_payload_hash_and_size_equal_native_for_empty_batch() {
        let author = AccountAddress::new([7; 32]);
        let native = BatchPayload::new(author, vec![]);
        let facts = NativeBatchVerifier
            .inspect(&author.into_bytes(), &[])
            .unwrap();
        assert_eq!(facts.digest, *native.hash().as_ref());
        assert_eq!(facts.num_bytes, native.num_bytes() as u64);
    }
    #[test]
    fn descriptor_bytes_preserve_native_nonce_and_full_digest() {
        let native = BatchInfo::new(
            AccountAddress::new([4; 32]),
            BatchId::new(981),
            7,
            100,
            aptos_crypto::HashValue::new([9; 32]),
            0,
            33,
            12,
        );
        let bytes = shared_crypto_aptos::encode(&native).unwrap();
        let mirror = output::BatchInfo::from_native_bcs(&bytes).unwrap();
        assert_eq!(mirror.to_native_bcs().as_slice(), bytes);
        assert_eq!(mirror.key.nonce, 981);
        assert_eq!(mirror.key.digest, [9; 32]);
    }

    #[test]
    fn borrowed_payload_matches_native_signed_variable_transactions_and_author() {
        let author = AccountAddress::new([6; 32]);
        let transactions = vec![transaction(0), transaction(128), transaction(1001)];
        let native = BatchPayload::new(author, transactions.clone());
        let facts = NativeBatchVerifier
            .inspect(&author.into_bytes(), &transactions)
            .unwrap();
        assert_eq!(facts.digest, *native.hash().as_ref());
        assert_eq!(facts.num_bytes, native.num_bytes() as u64);
        assert_eq!(facts.num_txns, 3);
        let altered = NativeBatchVerifier
            .inspect(&[5; 32], &transactions)
            .unwrap();
        assert_ne!(facts.digest, altered.digest);
        assert_eq!(
            shared_crypto_aptos::encode(&(author, transactions.as_slice())).unwrap(),
            shared_crypto_aptos::encode(&native).unwrap()
        );
    }
    fn limits() -> output::Limits {
        output::Limits {
            max_slices: 16,
            max_sections: 32,
            max_batch_occurrences: 16,
            max_pending_transactions: 100_000,
            max_pending_payload_bytes: 128 << 20,
        }
    }

    fn fixture(round: i64, body: &[SignedTransaction]) -> CommitSlice {
        let a = [round as u8; 32];
        let facts = NativeBatchVerifier.inspect(&a, body).unwrap();
        CommitSlice {
            block: output::BlockId {
                epoch: 1,
                round,
                digest: a,
                author: a,
            },
            include_proofs: true,
            proofs: vec![output::BatchInfo {
                key: output::BatchKey {
                    epoch: 1,
                    author: a,
                    nonce: 0,
                    id: 0,
                    digest: facts.digest,
                },
                expiration: u64::MAX,
                num_txns: facts.num_txns,
                num_bytes: facts.num_bytes,
                gas_bucket_start: 0,
            }],
            sub_blocks: vec![],
        }
    }

    #[tokio::test]
    async fn replica_19_commit_burst_does_not_deadlock_its_own_fetches() -> Result<()> {
        // The WAN summary retained the pending sum, not the split or bytes.
        let (a, b, c) = (
            vec![transaction(25); 49_859],
            vec![transaction(25); 49_860],
            vec![transaction(25); 21_814],
        );
        let slices = vec![fixture(1, &a), fixture(2, &b), fixture(3, &c)];
        let (old, _rx) = Materializer::new(limits(), 4);
        for slice in &slices[..2] {
            old.reserve(slice.clone())?;
        }
        let before = old.snapshot();
        assert_eq!(
            (
                before.pending_transactions,
                before.pending_slices,
                before.resolved_pending_slices
            ),
            (99_719, 2, 0)
        );
        let error = old.reserve(slices[2].clone()).unwrap_err().to_string();
        assert!(
            error.contains("max_pending_transactions")
                && error.contains("pending: 99719, additional: 21814, limit: 100000"),
            "{error}"
        );
        assert_eq!(old.snapshot(), before);
        let (m, mut rx) = Materializer::new(limits(), 4);
        let launched = std::cell::RefCell::new(Vec::new());
        let group = m.start_group(
            slices,
            |s| Ok(s.clone()),
            |_, r| launched.borrow_mut().push(r),
        );
        tokio::pin!(group);
        assert!(futures::poll!(&mut group).is_pending());
        assert_eq!(launched.borrow().len(), 2);
        assert_eq!(m.snapshot(), before);
        m.resolve(launched.borrow()[1], b)?;
        assert_eq!(m.snapshot().resolved_pending_slices, 1);
        assert!(rx.try_recv().is_err());
        assert!(futures::poll!(&mut group).is_pending());
        m.resolve(launched.borrow()[0], a)?;
        tokio::time::timeout(std::time::Duration::from_secs(2), group).await??;
        m.resolve(launched.borrow()[2], c)?;
        for ordinal in 0..3 {
            assert_eq!(rx.try_recv()?.into_section().ordinal, ordinal);
        }
        let state = m.snapshot();
        assert_eq!(
            (
                state.pending_transactions,
                state.pending_payload_bytes,
                state.pending_slices
            ),
            (0, 0, 0)
        );
        assert_eq!(state.published_transactions, 121_533);
        let stats = m.delay_telemetry();
        assert_eq!(stats.pending_capacity_waits, 1);
        assert_eq!(stats.peak_pending_transactions, 99_719);
        println!("Original error {error}. Ordered release {state:?}");
        Ok(())
    }

    #[tokio::test]
    async fn byte_waits_duplicates_and_freeze_do_not_lose_credit() -> Result<()> {
        let body = vec![transaction(25)];
        let first = fixture(1, &body);
        let mut l = limits();
        l.max_pending_payload_bytes = first.proofs[0].num_bytes;
        let (m, mut rx) = Materializer::new(l, 3);
        let r = m.reserve_ready(first.clone()).await?.unwrap();
        assert!(m.reserve_ready(first).await?.unwrap().duplicate);
        assert!(m
            .reserve_ready(fixture(2, &vec![transaction(25); 2]))
            .await
            .is_err());
        let waiting = m.reserve_ready(fixture(2, &body));
        tokio::pin!(waiting);
        assert!(futures::poll!(&mut waiting).is_pending());
        m.resolve(r, body.clone())?;
        let r2 = waiting.await?.unwrap();
        assert_eq!(rx.try_recv()?.into_section().ordinal, 0);
        let next = m.reserve_ready(fixture(3, &body));
        tokio::pin!(next);
        assert!(futures::poll!(&mut next).is_pending());
        let cutoff = m.freeze();
        assert!(next.await?.is_none());
        m.resolve(r2, body)?;
        assert_eq!(cutoff, m.snapshot());
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn live_publication_queue_must_hold_a_full_native_commit() {
        let n = raptr::raptr::types::N_SUB_BLOCKS as usize;
        assert_eq!(n, output::N_SUB_BLOCKS);
        assert!(Materializer::new(limits(), n)
            .0
            .check_live_capacity()
            .is_err());
        assert!(Materializer::new(limits(), n + 1)
            .0
            .check_live_capacity()
            .is_ok());
    }

    #[tokio::test]
    async fn full_mailbox_backpressures_before_fetch_and_freeze_wakes_waiter() -> Result<()> {
        let body = vec![transaction(25)];
        let (m, mut rx) = Materializer::new(limits(), 1);
        let a = m.reserve_ready(fixture(1, &body)).await?.unwrap();
        let duplicate = m.reserve_ready(fixture(1, &body));
        tokio::pin!(duplicate);
        assert!(matches!(futures::poll!(&mut duplicate),
            std::task::Poll::Ready(Ok(Some(r))) if r.duplicate && r.ticket == a.ticket));
        let b = m.reserve_ready(fixture(2, &body));
        tokio::pin!(b);
        assert!(futures::poll!(&mut b).is_pending());
        m.resolve(a, body.clone())?;
        assert!(futures::poll!(&mut b).is_pending());
        assert_eq!(rx.try_recv()?.into_section().ordinal, 0);
        let r = b.await?.unwrap();
        let c = m.reserve_ready(fixture(3, &body));
        tokio::pin!(c);
        assert!(futures::poll!(&mut c).is_pending());
        m.freeze();
        assert!(c.await?.is_none());
        m.resolve(r, body)?;
        assert!(rx.try_recv().is_err());
        assert_eq!(m.published.capacity(), 1);
        Ok(())
    }
}
