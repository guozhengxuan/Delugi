//! Focused policy/adapter conformance tests, independent of an Aptos node.
use crate::{
    error::DbError,
    payload_manager::{QuorumStorePayloadManager, TPayloadManager},
    quorum_store::{
        batch_store::{BatchReader, BatchStore, BatchWriter},
        proof_manager::ProofManager,
        quorum_store_db::{PreparedBatch, QuorumStoreStorage},
        types::{Batch, PersistedValue},
    },
    test_utils::create_vec_signed_transactions,
};
use anyhow::Result;
use aptos_consensus_types::{
    common::{Payload, PayloadFilter},
    payload::{RaptrPayload, SubBlocks},
    payload_pull_params::OptQSPayloadPullParams,
    proof_of_store::{BatchId, BatchInfo, ProofOfStore},
    request_response::{GetPayloadCommand, GetPayloadRequest, GetPayloadResponse},
    utils::PayloadTxnsSize,
};
use aptos_crypto::HashValue;
use aptos_executor_types::ExecutorResult;
use aptos_types::{
    aggregate_signature::AggregateSignature, transaction::SignedTransaction,
    validator_signer::ValidatorSigner, PeerId,
};
use futures::{channel::oneshot, future::Shared};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

#[derive(Default)]
struct Storage {
    values: Mutex<HashMap<HashValue, PersistedValue>>,
    writes: AtomicUsize,
    reads: AtomicUsize,
    fail: AtomicBool,
}
impl QuorumStoreStorage for Storage {
    fn delete_batches(&self, ds: Vec<HashValue>) -> Result<(), DbError> {
        for d in ds {
            self.values.lock().unwrap().remove(&d);
        }
        Ok(())
    }
    fn get_all_batches(&self) -> Result<HashMap<HashValue, PersistedValue>> {
        Ok(self.values.lock().unwrap().clone())
    }
    fn save_batch(&self, v: PersistedValue) -> Result<(), DbError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(anyhow::anyhow!("injected Written failure").into());
        }
        self.values.lock().unwrap().insert(*v.digest(), v);
        Ok(())
    }
    fn get_batch(&self, d: &HashValue) -> Result<Option<PersistedValue>, DbError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.values.lock().unwrap().get(d).cloned())
    }
    fn delete_batch_id(&self, _: u64) -> Result<(), DbError> {
        Ok(())
    }
    fn clean_and_get_batch_id(&self, _: u64) -> Result<Option<BatchId>, DbError> {
        Ok(None)
    }
    fn save_batch_id(&self, _: u64, _: BatchId) -> Result<(), DbError> {
        Ok(())
    }
}
fn store(
    storage: Arc<Storage>,
    signer: ValidatorSigner,
) -> (Arc<BatchStore>, shared_runtime_async::Executor) {
    let executor = shared_runtime_async::Executor::new(
        tokio::runtime::Handle::current(),
        Default::default(),
        |_| {},
    )
    .unwrap();
    let group = executor.group("qs-policy-fixture").unwrap();
    (
        Arc::new(BatchStore::new(
            1, false, 0, storage, 10_000_000, 20_000_000, 1000, signer, 0, group,
        )),
        executor,
    )
}
fn batch(author: PeerId, seq: u64, expiry: u64) -> Batch {
    Batch::new(
        BatchId::new_for_test(seq),
        create_vec_signed_transactions(1),
        1,
        expiry,
        author,
        0,
    )
}

#[tokio::test]
async fn cached_signed_batches_preserve_bcs_disk_overflow_and_quota_reuse() {
    let signer = ValidatorSigner::random(None);
    let author = signer.author();
    let make = |id, expiry| -> PersistedValue {
        Batch::new(
            BatchId::new_for_test(id),
            create_vec_signed_transactions(8),
            1,
            expiry,
            author,
            0,
        )
        .into()
    };
    let first = make(1, 1000);
    let second = make(2, 2000);
    let third = make(3, 3000);
    let bytes = bcs::to_bytes(&first).unwrap();
    let prepared = PreparedBatch::new(first.clone()).unwrap();
    assert_eq!(prepared.bytes().as_ref(), bytes.as_slice());
    let slot = std::mem::size_of::<SignedTransaction>();
    eprintln!(
        "SignedTransaction slot {slot} B, 8-transaction record {} B",
        bytes.len()
    );
    assert!(bytes.len() < 8 * slot);

    let storage = Arc::new(Storage::default());
    let executor = shared_runtime_async::Executor::new(
        tokio::runtime::Handle::current(),
        Default::default(),
        |_| {},
    )
    .unwrap();
    // The original payload byte count, excluding additional DB metadata,
    // admits exactly one of these equal-sized batches in memory.
    assert_eq!(first.num_bytes(), third.num_bytes());
    let store = BatchStore::new(
        1,
        false,
        0,
        storage.clone(),
        first.num_bytes() as usize,
        20_000_000,
        1000,
        signer,
        0,
        executor.group("encoded-cache").unwrap(),
    );
    assert_eq!(store.persist(vec![first.clone(), second.clone()]).len(), 2);
    assert_eq!(store.persist(vec![first.clone()]).len(), 1);
    assert_eq!(storage.writes.load(Ordering::SeqCst), 2);
    let assert_fetch = |expected: &PersistedValue, reads| {
        let fetched = store.get_batch_from_local(expected.digest()).unwrap();
        assert_eq!(storage.reads.load(Ordering::SeqCst), reads);
        assert_eq!(
            bcs::to_bytes(&fetched).unwrap(),
            bcs::to_bytes(expected).unwrap()
        );
        for tx in fetched.payload().as_ref().unwrap() {
            tx.verify_signature().unwrap();
        }
    };
    assert_fetch(&first, 0);
    assert_fetch(&first, 0);
    assert_fetch(&second, 1);
    assert!(store.clear_expired_payload(999).is_empty());
    assert_eq!(store.clear_expired_payload(1000), vec![*first.digest()]);
    assert!(store.get_batch_from_local(first.digest()).is_err());
    assert_eq!(store.persist(vec![third.clone()]).len(), 1);
    assert_fetch(&third, 1);
    assert_fetch(&second, 2);
    executor.shutdown().await.unwrap();
}

#[tokio::test]
async fn custody_ack_requires_successful_written_completion() {
    let signer = ValidatorSigner::random(None);
    let storage = Arc::new(Storage::default());
    let author = signer.author();
    let (store, executor) = store(storage.clone(), signer);
    let first_batch = batch(author, 1, 1000);
    let info = first_batch.batch_info().clone();
    let signed = store.persist(vec![first_batch.into()]);
    assert_eq!(signed.len(), 1);
    assert_eq!(storage.writes.load(Ordering::SeqCst), 1);
    assert_eq!(
        storage
            .get_batch(info.digest())
            .unwrap()
            .unwrap()
            .batch_info(),
        &info
    );
    // Duplicate custody returns a signature without an extra native DB write.
    let repeated = storage.get_batch(info.digest()).unwrap().unwrap();
    assert_eq!(store.persist(vec![repeated]).len(), 1);
    assert_eq!(storage.writes.load(Ordering::SeqCst), 1);
    storage.fail.store(true, Ordering::SeqCst);
    let other = batch(author, 2, 1000);
    let worker = tokio::task::spawn_blocking(move || store.persist(vec![other.into()]));
    assert!(
        worker.await.unwrap_err().is_panic(),
        "native failed write must not emit a custody signature"
    );
    executor.shutdown().await.unwrap();
}

async fn pull(
    manager: &mut ProofManager,
    exclude: HashSet<BatchInfo>,
    exclude_authors: HashSet<PeerId>,
    max: u64,
    now: u64,
) -> RaptrPayload {
    let (callback, rx) = oneshot::channel();
    manager.handle_proposal_request(GetPayloadCommand::GetPayloadRequest(GetPayloadRequest {
        max_txns: PayloadTxnsSize::new(max, 1_000_000),
        max_txns_after_filtering: max,
        soft_max_txns_after_filtering: max,
        max_inline_txns: PayloadTxnsSize::zero(),
        maybe_optqs_payload_pull_params: Some(OptQSPayloadPullParams {
            exclude_authors,
            minimum_batch_age_usecs: 0,
        }),
        filter: PayloadFilter::InQuorumStore(exclude),
        return_non_full: true,
        callback,
        block_timestamp: Duration::from_micros(now),
    }));
    let GetPayloadResponse::GetPayloadResponse(Payload::Raptr(payload)) =
        rx.await.unwrap().unwrap()
    else {
        panic!("native optimistic pull must return Raptr payload")
    };
    payload
}

#[tokio::test]
async fn proof_first_then_optimistic_exclusions_and_commit_removal() {
    let signer = ValidatorSigner::random(None);
    let other = ValidatorSigner::random(None);
    let now = aptos_infallible::duration_since_epoch().as_micros() as u64;
    let expiry = now + 60_000_000;
    let author = signer.author();
    let (store, executor) = store(Arc::new(Storage::default()), signer);
    let proof_batch = batch(author, 1, expiry);
    let opt_batch = batch(other.author(), 2, expiry);
    let proof_info = proof_batch.batch_info().clone();
    let opt_info = opt_batch.batch_info().clone();
    let proof_value: PersistedValue = proof_batch.into();
    let opt_value: PersistedValue = opt_batch.into();
    store.persist(vec![proof_value.clone(), opt_value.clone()]);
    let mut manager = ProofManager::new(author, 1000, 1000, store, true, 60_000_000, 100);
    manager.receive_batches(vec![
        (proof_info.clone(), proof_value.summary()),
        (opt_info.clone(), opt_value.summary()),
    ]);
    manager.receive_proofs(vec![ProofOfStore::new(
        proof_info.clone(),
        AggregateSignature::empty(),
    )]);
    let p = pull(&mut manager, HashSet::new(), HashSet::new(), 1, now + 1).await;
    assert_eq!(p.proof_with_data().len(), 1);
    assert!(p.all_sub_block_batches().is_empty());
    let p = pull(
        &mut manager,
        HashSet::from([proof_info.clone()]),
        HashSet::new(),
        1,
        now + 1,
    )
    .await;
    assert!(p.proof_with_data().is_empty());
    assert_eq!(p.all_sub_block_batches(), vec![opt_info.clone()]);
    let p = pull(
        &mut manager,
        HashSet::from([proof_info.clone()]),
        HashSet::from([other.author()]),
        1,
        now + 1,
    )
    .await;
    assert!(p.all_sub_block_batches().is_empty());
    manager.handle_commit_notification(now + 1, vec![proof_info, opt_info]);
    let p = pull(&mut manager, HashSet::new(), HashSet::new(), 10, now + 2).await;
    assert!(p.proof_with_data().is_empty());
    assert!(p.all_sub_block_batches().is_empty());
    executor.shutdown().await.unwrap();
}

struct Available(HashSet<HashValue>);
impl BatchReader for Available {
    fn exists(&self, d: &HashValue) -> Option<PeerId> {
        self.0.contains(d).then_some(PeerId::ZERO)
    }
    fn get_batch(
        &self,
        _: BatchInfo,
        _: Vec<PeerId>,
    ) -> Shared<Pin<Box<dyn Future<Output = ExecutorResult<Vec<SignedTransaction>>> + Send>>> {
        panic!("availability must not fetch")
    }
    fn update_certified_timestamp(&self, _: u64) {}
}
struct Commit;
impl crate::payload_manager::TQuorumStoreCommitNotifier for Commit {
    fn notify(&self, _: u64, _: Vec<BatchInfo>) {}
}
#[test]
fn available_prefix_reports_every_missing_author_without_fetching() {
    let authors: Vec<_> = (0..4).map(|_| PeerId::random()).collect();
    let batches: Vec<_> = authors
        .iter()
        .enumerate()
        .map(|(i, a)| batch(*a, i as u64, 1000).batch_info().clone())
        .collect();
    let mut sub_blocks = SubBlocks::default();
    sub_blocks[0] = vec![batches[0].clone()].into();
    sub_blocks[1] = vec![batches[1].clone()].into();
    sub_blocks[2] = vec![batches[2].clone()].into();
    let payload = RaptrPayload::new(Vec::new().into(), sub_blocks);
    let manager = QuorumStorePayloadManager::new(
        Arc::new(Available(HashSet::from([*batches[0].digest()]))),
        Box::new(Commit),
        authors.clone(),
        authors.iter().enumerate().map(|(i, a)| (*a, i)).collect(),
    );
    let (prefix, missing) = manager.available_prefix(&payload, 0);
    assert_eq!(prefix, 1);
    assert_eq!(missing.iter_ones().collect::<Vec<_>>(), vec![1, 2]);
}

#[tokio::test]
async fn raptr_releases_only_fetched_prefix_and_proofs_after_success() {
    use aptos_bitvec::BitVec;
    use aptos_consensus_types::block::Block;
    use aptos_executor_types::ExecutorError;
    use futures::FutureExt;

    struct Reader {
        batches: HashMap<HashValue, Vec<SignedTransaction>>,
        fail_proof: AtomicBool,
        proof: HashValue,
    }
    impl BatchReader for Reader {
        fn exists(&self, digest: &HashValue) -> Option<PeerId> {
            self.batches.contains_key(digest).then_some(PeerId::ZERO)
        }
        fn get_batch(
            &self,
            info: BatchInfo,
            _: Vec<PeerId>,
        ) -> Shared<Pin<Box<dyn Future<Output = ExecutorResult<Vec<SignedTransaction>>> + Send>>>
        {
            let result = if *info.digest() == self.proof && self.fail_proof.load(Ordering::SeqCst) {
                Err(ExecutorError::CouldNotGetData)
            } else {
                Ok(self.batches[info.digest()].clone())
            };
            futures::future::ready(result).boxed().shared()
        }
        fn update_certified_timestamp(&self, _: u64) {}
    }
    let author = PeerId::ZERO;
    let batches = [
        batch(author, 0, 1000),
        batch(author, 1, 1000),
        batch(author, 2, 1000),
    ];
    let [proof, first, next] = batches.each_ref().map(|b| b.batch_info().clone());
    let reader = Arc::new(Reader {
        batches: batches
            .into_iter()
            .map(|b| (*b.batch_info().digest(), b.into_transactions()))
            .collect(),
        fail_proof: AtomicBool::new(false),
        proof: *proof.digest(),
    });
    let manager = QuorumStorePayloadManager::new(
        reader.clone(),
        Box::new(Commit),
        vec![author],
        HashMap::from([(author, 0)]),
    );
    let mut sub_blocks = SubBlocks::default();
    sub_blocks[0] = vec![first.clone()].into();
    sub_blocks[1] = vec![next.clone()].into();
    let payload = RaptrPayload::new(
        vec![ProofOfStore::new(
            proof.clone(),
            AggregateSignature::empty(),
        )]
        .into(),
        sub_blocks,
    );
    let block = |slice| {
        Block::new_for_dag(
            0,
            0,
            0,
            vec![],
            Payload::Raptr(slice),
            author,
            vec![],
            HashValue::zero(),
            BitVec::with_num_bits(8),
            vec![],
        )
    };
    manager.prefetch_payload_data(&Payload::Raptr(payload.clone()), author, 0, None);
    let prefix = block(payload.with_prefix(1));
    reader.fail_proof.store(true, Ordering::SeqCst);
    assert!(manager.get_transactions(&prefix, None).await.is_err());
    assert!(payload.sub_blocks()[0].data_fut.lock().is_some());
    assert!(payload.proof_with_data().data_fut.lock().is_some());

    reader.fail_proof.store(false, Ordering::SeqCst);
    let (txns, _) = manager.get_transactions(&prefix, None).await.unwrap();
    assert_eq!(
        txns,
        [
            reader.batches[first.digest()].clone(),
            reader.batches[proof.digest()].clone()
        ]
        .concat()
    );
    assert_eq!(txns.capacity(), txns.len());
    assert!(payload.sub_blocks()[0].data_fut.lock().is_none());
    assert!(payload.proof_with_data().data_fut.lock().is_none());
    assert!(payload.sub_blocks()[1].data_fut.lock().is_some());

    let extension = block(payload.take_sub_blocks(1..2));
    let (rest, _) = manager.get_transactions(&extension, None).await.unwrap();
    assert_eq!(rest, reader.batches[next.digest()]);
    assert!(payload.sub_blocks()[1].data_fut.lock().is_none());
    assert_eq!(
        manager.get_transactions(&prefix, None).await.unwrap().0,
        txns
    );
}
