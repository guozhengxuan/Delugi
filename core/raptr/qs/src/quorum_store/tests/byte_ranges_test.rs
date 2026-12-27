use crate::{
    quorum_store::types::{Batch, BatchMsg},
    test_utils::create_vec_signed_transactions,
};
use aptos_consensus_types::proof_of_store::BatchId;
use aptos_types::PeerId;

#[test]
fn exact_bcs_payload_offsets_cover_multibyte_vector_lengths() {
    for counts in [vec![], vec![0], vec![1, 0, 2], vec![130], vec![0; 130]] {
        let author = PeerId::ZERO;
        let mut expected = Vec::new();
        let batches = counts
            .iter()
            .enumerate()
            .map(|(i, count)| {
                let txns = create_vec_signed_transactions(*count);
                expected.extend(txns.iter().map(|txn| bcs::to_bytes(txn).unwrap()));
                Batch::new(BatchId::new_for_test(i as u64), txns, 1, 1000, author, 0)
            })
            .collect();
        let msg = BatchMsg::new(batches);
        let encoded = msg.encode_with_payload_ranges().unwrap();
        assert_eq!(encoded.bytes, bcs::to_bytes(&msg).unwrap());
        assert_eq!(encoded.transaction_ranges.len(), expected.len());
        let mut end = 0;
        for (range, txn) in encoded.transaction_ranges.into_iter().zip(expected) {
            assert!(range.start >= end);
            assert_eq!(&encoded.bytes[range.clone()], txn.as_slice());
            end = range.end;
        }
    }
}

#[test]
fn sender_byte_limits_match_the_native_payload_including_uleb_boundaries() {
    use crate::quorum_store::batch_generator::batch_layout;
    use aptos_config::config::QuorumStoreConfig;
    use aptos_consensus_types::common::BatchPayload;
    let mut qs = QuorumStoreConfig::default();
    qs.sender_max_num_batches = 3;
    let txns = create_vec_signed_transactions(129);
    let payload = |n: usize| BatchPayload::new(PeerId::ZERO, txns[..n].to_vec()).num_bytes();
    qs.sender_max_batch_bytes = payload(128);
    assert_eq!(batch_layout(&qs, txns.iter()), vec![128, 1]);
    qs.sender_max_batch_bytes -= 1;
    assert_eq!(batch_layout(&qs, txns.iter()), vec![127, 2]);
    qs.sender_max_batch_bytes = payload(1) - 1;
    assert!(batch_layout(&qs, txns.iter()).is_empty());
    qs.sender_max_batch_bytes = payload(2);
    qs.sender_max_total_bytes = payload(2) + payload(1);
    assert_eq!(batch_layout(&qs, txns.iter()), vec![2, 1]);
    qs.sender_max_total_bytes -= 1;
    assert_eq!(batch_layout(&qs, txns.iter()), vec![2]);
    qs.sender_max_batch_bytes = payload(129);
    qs.sender_max_total_bytes = payload(129);
    qs.receiver_max_batch_bytes = payload(1);
    assert_eq!(batch_layout(&qs, txns.iter()), vec![1, 1, 1]);
}
