// Copyright(C) Facebook, Inc. and its affiliates.
use super::*;
use crate::common::{batch_digest, committee_with_base_port, keys, listener, serialized_batch};
use std::fs;
use tokio::sync::mpsc::channel;

#[tokio::test]
async fn batch_reply() {
    let (tx_request, rx_request) = channel(1);
    let (requestor, _) = keys().pop().unwrap();
    let id = 0;
    let committee = committee_with_base_port(8_000);

    // Create a new test store.
    let path = ".db_test_batch_reply";
    let _ = fs::remove_dir_all(path);
    let mut store = Store::new(path).unwrap();

    // Add a batch to the store.
    store
        .write(batch_digest().to_vec(), serialized_batch())
        .await;

    // Spawn an `Helper` instance.
    Helper::spawn(id, committee.clone(), store, rx_request);

    // Spawn a listener to receive the batch reply.
    let address = committee.worker(&requestor, &id).unwrap().worker_to_worker;
    let expected = Bytes::from(serialized_batch());
    let handle = listener(address, Some(expected));

    // Send a batch request.
    let digests = vec![batch_digest()];
    tx_request.send((digests, requestor)).await.unwrap();

    // Ensure the requestor received the batch (ie. it did not panic).
    assert!(handle.await.is_ok());
}

#[tokio::test]
async fn omit_repair_filters_and_accounts_for_replies() {
    // The fault hook reads its environment once per worker process.
    if std::env::var_os("BLIP_REPAIR_TEST_CHILD").is_none() {
        let root = std::env::temp_dir().join(format!("blip-repair-{}", rand::random::<u64>()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("interval"), "0 18446744073709551615").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("omit_repair_filters_and_accounts_for_replies")
            .current_dir(&root)
            .env("BLIP_REPAIR_TEST_CHILD", "1")
            .env("BENCHMARK_FAULT_CONTROL", "interval")
            .env("BENCHMARK_FAULT_LOG", "omissions")
            .env("BENCHMARK_FAULT_ALLOWED", "")
            .env("BENCHMARK_FAULT_REPAIR", "1")
            .status().unwrap();
        assert!(status.success());
        let log = fs::read_to_string(root.join("omissions")).unwrap();
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("\"kind\":\"payload_repair\""));
        assert!(log.contains(&format!("\"serialized_bytes_omitted\":{},", serialized_batch().len())));
        fs::remove_dir_all(root).unwrap();
        return;
    }
    let (tx, rx_request) = channel(1);
    let mut store = Store::new("db").unwrap();
    store.write(batch_digest().to_vec(), serialized_batch()).await;
    tx.send((vec![batch_digest()], keys()[0].0)).await.unwrap();
    drop(tx);
    let mut helper = Helper {
        id: 0, committee: committee_with_base_port(8_000), store,
        rx_request, network: SimpleSender::new(), cancel_handlers: Vec::new(),
    };
    helper.run().await;
}
