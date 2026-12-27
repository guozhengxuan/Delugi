// Copyright(C) Facebook, Inc. and its affiliates.
use super::*;
use crate::common::{batch, committee_with_base_port, keys, listener};
use crate::worker::WorkerMessage;
use bytes::Bytes;
use futures::future::try_join_all;
use network::ReliableSender;


#[tokio::test]
async fn collect_acknowledgements() {
    let (myself, _) = keys().pop().unwrap();
    let committee = committee_with_base_port(7_000);

    // Make a batch.
    let message = WorkerMessage::Batch(batch());
    let serialized = bincode::serialize(&message).unwrap();
    let expected = Bytes::from(serialized.clone());

    // Spawn enough listeners to acknowledge our batches.
    let mut names = Vec::new();
    let mut addresses = Vec::new();
    let mut listener_handles = Vec::new();
    for (name, address) in committee.others_workers(&myself, /* id */ &0) {
        let address = address.worker_to_worker;
        let handle = listener(address, Some(expected.clone()));
        names.push(name);
        addresses.push(address);
        listener_handles.push(handle);
    }

    // Broadcast the batch through the network.
    let bytes = Bytes::from(serialized.clone());
    let handlers = ReliableSender::new().broadcast(addresses, bytes).await;

    // BLIP's QuorumWaiter has no output channel. Exercise individual
    // receipt futures and check that the acknowledged weight is sufficient.
    let mut weight = committee.stake(&myself);
    for (name, handler) in names.into_iter().zip(handlers) {
        weight += QuorumWaiter::waiter(handler, committee.stake(&name)).await;
    }
    assert!(weight >= committee.quorum_threshold());
    // Ensure the other listeners correctly received the batch.
    assert!(try_join_all(listener_handles).await.is_ok());
}
