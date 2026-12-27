# Raptr batch admission under pressure

The reference is [Aptos revision a4c98047](https://github.com/aptos-labs/aptos-core/tree/a4c98047cf8aeae3571168d02fb7e343140d2948). The shared TCP implementation uses separate authenticated frames and delivery receipts. A transport receipt never certifies batch availability.

## Native behavior

* [The batch generator](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/quorum_store/batch_generator.rs#L471-L498) persists in a separate job before broadcasting batches.
* [The network sender](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/network.rs#L398-L428) awaits the local copy before submitting remote sends. [Batch broadcasts](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/network.rs#L662-L666) use this path.
* [Remote direct sends](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/network/framework/src/peer_manager/senders.rs#L58-L88) share one serialized buffer across recipients. [The peer manager](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/network/framework/src/peer_manager/builder.rs#L177-L185) selects FIFO. [The full FIFO](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/crates/channel/src/message_queues.rs#L17-L23) rejects the newest item. The [default channel size](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/config/src/config/network_config.rs#L38) is 1,024.

## Local adaptations

The Raptr transport opts into bounded peer isolation. An isolated route cannot allocate a sequence for a refused frame. Refusal and ACK timeout request a reconnect on the congested route. Already admitted signed bytes remain charged, in order, for retransmission through the acknowledged high-water mark. Discarding sequenced frames would leave gaps. Initial dissemination, proof messages, acknowledgements, consensus and repairs all use the same admission policy. The caller treats refused repair requests as unsuccessful and leaves selection of another author to native repair. The generator can pause new pulls when more than floor((n−1)/3) distinct peers are stalled.

With split streams, consensus uses route 0. Initial batch frames use route 1. QS control messages and batch repair use route 2. Each route has an independent receiver and async lease, with default remote capacities of 32, 96 and 32 MiB respectively at each boundary. Loopback has a separate bounded allowance on each route. Receiver budgets describe limits rather than resident memory. Keyed batch verification defaults to three lanes on four Tokio workers. The configured cap, committee size, mailbox size and ordered fault-injection mode can reduce this number.

The native generator still limits local persistence to eight concurrent jobs. Remote persistence has a separate bound of 64. The authenticated transport and native verifier retain separate responsibilities. A signed transport ACK cannot certify a batch, proposal or output.

## Interpreting evidence

Read per-peer and per-stream counters under `transport.peers[*].isolation` in the signed final receipt. Stalls count transitions. Dropped frames and bytes count refused offers. ACK timeouts, reconnect resets and outstanding bytes are recorded separately. The earlier `batch_admission` report is retained only by historical readers. Compare `qs_verification_lanes` in the final receipt and the bound effective profile.

The four-replica loopback qualification separately checks scheduled admission, completion, second-half backlog growth, signed evidence, observer prefix agreement and stalls. A receipt can verify an incomplete run. Local tests cannot establish a WAN latency or capacity point.
