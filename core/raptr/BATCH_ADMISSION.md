# Raptr batch admission under pressure

The reference is [Aptos revision a4c98047](https://github.com/aptos-labs/aptos-core/tree/a4c98047cf8aeae3571168d02fb7e343140d2948). The shared TCP implementation uses separate authenticated frames and delivery receipts. A transport receipt never certifies batch availability.

## Native behavior

* [The batch generator](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/quorum_store/batch_generator.rs#L471-L498) persists in a separate job before broadcasting batches.
* [The network sender](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/network.rs#L398-L428) awaits the local copy before submitting remote sends. [Batch broadcasts](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/network.rs#L662-L666) use this path.
* [Remote direct sends](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/network/framework/src/peer_manager/senders.rs#L58-L88) share one serialized buffer across recipients. [The peer manager](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/network/framework/src/peer_manager/builder.rs#L177-L185) selects FIFO. [The full FIFO](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/crates/channel/src/message_queues.rs#L17-L23) rejects the newest item. The [default channel size](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/config/src/config/network_config.rs#L38) is 1,024.

## Local adaptations

Eight concurrent persist-and-broadcast jobs bound work before the next mempool pull. If all slots are occupied, the next tick retries the pull. No transaction is removed by the gate. The generator still processes commit, expiry and shutdown commands. Only a separate producer job waits for local batch credit, without holding a transport lock. The authenticated receiver, verifier and consensus actor keep running. The async bridge reserves control capacity and, when possible, one additional local batch after bulk admission is enabled.

Initial remote batches first try the authenticated transport. When the peer lacks byte credit or its stream has a full deferred queue, the author retains one shared encoding in bounded per-peer FIFOs. One owned task checks one head per peer each pass. A blocked peer cannot hold another peer's turn. Credit checks leave room for a maximum-size control frame when possible. The transport signs and assigns sequence numbers only on admission. The exact signed frame remains charged through delivery and authenticated acknowledgement. Consensus, signed batch acknowledgements, proofs, retrieval and replies retain their existing paths. This change never disables verification.

Each pending FIFO allows 1,024 entries and a byte allowance equal to that peer's transport share. The byte check charges payload and accounting vector capacity per recipient even when the vectors share an allocation. This adds at most one aggregate outbound byte budget for staged data, plus bounded FIFO metadata and generator work. Signed outstanding bytes remain under the original separate limit. The byte bound and polling interval are local adaptations. A full pending FIFO refuses a new remote batch for that peer before transport acceptance. This prevents a disconnected peer from halting future broadcasts. The native protocol still requires its original proofs and repair logic.

## Interpreting evidence

The signed final receipt includes `batch_admission` at observer freeze. `local_waits` counts broadcasts delayed by local credit. For each peer, `deferred` and `resumed` count waiting and subsequently admitted batches. `waiting_frames` and `waiting_bytes` describe work still pending at freeze. `peak_frames` and `peak_bytes` show the high-water marks. `refused` and `refused_payload_bytes` count unaccepted remote batches. Report any refusal as overload and distinguish it from injected omissions, TCP retransmissions and successful socket writes. A queued or refused batch cannot by itself count as a verified origin output.

The node's `batch_admission::tests` cover byte and frame exhaustion, cancellation, shutdown, unblocked control, and delayed peer recovery at the 31-member limit of 4,473,924 signed bytes per peer.
