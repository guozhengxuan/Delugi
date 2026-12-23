# Raptr transport and publication experiments

The default adapter uses one authenticated FIFO per peer and one inbound
verification loop. For a paired experiment set the two switches independently
in `protocol_options.raptr`. The same object is accepted by
`run_raptr_sustained.py --node-options-json`.

```json
{
  "network_pipeline": {
    "split_streams": true,
    "parallel_verification": true
  },
  "latency_trace": {"max_events": 250000}
}
```

Hold the workload, committee, total sender bandwidth, timers, batch policy
and signing options fixed. Compare all four switch combinations. Use the
signed effective profile and the final transport snapshot to check the
configuration. A single-stream snapshot retains the historical limits map.
Actual connection counts also reflect unused streams and reconnections.

## Isolating the FIFO pull limit

The pinned native defaults allow one batch of at most 500 transactions
per 150 ms Quorum Store poll. With four continuously backlogged origins
this gives a nominal 13,333 tx/s across the committee. This arithmetic
assumes one timely, full pull per tick. Dynamic pull limits, byte caps,
missed ticks and backpressure also affect the actual service rate.
Use the number of submitting replicas when extrapolating to other sizes.

For a separate, explicitly tuned local test at high per-origin rates,
add the following to the Raptr options object. Keep the same network
switches and compare with the default on the same signed workload profile.

```json
{
  "quorum_store": {
    "sender_max_num_batches": 3,
    "sender_max_total_txns": 1500
  }
}
```

This changes the pull limit while preserving the 500-transaction batch
size, polling period, native backpressure and proof verification. Always
check the signed effective profile, actual wire sizes and receiver limits.
The count limit must fit the product of batch size and number of batches.
The 25-useful-byte four-replica diagnostic does not establish that larger
payloads or committees benefit from the same settings.

## Traffic separation

[Raptr §6.3](https://arxiv.org/pdf/2504.18649#page=8) separates three
traffic classes. The adapter uses three directional TCP streams per peer,
sharing the existing listener. Consensus uses stream 0, initial Quorum Store
batch broadcasts use stream 1 and all other Quorum Store traffic, including
repair, uses stream 2. The sender checks the native BCS batch prefix. The
receiver derives the route from the authenticated channel and bytes and
checks the signed sequence against the stream's residue modulo three.
Each stream has its own FIFO, retransmission window and replay cursor.
No cross-stream arrival order is assumed.

Per-peer outbox, deferred and in-flight windows are divided equally, rounding
down. Outstanding-byte quotas, reader memory, ingress, and the bandwidth
limit remain shared. Limits that cannot hold a maximal frame in every
stream are rejected. The default reader limit in split mode allows at least
six incoming sockets per peer for reconnections. Explicit caps take priority.
At steady state the current threaded backend can use nine socket handles
and nine transport threads per remote peer across all three streams,
including cloned ACK readers. At 31 members this is up to 270 each per
replica, before other workers. Check local resource limits before scaling.

## Verification and backpressure

The pinned upstream managers schedule verification concurrently for
[consensus](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/raptr_manager.rs#L878-L913)
and [Quorum Store](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/epoch_manager.rs#L1621-L1665).
This adapter runs one ordered verification loop for each class when enabled.
Both use the existing task group and frame byte permits. A full Quorum Store
mailbox backpressures the dispatcher and a full transport inbox can delay
all readers. Socket separation alone cannot guarantee scheduling isolation.
The `qs_overlap` diagnostic measures overlap with recorded Quorum Store work.
Concurrent overlap does not establish that it caused the queue delay.

## Application verification

The application checks the benchmark identity and the native transaction
signature at materialization. This is a workload adapter cost, separate from
verification of consensus messages and availability proofs. The default for
new runs uses the existing two Rayon workers for batches of at least 64
transactions. Smaller batches stay on the serial path. No additional worker
pool is created.

For a serial control, include this field in the same Raptr options object.

```json
{
  "output_verification": {
    "parallel": false,
    "min_batch_txns": 64
  }
}
```

The threshold accepts integers from 1 through 1,000,000 and applies to
individual batches. The two controls are independent of
`network_pipeline.parallel_verification`. Both are bound to the signed
effective profile. Archives predating the output policy used serial checks.

The parallel path only distributes the immutable `identify` operation.
Every occurrence goes through the same checks. Indexed collection preserves
batch order, including duplicate and ineligible transactions. The output
consumer joins all workers before reading admission state, assigning credit
or sampling the output timestamp. The offline verifier still replays the
journal in order.

With latency tracing, `publication.parallel_batch` and
`publication.serial_batch` count and time batch checks inside `identify`.
The sum of per-signature elapsed times may exceed the wall time of a
parallel batch. For valid benchmark traffic, compare the verification count
in the signed metrics against the raw transaction occurrences at **every**
replica. Origin completions alone count each admitted transaction at most
once across the whole experiment.

## Publication timing

All profiles serialize publication with archive freeze. Transaction identity
checks and diagnostic encoding run outside the mutex used by admission and
batch pulls. The first-occurrence and eligibility decisions and the output
timestamp remain under that mutex. The journal must accept the entry before
credits are committed. Replay checks the signed event order.

With tracing enabled, sum `publication.held` and `publication_commit.held`
to compare cumulative time holding the admission mutex. These are elapsed
intervals including descheduling. The historical `validate_and_credit`
aggregate covers `identify`, lock wait and `credit`. Do not add it to those
parts. `construct` and `append` follow the output timestamp and can delay
subsequent work. Report in-window origin goodput separately from completions
during drain, with all unadmitted and unfinished requests.
