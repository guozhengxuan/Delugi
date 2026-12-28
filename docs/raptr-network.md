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

At 16 active origins the same nominal limit is 16 × 500 / 0.15 ≈
53,333 tx/s. The monitored 100,000 and 200,000 tx/s points put the
default FIFO pull policy under overload. Report admission, unfinished
transactions and completed throughput separately. Those two points alone
cannot establish the capacity of Raptr ordering. Keep host clocks
synchronized and record their offset uncertainty when comparing the
wall-clock age of remote batches.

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

## From dissemination to proposal selection

The [pinned epoch manager](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/epoch_manager.rs#L709-L758)
uses the consensus buffer for requests from proposers to Quorum Store.
The adapter now uses that setting (10 by default). The former adapter
used the Quorum Store actor buffer (5,000 by default) for both. These
are futures MPSC buffer settings. Each sender also has a reserved slot.
Buffer size alone does not measure backlog.

[Raptr requests a payload](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/raptr_manager.rs#L992-L1045)
with pending ordering, zero pending uncommitted blocks and zero recent
fill. With the upstream defaults the client can immediately return an
empty or partial payload. The 50 ms maximum polling time therefore does
not impose a regular 50 ms wait. The [proof manager](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/quorum_store/proof_manager.rs#L96-L156)
pulls certified batches first. It then uses the remaining budget for
optimistic batches. The default 30 ms minimum age applies to this second
pass. It is measured from batch creation, so propagation can consume the
whole interval. Setting it to zero is a sensitivity experiment that can
increase the need to fetch missing payloads.

The following settings are the adapter defaults. They can be overridden
independently under `protocol_options.raptr`.

```json
{
  "scheduling": {
    "disable_lifo_slot": true,
    "offload_publication": true
  },
  "consensus": {"intra_consensus_channel_buffer_size": 10},
  "quorum_store": {"opt_qs_minimum_batch_age_usecs": 30000}
}
```

Disabling Tokio's LIFO slot follows the [Aptos runtime builder](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/crates/aptos-runtimes/src/lib.rs#L36-L54).
The adapter sets each pool to `max(1, min(available_cpus / 2, 4))` workers
using integer division. Set `scheduling.tokio_workers` and
`scheduling.rayon_workers` independently to integers in 1–256 to override
this policy. The signed effective profile includes the available CPU count
and actual pool sizes. These are thread budgets. A process CPU cap must
be applied and checked separately. Offloading
publication moves nonempty sections onto the existing bounded blocking
executor. This is a benchmark adapter option. The consumer awaits each
section in order before reading another. Queueing remains inside end-to-end
latency. The trace records submission to job start in
`publication.blocking_queue`. Empty sections and the post-freeze drain
stay inline. A signed profile predating `scheduling` used both switches
off. Explicit scheduling requests require the matching signed marker.
All replicas in a verified archive must agree on marker presence.

For a shorter-poll comparison, set
`quorum_store.batch_generation_poll_interval_ms` to 50 on one arm and
150 on the control. Hold the 80 ms minimum nonempty interval and all
sender limits fixed. The generator still checks backpressure and elapsed
time on each tick. At 50 ms the second tick can meet the 80 ms minimum,
so the effective nonempty interval is often near 100 ms.
Compare batch sizes, availability work, output time,
admissions and bytes alongside latency. Polling more often can also
change the number of transactions pulled per second.

To diagnose a delay, separate storage to broadcast, delivery to the
executing leader, local insertion, waiting for that leader's pull, selection,
emission and validation at the origin. Use the executing proposal for the
endpoint even if an earlier proposal selected the batch. Compare the
previous leader's queue, proof and age at its own pull. A timing opportunity
still depends on exclusions, payload limits and prior selections. Only
subtract monotonic timestamps across processes sharing the same clock.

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

The adapter rejects a commit certificate with no present vote prefixes
or a timeout certificate with no votes during deserialization. This avoids
calling the pinned constructors with empty inputs. Valid BCS encodings,
quorum checks and signature verification are unchanged.

The pinned upstream managers schedule verification concurrently for
[consensus](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/raptr_manager.rs#L878-L913)
and [Quorum Store](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/epoch_manager.rs#L1621-L1665).
This adapter runs one ordered verification loop for each class when enabled.
Both use the existing task group and frame byte permits. A full Quorum Store
mailbox backpressures the dispatcher and a full transport inbox can delay
all readers. Socket separation alone cannot guarantee scheduling isolation.
The `qs_overlap` diagnostic measures overlap with recorded Quorum Store work.
Concurrent overlap does not establish that it caused the queue delay.

## Trace storage

In streamed archives, `latency_trace.max_events` is a memory sizing hint.
Each sender keeps at most one full batch while waiting to hand it to the
bounded channel. A stalled disk can still delay a producer that must send
a full batch. The recorder releases its lock for that wait, so new events
can fill the next batch and observation can freeze. The signed trace's
`spool.backpressure_count` counts delayed batches. Its `backpressure_us`
sums producer wait intervals through freeze, including overlapping waits.
It can exceed wall-clock time.

After freeze the replica signs a fail-closed diagnostic in
`final.pending.json` before exporting any requested trace. Only then
does it publish the authoritative `final.json` and remove the diagnostic.
This preserves the existing completion signal and binds the exported file
into the successful signed receipt. A trace export or hashing error
makes the run fail. If storage still permits, `final.json` records the
signed failure and the available evidence. The verifier rejects that
receipt. A successful traced run always requires the complete bound trace.
If export is interrupted before a terminal file exists, the remote failure
collector can still extract redacted diagnostics from the pending file.
It labels these provisional and unverified. An existing terminal file
always takes precedence, even if malformed.

## Application verification

At the pinned Aptos revision, the [Raptr callback](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/raptr_manager.rs#L1060-L1139)
starts a fetch per committed payload and notifies the benchmark mempool.
[SimpleMempool](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/aptos-node/src/mempool.rs#L65-L83)
matches pending clients by sender and sequence. That callback does not
check the Ed25519 signature of every transaction on every replica.
The [generic execution pipeline](https://github.com/aptos-labs/aptos-core/blob/a4c98047cf8aeae3571168d02fb7e343140d2948/consensus/src/pipeline/pipeline_builder.rs#L379-L426)
performs signature preparation separately.

Our verified application endpoint requires the complete ordered prefix.
The adapter can precheck the benchmark identity, native Ed25519 signature,
canonical envelope and exact request bytes after a successful Quorum Store
write. Some of those transactions may never commit. Consensus and availability
proofs remain independently authenticated. Native signed transactions stay on
the wire. Report the adapter's verification cost separately from consensus.

The lesser of 16, the configured Rayon width and a quarter of the blocking
task limit bounds the number of concurrent parallel-mode ingest jobs. The
FIFO holds at most 64 additional batches. Their combined encoded input,
including running jobs, is bounded by the smaller of 64 MiB and the pending
payload byte limit. A full queue or byte budget skips speculation only.
Completed checks occupy at most 16,384 batch slots, 262,144 transactions
by default (adjustable with `ingest_cache_transactions`), and the pending
payload byte limit. These bounds account for native bytes and counts.
Objects also have in-memory overhead.

The cache key is the complete 120-byte native descriptor, including the
author-bound payload digest. Both insertion and materialization independently
validate the hash, length and count of the actual payload. Only the sealed
materializer path consumes a cached check. Overload, eviction, duplicates
and misses use full publication checks. The consumer retains native order,
deduplication and the admission-dependent eligibility check. Offline replay
still verifies the transactions from the exact journal bytes.

The default parallel profile enables `verify_on_ingest`,
`prioritize_publication` and `scheduling.offload_publication`. A dedicated
Rayon pool combines the verification capacity of the ingest jobs and the
one or two publication workers. For four ingest jobs and two publication
workers the pool has six threads. The shared executor still owns and joins
each blocking job. Its submitting threads park during the pool call.
Each ingest job submits only the current batch. One batch at a time may
borrow a spare worker for a single split, leaving at least one worker
available for publication. An ordered miss can use idle ingest capacity,
including during drain. Native consensus runs on a separate pool.

The consumer awaits each section in order. Only the sealed materializer may
hand it checked transactions. It retries the cache on late arrivals and fully
checks any remaining misses. Setting `prioritize_publication` to false
disables the dedicated pool. Previous builds with the same flag may use a
fixed partition between ingest and publication. Retain the build digest,
profile, actual CPU allocation and measured CPU time for comparisons.

A publication miss supersedes matching speculative work by full descriptor.
The publisher immediately checks the entire authenticated batch. A running
precheck can stop between transactions, and its result is discarded under
the cache lock. The receipt separates superseded queued batches
(`superseded_batches`) and running batches (`superseded_running_batches`).
No speculative cancellation grants credit.

To isolate verification timing, keep `parallel` and `min_batch_txns` fixed and
toggle `verify_on_ingest`. The following example uses the previous parallel
post-commit path. Setting `parallel` to false as well gives a serial control.

```json
{
  "output_verification": {
    "verify_on_ingest": false,
    "parallel": true,
    "min_batch_txns": 64
  }
}
```

The threshold accepts integers from 1 through 1,000,000 and applies to
individual batches. These controls are independent of
`network_pipeline.parallel_verification`. All are bound to the signed
effective profile. Archives predating the output policy used serial checks.

For a cache-miss fraction over published transaction occurrences, sum
`published_miss_transactions` across replicas and divide by the sum of
that field and `published_hit_transactions`. Their sum must match
`raw_transaction_occurrences` in native verification, including repeated
occurrences, warmup and drain. These counts advance after successful
append. Historical receipts may only record claims. Early hits can include
queued sections and misses can include work interrupted at cutoff. A ratio
of claims cannot recover the historical published fraction.

The signed receipt's `ingest_verification` reports hits, misses, evictions,
skipped checks and invalid payloads. With latency tracing, `ingest.validation`
and `publication.identify` measure these phases separately. They can overlap.
The sum of per-signature elapsed times may exceed the wall time of a
parallel batch. Speculative checks may include unselected payloads and
some cache misses may repeat a check. Origin completions count each admitted
transaction at most once across the whole experiment.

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
