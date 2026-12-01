# Sparse original-copy loss and native consensus commitment

One of sixteen validators omitted **6 of 360** eligible original message copies across 24 block heights (1.67% of this sender's traffic). Both protocols lost exactly the same height/recipient pairs on uniform 10 ms links. Delugi recovered all six omitted batches. Mysticeti-C suspended 180 arriving blocks whose required ancestors were missing and requested six repairs. **Median and p99 consensus latency stayed at their healthy values in both protocols.** Matching the receiver, leader authority and round across Mysticeti runs showed 26 longer decisions (up to 30 ms extra) and 742 unchanged. This schedule falsifies Carbon's proposed threefold increase in Mysticeti's p50/p99. [Delugi results](delugi-sparse.json) · [Mysticeti-C results](mysticeti-sparse.json)

| Protocol and arm | Leader/receiver observations | Mean (ms) | p50 (ms) | p99 (ms) | Maximum (ms) |
|---|---:|---:|---:|---:|---:|
| Delugi healthy | 384 | 30.00 | 30 | 30 | 30 |
| Delugi sparse | 384 | 30.00 | 30 | 30 | 30 |
| Mysticeti-C healthy | 768 | 31.67 | 30 | 70 | 70 |
| Mysticeti-C sparse | 768 | 32.21 | 30 | 70 | 90 |

**Timing endpoints.** For Delugi the interval runs from leader PROPOSE to local direct commitment. For Mysticeti-C it starts when the elected authority emits its native statement block and ends when the receiver's native `Core::try_commit` returns that block as a committed leader. Each protocol covers all 16 observers and 24 leader rounds. Mysticeti has two configured leaders per round. All receivers committed the same sequence within each Mysticeti run. Application output and repair completion are separate from these commitment durations. [Delugi fixture](../../../core/delugi/tests/support/prefix_ablation.rs) · [Mysticeti-C fixture](mysticeti_sparse.rs)

**Intervention.** Sender 0 drops original BATCH copies in Delugi and original signed statement-block copies in Mysticeti-C. The affected pairs (height, recipient) are (2,9), (6,13), (11,2), (15,6), (19,10) and (23,14). The same mask selects ordinal 23 modulo 64 among the sender's non-self original copies. All other traffic arrives. On-wire packet loss and TCP retransmission are outside this model.

**Protocol responses.** Delugi emitted six FETCH effects, and all sixteen replicas eventually materialized all 384 distinct batches. The pinned Mysticeti-C core ran in release mode with its production hashing and Ed25519 signing and verification, native threshold clock, block manager, readiness rule and universal committer. All authorities use distinct benchmark keys. The local scheduler batches simultaneous deliveries, permits a 50 ms proposal wake, and schedules a two-link repair when the native block manager reports a missing reference. The healthy control uses the same scheduler and repair rule. Timing excludes local computation and fsync. Mysticeti's network synchronizer, bandwidth queues and its production retry policy can produce different repair times. In both protocols these measurements describe the change within each protocol on the specified sparse-loss schedule.

## Reproduce

The Mysticeti runner reads a local Git archive of the pinned revision, adds an experiment module to a temporary copy, builds and invokes the release executable offline, then removes the temporary build.

```sh
DELUGI_SPARSE_REPORT=/tmp/delugi-sparse.json cargo test --offline --locked --release -p delugi-core --lib report_sparse_omission -- --ignored
python3 benchmarks/results/carbon-local-2026-12-01/mysticeti_sparse.py --output /tmp/mysticeti-sparse.json
```

The Python command uses the repository's prepared Rust 1.78 toolchain and Mysticeti Cargo dependency cache. The fixture uses upstream revision `96fd83154bb5e168def9a81ee8f3e90e94e46a2e`. [Runner and aggregation](mysticeti_sparse.py)
