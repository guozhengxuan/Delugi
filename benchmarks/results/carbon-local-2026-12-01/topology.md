# How regional link delays change Delugi’s frozen observation pool

On uniform 10 ms links, batch broadcast to the first including proposal averaged **25.00 ms**. A batch waited 5.00 ms for the productive REPORT, then 20.00 ms for its remote observations. On the November 18 RTT matrix the same signed core averaged **288.11 ms**. The first remote observation arrived 26.81 ms after REPORT, and the second arrived **146.91 ms later**.

| Mean per batch (ms) | Uniform 10 ms | Uniform 69.654 ms | November RTT matrix |
|---|---:|---:|---:|
| Batch broadcast → productive REPORT | 5.00 | 35.40 | 109.35 |
| REPORT → first distinct remote OBS | 20.00 | 139.31 | 26.81 |
| First → second distinct remote OBS | 0.00 | 0.00 | 146.91 |
| Second remote OBS → pool freeze | 0.00 | 0.00 | 0.00 |
| Pool freeze → proposal emission | 0.00 | 0.00 | 5.04 |
| **Batch broadcast → first including proposal** | **25.00** | **174.71** | **288.11** |

The middle column preserves the mean of the six regional one-way link estimates to the nearest microsecond. Compared with that control, the matrix added **34.42 ms** from REPORT to freeze. Its first remote reply arrived 112.49 ms earlier, offsetting much of the 146.91 ms between replies. An additional **73.94 ms** accrued before the productive REPORT and **5.04 ms** after freeze. Changing link geometry changes which proposal first has evidence covering a batch. The pre-REPORT interval therefore includes the effect of missed opportunities. In 18 of 1,000 matrix cases the productive REPORT had already launched at batch broadcast.

| First including leader in matrix | Batches | First remote RTT (ms) | Second remote RTT (ms) | Extra wait (ms) |
|---|---:|---:|---:|---:|
| Singapore | 181 | 64.40 | 159.00 | 94.60 |
| Frankfurt | 219 | 13.95 | 159.00 | 145.05 |
| London | 526 | 13.95 | 182.00 | 168.05 |
| Seoul | 74 | 64.40 | 194.50 | 130.10 |

At all 3,000 batch assignments, the first two distinct remote arrivals matched the fastest and second-fastest RTTs for that proposal’s leader. The recorded reporter snapshots split the November model’s first remote reply into 13.41 ms outbound and 13.41 ms return. The second responder took 86.86 ms per leg. The leader already held its own signed observation. Its handler froze the three-signer pool on receipt of the second remote observation. In the actual four-region run the central estimates for the successive remote arrivals were 27.76 ms and a further 148.04 ms. Real broadcast-to-proposal averaged 292.2 ms. The local experiment reproduces this mechanism in Delugi. Attribution of a difference against Raptr also depends on Raptr’s measured proposal schedule. [Archived quorum timestamps](quorum.json) · [Archived two-protocol measurements](../delta-wan-2026-11-18/README.md)

**Method.** All four nodes run the signed core with canonical ordering, pipelined REPORT scheduling, a 1,000 ms timeout bound, and 64-batch MMR chunks. The three runs use the same 1,000 one-transaction batches over ten seconds after a two-second warmup. Origins rotate across the committee. In each 10 ms load slot the offset sweeps 0.5–9.5 ms, with each origin visiting every phase equally often. Each batch weights its earliest including proposal once, with the lower round selected on ties. The matrix cohort uses 105 distinct first-including proposals, the uniform mean-link cohort uses 145, and the uniform 10 ms cohort uses 1,000. Arrival times come from successful OBS handlers at the leader. The test verifies that the first two distinct remote signers and the leader exactly match the signed pool in the emitted proposal. Every batch reached origin-local output.

Each matrix link uses one fourth of the sum of reciprocal median ping RTTs. Averaging the two measurements and halving the result assumes symmetric one-way delay. The archived pings cannot identify directional asymmetry. The virtual scheduler charges specified link time, with zero modeled CPU, transport queuing, or disk latency. The complete pool-rank and proposal checks still run. [RTT source](../delta-wan-2026-11-18/network-matrix.json) · [Results](topology.json) · [Test](../../../core/delugi/tests/support/topology.rs)

```sh
DELUGI_TOPOLOGY_REPORT=/tmp/delugi-topology.json cargo test --locked --offline --release -p delugi-core --test phase_eligibility topology::report_topology -- --ignored
```
