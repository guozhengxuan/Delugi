# Timed local replay of the four-region Delugi and Raptr benchmark

The local replay reproduced the healthy broadcast-to-proposal gap observed on Aliyun in November. Delugi took **342.1 ms** from batch broadcast to the first leader proposal containing the batch, versus **169.6 ms** for Raptr. The gap was **172.6 ms**. Half the observed Delugi REPORT spacing was **60.2 ms**. Even the full **118.0 ms** wait for the REPORT that led to inclusion leaves **54.5 ms** of the broadcast-to-proposal gap.

Both protocols ran at 100 aggregate tx/s for 30 seconds with the November code and workload settings. Four independent validators shared one Mac, with authenticated TCP streams, regional delays derived from the November RTT matrix, and 20 Mbps aggregate egress per emulated source. The local measurements below are a single repetition per case. The historical measurements were collected on four actual Aliyun hosts on November 18. [Replay configuration and calibration](reproduce.md) · [Historical WAN experiment](../delta-wan-2026-11-18/README.md)

![Measured path from admission to output, with a breakdown of local batch broadcast to first proposal](latency-phases.png)

[Download figure as PDF](latency-phases.pdf)

## Healthy latency

The midpoint is the first proposal **emitted by any leader** that includes the exact batch or its authenticated prefix. The endpoint is a contiguous, payload-verified application append on the transaction's origin. Values are request-weighted means in ms, with 3,000 completed requests for each protocol in each experiment.

| Interval | Local Delugi | Local Raptr | Nov 18 WAN Delugi | Nov 18 WAN Raptr |
|---|---:|---:|---:|---:|
| Admission → batch broadcast | 3.4 | 77.7 | 0.6 | 75.3 |
| Batch broadcast → first proposal emission | 342.1 | 169.6 | 292.2 | 139.5 |
| **Admission → first proposal emission** | **345.6** | **247.2** | **292.8** | **214.8** |
| First proposal emission → verified output | 272.2 | 273.4 | 231.6 | 230.4 |
| **Admission → verified output** | **617.8** | **520.7** | **524.4** | **445.2** |

Raptr spent **74.2 ms more before batch broadcast** in this replay. Starting at common admission therefore reduces the local gap at first proposal emission to **98.3 ms**. The remaining path from proposal emission to output differed by 1.2 ms. The same endpoints gave admission-to-output gaps of **97.1 ms locally** and **79.2 ms on the original WAN**. [Delugi measurements](delugi-healthy.json) · [Raptr measurements](raptr-healthy.json) · [Paired differences](comparison.json)

## Where the half-δ comes from

In the uniform-delay model, a REPORT starts every δ. If a batch arrives uniformly between two starts and needs the next REPORT, its expected wait to that launch is δ/2. Adding the round trip for the REPORT and OBS yields 2.5δ. The signed-core phase sweep measured 25.0 ms on uniform 10 ms links. On unequal links, the observed REPORT intervals have different lengths, and productive observations depend on which witnesses have received the batch. [Uniform-delay phase sweep](../phase-verification-2026-10-30/README.md)

| Healthy stage, ms | Local replay | Nov 18 WAN |
|---|---:|---:|
| Half of mean observed REPORT spacing | 60.2 | 49.3 |
| Predicted wait to next REPORT for uniform-time arrivals on observed schedule | 81.0 | 71.7 |
| Actual batch broadcast → next REPORT of any round | 82.6 | 71.8 |
| Batch broadcast → REPORT of first including proposal | 118.0 | 110.0 |
| Productive REPORT → frozen pool | 200.6 | 175.9 |
| Pool freeze → input constructed | 12.7 | 0.7 |
| Input constructed → proposal emitted | 10.8 | 5.6 |
| Raptr broadcast → first including leader's payload receipt | 49.5 | 42.9 |
| Raptr winner's payload receipt → payload pull | 118.6 | 96.0 |
| Raptr payload pull → proposal emitted | 1.5 | 0.7 |

The uniform-time prediction integrates the residual time to the next REPORT over the observed launch schedule. Away from the load-window edges it equals the sum of squared inter-REPORT intervals divided by twice their total duration. Long intervals contain more batch arrivals, explaining why half the arithmetic mean spacing understates the actual wait. A subsequent REPORT can also freeze too few observations covering a given batch. Of 7,314 earlier batch/proposal pairs in the local replay, 3,694 already had a locally provable candidate but fewer than two covering observations in the three-signer pool. Across all four reporters, 6,047 pairs still lacked two covering observations.

Delugi's three-signer pool contained the leader and **two remote signers** in every one of the 263 emitted proposals. The productive REPORT took **53.9 ms** to the first selected remote OBS arrival in the leader's mailbox, **142.1 ms** from that arrival to the second selected remote OBS, and **4.5 ms** from the second arrival to freezing the pool. Tracing the witness whose OBS reached the mailbox last gives another breakdown of the same interval. The mean was 5.6 ms from REPORT creation to transport enqueue for that witness, 91.8 ms to the witness mailbox, 9.1 ms there until OBS enqueue, 89.6 ms back to the leader mailbox, and 4.5 ms to freeze.

For all 3,000 requests at the estimated earliest proposal, the first selected remote signer was the leader’s nearest remote region and the second was its second-nearest region. Weighting the preconfigured difference between those two RTTs by the observed leader frequencies predicts **146.2 ms**, close to the measured **142.1 ms** between arrivals. The ordering of the witnesses and the magnitude of the wait both support a quorum-latency explanation.

Raptr also waited for inclusion. On average, **118.6 ms** elapsed between payload receipt at the first including leader and that leader's payload pull. At first emission, **2,649** requests used optimistic batch references and **351** used proofs. The observed Raptr path includes a proposal-scheduling wait, with a different placement rule from Delugi's REPORT/OBS quorum. Assigning the same numerical 0.5δ term to both paths would miss the measured routing and scheduling differences.

Under the measured clock bounds, the broadcast-to-proposal gap was 171.29–173.84 ms and half the mean REPORT spacing was at most 60.69 ms. At least **110.60 ms** remains after subtracting half-spacing.

Subtracting the productive-REPORT wait from the local **broadcast-to-proposal** gap leaves **54.5 ms**. This residual is Delugi's 224.1 ms from the productive REPORT to proposal emission minus Raptr's entire 169.6 ms from broadcast to emission. The local clock and proposal-identity bounds on this residual are **54.54–54.81 ms**. The analogous residual on the November WAN was 42.7 ms. At the **admission-to-proposal** boundary, the 118.0 ms productive wait exceeds the 98.3 ms gap by 19.7 ms. These calculations identify where elapsed time accumulated on the observed schedule. Changing the witness rule could change subsequent proposals and the schedule itself.

## Silent first leader

| Trial | Verified output by cutoff | Goodput in 30 s (tx/s) | Mean admission → output among completed requests (ms) |
|---|---:|---:|---:|
| Local Delugi | 3,000 / 3,000 | 92.33 | 4,278.9 |
| Local Raptr | 2,711 / 3,000 | 42.63 | 15,773.9 |
| Nov 18 WAN Delugi | 3,000 / 3,000 | 90.17 | 4,133.7 |
| Nov 18 WAN Raptr | 3,000 / 3,000 | 83.17 | 3,042.7 |

All four workloads admitted 3,000 requests and allowed a 15-second drain. Delugi's silent node was in Singapore, and Raptr's was in Frankfurt. Delugi's three correct replicas delivered through round 20 locally. Its cohort p50/p95 were **4.365 s / 7.367 s**. The largest local stage was the interval from batch seal to the locally accepted execution proposal, **3.672 s** on average. This stage uses the proposal that ultimately executed each request.

Local Raptr still had 289 unfinished requests at the cutoff, all scheduled within the final 3.73 seconds of input. The 15.774 s mean covers the 2,711 completers. For the full 3,000-request cohort, the reducer reported censored p50/p95/p99 with lower bounds of **16.938 s / 29.712 s / 30.437 s**. The native round-8 trace locates a delay on one validator. London validated the proposal at 14.128 s and sent its first QC vote for that digest at 25.729 s, **11.601 s later on the same clock**. No correct node sent a round-8 CC vote, and the first correct replica reported round 8 committed at 33.974 s. Over the completed requests, the origin recorded 3.475 s in payload retrieval/validation and 4.317 s in application acceptance on average. The correct-to-correct transport counters reported zero in-window retry or error events. The trace locates the pause before London's QC vote. Its internal cause remains unresolved. [Delugi silent-stage breakdown](delugi-silent-first-leader.json) · [Raptr silent-stage breakdown](raptr-silent-first-leader.json) · [Native round and route evidence](raptr-routes.json)

## Clock validation

Raptr records the common Darwin kernel's CLOCK_MONOTONIC. Each Delugi replica records Rust Instant elapsed time and brackets an elapsed read with two CLOCK_MONOTONIC samples. A separate sampler took 34 paired readings bracketing the full healthy Delugi trial. Median bracket width was 0 µs at this clock's integer-microsecond resolution, maximum width was 2 µs, and the observed offset range was 390.3 µs. Allowing 500 ppm relative drift between adjacent probes gives a conservative 0.894 ms offset-change bound per Delugi replica. This bound assumes continuous clock evolution between probes and no unobserved suspend or clock step.

The earliest-proposal identity was ambiguous for 21 Delugi requests and zero Raptr requests. The analysis carries all compatible identities, paired native sends and receives on **17,643 Delugi** and **9,780 Raptr** message legs, and verified each request's phase sum. Clock bounds describe within-run measurement uncertainty. Run-to-run variability requires repeated measurements. [Native clock probes](clock-samples.tsv) · [Probe source](clock_probe.rs) · [Stage joins](analyze.py)
