# Prefix availability under unequal observations and faulty producers

Across three jitter schedules Delugi advanced **101 of 104** active producer coordinates. Requiring exact endpoint agreement reduced this to **10 of 104** on the same frozen observations and leader stores. All six live executions eventually delivered all 480 distinct input batches to every replica. The difference appears while inputs change quickly. Once arrivals stop, even the equality-only constructor can accumulate matching observations. [Measurements](prefix-ablation.json)

## How much does MMR ancestry buy?

Four validators ran the signed Delugi core with canonical ordering, the Pipeline REPORT policy, eight-leaf chunks and a 70 ms timeout bound. All four producers emitted one single-transaction batch per millisecond, from 5 through 124 ms. Each inter-replica message incurred 6–14 ms of one-way delay. A seeded per-link and send-time function draws the jitter without coupling the schedule to the number of messages. These are virtual times with immediate local processing and no socket bandwidth cap. The fixture executes the production message encoding, validation, observation, constructor, ordering and materialization paths. [Implementation](../../../core/delugi/tests/support/prefix_ablation.rs)

The HorizExact constructor accepts an advancing target only when at least two distinct signers in the three-observation pool signed that exact checkpoint. It retains the ordinary Delugi empty fallback, custody checks, candidate ordering, evidence encoding and verifier. The filter compiles only into the Rust unit-test binary. Both constructors run against a snapshot of the leader store at input fixation and the actual signed pool carried by the final proposal. Reconstructing the selected variant must yield identical descriptor and witness bytes. Each variant also runs end to end using its own descriptors as later certified bases. [Constructor](../../../core/delugi/src/availability.rs)

| Schedule seed | Active coordinates | Unequal endpoints | Delugi advances above base | Delugi advances below a higher observed endpoint | HorizExact advances above base |
|---|---:|---:|---:|---:|---:|
| 379 | 36 | 36 | 35 | 35 | 2 |
| 897 | 32 | 32 | 32 | 29 | 4 |
| 2026 | 36 | 36 | 34 | 32 | 4 |
| Total | 104 | 104 | 101 | 96 | 10 |

Every producer in every proposal emitted from 25 through 124 ms counts in the denominator. A successful advance above the proposal's certified base can repeat a target that an earlier overlapping proposal already selected. Requiring a new high-water mark gives **91/104** for Delugi and **10/104** for HorizExact. Carbon's proposed 95% cutoff holds in aggregate for base-relative advancement (97.1%). For the stricter “intermediate target” and “new high-water mark” readings, the fractions are 92.3% and 87.5%. The seed-2026 advancement result alone is 94.4%. The empirical advantage is repeatable across these seeds; the numeric cutoff depends on its precise definition.

## Rotating withheld parents and equal-height forks

Seven validators ran with 10 ms nominal delay and ±40% jitter. Producer identities 0 and 1 formed a fixed potential Byzantine set within the fault limit. Each producer emitted one single-transaction batch every 6 ms for 48 heights. The first height of each four-height interval was the fault opportunity. For one active spoiler the identity alternated. For two, both acted. Withholding initially left the signed parent at only its author, then released the original after an additional 30 ms. Equivocation sent a valid different equal-height record to two peers and the primary branch to the remaining holders. All control paths and other producers operated normally. This finite producer schedule exercises intermittent faults within a static Byzantine set. [Fault implementation](../../../core/delugi/tests/support/prefix_ablation.rs)

| Active spoilers | Withheld parents | Forked heights | Honest unique output per observer by 288 ms | Honest batches after drain per observer |
|---|---:|---:|---|---:|
| 0 | 0 | 0 | 196, 188, 196, 196, 196 | 240 |
| 1 | 6 | 6 | 196, 188, 196, 196, 196 | 240 |
| 2 | 12 | 12 | 196, 188, 196, 196, 196 | 240 |

All three runs first included honest work in round 1. For every productive round 1–25, the number of new batches from the five honest origins equaled the fault-free control. Mean in-window goodput from those origins was **675 tx/s per honest observer** in each arm, with 833.3 tx/s offered. At the 640 ms cutoff, byte-for-byte materialized batch vectors and transaction histories agreed across honest nodes. All primary branches eventually appeared, and zero minority forks appeared. A minority branch in this schedule has at most two holders, below the three-source threshold. [Per-round outputs](prefix-ablation.json)

## Aligned pipeline at 16 and 40 validators

For each committee size we ran four combinations of link geometry and REPORT scheduling. With one batch per validator available everywhere before start, each validator executed every one of eight consensus opportunities. Every recipient contributed a direct-commit timestamp. The four-region emulation assigned members cyclically to Singapore, Frankfurt, London and Seoul, used a 1 ms local-region link, and converted inter-region median ping RTTs to symmetric one-way delays. The largest link was 111 ms. The timeout bound was five times the largest link in each topology. [Regional RTT source](../delta-wan-2026-11-18/network-matrix.json) · [Every timestamp](scale.json)

| Links and REPORT policy | Entry → input range | Mean proposal spacing (range) | Slowest proposal → direct commit | FETCH |
|---|---:|---:|---:|---:|
| Uniform 10 ms, Pipeline or Admission | 20 ms | 10 ms (10–10) | 30 ms | 0 |
| Four regions, Pipeline | 159–265.50 ms | 97.25 ms (26.25–187.25) | 267.75 ms | 0 |
| Four regions, Admission | 159–194.50 ms | 87.11 ms (26.25–162.00) | 267.75 ms | 0 |

Both committee sizes produced the same numbers under this balanced placement. All validators had entered each round when its proposal was sent. REPORT to input took 159–194.50 ms in both regional profiles. Pipeline postponed the REPORT launch in rounds 7 and 8, so entry-to-input met the 222 ms bound in six of eight rounds at each size. Admission launched immediately and met it in eight of eight. The 3δ direct bound held everywhere with δ defined by the slowest actual link. Geographically heterogeneous links give different quorum arrival times at successive leaders. The virtual fixture tests causal latency with preloaded data. CPU saturation and application throughput require process measurements.

## Reproduce

From the repository root run the unit check and the two bounded studies. The output environment variables accept absolute paths.

```sh
cargo test --offline --locked --release -p delugi-core --lib advancing_exact_ablation
DELUGI_PREFIX_REPORT=/tmp/prefix-ablation.json cargo test --offline --locked --release -p delugi-core --lib report_prefix_ablation -- --ignored
DELUGI_SCALE_REPORT=/tmp/scale.json cargo test --offline --locked --release -p delugi-core --lib report_scale -- --ignored
```
