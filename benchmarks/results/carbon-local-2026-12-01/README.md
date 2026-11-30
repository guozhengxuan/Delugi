# Local evaluation of Delugi

## What the four-region trace can explain

Replaying the November 18 healthy traces reproduced both published JSON summaries and all 31,194 paired remote message legs. The healthy and silent trials also reproduced the original end-to-end means and stage coverage for all 12,000 transactions. Silent-leader means were 4,133.65 ms for Delugi and 3,042.70 ms for Raptr, with the silent validator in different regions. This is a repeat of the analysis on the same observations. [Original four-region run and clock calibration](../delta-wan-2026-11-18/README.md)

| Boundary, request-weighted healthy mean | Delugi | Raptr |
|---|---:|---:|
| Admission to batch broadcast | 0.6 ms | 75.3 ms |
| Batch broadcast to first including leader proposal | 292.2 ms | 139.5 ms |
| First including proposal to verified output at origin | 231.6 ms | 230.4 ms |
| Admission to verified output at origin | 524.4 ms | 445.2 ms |

With uniform links and regular REPORT spacing, a batch that misses the current snapshot waits an average of half an interval for the next launch. The real signed core reproduced 25.0 ms to first proposal at δ = 10 ms. In the archived WAN run half the mean REPORT spacing was 49.3 ms. The measured delay to the REPORT actually used for inclusion was 110.0 ms. Even removing that entire interval arithmetically leaves a 42.7 ms broadcast-to-proposal gap, with paired clock bounds of 24.8–53.5 ms. These bounds apply to this one pair of runs. Raptr took 95.96 ms from payload receipt at the including leader to its payload pull in this sample. Its proposer can include an optimistic batch before obtaining its proof. [Per-hop trace summaries](../delta-wan-2026-11-18/utc-comparison.json) · [Signed-core phase sweep](../phase-verification-2026-10-30/README.md)

**The third signer accounts for most of Delugi's REPORT exchange on this topology.** At each leader, the trace identifies the accepted OBS handler invocations and the exact frozen signer set. The leader's own OBS was ready before either remote reply. The first remote signer brought the count to two in 27.76 ms on average, the second brought it to three **148.04 ms later**, and freezing took another 0.14 ms. All three intervals use the leader's monotonic clock. Allowing every plausible first-proposal identity gives 114.30–151.61 ms for the extra signer. The first two signers were always on the same continent at the central first proposal. Reaching a third signer required crossing continents. Of 3,000 Raptr requests, 2,820 used optimistic inclusion. This establishes the cost of Delugi's actual collection rule on these links. Changing its quorum would change which candidates have valid evidence. [Reconstructed signer order and per-region timings](quorum.json)

The pre-run ping measurements predict the size of this wait independently of the OBS timestamps. Subtract the fastest remote median RTT from the second fastest at each leader, then weight by the measured number of requests first included there. The prediction is **147.29 ms**, compared with **148.04 ms** measured. Each region is within 1.2 ms. [Pre-run RTT matrix](../delta-wan-2026-11-18/network-matrix.json)

| First including Delugi leader (central estimate) | First remote OBS | Second remote OBS | Predicted from RTT | Measured extra wait | Requests |
|---|---|---|---:|---:|---:|
| Singapore | Seoul | Frankfurt | 94.6 ms | 94.6 ms | 519 |
| Frankfurt | London | Singapore | 145.1 ms | 145.6 ms | 694 |
| London | Frankfurt | Singapore | 168.0 ms | 169.2 ms | 1,575 |
| Seoul | Singapore | Frankfurt | 129.6 ms | 130.0 ms | 212 |

## Reproducible witnesses for the paper's claims

All times below are virtual ticks. Simulations run the protocol handlers and verify signed messages. Local processing takes zero virtual time. These observations exercise the stated schedules. Universal agreement, termination and asymptotic bounds depend on the manuscript's proofs and assumptions.

| Claim or measurement | Stimulus and observation |
|---|---|
| Aligned pipeline | At δ = 10, healthy rounds 1–4 proposed at 40, 50, 60, 70 and directly committed everywhere at 70, 80, 90, 100. |
| Unaligned post-stabilization entry | A complete round-6 proposal at tick 5 preceded entry of three validators at tick 14. All directly committed by tick 44, taking 3.9δ. |
| Input ready within 2δ of honest entry under immediate REPORT | With round 1 silent, the round-4 leader entered at tick 30 in both profiles. Admission sent REPORT at 30 and had input at 50. Default Pipeline sent it at 720 and had input at 740. Only Admission met the entry-based bound on this schedule. |
| Progress with empty inputs | Delayed pre-stabilization PROGs arrived at 320, after stabilization at 300. Correct replicas completed no-certificate outcomes and exact reports, and received the correct CLOSED senders for rounds 1–3. |
| Three honest anchors and totality at the fault limit | In the seven-node cyclic schedule, validators 0 and 3 stayed silent. The five correct replicas agreed on rounds 2, 3, 5, 6, 7 and their outputs. |
| Ordering during missing data | At four nodes, replica 0 missed producer 2's original batches. Adding 0, 120, or 600 ticks to DATA replies kept round-2 descriptor delivery at 80 and round-4 direct commitment at 100. Round-2 output at replica 0 moved to 100, 220, and 700. All replicas ultimately produced identical outputs. |
| Descriptor-only recovery | Removing full proposals to replica 0 exposed the all-peer FETCH fallback. It addressed all three peers and output the same transactions, with round-2 materialization at 220 when DATA carried 120 extra ticks. |
| Recovery evidence over long gaps | After 1, 8 or 32 genuinely unresolved rounds and three recovery leaders, compact history in the final proposal stayed at 3,119 bytes. Every replica agreed on all skips. Cumulative control traffic through recovery increased from 193,764 to 1,155,312 bytes. [Evidence and size boundaries](history.md) |

[Pipeline and fork tests](../../../core/delugi/tests/pipeline_composition.rs) · [Unaligned entry](../../../tests/ordering_scenarios.rs) · [Entry, silent faults, and stabilization](../../../core/delugi/tests/freshness_regression.rs) · [Missing-data measurements](recovery.json)

![At a replica missing a batch, increasing the repair delay shifts output while descriptor delivery stays at tick 80.](payload-recovery.png)

The history-index optimization affects local CPU work. At 4,096 retained heights per producer it reduced median observation construction from 500–537 to 217–219 μs. The signed phase sweep produced byte-identical output for 4,160 batches. [Timing fixture, results and scope](../checkpoint-history-2026-12-01.md)

Raptr's native optimistic path enforces a minimum age of 30 ms from batch creation. Six archived native trials with 10 ms of added one-way delay averaged 32.45 ms from creation to a proofless pull at 1,000 tx/s and 33.85 ms at 4,000 tx/s. The healthy WAN trace included 766 optimistic batches with a mean creation age of only 0.52 ms at broadcast. Retaining those ages under synchronized clocks would leave an average minimum-age wait of at least 29.48 ms even before proposal emission. The proof path has a different eligibility condition. Neither the fixed-link aggregate histogram nor an optimistic-only result measures a universal Raptr broadcast-to-first-proposal mean. [Native traces and endpoints](raptr-phase.md)

## Reproduction

From the repository root, the following commands build and run the local timing and recovery witnesses.

```sh
cargo test --offline --locked --release -p delugi-core --test pipeline_composition --test freshness_regression
cargo test --offline --locked --release -p delugi --test ordering_scenarios --test end_to_end_scenarios
cargo build --offline --locked --release --bin end-to-end-trace
python3 benchmarks/results/carbon-local-2026-12-01/recovery_sweep.py --binary target/release/end-to-end-trace --output /tmp/delugi-recovery.json
```

With the original private Fabric archive present, the following commands recompute the healthy WAN timing results locally.

```sh
trials=benchmark/.state/runs/delta-wan-20261118/trials
delugi_trial="$trials/5e2250ff5121e8d986930b2e/trial"
raptr_trial="$trials/9b65f5c790b85b8186317c0f"
python3 scripts/phase_delta_comparison.py --delugi "$delugi_trial" --raptr "$raptr_trial" --output /tmp/delugi-phase.json
python3 scripts/wan_delta_utc.py --delugi "$delugi_trial" --raptr "$raptr_trial" --clock-samples results/local/delta-wan-20261118/clock-samples-analysis.jsonl --output /tmp/delugi-utc.json --message-rows /tmp/delugi-legs.jsonl
python3 scripts/observation_quorum_timing.py --traces "$delugi_trial/causal-traces" --utc-rows results/local/delta-wan-20261118/utc-rows.jsonl --rtt-matrix benchmarks/results/delta-wan-2026-11-18/network-matrix.json --output /tmp/delugi-quorum.json
```
