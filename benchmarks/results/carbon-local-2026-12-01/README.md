# Local evaluation of Delugi

The design review with Gemini Carbon led to three checks that change how we interpret the results. We used identical frozen evidence to test prefix selection, tracked the original signed proposal separately from the underlying transactions under faults, and joined the batch, proposal, certificate, delivery and materialization events by identity. The protocols show advantages at different stages.

| Question | Local result | Evidence |
|---|---|---|
| Can a lagging observer still help advance a prefix? | Across three jitter seeds Delugi advanced 101/104 producer coordinates, against 10/104 when signers had to agree on the exact endpoint. All runs eventually delivered the same 480 batches. | [Prefix experiment](prefix-ablation.md) |
| Does a missing batch delay direct commit? | Delaying six original transmissions left all 384 Delugi leader/recipient direct commits at 30 ms. In Mysticeti-C 26/768 decisions slowed, by at most 30 ms. Its p99 stayed at 70 ms. | [Paired omission](sparse-omission.md) |
| Does a split predecessor invalidate the next honest proposal? | With five equivocators among 16 validators, Delugi directly certified 11/11 original honest proposals. Commit Moonshot certified 6/11 originals and recovered all 11 payloads. Delugi's ordered release averaged 11.25 s under this placement. | [Regional split-leader comparison](moonshot.md) |
| Does unavailable data exclude other producers' batches from a Raptr commit? | At ten validators, native Raptr omitted 38 honest batches from first commits behind selectively withheld batches. Disabling author exclusion yielded 39. Proof-only selection included none of the 69 restricted batches in its own run. | [Six policy trials and cutoffs](raptr-variants.md) |
| Can we exercise certified-only availability with a different consensus core? | Ten native Aptos+ validators ran Jolteon* order votes with certified Quorum Store payloads. Under rotating withholding the eight non-faulty producers materialized all 1,200 requests at their origins by cutoff. The same origins materialized 1,115/1,200 in the healthy trial. Both trials had agreeing ordered prefixes. | [Native Aptos+ results and observer boundary](aptos-plus.md) |
| Does the healthy timing bound survive larger committees? | At 16 and 40 validators on uniform 10 ms links, spacing was 10 ms, entry to input 20 ms, and proposal to last direct commit 30 ms. With heterogeneous links the immediate-REPORT policy met the entry bound in all eight tested rounds. The default scheduling policy exceeded it in two. | [Schedules and timing boundaries](prefix-ablation.md) |
| How much work did the larger committees complete on this host? | At 16 validators the highest measured point admitted and drained all 4,000 transactions offered at 400 tx/s. At 40 validators all 400 offered at 40 tx/s drained. These three timed cells leave the saturation rate open. | [Wall-clock load and backlog](capacity.md) |
| Did local custody or waiting for history cause the recorded WAN delay? | Replaying the same signed observations at proposal readiness improved 0/1,368 targets. A retained-index optimization reduced measured construction CPU time on long histories. | [Proposal replay and CPU measurements](proposal-ready.md) |
| Do fewer availability signatures save overall bytes? | In a matched four-process workload Delugi amortized 2,248 OBS over 2,627 materialized batches. Its measured stream traffic was 72.90 MB to native Autobahn's 54.87 MB. | [Native signature and traffic accounting](process-costs.md) |
| Did bulk frames stall healthy WAN control traffic? | Across 909 in-window REPORT/OBS round trips, the largest excess over the path's reference RTT was 3.98 ms. A queued 256 KiB batch on a 20 Mbit/s local link did delay a PROG by about 106 ms. Allowing REPORT to overtake BATCH can change the signed observation. | [Socket experiment and archived packet sizes](transport-hol.md) |

![Paired prefix, missing-data and split-leader measurements.](paired-faults.png)

## What the four-region trace can explain

A fresh timed replay ran the macOS build of the November source in four processes with the saved link delays. Healthy broadcast to first proposal took 342.1 ms for Delugi and 169.6 ms for Raptr. Of the 172.6 ms gap, 118.0 ms elapsed before the REPORT that enabled Delugi's first inclusion. The remaining 54.5 ms agrees in sign with the 42.7 ms residual in the original WAN run. [Local replay](../regional-replay-2026-12-01/README.md)

Replaying the November 18 healthy traces reproduced both published JSON summaries and all 31,194 paired remote message legs. The healthy and silent trials also reproduced the original end-to-end means and stage coverage for all 12,000 transactions. Silent-leader means were 4,133.65 ms for Delugi and 3,042.70 ms for Raptr, with the silent validator in different regions. This is a repeat of the analysis on the same observations. [Original four-region run and clock calibration](../delta-wan-2026-11-18/README.md)

| Boundary, request-weighted healthy mean | Delugi | Raptr |
|---|---:|---:|
| Admission to batch broadcast | 0.6 ms | 75.3 ms |
| Batch broadcast to first including leader proposal | 292.2 ms | 139.5 ms |
| First including proposal to verified output at origin | 231.6 ms | 230.4 ms |
| Admission to verified output at origin | 524.4 ms | 445.2 ms |

With uniform links and regular REPORT spacing, a batch that misses the current snapshot waits an average of half an interval for the next launch. The real signed core reproduced 25.0 ms to first proposal at δ = 10 ms. In the archived WAN run half the mean REPORT spacing was 49.3 ms. The measured delay to the REPORT actually used for inclusion was 110.0 ms. Even removing that entire interval arithmetically leaves a 42.7 ms broadcast-to-proposal gap, with paired clock bounds of 24.8–53.5 ms. These bounds apply to this one pair of runs. Raptr took 95.96 ms from payload receipt at the including leader to its payload pull in this sample. Its proposer can include an optimistic batch before obtaining its proof. [Per-hop trace summaries](../delta-wan-2026-11-18/utc-comparison.json) · [Signed-core phase sweep](../phase-verification-2026-10-30/README.md)

**The third signer accounts for most of Delugi's REPORT exchange on this topology.** For four validators, constructing an input requires a pool of three signed observations, and advancing a producer requires two covering observations within that pool. At each leader, the trace identifies the accepted OBS handler invocations and the exact frozen signer set. The leader's own OBS was ready before either remote reply. The first remote signer brought the count to two in 27.76 ms on average, the second brought it to three **148.04 ms later**, and freezing took another 0.14 ms. All three intervals use the leader's monotonic clock. Allowing every plausible first-proposal identity gives 114.30–151.61 ms for the extra signer. The first two signers were always on the same continent at the central first proposal. Reaching a third signer required crossing continents. Of 3,000 Raptr requests, 2,820 used optimistic inclusion. This establishes the cost of Delugi's actual collection rule on these links. Changing its quorum would change which candidates have valid evidence. [Reconstructed signer order and per-region timings](quorum.json)

The pre-run ping measurements predict the size of this wait independently of the OBS timestamps. Subtract the fastest remote median RTT from the second fastest at each leader, then weight by the measured number of requests first included there. The prediction is **147.29 ms**, compared with **148.04 ms** measured. Each region is within 1.2 ms. [Pre-run RTT matrix](../delta-wan-2026-11-18/network-matrix.json)

![Timing to first proposal and the independent regional RTT prediction of the extra observation wait.](wan-quorum.png)

| First including Delugi leader (central estimate) | First remote OBS | Second remote OBS | Predicted from RTT | Measured extra wait | Requests |
|---|---|---|---:|---:|---:|
| Singapore | Seoul | Frankfurt | 94.6 ms | 94.6 ms | 519 |
| Frankfurt | London | Singapore | 145.1 ms | 145.6 ms | 694 |
| London | Frankfurt | Singapore | 168.0 ms | 169.2 ms | 1,575 |
| Seoul | Singapore | Frankfurt | 129.6 ms | 130.0 ms | 212 |

A local replay using the signed Delugi core isolates the topology effect. It used 1,000 synthetic one-transaction batches per topology with identical arrival phases at 100 tx/s. The November RTT matrix, converted to symmetric one-way links, yielded **146.91 ms** between the first and second remote OBS, and **288.11 ms** from batch broadcast to first proposal. Setting every link to the same mean one-way distance of 69.654 ms made the two replies simultaneous and reduced broadcast-to-proposal latency to **174.71 ms**. Uniform 10 ms links reproduced **25.00 ms**. Replica processing takes zero time in this model. The RTT matrix and proposer schedule together predict the measured WAN stages without assuming a universal WAN δ. [Local topology replay](topology.md)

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
| Recovery evidence over long gaps | After 1, 8, 32 or 52 genuinely unresolved rounds and three recovery leaders, compact history in the final proposal stayed at 3,119 bytes. Every replica agreed on all skips. Cumulative control traffic through recovery increased from 193,764 to 1,787,808 bytes. [Evidence and size boundaries](history.md) |

[Pipeline and fork tests](../../../core/delugi/tests/pipeline_composition.rs) · [Unaligned entry](../../../tests/ordering_scenarios.rs) · [Entry, silent faults, and stabilization](../../../core/delugi/tests/freshness_regression.rs) · [Missing-data measurements](recovery.json)

The release workspace suite passed 280 tests before adding the long-gap and new topology fixtures. A separate run exercised all 20 opt-in socket tests, including authenticated maximum-size frames, interrupted delivery, bounded queues, and reconnect/replay. The following tests target the safety assumptions behind the timing experiments.

- **Certificate origin and uniqueness.** Distinct VOTE and CER signers, conflicting proposals and rejected certificate substitutions are exercised in the slot, history and signed pipeline fixtures. [Slot tests](../../../core/delugi/src/slot.rs) · [History tests](../../../core/delugi/src/history.rs) · [Signed pipeline](../../../core/delugi/tests/pipeline_composition.rs)
- **Authentic bases, exact custody and valid input construction.** Fixtures verify a certified earlier base without its local payload, advancing and equality witnesses, signatures on historical sources, independent equal-height forks, and rejection of mismatched bases or duplicate signers. The complete-witness fixture tests the authenticated parser near its size limit. [Availability tests](../../../core/delugi/src/availability.rs) · [Complete witness](../../../tests/complete_witness.rs)
- **Coverage, agreement and contiguous output.** Scanner tests exercise missing headers, positive and negative entries, intervening pivots and three anchors. Composed scenarios check descriptor-only retrieval, parent precedence, duplicate packets and identical verified outputs. For eventual inclusion they supply finite honest batches, retain them, and allow retrieval to finish. [Scanner](../../../core/delugi/src/scanner.rs) · [End-to-end scenarios](../../../tests/end_to_end_scenarios.rs)

![At a replica missing a batch, increasing the repair delay shifts output while descriptor delivery stays at tick 80.](payload-recovery.png)

The history-index optimization affects local CPU work. At 4,096 retained heights per producer it reduced median observation construction from 500–537 to 217–219 μs. The signed phase sweep produced byte-identical output for 4,160 batches. [Timing fixture, results and scope](../checkpoint-history-2026-12-01.md)

Rebuilding the integrated Delugi/Raptr executable at `21203a1` also exercised the optimized code in four independent processes with the same RocksDB configuration. Healthy, silent-leader and selective-omission trials each completed all 3,000 requests. Admission-to-output means were 111.25, 3,774.57 and 110.89 ms, respectively. The omission target retrieved all three withheld fixture batches. Each revision has one run per case, so the timing difference between builds cannot establish a causal speedup. [Updated process evidence and reproduction commands](updated-processes.md)

The signed communication fixture accounts for descriptor and witness bytes separately on every outgoing copy. With a silent first leader it observed zero REPORT and OBS signatures in that opportunity. With all validators healthy it observed one REPORT signature and one OBS signature per validator. At producer height 31 the first opportunity sent 48,699 metadata bytes for four validators and 227,178 for seven. These finite measurements exercise the reference construction at two committee sizes. [Per-opportunity bytes, signature counts and zero-output cases](communication.md)

Raptr's native optimistic path enforces a minimum age of 30 ms from batch creation. Six archived native trials with 10 ms of added one-way delay averaged 32.45 ms from creation to a proofless pull at 1,000 tx/s and 33.85 ms at 4,000 tx/s. The healthy WAN trace included 766 optimistic batches with a mean creation age of only 0.52 ms at broadcast. Retaining those ages under synchronized clocks would leave an average minimum-age wait of at least 29.48 ms even before proposal emission. The proof path has a different eligibility condition. Neither the fixed-link aggregate histogram nor an optimistic-only result measures a universal Raptr broadcast-to-first-proposal mean. [Native traces and endpoints](raptr-phase.md)

## Four-process timed repeats

Four independent validators ran on a single macOS host using the verified shared debug binary from revision `74ce311`. Each trial used 30 seconds at 100 aggregate scheduled tx/s, one useful byte per transaction, Δ = 1,000 ms and a 15-second drain. The table uses observed throughput during the input window. Latency runs from admission through verified contiguous output on the origin clock and includes completions during the drain. Localhost had no added delay. These runs exercise the pre-optimization binary.

| Protocol and fault | Scheduled | Admitted | Completed | In-window goodput (tx/s) | Mean admission to output (ms) |
|---|---:|---:|---:|---:|---:|
| Delugi healthy | 3,000 | 3,000 | 3,000 | 98.63 | 299.08 |
| Raptr healthy | 3,000 | 3,000 | 3,000 | 99.60 | 139.73 |
| Delugi silent first leader | 3,000 | 3,000 | 3,000 | 90.37 | 3,778.46 |
| Raptr silent first leader | 3,000 | 2,951 | 2,951 | 65.17 | 7,237.75 |

Raptr cancelled 49 intended arrivals before admission in the silent case. Its native counters record zero rejections, while the common cohort groups cancellations under rejected attempts. The latency mean covers the 2,951 admissions that completed. On unshaped loopback both runtimes also share CPU and storage. [Experiment settings, populations and artifact digests](processes.json) · [First origin-accepted proposal analysis](processes-phase.json)

We ran 18 local cells across Delugi, Raptr, Simple-IT mempool, Simple-IT dispersed, Autobahn and Mysticeti-C. All six delivered 3,000/3,000 in their healthy workloads. With their respective selective-omission hooks, Delugi, Raptr and both Simple-IT variants completed 3,000 requests. Autobahn completed 2,000 and Mysticeti-C 2,034 by the cutoff. These are finite service observations under different native fault mappings. The remaining case uses persistent first-leader silence for the first four adapters and a five-second process pause for Autobahn and Mysticeti-C. [Parameters, native fault scopes and replay commands](processes.md)

The first offline audit of healthy Mysticeti-C stopped at a nine-byte padding tail before a 256 MiB log mapping boundary. The corrected reader checks each padding byte before reading the next header. Replaying the unchanged fourth replica log verified 973,084 signed blocks and all 3,000 materialized requests. The three earlier successful proofs and the corrected fourth proof bind to the original frozen outputs. Both the original failed audit and its correction are retained. [Corrected audit](processes-wal-reaudit.json)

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
