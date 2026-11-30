# Raptr’s optimistic batch age and proposal timing

Raptr’s native optimistic path has a **30 ms minimum batch age**. A prospective proposer measures age from the producer’s creation time, inferred from the signed expiration. Under synchronized clocks, a batch aged *a* ms at multicast must wait at least max(0, 30 − *a*) ms from multicast to optimistic selection. A remote proposer must also receive and queue the batch. Either wait can overlap the other. A batch with a proof can enter the separate certified path. [Native age check](../../../core/raptr/qs/src/quorum_store/batch_proof_queue.rs#L622) · [Proof and optimistic selection](../../../core/raptr/qs/src/quorum_store/proof_manager.rs#L113)

## Native evidence at 10 ms added one-way delay

Six existing four-validator native Raptr trials used Δ = 100 ms, 512-byte transactions, a 100 ms ingress interval, and a 30-second measurement window. Dummynet calibration measured 20.68 and 20.62 ms added round-trip delay before and after the campaign. The table pools counter increments across validators and three repetitions at each rate, weighting each recorded pull equally. Each cell gives the mean and its observation count. [Original campaign](../timing-controlled-2026-10-13.json) · [Trial-level results](raptr-phase.json)

| Native interval | 1,000 tx/s | 4,000 tx/s |
|---|---:|---:|
| Batch creation to proofless payload pull | 32.45 ms (277) | 33.85 ms (354) |
| Proposer queue insertion to proofless payload pull | 20.93 ms (275) | 20.60 ms (352) |
| Proposer proof insertion to certified payload pull | 12.35 ms (2,127) | 11.97 ms (2,049) |

The native histograms count selections and carry no batch IDs or proposal-emission times. The implementation also uses the proofless counter for inline batch lookup. Inline returns totaled zero in every trial, and the native setting disables inline by default. The pooled measurements support a creation-to-pull comparison. An exact broadcast-to-first-proposal mean for uniformly distributed arrival phases would require a different trace. [Native counters](../../../core/raptr/qs/src/quorum_store/batch_proof_queue.rs#L504)

## Why a universal 2.5δ average fails

In the four-region healthy trace, all 766 exact batches first proposed optimistically encountered a 30 ms age gate. Their estimated producer-local age at multicast ranged from **0.420 to 1.899 ms**, averaging **0.518 ms**. The estimator projects the origin’s recorded wall-clock age at queue insertion back to its own monotonic broadcast timestamp. Sampling and clock drift affect this projection. [Native trace instrumentation](../../../core/raptr/qs/src/latency.rs#L32) · [Reproduction data](raptr-phase.json)

In an equal-clock, δ = 10 ms experiment retaining these creation-to-broadcast ages, the age guard alone puts mean optimistic broadcast-to-selection latency at **at least 29.48 ms**. This bound holds for any arrival phase distribution. The first-proposal emission follows selection. The argument gives a concrete counterexample to treating 2.5δ = 25 ms as a universal native optimistic-path average. Changing the links could change which batches get proofs first. On the actual WAN, the age floor may already have expired when a remote proposer receives the batch.

The December 1 healthy loopback run verifies the two paths directly on one monotonic clock. All 3,000 requests completed. Of 802 exact batches, **72** first appeared in optimistic proposals, averaging **57.52 ms** from broadcast to first proposal emission, and **730** first appeared with proofs, averaging **29.10 ms**. These are batch-weighted observations on unshaped loopback. A single phase constant cannot predict the mixture of the two paths as link delay and proof availability change. [Reducer and archive validation](raptr-phase.py) · [Run and trace hashes](raptr-phase.json)
