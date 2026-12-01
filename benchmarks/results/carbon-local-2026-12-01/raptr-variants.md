# Raptr batch reputation, proof-only selection and rotating producers

## What runs

`native` uses the pinned Raptr QC/CC core and background Quorum Store. Each proposer pulls certified batches first. It fills the remaining capacity with locally available optimistic batches old enough for inclusion, excluding authors reported by the native failure tracker or the preceding QC. Receivers vote for the longest consecutive prefix of complete optimistic sub-blocks they hold. The proof section can commit with prefix zero. `without_author_exclusion` clears the two author filters at the proposal pull. It preserves the age gate, quorum-store proofs, vote rules and peer schedule. `proofs_only` excludes all authors from the optimistic pull and leaves the independently selected proof section available. This third policy isolates the data path inside **Raptr consensus**. Aptos+ uses the separate Jolteon* order-vote core. [Native proposal builder](../../../core/raptr/node/src/dissemination.rs) · [Proof and batch selection](../../../core/raptr/qs/src/quorum_store/proof_manager.rs) · [Native available-prefix rule](../../../core/raptr/qs/src/payload_manager/quorum_store_payload_manager.rs)

Raptr §6.4 describes an author blame threshold of *f* + 1 replicas and describes reordering slow creators toward the end. The actual pinned QC builder unions received missing-author bitmaps. Its TC path thresholds both the reason and each missing author at `config.quorum()`. The QC-authenticated block/prefix signatures and bitmaps have distinct scopes. The pinned block builder passes the previous QC bitmap to Quorum Store. The Aptos-backed path does not call the separate simulation-only penalty tracker. These measurements exercise the released implementation's author exclusion. They cannot validate the paper's exact *f* + 1 threshold, slow-author reordering, or leader replacement by stake-based reputation. The selected leader remains `round % n` in every cell. [Raptr paper, §6.4](https://arxiv.org/html/2504.18649v1#S6.SS4) · [Pinned authors’ source](https://github.com/aptos-labs/aptos-core/tree/a4c98047cf8aeae3571168d02fb7e343140d2948) · [QC and TC construction](../../../core/raptr/native/src/raptr/protocol.rs) · [Failure tracker](../../../core/raptr/qs/src/liveness/proposal_status_tracker.rs)

A Quorum Store availability proof requires the pinned validator verifier's strict two-thirds power threshold. At ten equal-weight members that is seven. Raptr's separate *f* + 1 = 4 requirement determines the prefix guaranteed to be stored by enough tagged QC voters. The distinction matters for tracing a delayed proof that never forms for a selectively withheld batch. [Proof coordinator](../../../core/raptr/qs/src/quorum_store/proof_coordinator.rs) · [Rehosted native configuration](../../../core/raptr/native/src/rehost.rs)

## Local experiment

Ten independent localhost processes receive 100 scheduled transactions/s for 15 seconds with a six-second drain. Each carries one useful byte. The BLS consensus keys, batch identity and Quorum Store storage follow the shared runner's ordinary initialization. The minimum batch age is 30 ms and Δ is 1,000 ms. The same ordinary source traffic runs at all ten origins in all cells. Goodput counts unique requests originating at IDs 2–9 that reach verified contiguous local application output during the input window. Its input ceiling is 80 tx/s in every cell. Completion through drain uses the same eight origins. The origin roles are fixed in the healthy controls as well. [Reproduction and reduction](raptr-variants.py)

In the fault cells only producers 0 and 1 can withhold. They take turns according to independently observed native proposal rounds. When a producer sees round *r*, its first original message in the designated round sends the first enclosed batch only to itself and the scheduled leader for *r* + 1. Other batches in the message go to everyone. With possible local skew, two producers may briefly act in different observed rounds. Every restricted multicast names at most two initial holders, below *f* + 1. Repair RPCs and all protocol votes and proofs remain enabled. Real traffic and the ordinary batch order determine whether the restricted batch is actually selected, how early it occurs, and whether a suffix loses its first commit opportunity. The workload does not force a missing batch to the front of a proposal. [Egress hook](../../../core/raptr/node/src/network.rs) · [Timing record](../../../core/raptr/src/latency.rs)

A failed preliminary pilot used 300 tx/s, 25 ms Quorum Store polls, Δ = 100 ms and a three-second drain. All ten processes initially observed commits only through round 2. Its finite observations do not satisfy the normal round-four postcondition. The six matched cells use native batching and the settings above. Each runs once on a shared development host. The measurements establish which paths executed. A causal claim about the size of a performance difference would require repeated interleaved runs with CPU isolation.

## Six measured cells

**Rotating selective withholding shortened the first committed prefix under both optimistic settings.** With native author exclusion, 5 of 12 proposals containing a restricted batch had a partial first commit at replica 2. With author exclusion disabled, 4 of 15 such proposals with an observed first commit had a partial first commit. Proof-only selection kept every restricted batch out of proposals.

All ten signers passed verification in each cell and their native output journals agreed on overlapping prefixes. The throughput population is the same eight origins (IDs 2–9) across all six cells. They had 1,200 scheduled requests in each 15-second window. “Pending at cutoff” counts admitted requests from those origins without verified origin-local output by the end of the six-second drain. The other two origins also received ordinary input but are excluded from the throughput column.

| Proposal policy | Case | Admitted of 1,200 | Verified in 15 s | Goodput (tx/s) | Verified by cutoff | Pending at cutoff | All ten origins verified of 1,500 |
|---|---|---:|---:|---:|---:|---:|---:|
| Native | Healthy | 1,189 | 823 | 54.87 | 1,136 | 53 | 1,413 |
| Native | Rotation | 1,188 | 834 | 55.60 | 1,140 | 48 | 1,421 |
| Author exclusion disabled | Healthy | 1,131 | 307 | 20.47 | 388 | 743 | 493 |
| Author exclusion disabled | Rotation | 1,152 | 788 | 52.53 | 1,102 | 50 | 1,371 |
| Proofs only | Healthy | 1,174 | 520 | 34.67 | 859 | 315 | 1,058 |
| Proofs only | Rotation | 1,199 | 1,121 | 74.73 | 1,199 | 0 | 1,499 |

The native proposer applied a nonempty author exclusion in 1 healthy and 7 rotation pulls. Disabling author exclusion left all pull masks empty. The proofs-only proposer excluded all authors from the optimistic portion on every pull. It emitted 25 proposals in the healthy cell and 164 in the rotation cell. This large change in achieved proposal cadence, together with missed admissions, unfinished output and one run per setting, prevents a causal ranking of policy throughput from these figures.

### Effect on first committed prefixes

| Rotation case | Restricted batches multicast | Distinct restricted batches proposed | Proposals containing any restricted batch | First commits observed at replica 2 | Partial first commits among those | Distinct honest batches omitted from first commit in the affected suffix | Distinct honest requests first appended later at replica 2 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Native | 20 | 18 | 12 | 12 | 5 | 38 | 239 |
| Author exclusion disabled | 18 | 17 | 16 | 15 | 4 | 39 | 227 |
| Proofs only | 69 | 0 | 0 | 0 | 0 | 0 | 0 |

“First commit” here is the first digest-matched commit that includes the proof section at a fixed honest observer, replica 2. Honest suffix batches count once even if another proposal selects them again. The final column counts distinct eligible requests on these batches whose first application append at replica 2 occurred strictly *after* that initial partial commit on its local clock. This establishes delayed suffix inclusion at that observer. The counts describe the observed cutoff and do not estimate the counterfactual delay.

Each restricted batch reached one or two recipients in its initial multicast. Every restricted batch reached its full intended recipient set. None had a native Quorum Store availability certificate recorded by cutoff. Proof-only rotation still recorded 818 distinct native store certificates for other batches. The optimistic rotation policies could propose restricted batches and later deliver honest work after partial commits. Proof-only selection excluded every restricted batch in this run and removed this particular route to partial prefix commits.

### Scope of the evidence

The binary SHA-256 was `2e4f9c873a3ec164de6f933a3c1d2e0c1b176c8043bc8571809739923a3f4b3d` in all six successful cells. Each verified signer receipt binds the policy and fault schedule through the run configuration hash, and signed trace events independently show the masks, restricted recipients, votes, commits and application outputs. The older per-replica effective-profile files used for these runs omit the two new policy fields. Later code records those fields in the profile as well.

The aggregate includes signed TCP write-counter deltas from all ten nodes. The runner's boundary tolerance is 100 ms. For the table order above, the numbers of fully aligned validators were **4, 2, 0, 1, 2, 10**. Maximum sample-start lateness was **3,145, 1,423, 2,999, 3,897, 1,702, 45 ms**. Only the proofs-only rotation cell had aligned boundaries on every validator. The other five totals describe sampled intervals of differing lengths and cannot support a 15-second bandwidth ranking. Each traffic breakdown sums to the recorded bytes. [Per-cell sample timing, traffic categories, votes and receipt hashes](raptr-variants.json)

In addition to the preliminary pilot above, the first matched author-exclusion-disabled rotation attempt stopped at observer freeze. Replica 2 reported `native output reservation: Frozen` and exited. The failed attempt is retained under `trials2/attempt-1-without_author_exclusion-rotation`. The six-cell aggregate uses its successful retry and excludes the failed attempt from all denominators.

From the repository root, reproduce this table from the retained signed trials.

```sh
python3 benchmarks/results/carbon-local-2026-12-01/raptr-variants.py reduce \
  results/local/carbon-raptr-policies/trials2 \
  --output benchmarks/results/carbon-local-2026-12-01/raptr-variants.json
```
