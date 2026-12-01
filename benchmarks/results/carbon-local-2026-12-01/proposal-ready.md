# Does waiting for proposal readiness improve the availability witness?

Gemini Carbon proposed rebuilding the weak-availability witness just before the leader signs its proposal, using the original frozen observation pool and any newly retained batches. After reviewing the four-region timing results, Carbon recommended keeping immediate, once-only construction unless a replay shows a supported prefix that this second construction would rescue.

**The number of rescued targets was zero** across all 342 proposals and 1,368 producer coordinates in the November 18 healthy four-region Delugi run. In 84 rounds the leader obtained its mature-history quorum after freezing the observation pool. Over all rounds, the positive part of that interval averaged 5.56 ms. In 174 coordinates the leader’s local stream advanced before proposal readiness. In 42 coordinates two signed observations extended above the actual target at freeze. Even at the later proposal-send boundary, rebuilding from the original observations would have selected exactly the same height in every coordinate. This preserves the same earliest proposal for every batch in this fixed-schedule counterfactual. We retained immediate construction.

**How replay works.** The reducer checks that every replica recorded the same exact identities at every producer height and that each stream arrived contiguously. On these nonforking branches, a signed source is usable for a nonempty advance only when its complete suffix through its signed endpoint is held locally. Take the second-highest endpoint among usable signed sources, falling back to the authenticated base. The reducer first reproduces every recorded target at pool freeze. It then applies the same rule using the leader's actual store timestamps at proposal readiness and at emission. All comparisons of these cutoffs use the leader’s own clock. The archived healthy observation pools had three distinct signers and required two covering sources. The height calculation is specific to this verified fork-free trace.

Only six of the 3,000 batches had an earlier proposal, by calibrated central emission time, with two covering observations but insufficient local source material to include them. Rebuilding those same proposals at emission would still have missed them. This count does not require guessing which observations a transaction could have reached from a nominal link delay. [Results](proposal-ready.json) · [Local replay source](../../../scripts/proposal_ready_replay.py)

## Timing the same proposal through output

The following request-weighted means use the proposal that **actually released** the request at its origin. That makes the four intervals additive for each request and keeps the commit and output events on the same causal path. Both trials completed all 3,000 requests. Delugi uses the round's direct certificate and descriptor delivery. Raptr uses the commit for the request’s actual block section and that section's contiguous release. Delugi's broadcast boundary is local batch seal, whose offset to the first transport enqueue was recorded separately. Raptr uses its batch broadcast event.

| Mean milliseconds | Delugi | Raptr |
|---|---:|---:|
| Batch broadcast to releasing proposal emission | 301.93 | 139.51 |
| Proposal emission to origin-local commit | 221.75 | 227.87 |
| Commit to ordered release | 0.023 | 0.469 |
| Ordered release to verified origin output | 0.120 | 2.045 |
| **Broadcast to verified origin output** | **523.82** | **369.88** |

For Delugi, broadcast to the immutable input of the releasing proposal averaged 296.58 ms. Input fixation to emission took 5.35 ms. The first proposal that covered a request globally could differ from the proposal that released it. Using first inclusion gives 292.2 ms for Delugi and 139.5 ms for Raptr. Cross-host estimates use bracketed clock calibration. The conservative mean bounds for emission to origin commit are 185.52–257.97 ms for Delugi and 194.17–261.56 ms for Raptr. The broadcast-to-output totals use only origin clocks. One trial per protocol cannot isolate a causal effect of protocol choice across deployments. [Clock model and first-inclusion analysis](../delta-wan-2026-11-18/README.md)

## Custody checks on the witness construction path

The leader and reporters repeatedly test whether they hold a complete authenticated suffix. The branch index already records that fact at insertion. Every nonempty indexed link requires a retained and verified record. A repaired branch becomes visible after all writes complete. An imported metadata boundary can cover only records above its anchor. The reference store retains accepted records indefinitely. The optimized lookup checks both endpoints against one branch and enforces the anchor, avoiding a second walk over all of the retained records in the suffix.

At 1,024 retained heights on each of four streams, with a certified base at height 1, median OBS construction fell from **522–665 μs to 280–294 μs**. Median complete witness construction fell from **1,142–1,462 μs to 772–823 μs**. Each range spans two local release runs in old/new/new/old order, with 60 timed repetitions per height in each run after warmup. Whole observations and serialized inputs matched across revisions at all three heights. These measurements quantify local CPU time. Cross-region observation arrival still determines when a pool can freeze. [Recorded timings and digests](custody-index.json) · [Retained branch implementation](../../../core/delugi/src/batch.rs) · [Timing fixture](../../../core/delugi/tests/checkpoint_history_timing.rs)

From the repository root, with the original private benchmark archive present:

```sh
trials=benchmark/.state/runs/delta-wan-20261118/trials
python3 scripts/proposal_ready_replay.py \
  --delugi "$trials/5e2250ff5121e8d986930b2e/trial" \
  --raptr "$trials/9b65f5c790b85b8186317c0f" \
  --clock-samples results/local/delta-wan-20261118/clock-samples-analysis.jsonl \
  --output /tmp/proposal-ready.json
cargo test --release --locked --offline -p delugi-core --test checkpoint_history_timing long_custody_suffix -- --ignored --nocapture
```

The timing control uses revision `7580921` with the same timing fixture copied into its test directory.

After the index change the release phase-and-topology fixture reproduced the previously retained report byte for byte for 4,160 batches (SHA-256 `590b64272115857e8677d362d4a4795157c7c26b285798ca1410a3c5672474f9`).
