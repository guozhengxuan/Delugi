# Checkpoint lookup during OBS and WA construction

With four producers and 4,096 retained heights per producer, restricting the checkpoint index lookup to heights above the authenticated base reduced median OBS construction from 500–537 µs to 217–219 µs. Median construction of the complete availability input (descriptor and WA proof) fell from 835–868 µs to 703–709 µs.

| Heights per producer | OBS, full scan (µs) | OBS, bounded (µs) | Availability input, full scan (µs) | Availability input, bounded (µs) |
|---:|---:|---:|---:|---:|
| 16 | 155–158 | 149–151 | 434–444 | 442–446 |
| 512 | 228–232 | 191–193 | 614–624 | 604–612 |
| 4,096 | 500–537 | 217–219 | 835–868 | 703–709 |

Each cell spans the medians of two local release runs on arm64 macOS. Run order was full, bounded, bounded, full. Each fixture used a certified base one height below the tip on all four producers, a chunk capacity of four, and a three-reporter pool. Each process warmed the signature cache for ten iterations and then timed 400 OBS calls and 400 input constructions at each height. Fixture setup and equality checks ran outside the timed sections. Every iteration reproduced the same OBS and serialized input, and both binaries printed identical digests at all three heights. These timings measure CPU cost with retained history. The archived four-region healthy run measured 0.7 ms for input construction after pool freeze. [Four-region results](delta-wan-2026-11-18/README.md)

## Reproduce

From the repository root, build the full-scan revision with the same portable timing fixture and run both release versions. The fixture prints median and p95 timings in nanoseconds and a digest of the observation pool and input at each height. Repeat in reverse order for the second pair of medians.

```sh
scratch=$(mktemp -d)
git archive 74ce311 Cargo.toml Cargo.lock core/delugi core-api shared src node | tar -x -C "$scratch"
cp core/delugi/tests/checkpoint_history_timing.rs "$scratch/core/delugi/tests/"
cargo test --locked --release --manifest-path "$scratch/Cargo.toml" -p delugi-core --test checkpoint_history_timing -- --ignored --nocapture
CARGO_TARGET_DIR="$scratch/bounded-target" cargo test --locked --release -p delugi-core --test checkpoint_history_timing -- --ignored --nocapture
```

The range query preserves candidate order for each fork and leaves the authenticated base available as an equality fallback even when its record is missing. The fork-tree oracle verifies the range against the complete candidate list at six cutoffs, including the maximum representable height. The signed fork fixture also exercises a missing certified base with a contrary local checkpoint at the same height. [Store regression](../../core/delugi/src/batch.rs) · [Observation regression](../../core/delugi/src/availability.rs) · [Timing fixture](../../core/delugi/tests/checkpoint_history_timing.rs)

The release core suite passed 226 unit tests with six opt-in tests skipped. All five pipeline tests passed. Running the signed-core phase diagnostic produced a byte-identical 4,160-batch report before and after the change, with SHA-256 `590b64272115857e8677d362d4a4795157c7c26b285798ca1410a3c5672474f9`. The uniform 10 ms link case still averaged 25.0 ms from batch broadcast to first including proposal. [Phase fixture](../../core/delugi/tests/phase_eligibility.rs)
