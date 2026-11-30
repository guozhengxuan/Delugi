# Reproducing the four-validator process tests

Each cell runs once on a single arm64 macOS host. Four independent validators use loopback TCP, zero injected delay and uncapped local bandwidth. The input window lasts 30 seconds at 100 intended honest transactions per second across the committee, with one useful byte per transaction, zero warmup and up to 15 seconds to drain. The timer parameter is Δ = 1,000 ms. The WAN preset supplies the workload and transport configuration. Its 20 Mbps cloud egress setting has no effect on this local runner. One trial runs at a time. Random run identities, ephemeral ports and host scheduling vary across executions. [Workload preset](../delta-wan-2026-11-18/parameters.json) · [Measured counts, timings, artifact hashes and raw manifest references](processes.json)

## Run a cell

Use a local checkout at `74ce311fccba514b68bac2c864968449c05b9550`, with the pinned native dependencies prepared. The shared build receipt binds the executable, Cargo metadata, original native source archive and extracted dependency tree. Simple-IT uses a separate receipt for each variant. Autobahn and Mysticeti-C read their release binaries and provenance files from the prepared checkout's `benchmarks/.cache`. The build recipe records the relative paths for Cargo metadata and the native archive. Keep those files at their recorded paths within the replay checkout. The recorded artifact hashes and runner names are in the results. [Artifact identities](processes.json)

Run the command from the checkout containing this report. Set `OUT` to the parent for the new result directories. Set `CHECKOUT` to the prepared source checkout, `SHARED_BINARY` and `SHARED_RECEIPT` to a matching shared executable and receipt, and `PAPER_ROOT` to the specification source matching `provenance/spec-2026-10-19.json`. Use an output directory that does not yet exist. Append `--print` to inspect the effective protocol command. [Local command generator](processes.py)

```sh
python3 benchmarks/results/carbon-local-2026-12-01/processes.py delugi healthy \
  --checkout "$CHECKOUT" --binary "$SHARED_BINARY" --receipt "$SHARED_RECEIPT" \
  --paper-root "$PAPER_ROOT" --output "$OUT/delugi-healthy"

python3 benchmarks/results/carbon-local-2026-12-01/processes.py raptr silent-first-leader \
  --checkout "$CHECKOUT" --binary "$SHARED_BINARY" --receipt "$SHARED_RECEIPT" \
  --output "$OUT/raptr-silent-first-leader"

python3 benchmarks/results/carbon-local-2026-12-01/processes.py simpleit-mempool missing-data \
  --checkout "$CHECKOUT" --receipt "$SIMPLEIT_MEMPOOL_RECEIPT" \
  --output "$OUT/simpleit-mempool-missing-data"

python3 benchmarks/results/carbon-local-2026-12-01/processes.py mysticeti-c healthy \
  --checkout "$CHECKOUT" --output "$OUT/mysticeti-c-healthy"
```

Use the same command for `simpleit-dispersed` with its own receipt, or `autobahn` with its local release cache. All six adapters expose `healthy` and `missing-data`. Delugi, Raptr and both Simple-IT variants expose `silent-first-leader`. Autobahn and Mysticeti-C expose `finite-process-pause`, which pauses replica 1 five seconds into the input window and resumes it five seconds later. The continuously silent identity is replica 0 for Delugi and replica 1 for Raptr and Simple-IT. Delugi's hook suppresses protocol processing while transport acknowledgements continue. Raptr and Simple-IT stop the process after readiness and before arming the workload. The missing-data hooks select different native payload units. The JSON describes each hook and records its available evidence. [Protocol adapters](../../../scripts/campaign_adapters.py) · [Fault definitions and observations](processes.json)

## Compare the effective settings

| Implementation | Batch and scheduling controls | Timer mapping for Δ = 1,000 ms |
| --- | --- | --- |
| Delugi | Shared dev binary with RocksDB. Up to 128 transactions per batch, 10 ms batch wait, canonical ordering, immediate bundling and predecessor-paced REPORT. Causal trace stride 1 with 500,000 events per replica. | 3,000 ms proposal wait, 7,000 ms catch-up. |
| Raptr | Same shared dev binary with native Quorum Store and shared RocksDB. Batch poll 150 ms, minimum nonempty interval 80 ms, maximum interval 300 ms, minimum optimistic age 30 ms. Signed latency traces up to 500,000 events per replica. | Native multipliers of 4 for leader, 0.1 for partial QC, 2 for fetch and 15 for round sync. Quorum Store proof timeout 10,000 ms. |
| Simple-IT mempool | Variant-specific dev binary, native RocksDB and mTLS. The 65,536 useful-byte target maps to 3,473,408 serialized bytes at this transaction size. Native max batch delay 5 ms. | Round/header and repair 1,000 ms, fast path 500 ms, car timeout 2,000 ms. |
| Simple-IT dispersed | Variant-specific dev binary with native RocksDB, mTLS and coded dispersal. Same native batch/header targets and 5 ms max batch delay. | Header timeout and repair 1,000 ms. |
| Autobahn | Native release primary, worker and application observer. Batch target 500,000 serialized bytes, 32-byte header target, 10 ms native header and batch delay. | Timeout, fast path, car and repair retry all 1,000 ms. |
| Mysticeti-C | Native release binary, native WAL, two leaders and 5 ms ingress wakeup. The DAG determines block formation. | Leader-readiness timeout 1,000 ms. |

Both shared modes retain a 5,000 ms TCP connect timeout, 30,000 ms acknowledgement and frame-read timeouts, 1,000 ms I/O timeout and 100 ms reconnect delay. The native implementations retain their own transports, authenticated encodings, task scheduling and storage. Coded dispersal, validator signatures, metadata and headers all consume bytes beyond the useful transaction byte. The common comparison counts origin-local application materialization. [Resolved adapter settings](../../../scripts/campaign_adapters.py) · [Exact duration, throughput and artifact records](processes.json)

## Reduce the output

Read each cell's `manifest.json`. The common cohort appears in `trial.cohort` for Delugi, `reduction.cohort` for Raptr, `reduction.metrics` for Simple-IT and top-level `cohort` for Autobahn and Mysticeti-C. In-window throughput uses `window.unique_completion_tps`. Total completion counts include the drain. Raptr's native counters in `reduction.populations` distinguish rejected requests from cancellations at the input cutoff. Its common cohort groups both under `rejected` and counts every intended arrival lacking output under `unfinished`. The silent run offered 3,000 requests, cancelled 49 before admission and delivered all 2,951 admissions. [Counts and origin-local latencies](processes.json)

Mysticeti-C verifies each frozen native output against its persisted block sequence and WAL signatures after sampling. Its unshaped healthy trial produced approximately 973,000 block records per validator for 3,000 honest transactions. This offline work affects total runner time and disk use. Each recorded throughput uses the 30-second input window.

For the instrumented healthy pair, this command checks the join against the previously authenticated cohort evidence and reconstructs the proposal cutoffs from the event journals. Each duration uses timestamps from the same process. The midpoint for this comparison is the first containing proposal accepted at the origin. The decomposition in each manifest uses the proposal associated with execution, which can be later for Delugi. The raw event rows make that difference measurable. [Healthy phase report](processes-phase.json) · [Reduction source](../../../scripts/phase_delta_comparison.py)

```sh
python3 "$CHECKOUT/scripts/phase_delta_comparison.py" \
  --delugi "$OUT/delugi-healthy/trial" --raptr "$OUT/raptr-healthy" \
  --output "$OUT/phase-comparison.json" --rows "$OUT/phase-rows.jsonl"
```

### Recheck the original healthy Mysticeti evidence

Replica 3's WAL has nine zero padding bytes at offset 268,435,447. A 353-byte tag-3 entry begins at offset 268,435,456, the next native mapping. The original Python reader interpreted bytes from both mappings as one header. The original manifest retains this failure and its three successful per-replica prefix proofs.

The corrected reader validates short zero padding within the current mapping and then checks the following record normally. The completed audit joined all four proofs. Replica 3 verified 973,084 native signed blocks, 973,074 frozen block checkpoints and 3,000 materialized transactions against its full observer journal. [Corrected audit and original manifest hash](processes-wal-reaudit.json)

The post-run command below uses the frozen workload, checks the original hashes, replays replica 3 from the beginning of its WAL, and binds the resulting proof together with the original three proofs to the four frozen receipts. Run it from this report's checkout against the original unpacked trial. Use a new scratch directory and output filename. [Offline audit source](processes_wal_reaudit.py) · [Padding and corruption tests](../../../scripts/baselines/mysticeti_wal_test.py)

```sh
python3 benchmarks/results/carbon-local-2026-12-01/processes_wal_reaudit.py \
  --raw "$OUT/mysticeti-c-healthy" --scratch "$OUT/replica-3-wal-check" \
  --output "$OUT/replica-3-wal-check.json"
```
