# Integrated Delugi after the December 1 changes

The local comparison uses the shared Delugi/Raptr executable rebuilt from `21203a1` and the three Delugi runs previously recorded at `74ce311`. Each trial starts four independent validators on one macOS host. All protocol and workload command-line settings match across revisions for the corresponding case. The runner, executable, receipt and output paths identify the respective source and artifacts. Each revision contributes one observation per case. [Previous runs](processes.json) · [Current measurements and receipt hashes](updated-processes.json)

| Delugi case | Admitted / completed at `21203a1` | In-window tx/s, previous → updated | Mean admission to append, previous → updated | Window bytes written, previous → updated |
| --- | ---: | ---: | ---: | ---: |
| Healthy | 3,000 / 3,000 | 98.63 → 99.67 | 299.08 → 111.25 ms | 90,591,672 → 147,019,348 |
| Silent first leader | 3,000 / 3,000 | 90.37 → 90.33 | 3,778.46 → 3,774.57 ms | 32,224,166 → 32,418,734 |
| Missing payloads | 3,000 / 3,000 | 99.67 → 99.70 | 113.20 → 110.89 ms | 140,026,384 → 143,255,082 |

Each input window offered 3,000 honest transactions in total, with one useful byte each. All four processes exited cleanly and authenticated their receipts. For all three updated runs, complete traces covered every honest completion, and every correct replica agreed on the full common executed prefix. In the healthy run, mean batch seal to first locally accepted containing proposal was 69.45 ms, compared with 185.41 ms in the prior run. The two single observations leave the source of this variation unresolved. Both executions used unshaped loopback with Δ = 1,000 ms. [Verified per-case evidence and stage means](updated-processes.json)

In the silent-leader run, replica 0 processed zero protocol messages. Replicas 1, 2 and 3 each delivered round 20. In the missing-payload run, producer 0 omitted three BATCH messages and one DATA message addressed to replica 1. The target sent three FETCH messages and had zero pending materializations at freeze. All three correct replicas recorded each of the three fault-authored batch IDs exactly once. The batches contained 192 distinct fixture transactions, bringing their common executed prefix to 3,192. In a separate release-mode test invocation, all 11 fork-focused checks passed, including the signed equivocating-leader test and the indexed-prefix oracle. [Fault evidence and test identities](updated-processes.json)

## Measurement boundaries

In-window throughput counts unique origin-local application completions during the 30-second input interval. The cohort includes all intended requests and tracks additional completions for up to 15 seconds after input ends. The end-to-end latency starts at admission and ends at application append on the originating replica. The six-stage breakdown uses the origin's validation of the specific proposal whose round releases the batch. The healthy proposal journal also measures the first locally accepted containing proposal, which can fall in an earlier round. All durations use a single process's clock. [Execution-associated stage definitions](../../../scripts/latency_decomposition.py) · [First-proposal journal analysis](../../../scripts/phase_delta_comparison.py)

## Reproduce

Use a prepared local checkout of `21203a1773ae336ad2d7dc4dedbec870559fff05`, including the pinned native source, offline Cargo dependencies and matching paper snapshot used by the preset. Copy this report’s `updated-processes.py`, `processes.json` and `processes-phase.json` into `benchmarks/results/carbon-local-2026-12-01/` of that checkout if needed. Use an empty output directory under the checkout and allow local TCP listeners. The build uses the `dev` profile and four compiler jobs. The three workload cases run serially. The fork tests use a separate release target. [Benchmark preset](../delta-wan-2026-11-18/parameters.json) · [Command generator and verifier](updated-processes.py)

```sh
OUT=results/local/carbon-updated-20261201
REPORT=benchmarks/results/carbon-local-2026-12-01
python3 scripts/build_raptr_shared.py build --profile dev --jobs 4 \
  --target "$OUT/target" --output "$OUT/build"
python3 "$REPORT/updated-processes.py" print --directory "$OUT"
python3 "$REPORT/updated-processes.py" run --directory "$OUT"
CARGO_TARGET_DIR="$OUT/fork-target" cargo test --release --offline --locked \
  -p delugi-core --lib --test pipeline_composition fork > "$OUT/fork-tests.log" 2>&1
python3 "$REPORT/updated-processes.py" reduce --directory "$OUT" \
  --output "$OUT/comparison.json"
```
