# Certified-only Aptos+ on the pinned upstream implementation

Ten independent Aptos validators ran the native Jolteon* round manager, order votes, and Quorum Store availability proofs. They replayed the same 1,500 signed transactions and per-request planned arrival times as the ten-replica Raptr comparison. At honest origins 2–9, the healthy case delivered 1,094 requests in 15 seconds and the rotating-withholding case delivered 1,186. The eight origins offered 1,200 requests. One run per case on the shared local host supports a protocol-path check. The higher observed rate in the rotating case does not establish a benefit from withholding. [Compact evidence and raw-file digests](aptos-plus.json) · [Raptr comparison](raptr-variants.md)

| Measurement | Healthy | Rotating producers 0 and 1 |
|---|---:|---:|
| Unique first appends at honest origins during input | 1,094 / 1,200 | 1,186 / 1,200 |
| Honest-origin useful throughput | 72.93 tx/s | 79.07 tx/s |
| Honest-origin first appends through a six-second drain | 1,115 / 1,200 | 1,200 / 1,200 |
| First appends at all origins through drain | 1,390 / 1,500 | 1,339 / 1,500 |
| Quorum Store proof references in proposer pulls, including drain | 1,129 | 896 |
| Inline batches in proposer pulls | 0 | 0 |
| Order votes added across validators, including drain | 10,982 | 35,310 |
| Restricted initial batch sends | 0 | 106 |
| Aggregate replica TCP writes near the input window | 29.34 MB | 64.17 MB |

The healthy run's longest verified transaction sequence contained all 1,500 requests. Two validators reached shorter prefixes of 1,243 and 648 requests by the drain cutoff. During rotation, every validator materialized the same 1,339-request sequence, including all 1,200 requests from the eight persistently honest origins. Of the scheduled selective broadcasts, 56 came from producer 0 and 50 from producer 1. Each went to its creator and the next actual elected proposer, deduplicated if they coincided. The full committee continued to vote, certify, and repair. The native release's proposer election is retained. Its consensus-only database reports stale leader history. [Native source changes](../../patches/raptr-aptos-plus.patch)

## Measurement boundaries

The client issued one HTTP submission per signed transaction. The recorded common-node plan staggered origins by 10 ms and each individual origin by 100 ms. Each transaction carried one useful byte and occupied 280 bytes in native signed BCS encoding. Mean, p95 and maximum issue lateness were 3.20, 5.33 and 9.13 ms healthy and 2.66, 5.04 and 5.90 ms during rotation. HTTP acknowledgments include the time to hand the transaction to the native ingress service. All 1,500 were admitted in both runs.

Jolteon* supplies its ordered block path and native order certificate. The output worker checks contiguous block ancestry, resolves each certified payload with the native Quorum Store reader, verifies the native transaction signature, and records the first occurrence of each signed-transaction digest. The throughput endpoint is its first verified append on the transaction's own validator. The local files contain observer timestamps and digests. Cryptographic authentication covers consensus votes, Quorum Store evidence, and user transactions during the run. The full-node output logs use ordinary local file hashes. Aptos VM execution is outside this endpoint.

The pinned consensus-only node starts Raikou by default. Its dummy execution client calls the ordering callback without resolving transaction bytes, and the native Quorum Store getter returns a separate empty vector on the certified path despite constructing the payload. The opt-in adapter selects the existing Jolteon* core, enables the genesis order-vote configuration, reads those already-reconstructed transactions, and passes commit notifications to Quorum Store. The accepted native encodings are the two proof-only types and the hybrid wrapper with an empty inline list. The runner requires zero inline batches and evidence that order votes and proof references occurred. [Pinned release](https://github.com/aptos-labs/aptos-core/tree/a4c98047cf8aeae3571168d02fb7e343140d2948) · [Runner and reduction](../../../scripts/baselines/aptos_plus_local.py)

The reducer reproduced the counts from the process logs and checked overlapping output sequences for every replica. It used the saved absolute cutoff for rotation. The healthy run retained its live counts and monitoring timestamps. Across the full inferred 164.34 ms range for its start time, replay gives exactly 1,094 in-window and 1,115 through drain. TCP snapshots finished up to 373 ms late healthy and 362 ms late during rotation. The reported traffic includes protocol framing at the native TCP stream boundary. Each proof-reference occurrence counts separately, including repeated pulls. [Per-replica measurements](aptos-plus.json)

## Reproduction

Use a fresh output directory with the pinned Aptos Git source, Rust 1.78.0, and offline Cargo cache available to the shared build tooling. The input archive must be a completed, authenticated ten-replica shared Raptr trial containing the signed planned-input and timing journals. The following commands run from the Delugi repository root.

```sh
pilot_dir="$PWD/results/local/aptos-plus-reproduction"
input_archive="$PWD/results/local/carbon-raptr-policies/trials2/native-healthy"
python3 scripts/baselines/aptos_plus_local.py build "$pilot_dir"
RAPTR_LOCAL_BASE_PORT=29200 "$pilot_dir/target/debug/aptos-plus-genesis" create "$pilot_dir/swarm10" 10
for scenario in healthy rotation
do
  python3 scripts/baselines/aptos_plus_local.py run "$pilot_dir/matched-singletons-$scenario" \
    --swarm "$pilot_dir/swarm10" --workload "$input_archive" \
    --binary "$pilot_dir/target/debug/aptos-node" --scenario "$scenario" \
    --nodes 10 --rate 100 --per-origin 150 --drain 6
done
python3 scripts/baselines/aptos_plus_local.py summarize "$pilot_dir" \
  --input-archive "$input_archive" --output "$pilot_dir/aptos-plus.json"
```
