# Offline proposal compression checks

Use the same [bounded codec](../shared/proposal-codec/src/lib.rs) for each
canonical message. Run the [meter](../shared/proposal-codec/examples/wire_savings.rs)
with the lockfile of the target build. The root and unified workspaces may
select different Zstandard versions. Record the lockfile hash, codec source
hash and build profile alongside measurements.

## Collect and run

Keep the corpus private, outside the checkout. Use one serialized protocol
message per file, before transport framing and after the protocol has produced
any signed contents. Arrange files as `protocol/series/*.bin`. Separate message
types, committee sizes, payload distributions, and distinct workload settings.
Never include key files, credentials or entire journals. Authenticate and replay
the messages with the protocol's native verifier before using them as evidence.
The meter checks byte equality only.

From the repository root, set `WORK` and `CORPUS` to absolute external paths.
Use a new destination for each run.

```sh
cargo +stable test --locked --offline --release -p shared-proposal-codec \
  --target-dir "$WORK/target" --example wire_savings
cargo +stable build --locked --offline --release -p shared-proposal-codec \
  --target-dir "$WORK/target" --example wire_savings
python3 -B scripts/counterpart_compression.py \
  --probe "$WORK/target/release/examples/wire_savings" \
  --input "$CORPUS" --output "$WORK/measurement"
```

For the unified graph, run the Cargo commands from the prepared workspace
using its existing Cargo home, compiler settings and target directory. Run the
Python driver from the repository root with the unified meter path.

## Read the output

* `samples.csv` records the SHA-256, lengths, codec selection and local encode
  and decode times per sample. The meter rejects malformed records and inputs
  above 64 MiB. Messages over the codec's 4 MiB bound remain raw. A compressed
  result must decode to the exact input and be smaller. No dictionary or
  cross-message history is used.
* `series.csv` includes all fallbacks and computes the percentage saved as
  100 × (1 − total selected bytes / total original bytes). The two medians
  describe individual messages. Median decode time includes compressed frames
  only. Treat these timings as local diagnostics.
* `wire_bytes` covers the selected message body. Exclude the meter's own length
  prefix. Account separately for protocol wrappers, authentication, ACKs,
  retransmission, fan-out and transport overhead during a live trial. Do not
  infer network utilization or end-to-end latency from a fixture distribution.

## Comparable message boundaries

| Protocol | Candidate unit | Separate controls |
| --- | --- | --- |
| Raptr | Native BCS proposal, including batch metadata and quorum proof | Report optimistic versus proof-backed descriptors. Compare Aptos LZ4 and Zstandard on the same outer BCS envelope. Keep Quorum Store batch traffic separate. |
| Simple-IT Mempool | Opt-RBC cut proposal | Keep threshold lane proofs and batch payloads separate from signature-free ordering. |
| Simple-IT Dispersed | One recipient's encoded shard and Merkle proof | Include parity shards and raw fallbacks. Compressing a reconstructed block changes the boundary. |
| Autobahn and BLIP | Authenticated PREPARE request | Separate requests with and without tickets. Vary the overlap of the certified and proposed tips. Preserve signature checks and the fast-path policy. |
| Commit Moonshot | Signed optimistic, normal or fallback proposal | Report each path separately. Distinguish high-entropy payloads from repeated synthetic transaction bodies. |
| Mysticeti-C | Serialized network block | Report parent count and payload entropy, including empty blocks. |

Payload generators that repeat a small digest or periodic sequence can
dominate compression ratios. For payload-bearing protocols, regenerate and
sign same-length high-entropy controls. Keep compression off for the common
uncompressed comparison until separately labeled live trials qualify each
transport. The offline meter does not change any protocol or campaign setting.
