# Commit Moonshot local evaluation

The [paper, §II](https://arxiv.org/pdf/2401.01791v2#page=3) leaves
transaction distribution open, subject to retry and deterministic output.
The [DSN experiment, §VI](https://dsn2024uq.github.io/Proceedings/pdfs/DSN2024-6rvE3SSpzFYmysif75Dkid/410500a470/410500a470.pdf#page=9)
modified the Jolteon implementation in the
[Narwhal-HotStuff branch](https://github.com/facebookresearch/narwhal/blob/ca1a173eefd46924f5548aa6c1e9534a3f867b42/hotstuff/src/proposer.rs#L144-L158).
The authors removed Narwhal and the client process and generated the payload
at proposal construction. Both timed adapters here measure admission through
verified output at the submitting replica. Keep this distinction when
comparing with published latency.

The default `local` policy lets an origin select its own pending requests.
The `shared` policy forwards admitted requests to every other validator and
keeps the full payload in the proposal. This has the broad structure of
the pre-Quorum Store mempool described in
[AIP-26](https://github.com/aptos-foundation/AIPs/blob/1b07e9943b91b960a1b95b4f6440a7650b5da19c/aips/aip-026-quorum-store.md#L35-L57).
Neither mode implements Aptos Quorum Store. A certified variant would need
separate reporting of batch custody, proof collection, digest proposals,
retrieval and verified materialization. The
[optimistic variant](https://github.com/aptos-foundation/AIPs/blob/1b07e9943b91b960a1b95b4f6440a7650b5da19c/aips/aip-106-baby-raptr-optimistic-quorum-store.md#L38-L44)
also changes voting eligibility.

## Long local runs

Run from the checkout root with a fresh private directory outside the
checkout in `$WORK`. Each invocation creates its own output directory.
Choose an aggregate `RATE` of 20000 or 50000 for this comparison.

```sh
umask 077
python3 scripts/build_moonshot_counterpart.py --output "$WORK/release"
python3 scripts/run_moonshot_local.py \
  --source-build-receipt "$WORK/release/build-receipt.json" \
  --output "$WORK/shared-$RATE" --nodes 31 --rate "$RATE" \
  --duration-ms 30000 --drain-ms 5000 --useful-bytes 25 \
  --case healthy --delta-ms 2000 --max-block-bytes 1048576 \
  --replica-summary --dissemination shared --forward-interval-ms 50
```

Build once. Use a separate output path and replace the last line with
`--replica-summary --dissemination local` for the control. Run sequentially.
These commands use loopback, zero injected delay and no bandwidth cap.
The configured Δ feeds the protocol timers. It does not impose link delay.

The optional `--replica-summary` mode is restricted to a healthy committee
with a 5 s maximum adaptive drain. Every validator still writes the full
signed archive. The controller verifies every observer and checks ordered
prefix agreement before pooling exact origin distributions. Since the local
processes share a monotonic clock, the reducer also checks the earliest
observation of each committed block against admission of every included
request. This cross-process check applies only on the same machine.
Without the option, local runs retain their SQLite analysis and its extra
per-observer tables. Large runs require disk space for all journals even
with replica summaries. Keep trial keys private.

Read input-window output from `reduction.cohort.window.unique_completion_tps`
and the ten equal intervals from `reduction.cohort.window.stability`.
Report `unadmitted` and `admitted_unfinished` separately. The population
for `admission_to_output` includes unfinished admissions. For a censored
percentile report its lower bound explicitly. Stage means only describe
completed requests with observed boundaries. Inspect `output_gaps` and
`reduction.traffic` for stalls and per-observer transport counters.
