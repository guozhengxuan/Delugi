# What availability amortization cost in two local implementations

Four validators on one Mac processed 100 scheduled requests per second for 30 seconds, with one useful byte per request, a 15-second drain, and Δ = 1,000 ms. Each healthy protocol completed all 3,000 admitted requests. We checked all four output ledgers. Both implementations used their own batching defaults. Delugi ran the integrated debug binary with RocksDB and per-operation timing enabled. Autobahn ran the pinned native release with its crypto meter enabled. Cross-protocol CPU times and latencies therefore include implementation and build differences. [Measurement data](process-costs.json)

| Healthy measurement | Delugi | Autobahn |
|---|---:|---:|
| Distinct materialized batches | 2,627 | 2,999 |
| Objects carrying availability evidence for these outputs | 562 releasing rounds | 2,999 nonempty lane headers |
| Signatures associated with those objects | 562 REPORT + 2,248 OBS | ≥5,998 lane-header signer pairs |
| All protocol or native signing calls in the input window | 19,844 | 70,524 |
| Stream bytes written in the input window | 72,896,234 | 54,871,768 |

Delugi signed observations once per replica per releasing round. Each such round released an average of 4.67 distinct batches. For Autobahn we joined the materialized worker batches to their lane headers at every observer and checked that a successor extended each header at the next height. The native successor requires a certificate with at least two distinct signers at four validators. This gives a lower bound for signatures covering these headers. This pinned implementation stores ordinary Ed25519 signatures. The table counts work associated with released data separately from all calls during the timed window.

Delugi's protocol signing and verification consumed 2.27 and 17.52 thread-CPU seconds. Its separate transport data and ACK authentication counters are in the JSON. Availability construction consumed 3.49 thread-CPU seconds. Prefix-proof building and checking consumed 1.36 and 7.70 seconds across all callers. These instrumentation scopes can nest. Autobahn's native counters measured 1.35 seconds signing, 3.42 verifying individual signatures and 1.28 verifying batches. Its stream ledger includes primary–worker traffic within validators. Delugi recorded 57.54 MB of evidence and control, 14.75 MB of transport overhead and 0.61 MB of payload traffic. Amortization reduced the number of availability signatures associated with this output. It did not yield lower total measured traffic here.

## Delugi recovery with the retained custody index

| Case | Verified timed requests | In-window goodput (tx/s) | Admission → verified output p50 / p99 (ms) |
|---|---:|---:|---:|
| Healthy, cost meter enabled | 3,000 / 3,000 | 99.60 | 277.68 / 1,435.51 |
| Selective omission, meter disabled | 3,000 / 3,000 | 97.80 | 642.64 / 1,414.86 |
| Persistent first-leader silence, meter disabled | 3,000 / 3,000 | 90.37 | 3,922.26 / 7,143.01 |

In the omission cell the sender suppressed three original BATCH messages and one DATA response to the designated recipient. All 3,192 transactions, including 192 fault-fixture transactions excluded from goodput, appeared in the common output. With validator 0 silent, all three honest replicas reached delivery round 20. The cells were run once on a shared development host.

With the private process archives present, regenerate the tables' source data from the repository root.

```sh
report=benchmarks/results/carbon-local-2026-12-01
python3 "$report/process-costs.py" \
  --delugi results/local/carbon-retained-custody-20261201 \
  --autobahn results/local/carbon-autobahn-crypto-20261201-loopback \
  --output /tmp/delugi-process-costs.json
cmp /tmp/delugi-process-costs.json "$report/process-costs.json"
```
