# Delugi healthy throughput on one Mac

Sixteen validators admitted 400 tx/s and delivered 401.6 tx/s over a ten-second measurement window. Every one of the 4,000 measurement-period requests reached verified output during the bounded run. At 40 validators, the initial 40 tx/s point delivered 34.1 tx/s in-window and all 400 requests by collection. These data establish that the real 40-process deployment works on this host. Determining a throughput plateau requires additional offered rates.

| Validators | Offered tx/s | Admitted tx/s | Verified in-window tx/s | Pending at start → end | Measured cohort output | Admission → output p50 / p99 (ms) |
|---:|---:|---:|---:|---:|---:|---:|
| 16 | 40 | 40 | 37.3 | 8 → 35 | 400 / 400 | 282 / 885 |
| 16 | 400 | 400 | 401.6 | 143 → 127 | 4,000 / 4,000 | 317 / 650 |
| 40 | 40 | 40 | 34.1 | 80 → 139 | 400 / 400 | 3,749 / 5,216 |

Throughput counts distinct origin-local, payload-verified contiguous appends in the half-open measurement window. It includes warmup requests that finish during the window. At 16 validators and 400 tx/s, 143 warmup requests completed in-window, leaving the final backlog 16 smaller than the initial backlog. Latency includes only requests scheduled in the measurement window and follows them through drain. The reducer verifies signed workload archives and the native observer receipts and checks the common output prefix across the correct validators. Each sampled point is one run.

## Host and traffic

All validators shared one 12-core, 24 GiB macOS host. They ran native signatures and consensus in independent processes with authenticated loopback TCP. There was no link shaping. The experiment used global open-loop arrivals, a two-second warmup, a ten-second measurement and up to eight seconds of drain, one useful byte per transaction, a 10 ms batch timer, 128 transactions per batch, Δ = 1,000 ms and no injected faults. Both committees used the same 64 MiB frame profile and a 4 GiB outbound accounting limit per node. Transport reserves bytes on enqueue. A first 40-node startup attempt rejected the 1 GiB default before any workload started because one complete frame could exceed the per-peer reservation.

| Validators / offered tx/s | Validator user / system CPU (s) | Other host work (mean equivalent cores) | Peak sampled committee RSS (GiB) |
|---|---:|---:|---:|
| 16 / 40 | 49.22 / 9.70 | 5.20 | 0.75 |
| 16 / 400 | 49.19 / 9.27 | 5.35 | 1.10 |
| 40 / 40 | 43.77 / 14.71 | 4.79 | 1.50 |

Validator CPU is the sum of native process counter deltas at the timed boundaries. Other CPU and committee RSS use five `ps` samples during each measurement window. Other benchmarks accounted for about 1.68 cores on the 40-node run, versus 0.05 and 0.06 cores on the 16-node runs. The reported rates describe these short, contended windows. The signed-core virtual-time experiment in [scale.json](scale.json) answers a separate question about causality under controlled delays.

## Reproduction

This size experiment used an isolated copy of source revision `7fff942a0a1f99c04206c603ee1356d950ac1378` and the [runner patch](capacity-runner.patch). The patch admits supported 3f+1 sizes through 49, selects their existing complete wire profile and makes the watchdog allowance for post-freeze collection configurable. The process runner uses the original wire validation, signatures, protocol transitions and output verifier. The released binary SHA-256 is `1e99b6747c1095cc6e2be8d345e06884a4d2b3b4a2330ab60a2a46e50c829c33`.

From a checkout of that revision in a separate directory, apply the patch and build the native binary with `cargo build --offline --locked --release --bin delugi-replica`. From the repository containing this report, run each selected point in its own directory.

```sh
python3 benchmarks/results/carbon-local-2026-12-01/capacity.py \
    --source /path/to/patched-checkout \
    --binary /path/to/patched-checkout/target/release/delugi-replica \
    --directory results/local/carbon-capacity-20261201/n16-r400 \
    --nodes 16 --rate 400
python3 benchmarks/results/carbon-local-2026-12-01/summarize_capacity.py \
    results/local/carbon-capacity-20261201
```

The runner requires a fresh output directory. [Machine-readable results](capacity.json) include native receipt hashes, per-second completion counts, CPU counters, output checks and exact quantiles. The private local trial archives contain the signed workloads, receipts, logs and ephemeral keys.
