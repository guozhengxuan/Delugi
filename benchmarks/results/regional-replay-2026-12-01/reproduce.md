# Reproducing the four-region delay replay locally

Both protocols use the retained macOS executable for revision `6e49f91`, SHA-256 `4e7ceeb1872ae8eba86e850b81f9f8b6ee50301de52d24cf8403dda59d64d06a`. This is the November build used to verify the cloud artifacts locally. The November validator processes ran the Linux release from the same source. The replay runs four independent macOS processes with local storage, one protocol and fault configuration at a time. Protocol messages, votes, batch proofs, timers and output verification run inside those processes. [Original parameter file](../delta-wan-2026-11-18/parameters.json) · [November experiment](../delta-wan-2026-11-18/README.md)

Each run offers 100 honest requests per second across the committee for 30 seconds. Each request carries one useful byte. The drain allowance is 15 seconds, Δ is 1,000 ms and each protocol uses its original batching settings. The silent replica is Delugi's Singapore leader 0 or Raptr's Frankfurt leader 1, following the original placement.

## Link model and calibration

Each link's one-way propagation time is one quarter of the sum of the median RTTs measured in its two directions. A ping RTT does not identify asymmetric one-way delays. The replay uses fixed propagation and an independent shared 20 Mbit/s egress budget at each validator. Data and the return traffic on existing TCP streams consume their respective sender budgets. It reproduces the six measured path lengths and host bandwidth limits. Real WAN jitter, IP/TCP headers and retransmissions, four separate CPUs, and Linux scheduling are outside this userspace model. [Source RTT measurements](../delta-wan-2026-11-18/network-matrix.json) · [Delay proxy](../../../scripts/run_tcp_delay.py)

| Configured one-way delay (ms) | Singapore | Frankfurt | London | Seoul |
|---|---:|---:|---:|---:|
| Singapore | 0 | 79.50 | 91.00 | 32.20 |
| Frankfurt | 79.50 | 0 | 6.975 | 97.25 |
| London | 91.00 | 6.975 | 0 | 111.00 |
| Seoul | 32.20 | 97.25 | 111.00 | 0 |

A one-byte echo visited all 12 directed routes. After warm-up, shaped median RTTs ranged from 15.88 to 223.88 ms. Subtracting direct-loopback latency gave an excess above each configured RTT of 0.81–1.92 ms. Two concurrent 1.25 MB streams from Singapore to distinct destinations both returned their full echoed contents in 1.068 seconds, including propagation. Serializing those bytes at the shared source limit alone takes 1.000 second. [Measured calibration](calibration.json) · [Calibration driver](calibrate.py)

Delugi advertises a different peer listener to each sender and retains the replica's original local bind address. Raptr signs the common configuration. A macOS process-local socket adapter therefore maps each replica's three outbound loopback peer ports to its three listeners while preserving the signed config. The proxy forwards the original byte streams in order. The controller and observer remain local. The BATCH, PROPOSE, QC vote and CC vote event timestamps provide a separate check on the Raptr routes. [Per-route measurements](raptr-routes.json) · [Delugi driver](replay_delugi.py) · [Raptr driver](../../../scripts/run_raptr_regional_replay.py) · [Raptr loopback adapter](../../../scripts/raptr_loopback_routes.c)

## Commands

The original private artifact catalog, native binary and build receipt are required. On the development Mac use a fresh destination for the raw output. The source snapshot contains the original validator and driver and binds the unchanged native dependency tree to the original receipt.

```sh
report=benchmarks/results/regional-replay-2026-12-01
raw=results/local/regional-replay-repeat
pin=6e49f91b123df4ffd4ca521fbd15d8444ac63cb8
aptos=a4c98047cf8aeae3571168d02fb7e343140d2948
original=results/local/delta-wan-20261118
binary="$original/verifier-target/debug/raptr-shared-node"
receipt="$original/verifier-build/build-receipt.json"
scratch=$(mktemp -d)
source_tree="$scratch/source"
mkdir -p "$raw" "$source_tree"
git archive -o "$scratch/pinned.tar" "$pin"
tar -xf "$scratch/pinned.tar" -C "$source_tree"
mkdir -p "$source_tree/$original" "$source_tree/core/raptr/.native-deps"
cp -cR "$original/verifier-build" "$source_tree/$original/"
cp -cR "core/raptr/.native-deps/$aptos" "$source_tree/core/raptr/.native-deps/"
rustc "$report/clock_probe.rs" -o "$scratch/clock-probe"
"$scratch/clock-probe" 600 > "$raw/host-clock.tsv" &
probe_pid=$!
sleep 2
python3 "$report/calibrate.py" --output "$raw/calibration.json"
for workload in healthy silent-first-leader
do
  python3 "$report/replay_delugi.py" --source "$source_tree" --binary "$binary" \
    --receipt "$receipt" --output "$raw/delugi-$workload" --case "$workload" || exit 1
done
for workload in healthy silent-first-leader
do
  python3 scripts/run_raptr_regional_replay.py --source "$source_tree" \
    --output "$raw/raptr-$workload" --case "$workload" || exit 1
done
sleep 2
kill "$probe_pid"
wait "$probe_pid" || true
```

The reducer joins transactions and proposals across the four journals using their signed identities and reconciles individual stages to verified output. Write the new summaries alongside the raw replay.

```sh
mkdir -p "$raw/summary"
for protocol in delugi raptr
do
  for workload in healthy silent-first-leader
  do
    python3 "$report/analyze.py" --raw "$raw" --protocol "$protocol" --case "$workload" \
      --output-dir "$raw/summary" || exit 1
  done
done
python3 "$report/raptr_routes.py" --raw "$raw" --output "$raw/summary/raptr-routes.json"
python3 "$report/compare.py" --source-dir "$raw/summary" --output-dir "$raw/summary"
benchmarks/.cache/aliyun-python/bin/python "$report/plot.py" \
  --source-dir "$raw/summary" --output-dir "$raw/summary"
```
