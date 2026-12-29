# Compact PoA in Delugi

**Keep Zstd-1 as the optimized bandwidth baseline.** In the independent
64-proposal replay, applying compact PoA before Zstd-1 saved 17,488 bytes
out of 1,311,665 (1.33%). The combined mode missed the proposed 10% target.
On the historical corpus it increased traffic by 0.18%. Both compact modes
remain experimental and the default stays `off`.

## Offline results

Each cell counts bytes across one copy of each complete signed proposal,
including the selected encoding's envelope. The input to every arm is
identical. We count all fallback frames. The last column is
$1-\sum B_{\mathrm{PZ}}/\sum B_{\mathrm{Z}}$, so a positive value means
compact PoA saved bytes beyond Zstd-1.

| Signed proposals | Raw (R) | Zstd-1 (Z) | Compact (P) | Compact + Zstd-1 (PZ) | PZ saving vs Z |
|---|---:|---:|---:|---:|---:|
| Historical, 40 | 13,341,077 | 844,638 | 2,382,295 | 846,156 | −0.18% |
| Holdout, 31 replicas, 32 | 4,748,352 | 532,304 | 1,323,932 | 523,542 | 1.65% |
| Holdout, 50 replicas, 32 | 11,085,564 | 779,361 | 2,026,037 | 770,635 | 1.12% |
| **Holdout, all 64** | **15,833,916** | **1,311,665** | **3,349,969** | **1,294,177** | **1.33%** |
| Maximum diversity stress, 2 | 608,744 | 138,953 | 422,037 | 139,959 | −0.72% |

P removed 78.84% of the raw holdout bytes. Z alone removed 91.72%.
PZ produced smaller frames than Z on 49 of 64 holdout proposals. The
saving was 2.97% in bootstrap rounds 1–3 and 0.89% in rounds 4–8 with
HISTORY3. Each holdout profile has eight rounds. The workloads cross two
committee sizes, two delay schedules and two input rates (200 and 3,200
transactions/s). These rates describe the virtual input schedule.
The two separate stress proposals use a different complete prefix at
every observer for every producer.

The primary [unified measurements](fixtures/compact-poa/unified.csv) use
the Delugi subset of `core/build/Cargo.lock` with Zstd 1.5.5. The
[standalone measurements](fixtures/compact-poa/root.csv) use `Cargo.lock`
with Zstd 1.5.7 and yield 1.34% incremental holdout savings. For each build,
the 40 historical proposal hashes, canonical lengths and Zstd-only sizes
match the archived qualification. All 106 inputs in each replay fit the
4 MiB Zstd cap in both representations and no mode fell back. A separate
boundary test covers large opaque input outside that cap.

### CPU time

Median of per-proposal mean thread CPU times in microseconds on the holdout,
with the unified dependency versions. Each proposal gets one warm-up and
20 timed calls per policy, rotating the first policy. The leader encodes
once before fan-out. Each receiver decodes its own copy.

| Operation | R | Z | P | PZ |
|---|---:|---:|---:|---:|
| Encode | 102 | 152 | 433 | 466 |
| Decode | 119 | 258 | 78 | 85 |

The combined mode spends more CPU at the sender and less at each receiver.
Its sender checks the reconstructed message before transmission. The existing
Zstd-only receiver reserializes the canonical message as part of decoding.
The measurements include those checks. Full validation of the header,
history, observations and availability proof is separate and remains
mandatory. One fresh-cache check per proposal took a median 5.58 ms.
These local macOS arm64 measurements exclude queueing, network transport,
retries and transaction execution. No end-to-end latency claim follows.

## Encoding and scope

Set `--proposal-compression` consistently on all replicas. The option is
independent of compact VOTE. All other messages retain their usual format.

| Mode | Policy |
|---|---|
| `off` | R sends the original canonical message. |
| `zstd-1` | Z runs bounded Zstd-1 on R and falls back to R. |
| `poa-v1` | P sends the structured frame if strictly shorter than R. |
| `poa-v1+zstd-1` | PZ attempts bounded Zstd-1 on the structured body before comparing sizes. If this fails to save space, it uses P's policy. It never tries Z as a competing candidate. |

The [codec](../core/delugi/src/compression/poa.rs) preserves the leader
header, descriptor, history and base authentication. It stores the ordered
pool's signer IDs and signatures once per row. Within each producer column,
a dictionary identifies complete checkpoints, including both roots. Each
row's choice uses $\lceil\log_2 u_k\rceil$ packed bits for $u_k$ distinct
values. A single-entry dictionary needs no assignment bits. The base link
appears once and a packed bitmap identifies the actual supporting rows.
Selected dictionary entries imply the proof slots. Equal endpoints can
share a proof while every selected signer still counts separately. The
original target and tip determine which direction to check for idle chains.

Let $m$ be the number of rows and $U=\sum_k u_k$. This representation uses
$O(\kappa(n+U)\log T_r + m\sum_k\lceil\log_2 u_k\rceil + mn)$ bits per
constructor proposal. With $U/n=O(1)$, the packed terms sum to $O(n^2)$
because $\lceil\log_2 u_k\rceil\le u_k-1$. Thus the representable structured
proposal costs $O(\kappa n\log T_r+n^2)$ bits. Arbitrary diversity or
forced raw fallback retains the $O(\kappa n^2\log T_r)$ upper bound.
Multicasting adds a factor of order $n$.

The sender falls back to raw for any proposal whose original witness order
or proof bytes cannot be reproduced. A receiver authenticates the enclosing
transport first. The `POA1` envelope contains a one-byte format tag and
a four-byte little-endian length for the final canonical message. Bundles
charge this length against the original budget. The optional inner Zstd
frame has separate window, block and expansion limits. Malformed compact
input fails decoding. Reconstructed proposals go through the existing
signature, hash, history and $Q$ checks. No signing context, quorum, timer,
progress rule or retrieval step changes.

## Reproduce

Use Linux or macOS with Python 3.12+, a local stable Rust toolchain and
cached dependencies for both locks. The recorded runs used Rust 1.92.0.
The [fixture guide](../scripts/poa_fixtures/README.md) describes the
pinned generator, commit checks and network schedules. Use a fresh
scratch directory for each replay.

```sh
WORK=$(mktemp -d)
python3 -B scripts/poa_fixtures.py "$WORK/fixtures" --work-dir "$WORK"
python3 -B scripts/poa_replay.py "$WORK/fixtures" "$WORK/unified"
python3 -B scripts/poa_replay.py "$WORK/fixtures" "$WORK/root" --lock root
```

Each replay writes `measurements.csv` and `report.json`. Match rows by
SHA-256. Compare byte counts within a single build. The CSV records
per-component bytes, actual forms after fallback, cap eligibility,
per-call CPU nanoseconds and a separate cold validation sample. The
summary separates stress, bootstrap, committee size and each schedule.
Use the full holdout for the adoption decision.
