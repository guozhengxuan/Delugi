# Authenticated Simple-IT Mempool experiment

Use the native unified build and pass `--threshold-signatures` to
`scripts/run_simpleit_local.py --variant simpleit-mempool`. Use a separate
output directory and label this arm **Simple-IT Mempool + threshold BLS**.
Omitting the flag keeps the signature-free voting rules and the original
bincode vote lengths. Both arms use the corrected eligibility checks,
authenticated channels and signed workload records. Dispersed does not
accept this flag.

To isolate the dissemination layer, pass both `--threshold-signatures` and
`--threshold-lanes-only`. Label this arm **Simple-IT Mempool + lane BLS**.
This requires the same lane shares, interpolation and group verification,
and keeps the native signature-free CutVote, CutCertificate and DECIDE
layouts. The scope is bound to the signed workload configuration. The
runner requires successful threshold operations for lane support and
advancement on nonempty trials, and rejects any BLS DECIDE work in this
arm. The offline decision transcript then contains channel-authenticated
tallies with no ordering proofs.

The [paper, §5](https://arxiv.org/pdf/2606.14404#page=14) deliberately
uses a signature-free dissemination variant. The extra proof work here is
an experimental control. Its performance should be reported separately
from the authors’ protocol.

The build applies `mempool.patch` to the witnessed, hash-checked sources
after materialization. The optional implementation shares the unified
Autobahn crypto crate, the pinned BLS12-381 library and a single lockfile.
`sources.json` pins both sides of every modified file plus the added module.

## Starting the unified Mempool profile

Both signature modes bind their primary and worker listeners before publishing
the readiness record. The controller still chooses the future input epoch
after every required readiness record is present. Each primary uses that
existing interval to initiate mutually authenticated TLS connections on
the same reliable senders that will carry its first broadcast. A missing
peer never delays the epoch. No synthetic headers or requests prime the
protocol. Receivers release frame processing and ACKs only after the local
observer starts. Silent replicas remain stopped before arm.

The signed `traffic.startup` record includes the peer count, successful
first handshakes before the epoch, observer initialization time, FIFO
capacity and first batch and rejection times. An absent batch or rejection
has a null timestamp. Pre-epoch TLS bytes count toward total socket traffic.
The measurement counters still use the original per-operation time filter.
At 6,250 arrivals/s per origin, a 4,096-entry FIFO absorbs about 655 ms
without a drain. A first-turn delay can therefore dominate a short trial.

## Healthy reference

The integrated source derives from the [failure build](https://github.com/qyu100/Simple-IT/tree/e9235246880486439265cf86f13fae0ed99e62c0).
The authors' [healthy proposer](https://github.com/qyu100/Simple-IT/blob/164c139d375bb958b41f59b6e6ca5e06ac2f2fe9/primary/src/proposer.rs#L81)
generates payload when its parent becomes available. Our proposer drains
the timed FIFO at that point. The [healthy aggregators](https://github.com/qyu100/Simple-IT/blob/164c139d375bb958b41f59b6e6ca5e06ac2f2fe9/primary/src/aggregators.rs#L35)
apply the optimistic threshold to local header advancement and the quorum
threshold to cut formation. The integrated profile uses a quorum for local
advancement and the larger of the two thresholds for cut formation. At
n=16 those local/cut counts are 12/11 upstream and 11/12 here. At n=31
they are 25/21 and 21/25. Both use a quorum for DECIDE. The integrated
proposal eligibility and local vote support checks separately enforce
2f+1 and f+1 batch votes as described in §5.

These are separate profiles. A healthy trial alone cannot demonstrate
equivalence to the [paper's local safe-delivery condition](https://arxiv.org/pdf/2606.14404#page=7).
In particular, both artifacts process forwarded cut certificates. A
committee tally on such a certificate does not itself demonstrate that
the receiver has locally delivered the proposal.

## What the primary verifies

The benchmark dealer writes a fresh public key set and independent private
shares for each validator. Only that validator's share path is passed to its
primary. The public polynomial degrees and the signer's sorted committee
index are checked on load. The workload configuration binds the public
commitments by SHA-256 and is itself bound by the final signed receipt.
Autobahn and Simple-IT reject one another's key schemas.

| Statement | Threshold key | When interpolation and final verification are required |
|---|---|---|
| Origin, height and header ID | ⌊n/3⌋+1 | Native block certificate for a remote lane |
| Same lane statement | n−f | Local lane advancement and selection at n=3f+1 |
| Same lane statement | 2f+1 | Separate selection threshold when n−f differs |
| Round and cut ID | n−f | Cut certificate |
| Round and decided cut ID | n−f | DECIDE quorum |

Cut support still requires f+1 distinct verified batch voters. When n is
divisible by three the native block certificate requires one more vote.
For example, at n=6 the support, remote certificate, tip selection and
local advancement counts are 2, 3, 3 and 5 respectively.

Every input share is checked against its claimed signer. Distinct domain
tags separate lane, cut and DECIDE statements. Interpolation reuses the
immutable local share-verification marker. A successful combination requires
verification under the group public key. Only the combined certificate
travels with a cut. The existing native voter-name list is preserved for
tallying. The group signature establishes the threshold, not the identities
of those names. At 50 members the native cut constructor still waits for
40 votes and the verifier requires 34. The benchmark key proves 34.
Timeout and timeout-accept traffic retains the original channel
authentication. This experiment does not add a new fallback protocol.

The runner records `signature_mode`, `threshold_public_sha256` and
`threshold_metrics`. Shared counter names reflect the backend. Read the
included `phase_mapping` field. In particular, `prepare` covers distinct
lane and cut statements and `fast` denotes the separate selection key
at 50 members. The snapshots count successful live operations and are
lower bounds. Offline verification rechecks the signed observer file
hashes, cut certificates and individual DECIDE shares. Lane aggregation
is enforced by the live eligibility path. Lane votes are not archived
individually. Keep the public commitments next to the observer directories
for replay and exclude the private-key directories from evidence bundles.

## Concurrent lane verification

The pinned author code broadcasts lane votes and handles them in the same
primary loop as ordering traffic. The experimental threshold profile adds
pairing checks to that path. With 50 members each vote carries three shares
for availability (17), selection (33) and advancement (34). This applies
even when ordering itself is signature-free.

### Why the Autobahn cost differs

At 50 members, consider one new lane header and assume all eligible
replicas vote, all votes arrive once and every ballot is processed.
The following counts describe lane work only. They exclude ordering,
payload distribution, retransmission and group verification.

| Per header | Standard Autobahn, ride-sharing off | Simple-IT with threshold lanes |
|---|---:|---:|
| Voters, including the author | 34 | 50 |
| Remote destinations per voter | 1 for remote voters, 0 for the author | 49 |
| Remote vote deliveries | 33 | 2,450 |
| BLS shares on each vote | 1 | 3 |
| BLS shares delivered remotely | 33 | 7,350 |
| Combinations with all ballots processed | 1 | 101 |

Autobahn [skips f voters on pure lane headers and unicasts the rest](../../autobahn/profiles/normal/primary/src/core.rs#L435-L517).
The author combines at 17 votes and carries the certificate in its next
header. Peers still verify certificates, and Prepare and Confirm have
their own costs. Switching off the ordering fast path retains this
dissemination rule.

Simple-IT [broadcasts the votes](../mempool/primary/src/core.rs#L400-L423)
so each primary can evaluate support for a cut and eligibility of lane
tips. The [experimental BLS adaptation](auth.rs#L279-L365) adds one
17-share and one 33-share combination at each of the 50 primaries and
one 34-share combination at the origin. These are traffic and operation
counts for a complete wave. They do not predict a latency ratio. Measure
actual completions with the per-role histograms. Avoid dividing counters
from a stalled run by the number of planned headers.

### Receiver scheduling

The receiver first binds the author to the authenticated connection.
Threshold lane votes then acquire a permit shared by all connections at
the primary. The limit is the detected CPU count minus one, clamped to
1–3. A four-vCPU host therefore allows three concurrent remote vote checks.
The socket task awaits its own check before reading another frame. A
cancelled task cannot release the permit of an active blocking job.
Invalid votes are discarded. The original bounded channel still carries
checked votes to the primary, which checks each vote again before updating
its ballots. The existing in-memory proof marker avoids duplicate pairings.
Local votes follow the primary's existing path. Signature-free lane votes
skip the verifier pool entirely.

Once a header is sent the proposer waits for a valid parent. An expired
header delay used to remain ready on every poll while waiting. Expiry now
fires at most once per header. It cannot authorize a proposal or advance
the height. The ordering timeout is unchanged.

Each threshold primary includes the following wall-clock histograms in
its signed observer report. The first timestamp follows frame decoding
and TLS peer binding. Time in the sender, TCP buffers and unread frames
on that connection precedes this timestamp.

| Histogram | Measured interval |
|---|---|
| `lane_vote_queue` | Capacity request to the start of the blocking job |
| `lane_vote_permit` | Capacity request until the receiver resumes with a permit, including wake-up delay |
| `lane_vote_dispatch` | Submission preparation through the start of the blocking job |
| `lane_vote_verify` | Successful remote membership and share checks |
| `lane_vote_resume` | End of a successful check until the receiver resumes, before forwarding to the primary |

The permit and dispatch intervals explain the queue interval. Their sample
counts may differ at cancellation or freeze. An invalid vote can contribute
waiting time without a successful check. The verification interval overlaps
`availability_verify_share`. Intervals on different workers run concurrently.
Do not add these means to transaction latency. Older reports contain only
the queue and verification histograms. A high mean wait alone gives no
information about the growth of the queue over time.

### BLS operation timing

The shared threshold backend reports one histogram per phase and primitive.
For the lane-only profile, `availability_*` covers block support and
`prepare_*` covers lane advancement. At 31 members, the advancement proof
also serves as the selection proof. A distinct selection proof uses
`fast_*` when required by the committee size. The lane-only profile never
performs ordering BLS work. In the separate fully authenticated variant,
`prepare_*` can also include cut work and `confirm_*` measures DECIDE.

The suffixes are `sign`, `verify_share`, `combine` (interpolation only)
and `verify_certificate`. Certificate checks include verification of
locally combined proofs. Backend failures have a separate `_rejected`
suffix. Cached shares and malformed inputs rejected before a primitive
call contribute no pairing samples. Successful calls ending in the armed
interval, including warmup and drain up to the local snapshot, form the
main histograms. They measure elapsed wall time and can overlap with
`lane_vote_verify`, generation and other workers. The separately persisted
power-of-two counters are cumulative lower bounds over a different window.

### Local qualification

After preparing the unified workspace with `scripts/build_unified_native.py`,
set `WORK` to its external work directory. Use the same toolchain and target
as the release build. This example assumes Rust 1.92.0 is installed as
`stable`.

```sh
cd "$WORK/prepared/workspace"
export RUSTFLAGS="--cfg tokio_unstable"
cargo +stable test --offline --locked --release --target-dir "$WORK/target" \
  -p simpleit-mempool-primary --features benchmark --lib
cargo +stable test --offline --locked --release --target-dir "$WORK/target" \
  -p simpleit-mempool-primary --features benchmark --lib \
  auth::verification_tests::signed_fan_in_50 -- --ignored --exact --nocapture
```

The small signed test runs at n=5. The explicit n=50 test generates a fresh
committee and signs one vote per lane per remote signer in isolated processes.
It replays the same 2,450 decoded votes at a single primary in serial,
concurrent, concurrent, serial order. Each pass must verify 7,350 shares,
combine and verify 50 availability certificates, 50 selection certificates
and one local advancement certificate, and select identical lane tips.
The timed interval includes dispatch to a bounded channel, verification and
ballot aggregation. It excludes key generation, signing, decoding, sockets,
ordering and application output. A successful replay alone cannot establish
the latency or liveness of 50 distributed validators.

The same opt-in test then paces the 50 waves of 49 votes at 26.2, 52.4,
52.4 and 26.2 ms per wave in four passes. These gaps model ideal, full
headers with 64 or 128 KiB of useful data, 250 useful bytes per transaction
and 10,000 aggregate transactions per second. At 64 KiB, one header fits
262 transactions. A primary would need to process 49 × 10,000 / 262 ≈ 1,870
remote votes per second to keep up with every broadcast. Empty and partial
headers raise this demand. The application may progress before every vote
has been processed.

`lane_paced` reports the votes tallied before the end of 50 scheduled gaps,
the elapsed time to tally all 2,450 votes and the schedule-to-tally latency
of the full population. A slow sender stream retains its original deadlines.
Each pass repeats all cryptographic, ordering and selected-tip assertions.
The fixture changes only vote release times. It does not transmit payloads
or change the configured batch budget of any deployment.

### Recovery of committed lane bodies

In the threshold profile, a missing committed tip or ancestor can lose
its initial request or reply. The committer checks the oldest blocked
cut again at the configured `sync_retry_delay` even if ordering goes idle.
The header waiter uses a monotonic clock and allows at most one request
per digest per retry interval, with the existing `sync_retry_nodes` fan-out.
The timer sends nothing for a completed cut. A missing or mismatched
lane certificate still blocks expansion until a matching certificate
arrives through the normal verified path. No new proof is synthesized
and no partial cut is published. The signature-free reference retains
its original one-shot header requests.

The local event `commit_blocked` distinguishes `certificate` from
`header_chain` failures. The latter includes storage errors. The
50-member committer test uses certificates at the internal channel
after Core verification. It exercises lost requests, recovery without
new decisions, a missing parent, a wrong certificate and duplicate
commits. The separate signed fan-in test exercises the BLS operations.

### A single 50-validator canary

From `benchmark/`, preview the first healthy Simple-IT cell without contacting
the provider or starting replicas.

```sh
fab plan --workload-only --params parameters.simpleit-canary-n50.example.json
```

This selects 10,000 aggregate transactions/s for 10 seconds, 250 useful
bytes each, up to 5 seconds of drain, a 2,000 ms bound and zero added delay.
Keep the threshold lanes, signature-free ordering and 64 KiB batch target.
Check the observed WAN independently. A valid signed journal can contain
zero outputs. Inspect progress, output prefixes, role counts, unoffered
requests and unfinished admissions before using the cell for a sweep.

For a local sensitivity test, export a JSON object with `regions` in
replica order and `observed_rtt` from a prior run. Keep one row per
source i, destination (i + 1) mod n and protocol_role_index 0, 1 or 2,
with 20 raw `samples_ms` and their `median_rtt_ms`. Omit IP addresses
and credentials. From the repository root, with a fresh output path
and enough file descriptors for 14,700 listeners plus the live streams,
run the following command.

```sh
python3 scripts/run_simpleit_local.py --variant simpleit-mempool \
  --source-build-receipt "$WORK/target/release/unified-build.json" \
  --threshold-signatures --threshold-lanes-only --no-fast-path \
  --nodes 50 --rate 10000 --duration-ms 10000 --drain-ms 5000 \
  --useful-bytes 250 --batch-bytes 65536 --delta-ms 2000 \
  --round-timeout-multiplier 8 --case healthy --uniform-egress-mbps 1000 \
  --wan-ring echo-ring.json --output "$WORK/local-ring-trial"
```

The manifest records the input digest, matrix and source of each estimate.
The model assumes symmetric links, takes the median of half-RTTs per
region pair and estimates missing inter-region pairs by the shortest
sampled path. It requires a sampled intra-region link wherever two members
share a region. The sender cap includes private traffic. Compare actual
forwarding delays in `proxy.json` with the requested matrix. A single
host and TCP proxy can introduce substantial extra queuing. Neither
this replay nor an idle ring probe qualifies the WAN under load.
