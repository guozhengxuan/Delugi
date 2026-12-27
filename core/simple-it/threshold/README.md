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

## Author-collected lane certificates

This opt-in experiment changes dissemination in Simple-IT Mempool. Label it
**Simple-IT Mempool + author-collected lane BLS**. Keep the existing broadcast
profile as a separate baseline. For the unified local runner, add
`--threshold-signatures --threshold-lanes-only --author-collected`.
In a campaign set the corresponding options under `simpleit-mempool`.

```json
{
  "threshold_signatures": true,
  "threshold_lanes_only": true,
  "author_collected": true,
  "use_fast_path": false
}
```

The recorded mode is `simpleit-mempool-author-v1`. Keys use the existing
dealer schema. A separate statement domain binds a share to the lane
author, height and exact header digest. A header digest commits to its
parent and transaction boundaries.

1. A primary checks the authenticated sender, header, predecessor and
   parent proof. It stores the body before voting at most once per author
   and height. Each voter returns one strong share directly to the author.
   The author handles its own share locally. A repair supplies a body only.
2. Only the author collects shares for its current header. It verifies
   distinct signers, interpolates at `n-f`, checks the group signature and
   advances the proposer. Late shares cannot reopen a ballot. The child
   carries the parent's proof. The first header has a genesis parent and
   no proof.
3. A leader selects certified tips and attaches a proof for every
   non-genesis tip. A voter checks the exact set and each statement before
   using the frontier. Only byte-identical proofs for the same origin,
   height and digest can reuse local verification. A deferred child cannot
   update the frontier until its ordering parent is accepted. Offline
   replay checks proofs in applied cuts and materialized header ancestry.
4. Opt-RBC CutVote, CutCertificate and DECIDE keep their native channel
   authentication, quorum rules and signature-free wire formats. The
   threshold metrics use `prepare` for the strong lane statement alone.
   The runner requires signing, share verification, combination and group
   verification in nonempty runs and rejects activity in the other phases.

At 31 equal-weight members, two sets of 21 intersect in at least 11,
including an honest voter for at most 10 faults. Each certificate also
attests to at least 11 honest stores. It satisfies both the leader's
21-vote selection rule and the follower's 11-vote support rule. A weak
11-share certificate alone would not suffice. A faulty author can withhold
its certificate and stall its lane. A leader that has a valid proof can
transfer it to voters that missed the child. The ordinary ordering and
body-repair assumptions still apply.

The author collection pattern follows Autobahn. All members remain
eligible to vote and Simple-IT keeps its strong lane threshold. With one
complete vote wave per header, the broadcast control sends 930 remote
votes carrying 1,860 shares. This variant sends 30 remote votes carrying
30 shares. It also carries group proofs in child headers and cuts. Report
actual wire bytes, completed work and censoring separately. Neither
threshold variant is the original signature-free dissemination protocol.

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
2f+1 and f+1 batch votes for n=3f+1. The 50-member extension uses n−f and f+1.

These are separate profiles. A healthy trial alone cannot demonstrate
equivalence to the [paper's local safe-delivery condition](https://arxiv.org/pdf/2606.14404#page=7).
The cut constructor still uses the larger of n−f and
ceil((n + 2f − 2) / 2). With equal stakes the count alone bounds the
number of permanently silent members as follows.

| Committee | f | DECIDE | Votes to construct a cut | Maximum silent members for construction |
|---|---:|---:|---:|---:|
| 31 | 10 | 21 | 25 | 6 |
| 50 | 16 | 34 | 40 | 10 |

The timeout path changes rounds without reducing that requirement.
These are necessary vote counts. They give no liveness guarantee for
every schedule inside those limits. At 50 members, selection and advancement require 34 votes, while support requires 17.
This is an experimental n=3f+2 extension. The previous 33-vote selection
profile needs its matching historical replay tools. Never pool those runs.

## Mempool channel and content checks

Both builds apply the witnessed overlay to the pinned failure source.
The original source tree stays unchanged. Direct header broadcasts
must name the authenticated TLS peer, as must votes and cut proposals.
The v2 header ID uses the domain `simpleit-mempool/header/v2`, author,
height, parent, transaction count and length-prefixed transactions.
Counts, heights and lengths use little-endian u64. The digest remains
the first 32 bytes of SHA-512. Use matching binaries throughout a run
and the original verifier for archives created with the previous IDs.

A relayed header can satisfy only a pending parent or committed-body
lookup by its verified ID. It goes directly to the header waiter and
cannot trigger a vote on the relayed body. A previously authenticated
child can resume after its parent arrives. Before publishing an expanded
cut the committer checks height, origin, digest, parent linkage and the
boundary with the last tip delivered for each lane.

Forwarded lists of voter names cannot authenticate a tally on a
hop-by-hop channel. The signature-free receiver now relies on its own
collection of distinct authenticated lane and cut votes. The lane-BLS
receiver also collects its own cut votes. Native cut certificate broadcasts
are retained for traffic accounting. The fully signed experimental receiver
continues to verify forwarded proofs. This changes how a partial broadcast
can affect progress. Offline receipts attest the local tally, without
independent signatures for the individual signature-free votes.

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
| Same lane statement | n−f | Local lane advancement and selection at n=3f+1 or n=50 |
| Same lane statement | 2f+1 | Separate selection when n−f differs, except n=50 |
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
lane and cut statements. At 50 members the legacy `fast` key is unused. The snapshots count successful live operations and are
lower bounds. Offline verification rechecks the signed observer file
hashes, cut certificates and individual DECIDE shares. Lane aggregation
is enforced by the live eligibility path. Lane votes are not archived
individually. Keep the public commitments next to the observer directories
for replay and exclude the private-key directories from evidence bundles.

## Concurrent lane verification

The pinned author code broadcasts lane votes and handles them in the same
primary loop as ordering traffic. The experimental threshold profile adds
pairing checks to that path. With 50 members each vote carries two shares
for availability (17) and selection plus advancement (34). This applies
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
| BLS shares on each vote | 1 | 2 |
| BLS shares delivered remotely | 33 | 4,900 |
| Combinations with all ballots processed | 1 | 100 |

Autobahn [skips f voters on pure lane headers and unicasts the rest](../../autobahn/profiles/normal/primary/src/core.rs#L435-L517).
The author combines at 17 votes and carries the certificate in its next
header. Peers still verify certificates, and Prepare and Confirm have
their own costs. Switching off the ordering fast path retains this
dissemination rule.

Simple-IT [broadcasts the votes](../mempool/primary/src/core.rs#L400-L423)
so each primary can evaluate support for a cut and eligibility of lane
tips. The [experimental BLS adaptation](auth.rs#L279-L365) adds one
17-share and one 34-share combination at each of the 50 primaries.
The origin uses that same 34-share result to advance its lane. These are traffic and operation
counts for a complete wave. They do not predict a latency ratio. Measure
actual completions with the per-role histograms. Avoid dividing counters
from a stalled run by the number of planned headers.

### Receiver scheduling

The receiver first binds the author to the authenticated connection.
Threshold lane votes then acquire a permit shared by all connections at
the primary. The limit is the detected CPU count minus one, clamped to
1–6. A four-vCPU host allows three concurrent remote vote checks and an
eight-vCPU host allows six. The limit applies across all peer connections.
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
concurrent, concurrent, serial order. Each pass must verify 4,900 shares,
combine and verify 50 availability and 50 selection certificates, then
select identical lane tips.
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

In every Mempool profile a missing committed tip or ancestor can lose
its initial request or reply. The committer checks the oldest blocked
cut again at the configured `sync_retry_delay` even if ordering goes idle.
The header waiter uses a monotonic clock and allows at most one request
per digest per retry interval, with the existing `sync_retry_nodes` fan-out.
The timer sends nothing for a completed cut. A missing or mismatched
lane certificate still blocks expansion until a matching certificate
arrives through the normal verified path. No new proof is synthesized
and no partial cut is published. The witnessed overlay also keys cut votes
by round and cut ID and stops polling an expired proposal timer while
waiting for the lane parent. These changes apply in both the standalone
and unified builds.

The local event `commit_blocked` distinguishes `certificate`, `header_chain`
(including storage errors) and `parent_mismatch` failures. The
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
