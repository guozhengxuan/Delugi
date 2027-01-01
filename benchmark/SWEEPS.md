# Reproducible rate sweeps

[Example parameters](configs/sweep.parameters.json) cover Delugi, Raptr, Simple-IT
Mempool, Simple-IT Dispersed, Autobahn, Autobahn BLIP, Mysticeti-C and Commit
Moonshot. Each trial starts fresh replicas at one fixed **aggregate** offered
rate. Protocol order is shuffled reproducibly at each rate. Trials run
sequentially. Each committee gets its own load grid.

For `fab monitored` on Aliyun, use the [post-release workflow](CONTROLLER.md#monitored-aliyun-runs).
It uses fixed healthy rates with `--refine-points 0`, skips active network
qualification and downloads frozen logs while the meter runs. After teardown
the controller runs the per-replica verifiers and pools results. The live
refinement and guest-side summary workflows below apply to other runners.

## Raptr client authentication

Use a matching controller, worker, verifier and native build. To measure
consensus with pre-authorized synthetic requests, set
`node.protocol_options.raptr.transaction_authentication` to `"consensus_only"`
in a copy of the parameters file. Preserve the other Raptr options.
Omit the field or set `"fully_verified"` for individual live client verification.
Review the resolved settings with `fab plan --workload-only --params FILE`.

The opt-in series is labeled **Raptr (manifest-authorized clients)**. Report
its admission-to-output latency separately. Both modes retain consensus and
availability signatures and require strict transaction replay before accepting
results. See the [authentication and timing contract](../core/raptr/BLS_TIMING.md#client-authentication-in-sustained-experiments).

## Five-second adaptive drain and replica-local evidence

[The high-rate example](parameters.adaptive-n50.example.json) covers Delugi,
Raptr, Simple-IT Mempool, Commit Moonshot and Autobahn. Preview the workload
from `benchmark/` without contacting a provider.

```sh
fab plan --workload-only --params parameters.adaptive-n50.example.json
```

The six aggregate rates are 10,000, 25,000, 50,000, 100,000, 250,000 and
500,000 tx/s. With 50 honest origins these give 200, 500, 1,000, 2,000,
5,000 and 10,000 tx/s per replica. There are 30 fixed trials and up to
10 additional trials at two shared refinement points. The highest 10 s
trial schedules 100,000 requests per origin. This is an offered-load limit.
Delugi allows at most 25,000 tx/s per honest origin. Native spool, trace
and resource bounds still apply.
The example establishes neither sustained capacity nor an approved cloud budget.

For these five protocols and Mysticeti-C, `bench.drain: 5` selects adaptive drain on healthy
compact sweeps. The full offered window always runs. The controller requests
early stop only after admission has closed and every origin has completed
all admitted requests. A missing vote leaves the local five-second deadline
in force. Delugi uses its existing committee-wide execution and ingress
checks. Its quiescence RPC can arrive late, so the local and remote reducers also
censor completions after the five-second limit. Remote sweep rows record
`drain_max_ms`, `drain_mean_ms`, `drain_limit_origins` and
`replica_evidence_bytes`.
Shutdown, verification and report transfer can take longer than drain.
Keep the measured throughput window separate from completion during drain.
Unadmitted and admitted but unfinished requests remain in the report.

In the guest-side summary workflow each remote worker verifies its native evidence locally and returns an
origin summary, including exact compressed microsecond distributions for
completed and censored observations. The controller checks identities,
counts and overlapping ordered prefixes, pools the distributions for
percentiles and combines available stage summaries. The report byte count
measures compact JSON before transport framing. Use network counters for
actual traffic. The controller relies on authenticated connections to honest
workers. The summaries and their checksums do not replace the original
signed journals for independent replay. Raw journals remain on the hosts
until cleanup. Use a different drain duration for the full remote archive
path. Local runs and fault trials keep their full evidence paths.

## Replica-local latency decomposition

[The traced diagnostic](parameters.stages-n50.example.json) resolves ten
healthy trials. It uses 50 replicas, 250 useful bytes, 600 and 3,600 aggregate
tx/s, 10 s load, up to 15 s drain, one repeat, no refinement and original
Delugi proposals. The observed WAN adds no delay. The configured 2,000 ms
bound is provisional. See the [monitored budget](SHARED_BANDWIDTH.md#monitored-50-host-diagnostic)
before planning a paid run.

From `benchmark/`, the following commands only plan or analyze local files.
Set `RUN` to a local or remote sweep directory containing `state.json`,
`plan.json`, `resolved/` and `trials/`.

```sh
fab plan --workload-only --params parameters.stages-n50.example.json
fab decompose --campaign "$RUN" --output "$RUN/figures"
```

`fab plot` includes the same decomposition when any retained trial has stage
summaries. `fab decompose` also retains the older raw Delugi and Raptr inputs.
Keep the complete observer enabled. Delugi needs `node.protocol_options.delugi.causal_trace`
with `detail_stride=1`. In configured Delugi runs, `max_events` now controls buffering.
An unchanged value of 250,000 supports traces longer than 250,000 events.
Raptr uses `node.protocol_options.raptr.latency_trace.max_events` as a buffer hint
too. Incomplete traces invalidate the analysis.
Rebuild and republish the unified binaries and Python runtime together after changing the recorder.
Historical results without summaries appear as unavailable.

### Delugi trace storage

Replicas timestamp protocol events to connect each request to its exact batch,
ordering decision, prefix release and local payload delivery. Event volume
depends on batching, peer count, round progress and retries. Transaction rate
alone cannot predict it.

The configured recorder queues batches in memory (at most 1,024 events per batch,
with a buffer budget capped at 8,192 events). A background writer stores complete
pages and their checksums in anonymous temporary files alongside the replica
store, or in the system temporary directory for memory-only runs. Closing the
process removes those files. The separate standalone `DELUGI_CAUSAL_TRACE_DIR`
debug dump retains its explicit lifetime limit.

After quiescence, each guest writes a private copy of its pages for verification
after validator shutdown. The controller pins the trace digest at collection.
The verifier checks page continuity, run identity, totals and the digest, then
uses a temporary SQLite index for stage lookup. Signed workload verification
is unchanged. Any missing, corrupted or dropped events still fail the trial.
Keep room on disk for the writer, guest copy, index and workload evidence.
The trace spool does not bound the size of transaction ledgers.

Each Delugi `origin_stages` entry includes `trace_storage`. Its `bytes` counts
encoded event data in the recorder, excluding the index and guest copy.
When the writer cannot keep up, the producer waits instead of discarding
events. Inspect `backpressure_count` and `backpressure_us` for possible
interference with latency. Storage exhaustion, slow collection or the normal
campaign deadlines can still stop a run.

### Raptr trace storage

Raptr timestamps events on the replica's monotonic clock and sends batches
to a background writer. The recorder caps its buffer budget at 8,192 events
and flushes a batch at 1,024 events or sooner for large payloads. The writer
uses an anonymous file in the result directory. During export the spool and
the final archive coexist. Reserve disk space for both plus the other journals.

The signed receipt binds one JSON document, `latency-trace.json`. New documents
include `event_count` and frame each event on its own line. Replay checks
the count, digest, replica, clock and configuration. The stage reducer uses
temporary SQLite indexes for timestamps and output credits. Older documents
retain their original count and size checks.

Inspect `trace_spool` on each Raptr `origin_stages` entry for `event_count`,
`bytes`, `dropped`, `backpressure_count` and `backpressure_us`. Slow storage
can stall producers. A write failure or an incomplete trace fails verification.
The per-record limit (64 MiB), trace file limit (12 GiB) and the campaign's
combined evidence transfer limit still apply.

### Stage boundaries

Each submitting replica measures admission through its first eligible verified
output on one monotonic clock. The boundaries below are local to that origin.
Each column ends the preceding interval.

| Protocol | Batch formation ends | Dissemination and inclusion end | Consensus ends |
| --- | --- | --- | --- |
| Delugi | Exact batch sealed | Proposal matching the released digest validated | Matching commit classified |
| Raptr | Quorum Store batch stored | Executing proposal validated | Matching section committed |
| Simple-IT Mempool | Local queue pulled into a batch | Applied cut accepted | DECIDE applies the cut or a descendant |
| Autobahn and BLIP | Worker seals the batch | Matching slot, view and cut accepted | Matching Commit accepted |
| Commit Moonshot | Included in Await proposal | First local signing or verified remote proposal for the committed block | Proof and ancestry checked at commit |

Moonshot reports one admission-to-proposal interval. All protocols include
the remaining work through verified materialization as output processing.
The combined dissemination and inclusion interval avoids remote clock
subtraction and double counting parallel work such as Raptr availability
certification. Proposal replacement never takes credit for an abandoned block.
These boundaries describe the implementation and need not be identical
message-delay counts across protocols.

Each replica produces integer microsecond sums, endpoint totals and coverage
counts. The controller checks the run, origin set, verified cohort and stage
arithmetic. The runners use signed journals and receipts for verification
and censor-aware latency analysis before trial cleanup. The managed
Delugi path reads causal events over host loopback after freeze and returns
only their compact report. Local Delugi reduces traces before cleanup. Raptr and
Moonshot compare host summaries to independent controller replay. The timing
diagnostics do not prove a remote clock honest. Sampling process logs never
samples away mandatory evidence.

`decomposition.json` and `decomposition.csv` retain the trial ID, result hash,
rates, counts, exclusion reasons and stage sums. PDF and PNG panels separate
committees, cases and repeats. A bar divides every stage sum by the same
number of fully observed, completed transactions across all origins. The
covered population can be smaller than the completed population. Missing
events, nonsequential timestamps, unfinished requests and unadmitted arrivals
are recorded separately. Output tx/s only counts the measurement window.
Use the regular sweep tables for censored median and tail latency.

### Proposer and voter timings

The same `fab decompose` and `fab plot` commands also produce
`role-timing-*.pdf`, `role-timing-*.png` and `role-timing.csv` for instrumented
runs. Use the full observer and trace settings above. The main panels measure
elapsed time per successful local operation. A batch producer or proof
coordinator can be a different replica from the ordering leader. Incoming
proposals count at the verification call, even if no vote follows. A retry that
performs another successful verification counts again. Self-checks and any
recorded failures have separate series. Missing observations have no mean.

| Protocol | Proposer operation | Voter operation |
| --- | --- | --- |
| Delugi | Construct the descriptor and availability witness from the frozen observation pool, including local construction retries | Verify the incoming proposal against local evidence on the ingest path |
| Raptr | Quorum Store aggregates and verifies a proof of store after the power threshold, including native fallback | Verify a decoded peer Propose, including its authentication and native proof checks |
| Simple-IT threshold mempool | Combine and verify the first availability proof for the local lane | Validate an incoming linked cut, including the tips, leader and parent checks in signature-free ordering |
| Autobahn and BLIP | Assemble and seal the origin lane's availability certificate | Authenticate and validate a standalone PREPARE and its ticket before fetching dependencies |
| Commit Moonshot | N/A because proposals carry the transactions inline | Verify a peer's optimistic or normal proposal, including its associated proofs |

Simple-IT's producer computes the first availability proof and discards it
locally. Other primaries keep that proof. The producer uses a later n−f proof
to advance its lane. The figure shows this second operation and the voter's
successful local support check on a separate row. The CSV also reports a
distinct selection proof when applicable. For threshold lanes in Simple-IT,
Autobahn and BLIP, the CSV separates availability signing, share verification,
interpolation and combined certificate verification. These subcalls can cover
multiple roles and overlap the enclosing operation. The threshold observer
counts each call when it finishes. A boundary can fall between interpolation
and the enclosing certificate's completion, so these counts need not match.
Use the existing verifier and threshold counters for execution checks.
Raptr uses its own combined
aggregation and verification call. Delugi's witness timing includes construction
work beyond signature processing.

The spans exclude quorum collection, network transit and asynchronous repair
waits. They measure wall time, including scheduling inside a call. Do not add
them to the transaction bars. Operations include empty proposals and work
through the observer freeze, including drain. The Autobahn primary publishes
every 10 ms. The CSV records the largest observed lag behind the cutoff.
A gap above the smaller of 100 ms and 10% of the window suppresses the pooled
role figure for that trial. Delugi can sample rounds. The example records all
rounds. Sampled counts stay unscaled and are marked with an asterisk.

`decomposition.json` keeps each replica's statistics, sampling settings and
available snapshot boundaries under `role_timing`. Counts and summed durations
are exact for recorded calls at the underlying clock resolution. The controller
divides the pooled duration by the pooled call count. It merges sparse
histograms with eight bins per doubling to bound the nearest-rank p50, p95
and p99 from above. The bound is clipped at the observed maximum. Positive
durations have less than 12.5% binning error before display rounding. No
per-operation log transfer is needed.

## Plan before running

Use Python 3.11 or newer in an environment with the benchmark requirements.
Run the following from the repository root.

```sh
python3 -m pip install -r benchmark/requirements.txt
PARAMS="$PWD/benchmark/configs/sweep.parameters.json"
python3 -B scripts/run_sweep.py --params "$PARAMS"
```

Planning verifies the reviewed specification and all adapter settings offline.
Point `specification.manifest` and `specification.paper_repository` at matching
versions in a private copy of the parameters. Relative paths in these two
fields start at the repository root. A changed manuscript requires its own
reviewed manifest or the matching archived paper tree. For Delugi, the
ordering mode must agree with the reviewed wire profile.

### Select an experiment on the command line

From `benchmark/`, run a workload check without cloud settings. This
example plans 105 healthy trials across three committees and seven rates.

```sh
fab plan --workload-only --params parameters.shared-1gbps.example.json \
  --protocols delugi,raptr,simpleit-mempool,commit-moonshot,autobahn \
  --nodes 7,10,50 --rate 100,500,2000,4000,8000,16000,32000 \
  --tx-size 512 --refine-points 0 --output /tmp/delugi-workload.json
```

Use a fresh output path. The summary reports the effective inputs, plan
hash and trial counts. The output includes every adapter resolution.
Omit `--workload-only` and pass `--settings "$SETTINGS"` to check the saved
placement too. Each selected size needs its own testbed entry. Increasing
the committee does not authorize adding instances to a smaller lease.

The same four selectors work on `plan`, `local`, `create`, `install`,
`remote`, `logs`, `plot` and `download`. Use one value or a comma-separated
list for protocols, nodes and rates. Use one transaction size per invocation.
Arguments override a fresh copy of the parameters before hashing. Omitted
values, protocol-specific options, fault cases and the separate fault rate
come from the file. A single explicit rate disables inherited refinement.
For several rates the file's refinement policy remains active unless
overridden. Use `--refine-points 0` for exactly the supplied healthy rates,
or 1–16 to budget additional points shared across protocols. Keep the
same selectors when reopening an unnamed run, and use a fresh run name
for changed inputs. No build is needed when changing only these inputs.

| Protocol in a Fabric sweep | Accepted committee sizes |
| --- | --- |
| Delugi recovery and Raptr | 4, 7, 10, 13, 16, 19, 22, 25, 28, 31 and 50 |
| Commit Moonshot | 3f+1 from 4 through 49, plus the reviewed experimental 50-member profile |
| Simple-IT Mempool and Dispersed, Autobahn and BLIP, Mysticeti-C | Every integer from 4 through 50 |

All selected protocols must support **every** requested size. The planner
rejects an incompatible combination before acquiring any fleet. Keep the
reviewed n=50 manifest when a Delugi grid includes 50. If the Delugi
resource profile is omitted, the adapter selects the appropriate default
per size. Committee admission in the benchmark is separate from paper
scope and from qualification of actual WAN deployments. The legacy
compact lease profile and four-node uniform-loopback tests retain
their original scopes.

| Setting | Meaning |
| --- | --- |
| `bench.protocols`, `bench.nodes` | Select implementations and committees. All eight support 4 and 10. At 50, Commit Moonshot uses the experimental 34-vote extension below. Delugi recovery requires a reviewed specification and runtime for the selected size. |
| `bench.rate` | Distinct increasing aggregate rates from 1 to 500,000 tx/s for the five protocols above and Mysticeti-C. Sweeps including other protocols retain the 80,000 tx/s limit. The generator distributes arrivals across honest origins. |
| `bench.runs`, `warmup`, `duration`, `drain` | 1–10 repeats per cell, optional offered warmup, 1–60 measurement seconds, 0–15 drain seconds. Five seconds selects adaptive drain on supported healthy sweeps. The measured cohort excludes warmup admissions. |
| `bench.tx_size` | 1–4,096 useful bytes per transaction before protocol-specific envelopes and signatures. |
| `node.Delta_ms` | Common delay bound Δ. Each adapter retains its own timeout formulas. |
| `node.delay_ms`, `egress_mbps` | Added one-way delay and aggregate egress per validator for controlled links. Set added delay to zero for observed WAN. |
| `node.protocol_options` | Per-profile overrides. Inspect the effective settings under `resolved/` for every trial. Native remote startup time is separate from measurement. |

The example uses six rates from 1,000 through 32,000 tx/s, three repeats, 60 s
of measurement and 15 s of drain. This gives 144 initial trials and at most 216
with refinement, or 3 to 4.5 hours of measurement plus drain. Budget additional
time for startup, verification, downloads and cleanup. Plan for peak storage
on every replica plus retained reports and any interrupted trials. The sample raises Raptr's journal ceiling from
4 GiB to 12 GiB per replica. These are limits, not disk reservations. High
loads can still exhaust a host or an export limit. Start with a short pilot.

### Delugi recovery at 50

Use the [50-validator parameters](parameters.delugi-n50.example.json) and
[reviewed extension](../provenance/spec-2026-12-18-n50.json). The extension
keeps the 23 source hashes of the December 17 manuscript. Report it separately
from the manuscript's n = 3f + 1 case. To validate the example offline, run

```sh
python3 -B scripts/run_sweep.py --params benchmark/parameters.delugi-n50.example.json
cargo +stable test --release --offline --locked -p delugi-core --test pipeline_composition fifty_recovery -- --ignored
```

The example uses one healthy 20 s window, a 15 s drain, 256 useful bytes and
100 tx/s **in total** as an editable example. The fault hook is off. The
committee still tolerates 16 faults. Use observed WAN with zero injected delay
and a provider cap of 100 Mbit/s per validator. Its ring probes measure RTT
only. Even a 271,786-byte proposal copied to 49 peers takes at least 1.065 s
if every copy shares a single 100 Mbit/s cap. The provisional Δ of 2,000 ms
needs calibration with full messages, queueing, validation and actual regional
placement. It does not certify that all correct messages arrive within Δ.

Full `recovery` requires `complete-64mib-n50-v1` and HISTORY3. Use 34 distinct
votes for certification and 34 matching CERs for direct commit. Each quorum
has at least 18 honest members. Two intersect in at least 18 identities,
including at least two honest ones. Two sets of 33 can intersect only in the
16 Byzantine identities. Amplification and availability witnesses require 17.
Strict exclusion needs 34 NO-VOTE promises. Mixed exclusion needs signed
equivocation and 32 non-supporters after removing the leader. Neither skips
missing committed metadata. The ordinary scan can need 48 later positions.
That distance and the local completion timer bound different events.

The 4 GiB outstanding-byte limit is a ceiling split over 49 peer queues.
It allows one maximum frame per peer. Confirm available memory and file
descriptors on the target hosts. After quiescence the controller fetches
receipts from up to 50 replicas and detailed ledgers from up to eight at
once. It preserves page order, checks all 50 signed archives and compares
overlapping correct prefixes. A successful offline plan or simulated run
does not qualify a Linux release or WAN experiment.

### Compact Delugi votes

The default V5 recovery profile includes the descriptor in each vote. To
test the [compact VOTE addendum](../docs/compact-vote-proof.md), set
`node.protocol_options.delugi.compact_vote` to `true` with
`ordering_mode` set to `"recovery"`. The sustained runner also accepts
`--compact-vote`. All replicas must use the same signing context. Proposal
compression is independent. The original paper manifests remain unchanged.

The controller archives the addendum and its SHA-256 digest. Each replica
reports whole-run logical request broadcasts, unicast replies, accepted
responses and pending requests in `descriptor_repair`. Transport repair
bytes include both descriptor messages. A late full proposal can resolve a
request before any response is accepted. If an origin never validated that
proposal, its verified output still counts toward completion. The detailed
latency breakdown excludes that observation and records the missing boundary.
Keep experimental and baseline curves separate.

### Experimental Delugi proposal compression

Delugi also supports `poa-v1` (structured availability evidence) and
`poa-v1+zstd-1` (the same structure with bounded Zstd). The
[compact PoA report](COMPACT_POA.md) describes byte-exact reconstruction,
fallbacks, offline measurements and reproduction. All replicas in a trial
must select the same mode. Keep compression and compact VOTE fixed within a
curve. The next paragraph describes the original Zstd-only mode.

The default is `off`. To opt in, set
`node.protocol_options.delugi.proposal_compression` to `"zstd-1"` in a copy
of the sweep parameters. The finite, sustained and delayed TCP runners accept
`--proposal-compression zstd-1`. Use the same setting on every replica.
An off-mode receiver rejects compressed frames. Record a separate curve for
each setting. The controller labels the enabled profile experimental and
checks the selection against the replica counters.

Delugi serializes the signed PROPOSE once, then applies Zstandard level 1
before fan-out. All other messages keep their ordinary encoding. The sender
keeps the original proposal if encoding saves no bytes or falls outside
the compression limits. A compressed member must contain one size-declared
frame with at most 4 MiB of output, a 512 KiB window, 128× expansion and
64 blocks. The original committee and bundle limits still apply to logical
bytes. The receiver authenticates the enclosing frame before decoding,
checks the recovered proposal is canonical, then applies the usual signature
and protocol checks. This setting leaves recovery timers and quorums unchanged.

In `proposal_compression_stats`, compare `logical_bytes` and `wire_bytes`
for the same accepted remote proposal copies, including raw fallbacks.
`written_bytes` counts the proposal portions of successful TCP writes,
including partial writes and retransmissions. These counters exclude bundle
headers, transport authentication, framing and ACKs. They are a subset of
the traffic, so use transport totals for the overall bandwidth cost. Check
`whole_run` after drain. In a sustained run, `measurement_window` may
include writes for proposals queued before that window or exclude later
writes for proposals queued within it.

### Commit Moonshot transaction distribution

The default `local` setting keeps requests in the submitting validator's
FIFO. To let the next leader select transactions from other replicas,
set these fields in the Fabric parameters file under
`node.protocol_options.commit-moonshot` for either local or remote runs.

```json
{
  "dissemination": "shared",
  "forward_interval_ms": 10,
  "max_block_bytes": 1048576
}
```

The standalone runner accepts `--dissemination shared --forward-interval-ms 10`.
The timer starts with the first request in each batch and accepts 1–1,000 ms
(default 10). Each origin sends only requests admitted at that origin, to
all other validators via authenticated TCP. The adapter closes a batch when
the next fixed-width entry would exceed 64 KiB, the timer expires, or the
input window closes with time left for drain. CPU contention and backpressure
can delay transmission. Unsent requests at freeze remain in admission counts.

Leaders keep full transaction bodies in proposals. They skip transactions on
the proposed parent chain and retain pending copies until commit. Voting does
not require a prior forwarding frame. The observer measures admission through
verified output at the submitting replica, including forwarding. A block
recovered without a signed proposal contributes to end-to-end timing but
lacks a proposal boundary for the decomposition. Inspect
`origin_stages[].shared_dissemination` for local and remote proposer counts,
actual forwarding frame bytes and unsent requests. Total TCP measurements
already include these frames and transport acknowledgements.

Both distribution settings are benchmark adaptations. The
[paper](https://arxiv.org/pdf/2401.01791v2#page=3) leaves distribution open.
The [DSN experiment](https://dsn2024uq.github.io/Proceedings/pdfs/DSN2024-6rvE3SSpzFYmysif75Dkid/410500a470/410500a470.pdf#page=9)
generated payloads during proposal creation. Record the selected setting
and timer alongside results. Direct frame authentication does not provide
an availability certificate or a transferable client signature.

### Commit Moonshot proposal size

Set `node.protocol_options.commit-moonshot.max_block_bytes` in the Fabric
parameters file. Local and remote runs default to 1 MiB (1,048,576 bytes).
The standalone local runner accepts `--max-block-bytes`. Use the same byte
limit across rates and check the resolved capacity after changing `--tx-size`.

The leader takes the eligible FIFO prefix that fits when it proposes.
It never waits to fill the block. Each entry costs its actual transaction
bytes plus the 8-byte bincode length. For the benchmark workload the
transaction contains the useful bytes and a 52-byte request identity.
At 25 useful bytes the default fits 12,336 requests, and at 256 it fits
3,318. The count in the resolved plan describes this workload. The
native proposer charges the actual lengths.

The separate `max_wire_bytes` limit defaults to 4 MiB for the full protocol
message. Planning reserves the block header, outer transaction count,
signatures and space for a fallback proposal with all committee members
in the certificates. It rejects an oversized budget or one that cannot
carry a single request. Moonshot raises the implicit aggregate outbound
limit when needed for one signed maximum frame per peer. An explicit
transport limit must fit the frames.

To reproduce older trials, replace `max_block_bytes` with
`"max_block_txs": 128` or use `--max-block-txs 128` in the standalone
runner. The two settings are mutually exclusive. This reproduces the size
limit only. Earlier binaries also processed the leader's normal self-vote
before its buffered optimistic draft. Record the build revision with each
comparison.

### Commit Moonshot at 50

The [paper](https://arxiv.org/pdf/2401.01791v2#page=3) specializes its proofs
to n = 3f + 1. The separate [50-validator extension](../core/moonshot/PROVENANCE.json)
sets f = 16. Each prepare certificate, timeout certificate and direct commit
requires 34 distinct signed votes (n − f), including with a silent leader.
Only the timeout relay uses 17 messages (f + 1). Two quorums overlap in at
least 18 voters, including at least two honest voters. Any two arbitrary
17-member honest subsets may be disjoint. Report this as an adaptation.

### Threshold dissemination and signature-free Simple-IT ordering

The [matched authentication settings](configs/threshold-mempool.options.json)
select threshold dissemination for Simple-IT Mempool, compact BLS for Autobahn
and BLIP, and the Opt-RBC round timeout of 8Δ. Use the same settings for
local and remote sweeps. To create a separate parameter file from a reviewed
Fabric configuration, run this from the repository root.

```sh
python3 -B - "$PARAMS" "$WORK/threshold.parameters.json" <<'PY'
import json, sys
from pathlib import Path
p = json.loads(Path(sys.argv[1]).read_bytes())
options = json.loads(Path("benchmark/configs/threshold-mempool.options.json").read_bytes())
for name in p["bench"]["protocols"]:
    if name in options:
        p["node"]["protocol_options"].setdefault(name, {}).update(options[name])
with Path(sys.argv[2]).open("x") as out:
    json.dump(p, out, indent=2)
PY
PARAMS="$WORK/threshold.parameters.json"
python3 -B scripts/run_sweep.py --params "$PARAMS"
```

The preset keeps the selected protocols, workload, network, and reviewed
specification. Include `autobahn-blips` in `bench.protocols` to run BLIP.
Keep the [paper's signature-free Mempool](https://arxiv.org/pdf/2606.14404#page=3)
as a separate reference by setting both threshold options to false.

For `simpleit-mempool`, campaign option `threshold_signatures: true` implies
`threshold_lanes_only: true`. A conflicting scope fails during planning.
The direct local runner needs **both** `--threshold-signatures` and
`--threshold-lanes-only`. The local full-BLS control remains separate.
Simple-IT Dispersed has no Autobahn mempool and rejects these options.

With a unified Linux release, the ceremony host generates one set of public
commitments and distributes one private share per validator. The remote
verifier checks the signed workload and decision transcript. The controller
checks agreement on the output prefix, public commitments and operation
counts. In the Simple-IT adaptation, cut support requires f+1 verified
batch votes, the remote block certificate requires ⌊n/3⌋+1, selection
requires 2f+1 and local lane advancement requires n−f. At 50 validators
the separate 33-share selection key uses the counter named `fast`. It has
no relation to a fast consensus commit. Cut votes and DECIDE retain native
signature-free ordering over authenticated channels.

### Autobahn fast commits

Set `use_fast_path` independently for `autobahn` and `autobahn-blips`.
It defaults to true. The direct runner accepts `--fast-path` and
`--no-fast-path`. With the switch on, a unanimous Prepare quorum can
skip Confirm. Turning it off requires Confirm and suppresses unanimous
BLS shares. Optimistic tips stay enabled in both settings. The bound Δ,
view timeout and configured grace are unchanged. The grace applies only
when waiting for unanimity. Use separate output directories for the two
policies and inspect per-replica `fast_slots` and `slow_slots` in the verified
evidence. Counts from different replicas can describe the same slot.

Simple-IT uses its own Opt-RBC ordering. The inherited Autobahn configuration
fields are unused in its pinned consensus code. For this profile
`use_fast_path: false` records that distinction and `true` is rejected.
Changing to Bracha-RBC would require a different implementation.

### Autobahn certificate modes

The pinned [standard](https://github.com/neilgiri/autobahn-artifact/blob/6d77e0307e9dc09cc8def2c846a20523646ab4de/primary/src/aggregators.rs)
and [BLIP](https://github.com/neilgiri/autobahn-artifact/blob/9e8ab2f79ab1c4509620347bcd122c878981168d/primary/src/aggregators.rs)
artifacts collect individual Ed25519 votes. Both default to `ed25519`.
To exercise the threshold option described in [Autobahn §5.5.3](https://www.cs.cornell.edu/lorenzo/papers/Suri24Autobahn.pdf#page=10),
merge these overrides into `node.protocol_options` for a separate campaign.

```json
{
  "autobahn": {"threshold_signatures": true},
  "autobahn-blips": {"threshold_signatures": true}
}
```

Use a new unified build for both local and remote trials. The direct local
runner also accepts `--threshold-signatures`. In `threshold-bls-v2`, validators
sign only BLS12-381 shares for availability, prepare and confirm votes.
While a fast commit remains possible, the prepare vote carries two shares
for the separate regular and unanimous keys. A completed certificate contains
a phase byte and one 96-byte combined signature regardless of committee size.
The slot, view and lane references remain part of the message. A threshold
proof authenticates the required quorum without identifying individual
signers. Signer-specific recovery evidence is therefore unavailable.

A trusted benchmark dealer generates per-trial keys for equal-stake committees.
Availability, regular votes and fast commits need ceil(n/3), floor(2n/3)+1
and n shares respectively. Signed headers, leader requests and distinct timeout
reports retain individual Ed25519 authentication. The verifier accepts
historical `ed25519+threshold-bls-v1` records with their original public keys
for offline replay. See [provenance](../core/autobahn/PROFILES.json).

Check `signature_mode` and the four `threshold_*_lower_bound` columns in
`summary.csv`. Per-phase counts in the trial manifest cover the primary
process lifetime, including startup and drain. Snapshot counters can omit
operations after the last checkpoint. Fast and fallback paths use different
phases, so a single run can legitimately have zero combinations for one of
them. Keep results from different modes in separate series.

### How the extra points are chosen

Remove `bench.refinement` for an entirely fixed grid. The default scope is
`shared`. With at least two initial rates, it permits one adaptive pass per committee.

1. Finish every healthy coarse trial. For each protocol take the median
   measured output tx/s over repeats at each rate. Drain contributes no
   throughput. A missing trial blocks the decision.
2. Compute the change in output divided by the change in offered rate between
   consecutive points, clipping each slope to [0, 1]. Use the origin (0, 0)
   for the first slope. Each protocol nominates the interval with its largest
   drop from the preceding slope. The highest nomination scores each interval.
3. Allocate up to `max_points` (1–16) across intervals meeting
   `min_slope_drop` (default 0.1). Divide each score by one plus its allocated
   count when choosing the next interval. Break ties toward the lower rate.
   Subdivide evenly at integer rates, respecting `min_step_tps` between
   neighbors including the endpoints. A straight curve may add zero points.
4. Save the decision in `state.json` before dispatch. Run **every** selected
   protocol at the same extra rates with the same repeats. For instance,
   three subdivisions added between 8k and 16k give 10k, 12k and 14k tx/s.

The algorithm samples bends in measured throughput. It makes no automatic
saturation or sustainable-capacity claim. Finite windows, startup and resource
contention can all produce a bend. Review backlog and coverage alongside latency.
Fault trials, if requested, run separately after refinement. Set a shared
`fault_rate` for a fixed fault load. Check adapter support for the chosen
fault. Moonshot supports a withheld first leader and excludes missing-data
trials. For local Mysticeti trials use the uniform replay below to omit its
first leader from launch.

### Independent curves and the 31-host pilot

These two previews run offline from `benchmark/`.

```sh
fab plan --workload-only --params parameters.n31-missing-six.example.json
fab plan --workload-only --params parameters.n31-protocol-refinement.example.json \
  --refine-scope protocol --refine-points 2
```

The first file schedules exactly six missing healthy measurements. It covers
Delugi and Mysticeti-C at 35,000 aggregate tx/s, then Mysticeti-C, Raptr,
Autobahn and Delugi at 50,000. The second file is an independent example for
a fresh study. It schedules 24 coarse trials across six protocols, including
some previously measured cells, and allows up to 12 additional trials. Neither
preview creates a lease or authorizes spending.

Set `bench.refinement` to
`{"scope":"protocol","max_points":2,"min_step_tps":5000,"min_slope_drop":0.1}`
to refine each protocol independently. A complete grid or a sparse healthy
schedule with consistent settings can supply the coarse points. A curve needs
two or more distinct rates, all repeats and consistent in-window completion
counts. A failed coarse trial skips that curve. Missing or contradictory
evidence blocks replay.

For each protocol, use the shared rule's clipped slopes and bisect the
interval with the largest drop if it meets the threshold. The first midpoint
is measured only for that protocol. With two points allowed, wait for the
first round to finish. Compare the lower half's slope with the original
preceding slope. Bisect the lower half if the drop is already large enough,
otherwise bisect the upper half. Respect the minimum spacing on both sides
of each midpoint and skip the second if its first trial failed. Record each
round in `state.json`. Existing metering, time and lease checks apply to
each extra group. The monitored 50-host example retains shared refinement.

### Checking Mysticeti-C locally

From the repository root, use the unified release receipt and an unused
private directory outside the checkout. The command creates temporary signing
keys and large WALs. Keep the directory private.

```sh
python3 scripts/qualify_mysticeti_local.py --source-build-receipt "$RECEIPT" \
  --output "$NEW_RUN" --nodes 31 --rate 35000 --useful-bytes 25 \
  --warmup 15 --duration 30 --delta-ms 2000 --jobs 5
```

The runner starts one process per replica, freezes receipts, then replays each
signed WAL and checks common block prefixes across replicas. The five-second
drain can end early only when all origins are ready. Use `--full-drain` to
exercise the fallback deadline. Read `summary.json` for scheduled, admitted,
in-window and final completions. Loopback shares one machine and omits WAN
shaping. Keep these checks separate from remote latency and throughput curves.

### Budget-aware refinement

The [monitored 50-host example](parameters.monitored-n50.example.json)
uses the five protocols above, experimental compact VOTE, original uncompressed
proposals, 250 useful bytes, a 10 s window and up to 5 s adaptive drain.
The four aggregate rates correspond to 200, 500, 1,000 and 2,000 tx/s
per node. One repeat gives 20 required trials and up to 10 optional trials
at two shared rates. Preview with
`fab plan --workload-only --params parameters.monitored-n50.example.json`.

Only the supervised 50-host run applies the budget check. It waits for a
fresh physical NIC poll at each end of each coarse trial. Differences
include setup for the trial, consensus, drain, verification and collection.
Fleet setup and the bandwidth check are already in cumulative spend.
The live meter includes private traffic and assumes zero free traffic.

For each proposed rate in ascending order, take the higher observed cost
and longer duration across the two neighboring coarse rates and all repeats,
separately for each protocol. Sum across protocols, multiply by repeats
and reserve each later fault trial at its protocol's maximum coarse cost
and time. Add 10% to both totals. Require both estimates to fit strictly
within the remaining [monitor limits](SHARED_BANDWIDTH.md#monitored-50-host-diagnostic)
and retain the minimum lease time for shutdown. Recheck on a fresh sample
before the next rate. These estimates can be wrong. The independent
supervisor can interrupt even a previously admitted group.

`state.json` retains the nominated rates in `refinements` and the
per-rate readings, estimates and decisions in `refinement_admissions`.
Offline replay recomputes those decisions. Each declined rate leaves a
`not_run` row and reason for every protocol and repeat, with no synthetic
throughput or latency. The run status then becomes `completed_with_unrun_cells`.

## Local diagnostic run

Use a private working directory outside the checkout. Set `PARAMS` to a
small pilot first, for example four validators, rates [20, 120], one repeat,
two seconds of measurement and three seconds of drain. Use a smaller
`min_step_tps` such as 10 for that grid. Local trials share the host.
The following command explicitly selects direct, unshaped loopback.

```sh
WORK="$(mktemp -d)"
python3 -B scripts/build_unified_native.py --online --work-dir "$WORK/build" --jobs 6
RECEIPT="$WORK/build/target/debug/unified-build.json"
python3 -B scripts/run_sweep.py --params "$PARAMS" --manifest "$RECEIPT" \
  --unshaped-loopback --output "$WORK/diagnostic"
```

The equivalent task from `benchmark/` is
`fab local --params "$PARAMS" --manifest "$RECEIPT" --output "$WORK/diagnostic" --unshaped-loopback`.
Use `--release` and the corresponding `target/release/unified-build.json`
for optimized binaries. Keep the output directory until the evidence is archived.

### Reproduce the four-validator uniform links

Set `bench.nodes` to `[4]`, `node.delay_ms` to 10, `node.Delta_ms` to 100
and `node.egress_mbps` to 20. Keep the native timer formulas. Use the
following command with the matching build receipt and parameters.

```sh
python3 -B scripts/run_sweep.py --params "$PARAMS" --manifest "$RECEIPT" \
  --uniform-loopback --output "$WORK/uniform"
```

The four-process replay uses per-source TCP routes, a shared serialization
clock per sender and the configured one-way delay in both directions.
Self-delivery and controller traffic stay local. Running all profiles requires
macOS and clang for the signed-configuration Raptr and Moonshot routing shim.
The runner checks the matrix, sender limit and forwarding on every active
directed pair. See each trial's `proxy.json` and the minimum and mean
forwarding delays in `summary.csv`. These delays include serialization,
queueing and scheduling at the proxy. They cover the proxy lifetime and
exclude work before socket reads and after delivery.

For the historical comparison use one useful byte, 100 tx/s, 30 seconds
of input and 15 seconds of drain. Set `bench.cases` to
`["healthy","silent-first-leader"]`, `faults` to 1 and `fault_rate` to 100.
The three active origins share the same aggregate input. Delugi mutes
protocol traffic while transport acknowledgments remain active. Raptr and
Simple-IT pause a replica before input. Moonshot, Autobahn, BLIP and
Mysticeti-C omit the designated replica from launch. Mysticeti-C retains
its second leader. These trials exercise recurring silence through drain.
For the separate healthy sweep use `rate` of `[20,70,120]`, `tx_size` of
512, only `healthy`, zero faults and a null fault rate. Remove
`bench.refinement` for both fixed grids.

### Comparing the two historical timer settings

The Dec 9 uniform run used one Δ for the Autobahn view timeout and for
Mysticeti-C leader readiness. To reproduce the Dec 10 timer choices at the
same 100 ms bound, merge these absolute overrides into a separate campaign.
They apply to local and remote sweeps. Recompute them if the bound changes.

```json
{
  "autobahn": {"threshold_signatures": true, "view_timeout_ms": 1000},
  "autobahn-blips": {"threshold_signatures": true, "view_timeout_ms": 1000},
  "mysticeti-c": {"leader_timeout_ms": 400}
}
```

Autobahn retains 25 ms of fast-path grace. Mysticeti-C keeps its two
leaders and quorum clock. The direct Mysticeti-C runner accepts
`--bound-ms 100 --leader-timeout-ms 400`. Keep the results separate when
comparing silent leaders because the view timer can dominate latency.

## Remote deployment

For 1,000 Mbps per validator with metered Aliyun EIPs, use the
[shared bandwidth profile](SHARED_BANDWIDTH.md). It adds a fleet quota check,
separate traffic reservations and a measured WAN test before the sweep.

Use a private [settings file](settings.example.json) with a testbed for each
committee. Select an authenticated inventory or reviewed Alibaba Cloud lease
plans whose instance counts sum to that committee size. Multi-region leases
require a configured overlay. Keep all credentials, SSH keys, the state directory
and the artifact catalog outside Git. Paths in settings resolve from that file.
The following commands assume absolute paths in `SETTINGS`, `PARAMS`, `WORK`
and `RECEIPT`. Run Fabric from `benchmark/`.

```sh
cd benchmark
fab plan --settings "$SETTINGS" --params "$PARAMS" --output "$WORK/plan.json"
```

This is offline. Review the resolved settings, worst-case trial count,
lease lifetime, remaining-time guard, egress and disk budgets. Allow time
for startup, export, replay and teardown in addition to trial windows.
**Build, provisioning and remote execution can incur charges.** Start
those operations only when authorized.

### Build before acquiring validators

From a clean checkout of the pushed revision, build once and bind the
collected Linux release to a controller verifier compiled from identical
sources. Use an existing dedicated x86-64 Linux builder with Python
3.12+, at least 60 GiB free in `/tmp`, and access to the Git repositories,
compiler and dependency sources. Copy the [one-host inventory template](builder.example.json)
outside Git and replace the example values, including absolute paths to
the local identity and pinned known-hosts file. The builder is independent
of validator leases, billing, and the `fab destroy` lifecycle.

```sh
fab build-native --release --online --work-dir "$WORK/controller"
RECEIPT="$WORK/controller/target/release/unified-build.json"
fab build --settings "$SETTINGS" --builder-inventory "$BUILDER" --revision "$(git rev-parse HEAD)"
fab build-status --settings "$SETTINGS"
# After successful completion
fab build-collect --settings "$SETTINGS" --verifier-receipt "$RECEIPT"
```

Use `--install-packages` only to authorize installing prerequisites and
`ccache` on a dedicated Ubuntu/Debian builder as root. Otherwise provision
the tools beforehand. On a dedicated host with `ccache`, the worker keeps
an owner-only 10 GB C++ cache in `~/.delugi-builder-ccache`. It normalizes
the temporary build paths and checks preprocessed source, compiler content,
flags and pinned inputs. The Rust workspace, lock verification and release
packaging still run on a fresh build. Check `ccache-before` and
`ccache-after` logs for actual reuse. A missing cache tool permits a cold
build. Keep the controller work directory for local Cargo reuse.

The builder fetches a full Git commit ID and checks it out detached.
Use `build-status` and `build-collect` with the same settings. Collect a
confirmed failed build before redispatching it. A completed download can
be verified and rebound locally without an SSH connection. Keep the
collected release, verifier and catalog in place and reuse them for
subsequent parameter changes. Explicit `fab build --nodes 10` still
acquires the **entire** ten-host testbed to build on replica 0. Omitting
both builder choices fails before acquisition.

Alternatively, build a unified release on a separate x86-64 GNU/Linux host.
From the repository root on that host, run
`python3 -B scripts/sweep_artifacts.py pack --receipt "$LINUX_RECEIPT" --output "$BUNDLE"`.
Securely copy the complete directory to the controller. From its repository
root, run `python3 -B scripts/sweep_artifacts.py bind --directory "$BUNDLE" --verifier-receipt "$RECEIPT" --output "$CATALOG"`.
Use a new catalog path and point `settings.artifacts` at it. Preserve the bundle
and the controller verifier in place. The catalog references their paths.

From `benchmark/`, the remote task checks the release and fleet, creates or
reuses the testbed, publishes binaries, runs trials, verifies outputs, collects
evidence and renders charts. The final three tasks below reuse local results.

```sh
fab remote --settings "$SETTINGS" --params "$PARAMS" --name healthy-10
fab logs --settings "$SETTINGS" --params "$PARAMS" --name healthy-10
fab plot --settings "$SETTINGS" --params "$PARAMS" --name healthy-10 --endpoint admission
fab download --settings "$SETTINGS" --params "$PARAMS" --name healthy-10
```

### Reducing transfer volume

Add `--log-sample-hosts 1` to `fab remote` to collect optional process logs
from one replica per healthy trial. Omit the flag for all hosts, or use
`--log-sample-hosts 0` to skip those logs. The count must fit the smallest
committee in the sweep. A deterministic hash of trial ID and replica ID
selects the hosts independently of performance. The run identity includes
the count. Use a new run name to change it.

Raptr can skip node and supervisor stdout and stderr after verifying every
active host. Simple-IT, Autobahn, BLIP and Mysticeti-C can skip validator,
primary, worker and application text logs. Host checks still see the full
files. Fault trials retain the original collection policy, as do native
dispatch failures. A later failure during offline reconciliation cannot
restore omitted logs after teardown. Collection always includes Delugi's live
control streams and Commit Moonshot's replay archive through verification.

### Failed replicas in remote sweeps

For a nonzero replica exit the controller collects private diagnostic tails
in `trials/<id>/failure-logs/` independently of normal log sampling. Each
file holds up to 64 KiB after redaction. Simple-IT and Autobahn combine
stdout and stderr in role logs. The result records sizes, hashes and missing
files. The Raptr error summary is diagnostic, never a verified receipt.
Failed compact runs skip the full journal download.

A failed trial contributes no performance metrics and gets no automatic
retry. The next trial can run on the same fleet once the controller verifies
process termination and network restoration on every host, including any
TCP policy. It checks the saved failure receipt again before continuing.
This covers isolated workload, verification and postprocessing failures.
Ambiguous dispatch, missing cleanup, changed evidence, control mismatches,
unrecoverable storage errors and expired safety limits still stop the run.
The meter, lease and cancellation checks apply before each new trial.
A sweep with failed trials reports `completed_with_failures` and lists
`failed_trials`. Fabric reports failure after the sweep closes.

### Large trial results

Read trial results with `campaign_execute.read_trial_result(path, sha256)`
or `fab logs`. Preserve each complete trial directory when moving the
results. The reader accepts legacy files. For matching ordered digest
prefixes, the controller stores the longest sequence once and each
replica's exact length. It reconstructs the reports without changing the
signed receipt bindings, counters or latency observations. Divergent
prefixes are never merged by this encoding.

Logical results and TCP traces larger than 128 MiB use ordered 32 MiB
parts, each named and checked by SHA-256. The trial hash binds the
manifest. The controller publishes the manifest last. A logical document
has a 1 GiB encoded limit. If that limit is reached after verified isolation,
the controller records a compact failure with no score. A failure to record
or authenticate the isolation evidence stops the campaign. The separate
16 MiB configuration limit remains unchanged.

For Raptr, the `qs_batch_*` fields count initial Quorum Store batches
over the full run. Deferred frames are either resumed or still waiting
at freeze. Peak bytes and frames are maxima for a single sender-peer
queue. Refusals describe overload before transmission. Report these
separately from injected loss, measured wire traffic and verified outputs.
Historical results without these counters leave them absent.

Traced Raptr summaries retain the four intervals from commit to verified
output for each origin in `output_sums_us`. They cover payload retrieval
and validation, contiguous prefix wait, consumer wait and application
acceptance. Their sum must match the common output stage. The additional
`publication_operations` counters measure overlapping wall times per
operation, including diagnostics after the endpoint. Do not add them to
transaction latency.

Every eligible origin still contributes its full workload and signed
output evidence. `summary.csv` and `summary.json` record `log_sampling`
on sampled trials. `evidence_archive_bytes` counts evidence stream files
received by the controller where supported. It excludes SSH framing, live
streams, setup and consensus traffic. Missing counters mean unavailable.
Changing `fab logs` or `fab download` after a run cannot affect WAN usage.

Native setup compresses the Python runtime once per trial for transfer to
all hosts. Each host validates the original tar digest and file manifest
before running it. This leaves proposal encodings and consensus traffic
unchanged.

### Fleet lifetime

With `keep_alive: true` the successful run retains the fleet and billing can
continue. Set it to false to release owned instances after a run. Check
`fab info --settings "$SETTINGS" --nodes 10` and use
`fab destroy --settings "$SETTINGS" --nodes 10` for that committee alone.
`info`, `start`, `stop` and `destroy` accept comma-separated sizes. Without
`--nodes` these actions cover **all configured and previously saved sizes**
in the selected state directory, even if `--params` names just one.
Stopping retains billable resources. Verify that teardown closed all owned
leases, EIPs and packages. External inventory machines remain untouched.

Explicit `create` and `install` can retain several selected fleets at once.
On failure they roll back only testbeds created by that invocation.
`remote` with `keep_alive=false` processes and releases one size at a time.
Reusing a run name requires the
same plan, runtime, authorization and artifacts. An ambiguous in-flight trial
is marked interrupted and never silently repeated. Use a new name for a rerun.

## Automatic trial cleanup

Fabric and local sweeps use the same cleanup step for every protocol. The
controller finishes verification and reduction, saves the trial result and
campaign checkpoint, then rechecks the result digest and any bound parts,
TCP samples and uniform proxy report. Cleanup runs between trials, outside
the measurement window. A failed cell is eligible only after its saved
isolation proof passes the normal continuation checks. Interrupted runs and
unverified failures keep their inputs for investigation or offline reduction.

The controller removes generated transaction journals, event traces, receipt
bitmaps, database files, payloads, trial keys and per-trial runtime bundles.
It preserves reports, plots, configurations, timing aggregates, billing data,
bounded failure diagnostics and the hash-bound evidence inside the result.
This supports reopening the campaign, plotting and checking saved metrics.
**Full transaction replay and fresh signature verification are unavailable
after cleanup.** Confirm the trial's retention status before treating a path
in a historical manifest as a file that still exists.

Each finalized trial writes `retention.json` with file counts and logical
bytes removed. Logical bytes can include hard links. Sweep rows also record
`retention` in `state.json`. A partial or deferred cleanup emits a warning
and leaves the measurement and fleet teardown decisions unchanged.

The standalone counterpart runner, matrices, comparison and qualification
drivers apply the same policy after their last consumer of raw data. Lower
level workers and independent replay tools leave cleanup to their caller.
The policy only covers the trial directory on the controller. It never scans
other runs, follows symlinks, removes shared release catalogs or changes host
retention, lease or teardown settings.

## Read the output

Local results live under the chosen output directory. Fabric stores each run
under `state_directory/runs/<name>/`.

* `plan.json`, `resolved/` and `state.json` retain the plan, effective controls,
  per-trial status, refinement decisions, file hashes and cleanup results.
* `trials/` contains individual results and their verification metadata.
  Treat this directory as private. The optional download bundle has a 2 GiB
  input limit. Downloading cannot restore discarded journals.
* `summary.csv` has one row per trial. `by-rate.csv` groups repeats by committee,
  protocol, case and rate. `summary.json` retains the detailed records.
  Compare scheduled, actually offered when available, admitted and uniquely
  verified origin outputs. Output throughput uses only the measurement window.
  Completion and latency include drain. Examine unadmitted and admitted but
  unfinished counts, censored bounds, traffic source, output gaps and recovery
  observations. Empty fields denote unavailable observations.
* `figures/` contains performance, coverage and latency versus achieved throughput
  panels. Admission to verified origin output is the default latency endpoint.
  The historical `end_to_end` switch starts at scheduled arrival. Hollow points
  flag missing trials or incomplete cohorts. Repeat summaries show medians and
  ranges. The chart uses arrows for censored lower bounds. Missing or failed
  trials remain visible in the tables.

For offline rendering from the repository root, run
`python3 -B scripts/campaign_plot.py "$RUN/state.json" --output "$RUN/figures"`.
Use `fab logs` for hash-checked replay of a remote run. Check the recorded plot
status if Matplotlib is unavailable. A completed sweep alone does not establish
that profiles are scientifically comparable.
