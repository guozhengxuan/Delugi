# Commit Moonshot local evaluation

The [paper, §II](https://arxiv.org/pdf/2401.01791v2#page=3) leaves
transaction distribution open, subject to retry and deterministic output.
The [DSN experiment, §VI](https://dsn2024uq.github.io/Proceedings/pdfs/DSN2024-6rvE3SSpzFYmysif75Dkid/410500a470/410500a470.pdf#page=9)
modified the Jolteon implementation in the
[Narwhal-HotStuff branch](https://github.com/facebookresearch/narwhal/blob/ca1a173eefd46924f5548aa6c1e9534a3f867b42/hotstuff/src/proposer.rs#L144-L158).
The authors removed Narwhal and the client process and generated the payload
at proposal construction. The timed adapters here measure admission through
verified output at the submitting replica. Keep this distinction when
comparing with published latency.

The default `local` policy lets an origin select its own pending requests.
The `shared` policy forwards admitted requests to every other validator and
keeps the full payload in the proposal. This has the broad structure of
the pre-Quorum Store mempool described in
[AIP-26](https://github.com/aptos-foundation/AIPs/blob/1b07e9943b91b960a1b95b4f6440a7650b5da19c/aips/aip-026-quorum-store.md#L35-L57).
Neither inline mode implements Aptos Quorum Store. The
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

## Experimental Commit Moonshot with Simple-IT threshold lanes

Use this separate experimental profile when any leader should be able to select
every origin's certified prefix. Commit Moonshot still signs proposals and
runs its own optimistic, normal, fallback and commit rules. Label the result
**Moonshot + Simple-IT threshold lanes**. The hybrid is a project adaptation.
The DSN experiment used a different payload generator.

```sh
umask 077
WORK=$(mktemp -d)
python3 scripts/build_moonshot_counterpart.py --output "$WORK/release" \
  --simpleit-lanes --test-lanes --jobs 8
python3 scripts/run_moonshot_local.py \
  --source-build-receipt "$WORK/release/build-receipt.json" \
  --output "$WORK/lanes" --nodes 31 --rate 20000 \
  --duration-ms 30000 --drain-ms 5000 --useful-bytes 128 \
  --case healthy --delta-ms 2000 --max-block-bytes 1880000 \
  --replica-summary --dissemination simpleit \
  --lane-batch-bytes 92160 --lane-delay-ms 0
```

The builder projects the existing native threshold library and pinned lock
into a temporary workspace. A fresh dealer binds the keys to the ordered
membership for each run. This profile requires independent loopback processes,
healthy n = 3f + 1 with 4–31 members, replica summaries and a 5 s adaptive
drain. The ordinary build and remote runner retain their existing profiles.

* Each origin signs a hash-linked FIFO batch and sends it to all peers.
  As in the [Simple-IT proposer](../simple-it/mempool/primary/src/proposer.rs),
  the next batch waits for the previous origin certificate. This adapter
  suppresses empty batches and supports an optional dwell time. The raw
  lane budget counts the 52-byte identity plus useful bytes per request.
  Match a Simple-IT useful-byte budget B by setting the raw budget to
  floor(B / useful_bytes) × (useful_bytes + 52). At 128 useful bytes the
  example matches 64 KiB of useful content or 512 requests per batch.
  The CLI default is 65,536 raw bytes. The upper limit is 1 MiB.
  `--lane-queue-capacity` defaults to 4,096 requests per origin and bounds
  the admitted FIFO awaiting a batch. A full FIFO delays admission until
  space is available. Requests still waiting at input closure count as
  unadmitted. Compare both admission and completion fractions across runs.
* Replicas multicast both threshold shares using the [Simple-IT statements
  and thresholds](../simple-it/threshold/auth.rs). Up to three workers per
  replica verify remote shares in sender order. The default follows Simple-IT
  and reserves one CPU, with the worker count clamped to 1–3. Use
  `--lane-verification-workers 1` to limit concurrency per replica or
  `--lane-verification-workers 0` to run the same share checks inline.
  The main loop counts each
  authorized voter once, combines and verifies the group certificates.
  A leader selects each latest locally linked tip at 2f + 1. An incoming cut
  requires the f + 1 local support from
  [Simple-IT cut eligibility](../simple-it/evidence/native/mempool_eligibility.rs).
  The hybrid also requires this voter to have endorsed the linked prefix.
  Its choice at each height survives pruning, including for delayed proposals
  and fetched blocks. This extra check can delay voting.
  The orderer carries one position per member in numeric order. Each tip
  costs 52 bytes including its length field, or 1,612 bytes for 31 members.
  The proposal budget limits these references. An entire previously unseen
  prefix can be committed by one reference.
* Each observer expands the committed prefixes in block, origin and height
  order. Missing bodies trigger signed-header retrieval and delay the entire
  cut. Replay checks the signed receipt, Moonshot proofs, lane chains, batch
  signatures and certificates, and recomputes every output ID. Prefix overlap
  produces no extra outputs. Archive `lanes.bin` for each observer and the
  public `keys/threshold-public.json` alongside the standard public evidence.
  Keep all private signing material out of evidence bundles.
* Only repair requests use a three-peer fanout. The hybrid borrows the
  [Simple-IT header fetch](../simple-it/mempool/primary/src/header_waiter.rs)
  [default fanout](../simple-it/mempool/config/src/lib.rs) and replaces its
  random sampling with deterministic rotation for missing bodies and proofs.
  At 31 nodes, ten unanswered attempts for the same request cover all 30
  peers. Body and proof requests alternate when both are due, sharing one
  request slot every 25 ms. Retries wait at least 500 ms per body or proof
  origin. Repair counts measure request rounds, each sent to three peers.
  Initial header and ballot broadcasts still reach every other replica.
* Check `final.json` → `body.lane_metrics` for local batch creation and
  certification clocks, threshold operation counts, extra proposal checks
  before deferral and buffer drops. A leader may reach quorum before the
  origin does. The origin certificate time cannot substitute for selection.
  Remote validation includes any wait for local support. The latency clock
  ends after ordered request materialization. The controller rejects trials
  with capacity drops or unresolved lookahead gaps. A delayed proposal or
  verified frame beyond the eight-height window triggers rate-limited
  catch-up from the next height. The receiver checks both group proofs and
  the origin-signed body before advancing. A conflicting local endorsement
  cannot be replaced. The experiment makes no progress guarantee for an
  equivocating origin. Use `lane_progress_at_cutoff` for batched and locally
  certified request counts. A batch created during shutdown receives no
  credit at the earlier cutoff.
  A loopback test alone cannot establish WAN latency or fault tolerance.

### Private WAN execution

The unified native build enables `delugi-moonshot/simpleit-lanes`. The
protocol uses lanes only when explicitly selected. For a healthy 31-node
campaign, set the following fields under `node.protocol_options.commit-moonshot`.
Use 5 seconds of adaptive drain. The batch size counts body and identity
bytes. The proposal budget counts the encoded cut.

```json
{
  "dissemination": "simpleit",
  "lane_batch_bytes": 1048576,
  "lane_delay_ms": 0,
  "lane_queue_capacity": 4096,
  "lane_verification_workers": 3,
  "max_block_bytes": 1048576,
  "max_wire_bytes": 4194304,
  "view_timeout_multiplier": 3
}
```

Package both Linux Moonshot executables from the unified release. Add a
`lane_dealer` entry alongside `unified_archive` and `sha256` in the Moonshot
catalog entry. It contains absolute paths `binary` to the controller's
`moonshot-node` and `build_receipt` to its matched `unified-build.json`.
Retain `moonshot-replay` beside the controller executable for receipt checks.
The controller verifies both builds against the checkout before provisioning.

Each replica generates its own signing key. The trusted controller generates
fresh threshold shares for that committee and sends each replica its own
share over SSH. The public file digest binds the signed evidence to the run.
This experiment uses all-to-all shares in both domains. Validators need
distinct private IPv4 endpoints. Each validator replays its own signed
archive before returning an origin summary. Warmup inputs and their outputs
stay separate from the measured cohort. Threshold counters include warmup.
Report this hybrid separately from the inline and shared forwarding profiles.
