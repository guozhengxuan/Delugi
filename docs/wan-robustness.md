# WAN robustness campaigns

These are offline plans and controller checks for three remote experiments.
No fleet has been launched and no WAN measurements are reported here.
The experiments use one fixed Δ and Delugi recovery at λ = 3. The Δ and λ
sweeps remain in the [local experiments](../scripts/robustness/README.md).

## Resolve the experiment offline

Run from the checkout root. The reviewed manuscript snapshot is pinned by
[`provenance/spec-2026-12-17.json`](../provenance/spec-2026-12-17.json)
(SHA-256 `ddeeed140f4c2bcb0b4f130fda8ffe6049cd4f35ffab811292071bf7bd6d3010`).
This workspace keeps the matching paper tree in
`results/local/healthy-8vcpu/spec-dec17`. That local archive is outside version
control. On another machine pass a copy of the same verified source tree. The
planner reads the source files and rejects drift from the manifest.

```sh
out="$(mktemp -d)/plans"
python3 -B scripts/robustness/wan.py \
  --paper-repository results/local/healthy-8vcpu/spec-dec17 \
  --output "$out"
python3 -B scripts/aliyun_bench.py campaign \
  --config "$out/loss.campaign.json" --resolve
```

The first command creates a fresh directory after all selected protocols
resolve. The second independently resolves the loss plan in the ordinary
campaign controller. Both commands are local, require no credentials and
make no host connections. Use `--scenario loss`, `--scenario delay` or
`--scenario silence` on the planner to produce only one comparison.

Each scenario yields three files. The `.parameters.json` file is the input
for the benchmark controller, the `.campaign.json` file is the compact
campaign configuration, and the `.resolved.json` file records the plan,
its digest and the effective per-trial settings. The last file has
`comparison_eligible=false`. It contains no observations.

## Fixed comparisons

Defaults use 31 replicas, 3,100 total transactions/s from honest origins,
25 useful bytes/transaction, Δ = 2,000 ms, seed 91, no warmup, and one trial
per arm. These are workload settings. Their values do not establish that all
systems sustain the selected load. Each campaign uses one committee and one
load. The Delugi profile uses compact VOTE and disables proposal compression.
The planner preserves each protocol's own timing rules.

| Scenario | Implementations | Matched control and treatment | Load + drain |
| --- | --- | --- | --- |
| Loss | Delugi, Raptr, Mysticeti-C | On one sender, omit one seeded position per 100 eligible original copies in [15, 35) s | 60 + 15 s |
| Delay | Delugi, Raptr | On one sender, select the first eligible batch in [5, 14) s and hold its initial copies for 8 s except at one early peer | 30 + 15 s |
| Silence | Delugi, Commit Moonshot, Opt-Mempool-Simple-IT | Compare healthy startup with one silent first leader and inspect slots 1–3 | 30 + 10 s |

Loss and delay run with every origin active. Both arms record original
nonempty publications per remote recipient. Control arms perform the same
accounting with zero omissions or holds. The impaired sender defaults to
replica 0. A final partial group of 100 may see no loss. The remaining 25 s
of offered load after the loss interval allow repair to continue. Delay
uses early peer 4 by default at 31 replicas. The peer is an intended early
recipient. An actual proposal, vote or effect on ordering requires evidence
from the traces. Delugi sends a BATCH and Raptr sends a Quorum Store publication.
Mysticeti-C publishes transaction-bearing blocks, so omitting a block also
withholds its DAG metadata on that edge. The selector leaves repair traffic,
transport retries and separate ordering messages alone. Each sender measures
elapsed time from its own load epoch.

Silence uses a fixed unavailable identity throughout the run, replica 0 for
Delugi and Commit Moonshot and replica 1 for Simple-IT. Only the opening
three slots enter the silent-leader comparison, so a later return of the
same leader cannot count as a second event. The load is redistributed over
active origins. Commit Moonshot uses inline proposals and 3Δ view timers.
Opt-Mempool-Simple-IT uses Opt-RBC with 8Δ timers. The comparison distinguishes
direct commitment, ordered observations and materialization. A missing slot
stays missing in the observer record. Delugi's first admission can precede
workload start, so use replica-local elapsed times for the ordering analysis.

## Dispatch and evidence

A future authorized run uses the existing benchmark controller in live
verification mode and a unified Linux build for all selected protocols.
The planner has no dispatch option. `campaign_adapters.resolve` binds the
workload and treatment to each arm. `campaign_execute.run_published`
rechecks the arm before invoking the common, native or Moonshot runner.
Publication arms use the native healthy workload with explicit publication
settings. The CSV labels control and treatment separately. Ordinary
`missing-data` cases change the origin population or omission scope and
cannot substitute for these controls. The post-release verification path,
adaptive five-second drain and ordinary loopback runner are excluded.

A successful publication trial retains `publication/schedule.txt`, the
per-replica original and release ledgers, and `publication-metrics/` in its
trial directory. Each silent trial stores the observer summary in
`result.json` under `silent_evidence`. The controller rejects mismatched
or ineffective exposure and verifies saved evidence again before resuming.
An ambiguous interrupted trial is never silently rerun. The normal cleanup
still retires generated secrets and databases. These arms keep the timing
journals, observer evidence and cohort pages needed for analysis and replay.

## Reading a trial

* `publication_evidence` reports the eligible copy count at the chosen sender,
  the actual number omitted and the number released after a hold. Divide
  `dropped` by `source` for that sender's realized loss rate. A release records
  acceptance by the local transport. The recipient can receive the data
  through a repair earlier.
* `publication-metrics/origins.csv.gz` has one row per scheduled request.
  Empty admission and output fields preserve misses. In `windows.csv`, plot
  `output_tx` against the second of local output. Plot `p95_completed_ms`
  against the second of admission alongside `unfinished_admissions`. Use
  the sender and other origins separately to see whether one stream stalls
  the others. The `all` series combines them.
* For delay, `publication-metrics/target.json` records the first Delugi round
  covering the target height, support at each proposal, and advances on other
  streams. For Raptr, inspect `selected_by_early_peer`, subblock position, each
  observer's vote support, first committed prefix and time to inclusion.
  If the early peer never selected the batch, the delay still occurred, but
  the run cannot demonstrate truncation at that peer.
* For silence, use each observer's slot 2 and 3 timestamps in `silent_evidence`.
  Delugi records direct commitment and ordered release separately. Moonshot
  records commitment where locally observable and ordered output elsewhere.
  Simple-IT records the application of a decided cut. Never subtract clocks
  from different machines or treat a missing timestamp as zero.
