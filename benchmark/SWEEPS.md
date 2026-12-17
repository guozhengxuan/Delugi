# Reproducible rate sweeps

[Example parameters](configs/sweep.parameters.json) cover Delugi, Raptr, Simple-IT
Mempool, Simple-IT Dispersed, Autobahn, Autobahn BLIP, Mysticeti-C and Commit
Moonshot. Each trial starts fresh replicas at one fixed **aggregate** offered
rate. Protocol order is shuffled reproducibly at each rate. Trials run
sequentially. Each committee gets its own load grid.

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

| Setting | Meaning |
| --- | --- |
| `bench.protocols`, `bench.nodes` | Select implementations and committees. All eight support 4 and 10. Exclude Commit Moonshot and the Delugi recovery profile at 50 because they require n = 3f + 1. |
| `bench.rate` | One to six distinct increasing integers in 1–80,000 tx/s. The generator distributes arrivals across honest origins. |
| `bench.runs`, `duration`, `drain` | 1–10 repeats per cell, 1–60 measurement seconds, 0–15 drain seconds. No offered warmup. |
| `bench.tx_size` | Useful transaction bytes before protocol-specific envelopes and signatures. The example uses 512. |
| `node.Delta_ms` | Common delay bound Δ. Each adapter retains its own timeout formulas. |
| `node.delay_ms`, `egress_mbps` | Added one-way delay and aggregate egress per validator for controlled links. Set added delay to zero for observed WAN. |
| `node.protocol_options` | Per-profile overrides. Inspect the effective settings under `resolved/` for every trial. Native remote startup time is separate from measurement. |

The example uses six rates from 1,000 through 32,000 tx/s, three repeats, 60 s
of measurement and 15 s of drain. This gives 144 initial trials and at most 216
with refinement, or 3 to 4.5 hours of measurement plus drain. Budget additional
time for startup, verification, downloads and cleanup. Plan storage for every
replica and every repeat. The sample raises Raptr's journal ceiling from
4 GiB to 12 GiB per replica. These are limits, not disk reservations. High
loads can still exhaust a host or an export limit. Start with a short pilot.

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
runner also accepts `--threshold-signatures`. The experimental
`ed25519+threshold-bls-v1` mode retains Ed25519 votes for signer attribution
and adds mandatory BLS12-381 threshold proofs. It measures the cost of both
authenticators and does not provide compact wire certificates. A trusted
benchmark dealer generates per-trial keys for equal-stake committees.
Availability, regular votes and fast commits need ceil(n/3), floor(2n/3)+1
and n shares respectively. Timeout reports with different contents retain
individual authentication. See [provenance](../core/autobahn/PROFILES.json).

Check `signature_mode` and the four `threshold_*_lower_bound` columns in
`summary.csv`. Per-phase counts in the trial manifest cover the primary
process lifetime, including startup and drain. Snapshot counters can omit
operations after the last checkpoint. Fast and fallback paths use different
phases, so a single run can legitimately have zero combinations for one of
them. Keep results from different modes in separate series.

### How the extra points are chosen

Remove `bench.refinement` for an entirely fixed grid. With at least two
initial rates, the example permits one adaptive pass per committee.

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
trials. A timed local Mysticeti pause cannot model a permanently absent leader.

## Local diagnostic run

Use a private working directory outside the checkout. Set `PARAMS` to a
small pilot first, for example four validators, rates [20, 120], one repeat,
two seconds of measurement and three seconds of drain. Use a smaller
`min_step_tps` such as 10 for that grid. Local trials use unshaped loopback
and share the host. Their reports identify that scope explicitly.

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

## Remote deployment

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
lease lifetime, remaining-time guard, egress and disk budgets. **Build,
provisioning and remote execution can incur charges.** Start those operations
only on an authorized fleet. For a clean checkout of the pushed revision,
build once and bind the collected Linux release to a controller verifier
compiled from the same sources.

```sh
fab build --settings "$SETTINGS" --nodes 10 --revision "$(git rev-parse HEAD)"
fab build-status --settings "$SETTINGS"
# After successful completion
fab build-collect --settings "$SETTINGS" --verifier-receipt "$RECEIPT"
```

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

With `keep_alive: true` the successful run retains the fleet and billing can
continue. Set it to false to release owned instances after a run. Check
`fab info --settings "$SETTINGS"` and use `fab destroy --settings "$SETTINGS"`
for final cleanup of the owned deployment. Reusing a run name requires the
same plan, runtime, authorization and artifacts. An ambiguous in-flight trial
is marked interrupted and never silently repeated. Use a new name for a rerun.

## Read the output

Local results live under the chosen output directory. Fabric stores each run
under `state_directory/runs/<name>/`.

* `plan.json`, `resolved/` and `state.json` retain the plan, effective controls,
  per-trial status, refinement decisions, file hashes and cleanup results.
* `trials/` contains individual results and replica evidence. Treat this
  directory as private. The optional download bundle has a 2 GiB input limit.
  Large runs retain their original files even when bundling fails.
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
