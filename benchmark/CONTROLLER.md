# Six-protocol controller

Use [parameters.controller-six.example.json](parameters.controller-six.example.json) for a fresh healthy grid. Each rate is the aggregate across the committee. The template specifies 31 replicas, 25 useful bytes per transaction, 15 seconds of continuous warmup, 30 measured seconds and at most 5 seconds of drain. It selects Delugi recovery, Raptr, threshold Autobahn with the fast path disabled, Simple-IT Mempool with threshold lanes and unsigned ordering, Commit Moonshot with shared forwarding, and Mysticeti-C. The template uses the base branch's Raptr options and omits optional event tracing. Inspect the resolved options before comparing to historical releases.

## Offline preparation

Run from `benchmark/` with the 23 pinned December 17 manuscript files under `results/local/healthy-8vcpu/spec-dec17` relative to the repository root. On a new checkout, set `specification.paper_repository` to a verified copy of the same snapshot. The manuscript is external to Git. A newer draft fails the hash checks. A plan binds its settings before any fleet can be admitted.

```sh
fab plan --workload-only --params parameters.controller-six.example.json \
  --nodes 31 --tx-size 25 --rate 75000,100000,150000,200000,500000 \
  --warmup 15 --duration 30 --refine-points 0 --output preview.json
```

`fab monitored --check-only` takes the same selectors plus the private settings and authorization files. Use identical selectors in both commands. A changed plan requires a matching authorization. `--protocols` accepts comma-separated protocol IDs. For a fixed ordered subset, use a saved schedule whose entries match the selected grid. To switch committee, also use the matching reviewed committee specification and host profile. The sampler and controller leave consensus delays, signature checks and quorum rules unchanged.

The template sets `bench.controller_version` to 2. Warmup requires healthy execution, replica-local evidence and a 5-second drain cap. The combined load must fit 60 seconds. Native limits still apply, including per-origin admission capacity. The standard grid has 30 cells. The workload preview carries exact origin allocations and projected replay deadlines. It grants no permission to spend, makes no network calls and does not establish that a paid lease will fit.

## Monitored Aliyun runs

Use a fixed healthy grid or an explicit healthy schedule with a five-second drain cap. Set `--refine-points 0` before binding a plan. Select any additional rates from the verified results of a previous campaign. A request for a live adaptive decision, a fault trial or an unsupported profile is rejected before launch. These restrictions apply to `fab monitored`. Other runners can still evaluate adaptive grids.

1. Before renting, prepare the Linux bundle and a matched controller release. Keep the full catalog, including `common.local_verifier.build_receipt`, even for a subset of protocols. The receipt must cover the selected native replay roles. Mysticeti-C uses the local WAL verifier. The check-only command validates the plan and spending inputs. Full preflight checks the release before provisioning.
2. All five regions start in one parallel phase. After a region joins the NIC meter its hosts can install dependencies while others boot. The controller uploads each distinct release once per region. The first member distributes it over the region's private WireGuard paths. Every receiver checks the archive and installed executable identities.
3. No synthetic bandwidth load or inter-replica RTT calibration runs. The configured EIP rate is a peak setting. Actual throughput and one-way delays remain unqualified. Fresh keys, runtime integrity, process readiness, load epochs, CPU and TCP settings and the spending decision still precede input. Trials run sequentially on the same fleet.
4. After each drain, freeze the logs, collect the mandatory compressed evidence from every replica and confirm isolation. A `captured` cell earns no performance credit. Keep the meter live through transfer and include transfer cost in the trial forecast. Full logs can use more disk and charged egress than origin summaries. An interrupted transfer cannot produce a successful result.
5. Immediately after the final capture or a stop, initiate teardown in every region. The supervisor requires the bound fleet and regional leases to be closed, records `confirmed_release` in `end.json`, then replays completed captures locally. A stop leaves unstarted trials unrun. Workload signature verification and verified materialization still run inside the timed protocol. Post-run journal verification, cohort and latency reduction, plots and raw journal retirement run on the controller. Retain the release and sufficient local space for compressed captures and up to two simultaneous expanded journals.

## Deployment archives

`sweep_artifacts.py pack` produces a deterministic gzip tar for each native profile. The release index records `native_suffix` and the SHA-256 of each compressed archive. Keep the index and files together when moving the release. Legacy indexes still select raw tar files. The publisher compresses each legacy tar once before uploading to the fleet and retains its original archive identity. Do not mix both encodings in one release directory.

The publication's `transfer` record contains the compressed and decoded sizes and SHA-256 values. The installer checks the upload, decodes a single bounded gzip member, verifies the decoded tar and rechecks the manifest and executable hashes. The common Delugi/Raptr archive already uses gzip. Deployment compression leaves consensus messages, WAL contents and measured protocol traffic unchanged.

## Evidence and deadlines

* Provide a matching unified release. A common archive containing stale Python helpers fails preflight. Repackage from a verified build receipt after Python changes and rebuild binaries when the native sources differ.
* The load cutoff and drain cap stay fixed. A healthy early drain requires all origins to close and complete. Warmup membership follows the scheduled arrival. The controller excludes warmup carry-over from measured goodput and keeps drain completions separate. Latency starts at actual admission and ends at verified materialization at the origin.
* The controller pools sorted microsecond distributions, including unfinished ages. It validates prefix agreement, counts, identities and time boundaries. Full-load traffic without a measurement-only counter remains separately labeled. A compact authenticated report does not replace a complete signed journal for independent replay.
* A verifier may process every origin. The replay allowance uses the ceiling of committee rows divided by 3,750 rows/s, bounded to 600–3,300 seconds. This is a planning allowance. It does not predict throughput. Delugi uses a separate native lifetime, bounded page lookahead and a 120-second page-progress check. Its frozen output join uses temporary disk. Other adapters budget local finalization and replay separately from network and startup operations. Independent lease, budget and elapsed-time stops remain authoritative.
* Large committee TCP traces reside next to the trial result in `tcp-window.json`. The result binds the exact bytes by SHA-256. Preserve both files for plotting or resumption. Legacy inline diagnostics remain readable. Configuration input stays capped at 16 MiB. Both the standalone runners and the sweep publish each result once. The 128 MiB cap applies to individual files. Larger JSON documents use an ordered manifest and SHA-256-bound 32 MiB parts, with a 1 GiB limit per document. Keep the parts with the root manifest and read through `campaign_execute.read_trial_result`.
* Raptr replicas arm 2.5 seconds ahead of their own local clock upon receiving the request. The controller retains each arm request's send and receive bounds. These host-local epochs do not synchronize clocks across the fleet.

## Failure and spending rules

A failed workload, verification or reduction can advance only when isolation is confirmed. The controller reopens and checks the retained record, process group cleanup, network restoration and applicable TCP and CPU treatments. It records a failed row with blank performance metrics. The sweep can finish as `completed_with_failures`. Fab reports this as an unsuccessful command after the run, so inspect the table before considering any retry. Ambiguous startup, lost cleanup, identity or treatment mismatch, damaged records and lost meter coverage still stop the sweep. Resumption does not repeat completed or isolated failed cells.

The Aliyun `aliyun-supervised-v2` policy supports 31 and 50 hosts. In private preparation code, use `scripts/aliyun_policy.py` to construct a policy, allocate integer-fen shares and bind the exact plan, ledger path, prior balance proof and per-trial cost and time projection. Initialize the single-use ledger against that authorization. The policy requires at least ¥15 cleanup margin and 600 seconds of lease guard, with a maximum 55-minute monitored interval. A fresh full-fleet sample is required before dispatch. The projected trial must fit both the remaining funds and time. A refusal leaves outstanding trials unrun. The separate supervisor can interrupt an admitted trial. Delayed provider billing makes the monitor a soft stop. The old pilot authorizations remain tied to their original plans.

## Traffic heartbeat recovery

Once all 31 or 50 Aliyun hosts are enrolled, each traffic poll normally has two seconds to finish. When all outstanding replies belong to one region, the monitor can wait up to two additional seconds using the same authenticated sessions and challenges. The gap between complete reads is capped at five seconds, including controller overhead. The time stop and worker watchdog remain in force.

A complete late poll is charged immediately. Its `traffic.jsonl` row records `delayed_region`, `delayed_replicas` and `poll_duration_ms`. Single-host delays also retain the original `delayed_replica` field. The controller immediately requests another full sample. A new trial must wait for a timely reading started after its admission boundary. No partial counters or estimated replacements can authorize dispatch. A second consecutive delay, outstanding responses across multiple regions, an expired deadline, a broken session, invalid counters or a failed journal write still stop the campaign and trigger teardown. Billing can continue during the extra wait.

## Local qualification

With a matching unified release, run `python3 scripts/qualify_counterparts.py --manifest /path/to/unified-build.json --output /fresh/private/path --paper-repository /path/to/dec17` from the repository root. The default matrix covers Delugi, Commit Moonshot, Mysticeti-C, threshold Autobahn with the fast path off, and Simple-IT with author-collected threshold lanes. Raptr has a separate stress harness. Each run uses four validators on unshaped loopback, 10,000 or 25,000 aggregate tx/s, 25 useful bytes, a 15-second warmup, 30-second measurement and up to 5 seconds of drain. This exercise does not pin 8 dedicated vCPUs or emulate WAN links. Autobahn uses its full equal-rate observer and recomputes the measured window from the verified cohort database. Simple-IT uses isolated loopback fixtures and the same worker and threshold verification routines as the remote runner.

Check `gate.json` for the native execution status and the separate `accepted` result. Qualification requires at least 99% admission and 99% completion of the scheduled measurement cohort, positive in-window output from that cohort and at most 1% second-half backlog growth relative to second-half offered input. Failure to meet any gate produces nonzero exit. Preserve the private output directory locally. It may contain signing keys.

## Local stress

From the repository root, run the following with a fresh output path.

```sh
python3 scripts/stress_controller.py --workers 6 --output stress.jsonl
```

This feeds generated rows with logical timestamps through the production origin reducer and pooled distribution checks. Workers process different grid cells. The test includes delayed warmup outputs, missing admissions, unfinished requests and drain completions. No VM, SSH session, key ceremony or live validator is involved. The reported worker memory is a process high-water mark. The test does not measure network throughput, native signature cost or consensus performance.
