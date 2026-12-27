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

## Evidence and deadlines

* Provide a matching unified release. A common archive containing stale Python helpers fails preflight. Repackage from a verified build receipt after Python changes and rebuild binaries when the native sources differ.
* The load cutoff and drain cap stay fixed. Each guest reduces its own verified output. A healthy early drain requires all origins to close and complete. Warmup membership follows the scheduled arrival. The controller excludes warmup carry-over from measured goodput and keeps drain completions separate. Latency starts at actual admission and ends at verified materialization at the origin.
* The controller pools sorted microsecond distributions, including unfinished ages. It validates prefix agreement, counts, identities and time boundaries. Full-load traffic without a measurement-only counter remains separately labeled. A compact authenticated report does not replace a complete signed journal for independent replay.
* A verifier may process every origin. The replay allowance uses the ceiling of committee rows divided by 3,750 rows/s, bounded to 600–3,300 seconds. This is a planning allowance. It does not predict throughput. Delugi uses a separate native lifetime, bounded page lookahead and a 120-second page-progress check. Its frozen output join uses temporary disk. Other adapters budget local finalization and replay separately from network and startup operations. Independent lease, budget and elapsed-time stops remain authoritative.
* Large committee TCP traces reside next to the trial result in `tcp-window.json`. The result binds the exact bytes by SHA-256. Preserve both files for plotting or resumption. Legacy inline diagnostics remain readable. Configuration input stays capped at 16 MiB. The result and each diagnostic file have separate 128 MiB limits.

## Failure and spending rules

A failed workload, verification or reduction can advance only when isolation is confirmed. The controller reopens and checks the retained record, process group cleanup, network restoration and applicable TCP and CPU treatments. It records a failed row with blank performance metrics. The sweep can finish as `completed_with_failures`. Fab reports this as an unsuccessful command after the run, so inspect the table before considering any retry. Ambiguous startup, lost cleanup, identity or treatment mismatch, damaged records and lost meter coverage still stop the sweep. Resumption does not repeat completed or isolated failed cells.

The Aliyun `aliyun-supervised-v2` policy supports 31 and 50 hosts. In private preparation code, use `scripts/aliyun_policy.py` to construct a policy, allocate integer-fen shares and bind the exact plan, ledger path, prior balance proof and per-trial cost and time projection. Initialize the single-use ledger against that authorization. The policy requires at least ¥15 cleanup margin and 600 seconds of lease guard, with a maximum 55-minute monitored interval. A fresh full-fleet sample is required before dispatch. The projected trial must fit both the remaining funds and time. A refusal leaves outstanding trials unrun. The separate supervisor can interrupt an admitted trial. Delayed provider billing makes the monitor a soft stop. The old pilot authorizations remain tied to their original plans.

## Local stress

From the repository root, run the following with a fresh output path.

```sh
python3 scripts/stress_controller.py --workers 6 --output stress.jsonl
```

This feeds generated rows with logical timestamps through the production origin reducer and pooled distribution checks. Workers process different grid cells. The test includes delayed warmup outputs, missing admissions, unfinished requests and drain completions. No VM, SSH session, key ceremony or live validator is involved. The reported worker memory is a process high-water mark. The test does not measure network throughput, native signature cost or consensus performance.
