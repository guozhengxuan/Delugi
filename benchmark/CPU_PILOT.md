# Measuring CPU scaling on a 31-host fleet

The paired diagnostic uses a single 8-vCPU, 32 GiB g9i.2xlarge per validator. Both arms incur the 8-vCPU price. The treatment is the CPU set available to the validator process tree. Extra memory, the VM network limits and the CPU available to the kernel remain those of the larger machine.

## Offline planning

Generate a new parameters file from the chosen 31-node baseline. The output path must be unused. Supply the reviewed paper tree to validate the repository's existing specification pin.

```sh
python3 scripts/plan_cpu_pilot.py \
  --base benchmark/parameters.monitored-n31.example.json \
  --pairs 2 --paper-repository /path/to/reviewed-paper \
  --output /tmp/paired-cpu.json
cd benchmark
fab plan --workload-only --params /tmp/paired-cpu.json
```

The generator preserves the input profile's warmup and implementation controls. Review the reported duration and the resolved Raptr options before approving any run. The original published controller at `65a9052` supports zero warmup and fixes the Tokio and Rayon pools at two workers each. For a controller with the separately qualified warmed profile, explicitly select `benchmark/parameters.monitored-n31-8vcpu.example.json` as the base. That profile uses 15 s of offered warmup and four workers in each Raptr pool. A controller without warmup support rejects that profile. Keep each pair on the same source, build, workload and controller version.

| Pairs through | Protocol | Aggregate tx/s | Allowed logical CPUs in order |
|---|---|---:|---|
| 1 | Raptr | 20,000 | 4 then 8 |
| 2 (default) | Simple-IT Mempool, BLS lanes only | 20,000 | 8 then 4 |
| 3 | Standard threshold Autobahn | 50,000 | 4 then 8 |
| 4 | Raptr | 50,000 | 8 then 4 |

The default has four individual trials. Every entry of `bench.schedule` has exactly `protocol`, `rate` and `trial_vcpus`. Set `node.host_vcpus` to 8. For other rates, edit both the schedule and its rate list before generating a new plan hash. Each protocol and rate must have one adjacent pair. Fast paths are disabled for the threshold protocols. Both Raptr arms use tracing, a 150 ms Quorum Store poll and split streams. The experiment preserves the original signature checks and protocol-specific timing rules.

## Supervision

* Provisioning requires a separate fresh authorization and a reconciled 31-host ledger. The monitor, expiration guard, teardown and authorization checks remain in force. An offline file confers no permission to spend. A stop can interrupt a pair.
* The five-region monitored lease profile requires consistent g9i.2xlarge shapes and 200 GiB disks. The authorized regional shares are ¥39 compute and ¥31 traffic. The hourly instance and disk quote must be at most ¥3.85. Recheck live capacity and prices before a separately approved campaign.
* The Linux supervisor requires logical CPUs 0 through 7 and four reciprocal two-thread sibling sets in sysfs. It orders pairs by logical ID and selects the first two complete pairs or all four. Missing topology, a reduced inherited mask or mismatched host resources fail closed.
* The launcher applies and reads back the mask before exec. Sampling checks all currently live threads of the owned process group roughly twice a second. A thread observed outside the assigned mask fails the trial. Very short-lived tasks can exit between samples. Affinity applies to the measured process tree. External SSH, traffic collection and kernel services remain outside that mask.
* The resource record binds the host index, workload digest, trial ID, run nonce, topology and observed mask. CPU seconds cover the supervised lifetime, which can include setup, drain and native offline work. Peak RSS is the largest child, not summed memory. The controller validates each receipt before accepting the trial and again during replay. Keep these supervisor observations separate from cryptographic signatures on protocol evidence.

## Reading the result

Run `fab logs` on a saved campaign to export two extra tables. `bls-operations.csv` records counts, observing replicas, local mean durations, histogram quantile upper bounds and evidence status. `bls-pairs.csv` records both CPU arms, cohort coverage, in-window verified output, censored latency and comparisons for matched arms. `fab plot` and `fab decompose` keep the CPU arms distinct. All roles are also retained in the existing role timing table.

[Raptr measurements](../core/raptr/BLS_TIMING.md) distinguish native BLS multisignatures, deferred acknowledgments, queue delays and inclusive Quorum Store work. The native post-quorum aggregate and verify operation includes its invalid-share fallback. [Simple-IT](../core/simple-it/threshold/README.md) uses the Autobahn threshold implementation for lane support and advancement. Threshold subcalls include signing, checking shares, interpolation and verifying combined proofs. Failed attempts have separate labels. Cache hits and optimistic deferrals do not count as cryptographic verifications.

Role timings are inclusive wall times over the captured interval, potentially including warmup and drain. Never add them to per-transaction stages or divide their counts by the measured input duration. Raptr and Simple-IT use signed evidence bindings. Autobahn role timing comes from freshness-checked observer snapshots collected over authenticated SSH. Stale or missing observations remain explicit. A single paired diagnostic can identify promising effects but cannot establish a causal speedup from BLS alone.
