# Healthy 31- and 50-validator campaigns

This is an offline workload specification. Provisioning requires an independent review of the release, network, placement, quotes, budget and launch authorization. The examples contain no authorization or credentials.

## Reproduce the plan

Run from the checkout root. Use the exact archived 23-file manuscript tree under `results/local/healthy-8vcpu/spec-dec17` or point `--paper-repository` at another copy. The controller checks each file against the selected manifest. A current manuscript checkout may have drifted. The 50-member recovery extension keeps its own review pin.

```sh
python3 -B scripts/healthy_profile.py --nodes 31 --series headline --output /tmp/healthy-31.json
(cd benchmark && fab plan --workload-only --params /tmp/healthy-31.json)
(cd benchmark && fab plan --workload-only --params parameters.monitored-n50-8vcpu.example.json)
```

The generator writes a new file and refuses overwrites. Use a separate output file and campaign directory for each treatment. The two examples target 8 vCPUs, 32 GiB, one replica per host, observed WAN, 1,000 Mbit/s per sender, no injected delay, provisional Δ of 2,000 ms, Linux TCP window retention and preconnection. Preconnection attempts can fail and retry. Simple-IT always attempts primary preconnection in the unified build. Actual one-way delay under load is unknown.

Each rate is the aggregate across all origins. The examples use one trial at each of 2k, 5k, 10k, 20k and 50k tx/s, seed 1, with 25 useful bytes. The byte target is the application data. Signatures, metadata, envelopes, redundancy and repairs vary across protocols. Each replica admits on one continuous global schedule. Discard 15 s of scheduled arrivals, measure 30 s and drain until all origins finish or the local 5 s cutoff. No restart at the measurement boundary. The controller validates every native receipt, including the discarded prefix. The warmed mode uses replica-local replay in the supervised runner. Unsupported stand-alone local command adapters reject a warmup.

| Series | Treatment |
|---|---|
| headline | Five separate protocols. Delugi uses two streams, compact VOTE, zstd-1 and 20 ms / 512 transactions. Raptr uses signed Aptos envelopes, split streams, concurrent verification, two pools of four workers, ingest verification and 150 ms QS polling. Simple-IT Mempool uses signature-free protocol messages over authenticated TLS. Commit Moonshot uses local FIFO, a 1 MiB proposal budget and memory storage. Standard Autobahn uses compact threshold BLS with the fast path enabled and a 250 ms wait. |
| diagnostics | Same workload with Delugi causal trace and Raptr latency trace enabled. Trace is off for those two headline profiles. Keep this treatment separate even at the same rate. |
| simpleit-mempool-threshold | Same Mempool implementation with BLS on lanes and signature-free ordering. Independent profile and key material. |
| autobahn-slow | Same standard threshold Autobahn with the fast path disabled. |
| raptr-50ms | Changes the QS poll only. Other native timers and nonempty batch rules still apply. |
| commit-moonshot-shared | Experimental inline forwarding across origins. The local FIFO and shared arms both retain in-memory storage. The Simple-IT hybrid is excluded. |

The 250 ms Autobahn wait is Δ/8. It is a candidate value pending WAN calibration. BLIP remains a tested implementation outside these five headline curves. The Simple-IT build is pinned to the Failure branch. Both arms retain its 25/31 and 40/50 cut-construction rules. DECIDE uses 21 and 34. At 50, the extension requires 34 shares for strong lane selection and advancement and 17 for support. The original healthy reference also changes the local advancement rule. Reducing only the cut threshold would mix those rules without a safety argument.

## Measurement and interpretation

- Membership follows the scheduled arrival at the submitting replica, in a half-open interval. Charge one first eligible, verified origin output. Measure primary latency from actual admission through verified materialization. Scheduled-to-output latency includes waiting for admission. Keep incomplete observations and quantile bounds.
- `window_all_origin_tps` includes warmup transactions completing during measurement. This is the plotted achieved output rate for warmed trials. `goodput_tps` counts only measured arrivals completed inside the same window. Neither includes the drain. Both counts and the carry-in are retained. Gap statistics use the measured cohort and include the edges.
- Delugi and Autobahn expose window sender counters. Where native counters cover the continuous 45 s load, keep those bytes under `traffic_load_written_bytes`. Leave 30 s traffic and unobserved actual submission counts unavailable. Do not infer them from the target rate. Role histograms may span the full run.
- Moonshot's block statistic weights each committed block once, including empty blocks, from the proposer's signed creation to its own commit. The transaction stage uses the origin's local boundary, which can be validation of a forwarded proposal. Neither reconstructs a cross-host quorum timestamp.
- Use a single validated unified build per campaign. Rows bind the workload profile and selected archive digest. Replay and plotting reject conflicting controls. Use different campaign directories for controls, even when only one field differs. CPU thread settings alone cannot demonstrate a dedicated-host effect.

The eight-vCPU profile selects the supervised Aliyun path, checks the instance class and CPU/memory controls, and rejects the legacy fixed four-CPU path. Its monitored reservation uses 39 CNY compute and 31 CNY traffic per region, with a compute quote guard of 3.85 CNY per host-hour. A live provider quote is still required. They preserve the existing pooled limit. Offline plans cannot establish affordability, availability, completion within a lease or five-region performance.
