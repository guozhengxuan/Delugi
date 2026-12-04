# Local counterpart qualification

The four-profile matrix exercised independent native processes on one machine. Each run scheduled 300 transactions across the honest origins at 100 tx/s for three seconds, then allowed two seconds to drain. Each transaction carried 512 useful bytes. The four-member committee used the profile’s native mapping for Δ = 100 ms. The explicit loopback override applied zero added one-way delay and uncapped egress. These qualification runs establish output and recovery behavior. Build modes, observation costs and native batch policies differ across families.

| Source-built profile | Healthy | First leader absent from startup | First leader suspended for 750 ms, then resumed |
|---|---:|---:|---:|
| Simple-IT mempool, `e9235246` | 300/300 | 300/300 | — |
| Simple-IT dispersed, `ad8935a9` | 300/300 | 300/300 | — |
| Autobahn normal, `6d77e030` | 300/300 | 0/300 | 300/300 |
| Autobahn disruption, `9e8ab2f7` | 300/300 | 300/300 | 300/300 |

Each count is the materialized request total at **each** correct observer. The retired leader has no observer in a startup-absence trial. During a finite pause the same process resumes. For normal Autobahn, all three live workers acquired the batches during permanent absence, but only two validators armed the next timeout. The protocol stopped at four completed slots. A separate blips trial completed 64/240 under permanent absence. The workload, timeout and observation window matter when reporting this recovery. [Autobahn diagnosis and independent replays](autobahn/README.md)

## What was verified

- **Simple-IT.** The archive verifier replays accepted DECIDE records, distinct-sender quorums, cut application, lane ancestry and expansion into locally materialized ordered headers and transactions. The observer signs its transcript and attributes peer traffic through the native mutual-TLS session. The DECIDE evidence is a local observation of authenticated messages. The independently frozen historical cases use older signed archives, including missing-data histories. All 12 match the reference order and first-seen flags. [Historical review](../../fixtures/counterparts/simple-it/GEMINI.md)
- **Autobahn.** Native signatures authenticate slot/view/phase QCs and lane headers. The pinned prepare digest omits the lane-tip map. Independent verification follows signed headers and reopens retained batch bytes, then compares actual delivered prefixes across observers. The corrected independent blips fixture reproduces all 16 application requests in each of the two histories, including withholding and repair. Previous fixture versions retain the observed ancestry and request-ID discrepancies. [Evidence boundaries](../../../src/autobahn/README.md) · [Frozen cross-review inputs](../../fixtures/counterparts/gemini/REVIEW.md)
- **Latency and controls.** Each cell retains both scheduled-to-output and admitted-to-output observations, censoring unfinished requests. The output endpoint is materialized transaction bytes on the origin’s local clock. The Simple-IT observer records native header expansion. Autobahn’s endpoint includes polling the local worker for retained bytes after a completed slot. The matrix summary preserves the effective timeout and batch settings, network override, traffic counting boundary, per-replica output hashes and native progress. [Matrix results](four-profile-matrix.json)
- **Dispatch.** Each bundle embeds a common CLI and names its separately built native node. Key generation reached the native package for all four profiles. Direct and manifest-selected CLIs produced identical stdout, stderr and status when verifying all eight healthy and startup-silence archives. [Selector verification](selector.json)

## Existing Delugi and Raptr

The lightweight workspace compiled offline and passed 205 Rust and 40 Python regression tests. Both public CLIs, the ordering and dissemination wire fixtures, and all 17 twice-repeated scenario traces matched their references. For integrated Raptr and Delugi, the retained Rust 1.78 executable matched the current 172-file native source inventory and both service profiles. Six historical signed archive verification outputs reproduced exactly. In four fresh independent-process runs, Delugi and Raptr each delivered all 300 requests at all correct replicas under healthy and silent-first-leader conditions. The process runs used the same 512 useful bytes, 100 tx/s and Δ = 100 ms local preset. Full native recompilation was outside that regression check. [Source, binary and replay digests](legacy-regression.json)

## Reproduce

From the integration worktree, use the [common node and matrix guide](../../../benchmark/COUNTERPART_NODE.md). Select the [frozen four-profile workload](../../fixtures/counterparts/four-profile-campaign.json) to reproduce the ten cells in this table. The historical [four-profile manifest](../../fixtures/counterparts/certified-four-manifest.json) names the four locally retained build receipts and their hashes. A fresh checkout must build its bundles and create its own manifest.

The ten trial directories, each with its resolved configuration, controller log, raw observations, and native manifest, are under `results/local/dec4-certified-matrix`. Rebuild the tracked summary from those files with the following command.

```sh
python3 -B benchmarks/results/counterparts-local-2026-12-04/summarize_four.py \
  results/local/dec4-certified-matrix | cmp - benchmarks/results/counterparts-local-2026-12-04/four-profile-matrix.json
```

These four opt-in profiles use a common node lifecycle and benchmark configuration. The reference ports keep their own wire formats, signing rules, storage and consensus timing. The matrix runs use the pinned native consensus in each named revision. Launching a signed archive verifier and measuring client-to-delivery are separate checks.
