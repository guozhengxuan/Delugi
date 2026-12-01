# Prepared proposal survival under split votes

On the emulated four-region network, **Delugi preserved all 11 original honest proposals. Commit Moonshot preserved 6 of 11. Both protocols retained all 11 honest values.** Each of five Byzantine leaders sent conflicting proposals to two groups of honest voters and withheld its own vote. Every affected Moonshot successor eventually committed its original payload on a different parent. Delugi's ordered delivery took longer on this schedule because views 14–16 supplied the first three consecutive honest anchors. [Per-view comparisons](moonshot-regional.json)

## Sixteen validators on the November links

The table measures from a view's first honest proposal to the specified event at the **last honest replica**, then averages across honest-proposer views. Delugi direct commitment refers to the digest of that exact first proposal. Moonshot winning broadcast begins at the first send of the block that actually commits. The same-payload column charges Moonshot for the interval between the initial optimistic child and its replacement.

| Case | Honest views | Original digests committed, Delugi / Moonshot | Delugi first send → direct | Delugi first send → ordered descriptor delivery | Moonshot first send → same payload committed | Moonshot winning broadcast → commit |
|---|---:|---:|---:|---:|---:|---:|
| Healthy | 16 | 16 / 16 | 261.61 ms | 261.61 ms | 276.15 ms | 276.15 ms |
| Five equivocating leaders | 11 | 11 / 6 | 328.11 ms | 11,248.66 ms | 1,116.89 ms | 353.50 ms |

Sixteen validators rotate through sixteen views. Validator IDs modulo four place them in Singapore, Frankfurt, London and Seoul, in that order. Each inter-region one-way delay is one quarter of the sum of the two directed median ping RTTs. Distinct validators in one region take an assumed 1 ms per hop. Self-delivery is immediate. The largest one-way link is 111 ms. Both protocols use Δ = 555 ms. Reliable deterministic links charge the same propagation time for every message type in this configuration. Signature verification and protocol handling consume zero virtual time. [Measured RTT matrix](../delta-wan-2026-11-18/network-matrix.json)

In the faulty case, IDs 0, 3, 6, 9 and 12 withhold all outbound votes and control messages. Each sends two correctly authenticated, externally valid proposals when it leads. Starting with its immediate successor and visiting IDs cyclically, the first five honest validators receive X and the remaining six receive Y. Neither side reaches the 11-vote quorum. The same five IDs are faulty throughout. Under both protocols the honest recipients produced the prescribed 5:6 split on all five occasions. Delugi's injected proposals carry genuine mature history constructed by the replica, with re-signed headers binding each variant. Each correct Delugi handler validates the proposal and any evidence on receipt. [Delugi regional fixture](../../../core/delugi/tests/moonshot_comparison.rs)

In views 2, 5, 8, 11 and 14 the initial Moonshot child never received a vote. The interval from its emission to the fallback broadcast ranged from 1,665.0 to 1,700.5 ms. The timer itself is three times the configured bound, or 1,665 ms from view entry. Arrival times for timeout certificates and the starting instant of the optimistic child account for the difference. Delugi's last honest replica directly committed each original proposal within 313.0–346.75 ms of broadcast. All eleven descriptor deliveries had reached the last honest replica at simulated time 20.535 s. Comparing the direct and delivery columns shows the cost of resolving earlier holes. [Event boundaries and clocks](moonshot-regional.json)

This comparison isolates ordering. Each engine receives a fixed, already-valid honest view value, and the benchmark excludes batch creation, dissemination, payload repair and application execution. Moonshot uses an independent executable paper model with Ed25519 verification. Delugi uses its actual Rust ordering replica with a deterministic external validity predicate. The uniform four-node control below also exercises Delugi's full signed availability and ordering composition. These experiments measure protocol event time. Process throughput, network serialization costs and the performance of the DSN prototype require separate evidence.

## Four-validator control

Here a remote proposal and a vote both take 10 ticks and Δ is 100 ticks. One Byzantine identity splits view 1 by sending X to its honest successor and Y to the other two voters. It withholds votes and stays silent when it leads again in view 5.

| Observation | Delugi | Commit Moonshot |
|---|---:|---:|
| Healthy inter-proposal interval | 10 ticks | 10 ticks |
| Healthy broadcast → last honest direct commit | 30 ticks | 30 ticks |
| First honest successor in split case | Original broadcast at 50, direct commit at 80 | Original broadcast at 10, zero votes |
| First successor's content reaches all honest replicas | Ordering and materialization at 780 | Fallback broadcast at 310, same payload committed at 340 |
| Next silent leader and recovery | View 5 skipped, views 6–8 directly committed | View 5 produced no block, views 6–8 committed |

The schedules share their fault mapping and link delays. Their startup events differ. Moonshot starts with a prepared genesis successor. Delugi first produces batches and obtains signed observations. Compare elapsed times from each named boundary when isolating the certification rule. The composed Delugi check additionally verifies that view 1 was still unresolved at the instant every honest replica had directly committed the original view-2 digest. [Signed composed execution](../../../core/delugi/tests/pipeline_composition.rs)

Two controls isolate Moonshot's mechanism. When all honest replicas receive both conflicting parent bodies one hop apart, the parent still has only one normal vote for X and two for Y. The child still receives zero votes. When the first leader is simply silent, the successor first proposes in fallback mode and commits in 30 ticks. A silent *next* leader also leaves the preceding honest block's explicit commitment intact. With 20 ticks per proposal and 5 per vote, healthy proposal spacing changes to 20 ticks and direct commitment takes 30 ticks, as predicted by β + 2ρ. Tests cover uniform healthy configurations at 4, 16 and 40 validators. [Signed per-block observations](moonshot.json) · [Regression checks](../../../scripts/baselines/commit_moonshot_model_test.py)

## Source and reproduction

Doidge et al., DSN 2024 §IV, Figure 3 defines three proposal and vote modes, parent-certificate locking, distinct matching prepare votes, timeout certificates and view transitions. Section V, Figure 4 retains these rules and adds explicit commit votes. Section VI describes an Ed25519 implementation derived from Narwhal-HotStuff with leader-generated payloads. The paper links the original Jolteon base. The authors' public formal-verification artifact covers Pipelined Moonshot. The local Commit Moonshot model implements the published ordering rules for these scheduled executions, including both chained and explicit commit paths, distinct signature quorums and fixed per-view honest payloads. It assumes validator access to certified block ancestry on the measured schedules. It has no deployed node or general missing-body retrieval implementation. [Published protocol, Figures 3–4 and §VI](https://doi.org/10.1109/DSN58291.2024.00052) · [Companion specification](https://arxiv.org/html/2401.01791v2) · [Authors' verification artifact](https://github.com/Entropy-Foundation/suprabft-fv) · [Local Commit Moonshot model](../../../scripts/baselines/commit_moonshot_model.py)

From the repository root, use Python 3.10 or newer with the benchmark environment's `cryptography` package. The JSON files can be reproduced byte for byte.

```sh
py=benchmarks/.cache/aliyun-python/bin/python
report=benchmarks/results/carbon-local-2026-12-01
"$py" scripts/baselines/commit_moonshot_model_test.py
"$py" scripts/baselines/commit_moonshot_model.py --output /tmp/moonshot-uniform.json
"$py" scripts/baselines/commit_moonshot_model.py --m2 --output /tmp/moonshot-regional-raw.json
cargo test --offline --locked --release -p delugi-core --test pipeline_composition
DELUGI_MOONSHOT_COMPARISON_REPORT=/tmp/delugi-regional-raw.json cargo test --offline --locked --release -p delugi-core --test moonshot_comparison -- --ignored
"$py" "$report/moonshot-regional.py" --delugi /tmp/delugi-regional-raw.json --moonshot /tmp/moonshot-regional-raw.json --output /tmp/moonshot-regional-summary.json
cmp /tmp/moonshot-uniform.json "$report/moonshot.json"
cmp /tmp/moonshot-regional-summary.json "$report/moonshot-regional.json"
```
