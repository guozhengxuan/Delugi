# Reproduce the local robustness figures

There are two clocks in this evaluation. The dissemination experiment uses real processes on one host and delays local traffic. The ordering and history experiments drive Rust handlers with virtual time. Keep the two clocks separate. The output directory below holds the verified CSV tables and the figures. Run the commands from the repository root with Python 3.11+, Rust, already cached dependencies and the pinned local counterpart sources. Choose new directories and keep raw trial directories private, since they can contain generated signing keys.

## One silent leader and Appendix D

```sh
out=results/local/robustness-reproduction
mkdir -p "$out/data"
python3 scripts/robustness/silent_replay.py --out "$out/data/silent"
python3 scripts/robustness/simple_replay.py --out "$out/data/simple"
python3 scripts/robustness/lag/run.py --out "$out/data/lag"
python3 scripts/robustness/lag/verify.py "$out/data/lag"
```

The [silent leader replay](silent_replay.md) supplies the exact schedule and marker checks. The Simple-IT replay extracts the native ordering handlers from the pinned Opt-Mempool-Simple-IT-Failure sources, with ready inputs and authenticated virtual sender identities. It uses its 8Δ timeout. The comparison covers this particular implementation and uses the repository's paper-derived Commit Moonshot engine. All four traces measure from common entry into round 6 to the last active observer. The first two honest successors have separate entries for proposal, commitment and release.

The [history replay](lag/README.md) compiles only private copies and checks the stock λ=3 replay before trying any larger lag. The two panels use different fault schedules. One silent leader measures how many immediate successors commit before ordered release. Selective disclosure and spaced faulty leaders test how far the scanner has to look, measured in rounds with mature evidence. Larger λ is an experimental change to the ordering protocol.

## Native publication experiments

The local launchers require loopback sockets. Build outside the checkout using the configured local Raptr and Simple-IT repositories for the offline unified builder. The Delugi runner explicitly selects recovery. Run one trial at a time on an otherwise idle machine. Avoid competing compiles and replays during measurement.

```sh
work=$(mktemp -d)
cargo build --locked --release --offline --target-dir "$work/target" \
  -p delugi -p delugi-mysticeti --bin delugi-replica --bin mysticeti-node --bin mysticeti-c-native
python3 core/raptr/node/build_figure4.py --work-dir "$work/raptr" --release --inline-bls
python3 scripts/figure4_robustness.py --work "$work" --dry-run
python3 scripts/figure4_robustness.py --work "$work"
```

The default run creates ten trials, one impaired and one healthy trial for each comparison. Each has 20 replicas with emulated regional links, 100 transactions per second and 310 encoded bytes per transaction. User payload bytes vary with the native formats. Bracket the effect with each protocol’s paired control. Elapsed times are relative to the load epoch. Throughput counts first local output once at the originating replica. Latency groups by local admission time and includes the drain period for completion. Check both the planned and admitted counts and the unfinished column before interpreting the medians.

* **A, omission.** Keep the load running for 180 s and drain for 21 s. During seconds 60–120, drop one randomly selected initial transmission in each group of 100 from sender 0. The schedule includes a sampled position in the last incomplete group. Delugi sends batches, Raptr sends Quorum Store publications and Mysticeti-C sends blocks carrying DAG information and transactions. Control and repair traffic remain enabled. The original Raptr [Figure 4 experiment](https://arxiv.org/pdf/2504.18649#page=11) applied losses to egress messages in a regional testbed, so the scopes differ.
* **B, asymmetric delay.** At the first publication after 5 s, let the producer and remote peer 4 receive the original normally. Hold its 18 other initial copies for 8 s. Maintain load for 30 s and drain for 10 s. Relaying and fetching are enabled. Check the actual proposing leader and the local vote set before attributing a prefix cut. The delay is a stress condition. A secondary view plots the affected producer’s own latency, while the aggregate event view tracks the other 19 origins. The schedule's 5–14 s window selects the target. The paired statistics span 8 s from its observed publication in each run.

## Reduce and plot

```sh
for arm in control delay
do
  python3 scripts/figure4_frontier.py "$work/B-delugi-$arm" --output "$work/B-delugi-$arm-frontier.json"
  python3 scripts/figure4_prefix.py "$work/B-raptr-$arm" --output "$work/B-raptr-$arm-prefix.json"
done
python3 scripts/figure4_repairs.py "$work/A-mysticeti-loss" --csv > "$work/repairs.csv"
python3 scripts/robustness/reduce.py --out "$out/data/native" \
  "$work"/A-{delugi,raptr,mysticeti}-{control,loss} "$work"/B-{delugi,raptr}-{control,delay}
python3 scripts/robustness/mechanism.py --data "$out/data/native" --audits "$work"
python3 scripts/robustness/plot.py --data "$out/data" --out "$out/figures"
```

Use Bash or Zsh for brace expansion and a Python environment with Matplotlib 3.8+ for plotting. The default plot includes the observed prefix cut. If a new run does not reproduce that event, keep it and inspect the prefix audit. The trace panel checks prerequisites and stops if the observation needs different annotations. The other plots work independently with `--panels dissemination ordering history-lag`. Replicate the trials with fresh directories and seeds before drawing general conclusions. A single control pair cannot estimate variance across runs.

`trials.csv` binds the figures to origin archives and trial summaries. `windows.csv` contains five-second bins. `events.csv` and `source.csv` split the 19 other producers from the affected producer. `phases.csv` gives matched before, during and after cohorts. `prefixes.csv` records the first commit and full prefix at the same observer. `frontiers.csv` records the number of other targets above the proposal’s certified base. Repeated advances relative to a base need not all be disjoint. Each plotting run writes input hashes to `figures.json`.
