# Signed Delugi proposal fixtures

[The generator](../poa_fixtures.py) exports complete, canonical `Message::Propose`
members before compression, fan-out or TCP framing. The workload uses public
fixture keys and virtual time. These samples measure encoding costs. They
cannot establish live latency, achievable throughput or WAN behavior.

## Reproduce

Run from the Delugi repository root with Git history containing
`4e3e089c390a0ac473c1b2507d17c14965c0b5c2`, Python 3.12 or newer, an installed
stable Rust toolchain and cached dependencies for the root lockfile. The
reference build used Rust 1.92.0. Choose an existing external scratch directory
in `WORK` and a new destination under it.

```sh
python3 -B scripts/poa_fixtures.py "$WORK/fixtures" --work-dir "$WORK"
python3 -B scripts/poa_fixtures.py "$WORK/fixtures" --verify-only
```

Use `--suite historical` or `--suite holdout` for a subset. Generation extracts
a pinned Git archive and adds a scratch integration test built from a
hash-checked copy of `core/delugi/tests/pipeline_composition.rs` and
[export.rs](export.rs). Cargo uses a fresh target directory, `--locked`,
`--offline` and `--release`. The driver removes the scratch build on exit
and publishes the corpus only once all selected rows match [manifest.csv](manifest.csv).
Verification alone checks file membership, lengths and SHA-256 without a build.
No binary samples belong in Git.

## Corpus

Every profile contributes rounds 1–8 in `<set>/<profile>/r<round>.bin`.
Keep rounds 1–3 (bootstrap) distinguishable from rounds 4–8 (HISTORY3).
Each proposal passes the normal signed header, history and availability checks,
canonical re-encoding, one VOTE and CER per member and direct commitment of the
same digest at every validator. All nodes deliver through round 8.

| Set | Profiles | Members | Samples | Canonical bytes |
| --- | ---: | --- | ---: | ---: |
| Historical regression | 5 | 50 | 40 | 13,341,077 |
| Independent holdout | 8 | 31 and 50 | 64 | 15,833,916 |

Both sets use full recovery, history lag 3, a 2,000 ms bound, chunk capacity
64, one 256-byte useful transaction per generated batch and ordinary VOTEs.
The 31-member profile uses `Complete32MibN31V1` and the 50-member profile uses
`Complete64MibN50V1`. A verifier can rebuild the committee with
`wire::fixture_key(id).public` in ID order and `bind_recovery("recovery", 2000, 64)`.
The historical instance is `[91; 32]`. Each holdout instance is
`wire::hash(&("delugi/poa-holdout-v1", profile_name))` with the exact profile
directory name as a string. Compact VOTE has a distinct signed context and
requires separate protocol tests.

The historical set reproduces the December 18 recipe from `537d2e7` with
the `3bb1fd8` harness. All 40 original SHA-256 digests were checked against
the archived locked-sizes record. The generator uses the same later source
revision for both sets. Historical `uniform`, `skew` and `regional` schedule
ten batches per producer at 10 ms intervals. `regional100` and `regional5000`
stagger batches by producer at the indicated aggregate rates. Original
regional placement assigns 13, 13, 12 and 12 validators to Frankfurt, London,
Singapore and Seoul respectively.

The holdout crosses both committee sizes with **200 and 3,200 aggregate
offered tx/s** and two fixed one-way link schedules. Profiles are named
`n{31,50}-{near,striped}-{200,3200}`. Each producer takes turns in ID order.
Arrival number `j` starts at zero and is scheduled at
`1 + floor(1000*j/rate)` ms. Five seconds of arrivals are scheduled. Nodes
start at 400 ms, and the harness stops after delivering through round 8.
Each directed link keeps a constant delay.

- `near` uses 8–18 ms deterministic delays.
- `striped` assigns ID modulo four to Singapore, Frankfurt, London and Seoul
  and adds 0–4 ms to the pinned regional one-way matrix. The matrix derives
  from the two directed median RTTs in
  [the replay fixture](../../benchmark/fixtures/regional-replay/network-matrix.json)
  divided in sum by four and rounded to the nearest millisecond, with 1 ms
  within each region.

In the manifest, `proposal_ms` is the virtual send timestamp, `m` counts
signed observation rows and `U` sums distinct complete checkpoint encodings
per producer column. Divide by `n` for mean diversity. The holdout spans
1.04–4.39 distinct checkpoints per column on average. Keep adversarial,
over-limit and synthetic stress cases separate from this fixed sample.
