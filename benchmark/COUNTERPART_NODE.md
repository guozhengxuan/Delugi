# Run an installed counterpart through the common node CLI

## Build the six opt-in profiles

| Source package | Profiles to install | Build instructions |
|---|---|---|
| `src/simple-it/` | `simpleit-mempool`, `simpleit-dispersed` | Follow the [Simple-IT instructions](../src/simple-it/README.md) for the two pinned native workspaces. The dispersed variant requires the pinned local Git objects. |
| `src/autobahn/` | `autobahn`, `autobahn-blips` | Build each revision separately with the [Autobahn builder](../src/autobahn/README.md). |
| `src/mysticeti/` | `mysticeti-c` | Build with Rust 1.78 and a populated offline registry as described in the [Mysticeti-C reproduction](../benchmarks/results/counterparts-local-2026-12-04/mysticeti-c/README.md). |
| `src/moonshot/` | `commit-moonshot` | Run `python3 -B scripts/build_moonshot_counterpart.py --output results/local/moonshot-build` with a populated local stable Cargo cache. This builds the paper-derived validator and certificate replayer with the committed dependency lock. |

The root workspace keeps its Delugi and Raptr entry points. Each counterpart bundle has a separately verified source inventory and can use the toolchain and dependencies of its reference. Build receipts record compiler versions, flags, executable hashes and source hashes. Receipt paths and build products belong to the local machine. Supply all six receipts to the manifest command below to run all six profiles from one configuration.

## Select an installed node

Run these commands from the Delugi worktree that supplied the bundles' source. Create a local manifest once from trusted build receipts. Paths are relative to the manifest. The destination must be a fresh filename.

```sh
export DELUGI_COUNTERPART_MANIFEST="$PWD/results/local/installed-counterparts.json"
python3 -B scripts/counterpart_node.py create-manifest "$DELUGI_COUNTERPART_MANIFEST" \
  results/local/simpleit-mempool-build/build-receipt.json \
  results/local/autobahn-build/build-receipt.json
```

Include receipts for any other installed profiles in the same command. The selector recognizes `simpleit-mempool`, `simpleit-dispersed`, `autobahn`, `autobahn-blips`, `mysticeti-c` and `commit-moonshot`. Each selected profile requires a verified build receipt. The repository's receipt verifier checks the current source, sibling binaries and profile name. The manifest binds each receipt by SHA-256. Keep the manifest, source tree and executable directory within the trusted local build environment. Create a new manifest after rebuilding inputs.

```sh
python3 -B scripts/counterpart_node.py --protocol autobahn --help
python3 -B scripts/counterpart_node.py --protocol autobahn --keygen /tmp/autobahn-fresh-keys --nodes 4

trial=results/local/simpleit-healthy/trial
python3 -B scripts/counterpart_node.py --protocol simpleit-mempool --config "$trial/public-config.json" \
  --verify-workload-archive "$trial/public-archive-index.json"

trial=results/local/autobahn-healthy/trial
python3 -B scripts/counterpart_node.py --protocol autobahn --config "$trial/primary-config.json" \
  --verify-workload-archive "$trial/typed-archive.json"
```

Each live process uses `--protocol PROFILE --config FILE --id ID`. The common CLI selects the native role from its protocol-specific configuration. For example, the Autobahn controller supplies `primary-config.json` to a primary and `worker-config.json` to its separate worker. Simple-IT accepts the trial's public node configuration. The matrix controller can call `scripts/counterpart_node.py::resolve_receipt(manifest, profile)` to obtain the same verified source-build receipt. The selector replaces its own process with the bundle CLI using the original working directory, PID, descriptors, and node arguments. A profile-specific help invocation prints the selected CLI's actual options. An explicit `--manifest FILE` overrides the environment.

The unit suite uses temporary executables to check PID preservation, argument forwarding, exit status, receipt integrity, source and binary changes, and uninstalled profiles. The second command runs both the actual selector and the actual native CLI against each named local archive, compares stdout and stderr byte for byte, and saves output hashes. It accepts repeated `--case PROFILE CONFIG ARCHIVE` arguments and does not launch validators.

```sh
python3 -B tests/counterpart_node_test.py
python3 -B tests/counterpart_node_installed.py --manifest "$DELUGI_COUNTERPART_MANIFEST" \
  --case simpleit-mempool results/local/simpleit-healthy/trial/public-config.json \
      results/local/simpleit-healthy/trial/public-archive-index.json \
  --case autobahn results/local/autobahn-healthy/trial/primary-config.json \
      results/local/autobahn-healthy/trial/typed-archive.json \
  --output results/local/counterpart-selector-check.json
```

The local four-profile example is [certified-four-manifest.json](../benchmarks/fixtures/counterparts/certified-four-manifest.json). It binds the two Simple-IT and two Autobahn profiles to the December 4 certified builds. Its receipt paths assume those builds reside under `results/local/dec4-certified/` in this worktree. Generate a fresh manifest with the first command for another set of build receipts.

## Run one local campaign

Set the protocol list, committee sizes, aggregate input rates, useful transaction bytes, measurement and drain windows, native delay bound, and per-protocol options in `benchmarks/configs/counterparts-local.example.json`. Each cell uses a fresh store and its own local processes. The controller checks all selected receipts and settings before launching the first cell. Use the benchmark Python environment with the dependencies required by the selected runners.

```sh
python3 -B scripts/run_counterpart_matrix.py \
  --config benchmarks/configs/counterparts-local.example.json \
  --manifest "$DELUGI_COUNTERPART_MANIFEST" \
  --output results/local/counterpart-matrix-1 \
  --case healthy \
  --extra-case simpleit-mempool silent-first-leader \
  --extra-case simpleit-dispersed silent-first-leader \
  --extra-case autobahn silent-first-leader \
  --extra-case autobahn-blips silent-first-leader \
  --extra-case commit-moonshot silent-first-leader \
  --extra-case mysticeti-c finite-missing-data \
  --extra-case autobahn pause-first-leader \
  --extra-case autobahn-blips pause-first-leader \
  --unshaped-loopback
```

A repeated `--case` applies to every profile. An `--extra-case PROFILE CASE` adds one cell for a named profile. Each output directory includes the requested and effective configuration in `resolved.json`, the executed command, a controller log and the native trial manifest. The top-level `index.json` records controller completion. Read each trial’s verified output counts and prefix agreement to determine what the replicas delivered. A validator can survive an observation window with zero delivered transactions.

The loopback override uses zero injected one-way delay and uncapped egress. It clears inherited delay-helper settings from the child process. The request and its effective override are saved separately. The delay bound Δ still configures each native pacemaker according to its own mapping.

## Reading workload and fault settings

The aggregate offered rate is shared across honest origins. Useful transaction bytes exclude each protocol's workload identity and wire encoding. An origin's scheduled arrival, actual admission, and local materialized output can occur at different times. Each native manifest names the endpoints it records. Commit Moonshot reports scheduled arrival to the first local observation of committed transaction bytes and has no separate admission timestamp. Its reported percentiles cover completed requests; its manifest gives the number still missing at the freeze.

| Setting | Behavior in a local campaign |
|---|---|
| Batching and payload limits | Unsupported common caps must be explicit `null`. Simple-IT and Autobahn accept native batch-byte settings. Commit Moonshot has `max_block_txs` for inline transactions, a separate `max_wire_bytes` for encoded network payloads, and native TCP timers under `transport`. Mysticeti-C uses its native block builder. |
| Fault identity and timing | Simple-IT and Autobahn map their first leader to ID 1, Commit Moonshot to ID 0. Startup silence omits that process throughout the trial. An Autobahn finite pause resumes the same process. Mysticeti's finite omission suppresses selected publications from one running sender to a specific recipient. The resolved file records exact IDs and times. |
| Committee and timeout | Commit Moonshot follows the paper's `n=3f+1` and quorum `2f+1`. The four-member smoke test uses `f=1, q=3`. The ten-validator comparison uses `f=3, q=7`. The December 4 evaluation decision defers Moonshot at 50 validators. Its view timeout defaults to 3Δ. Other families retain their native mapping in each cell's `resolved.json`. |
| End of observation | The runner stops arrivals at the end of the measurement interval, then drains for the configured time. Inspect delivered counts at all correct observers. For Mysticeti-C the native periodic repair has a 15-second grace period, so the short smoke-test drain can end before recovery. |
