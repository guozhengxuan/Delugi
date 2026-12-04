# Run an installed counterpart through the common node CLI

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
