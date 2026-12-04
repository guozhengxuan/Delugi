# Simple-IT

This opt-in package registers `simpleit-mempool` and `simpleit-dispersed` with Delugi’s common node CLI. Each validator executes the selected author node in its own process. The adapter preserves its PID across launch so the controller can stop exactly the selected leader.

| Profile | Reference | Native source |
|---|---|---|
| Mempool | `qyu100/Simple-IT@e9235246880486439265cf86f13fae0ed99e62c0` | The seven Cargo members in `mempool/`, including their Apache-2.0 license. The input manifest records all imported files. |
| Dispersed | `qyu100/Simple-IT@ad8935a9e989bdfd113a8c136f9b5d0011038931` | `dispersed/materialize.py` reconstructs the pinned workspace from local Git objects, a tracked patch and an exact dependency lock. The selected upstream tree has no tracked license file. |

Both profiles include the repository’s evaluation adaptations for mTLS, timed ingress, and application output. The secondary patch in `evidence/` instruments native decisions. The factory verifies the signed observer receipt, re-decodes each native output header and replays the decision transcript. It compares the replicas’ exact overlapping header order, including payload order. Simple-IT attributes DECIDE senders through authenticated channels. Its signed observer transcript records a local quorum observation.

## Local build and run

Run from the Delugi worktree with the pinned checkout, Cargo caches and the native toolchain available. Choose a fresh artifact directory for each build. The builder gives each upstream profile and source fingerprint a distinct Cargo target directory.

```sh
python3 -B scripts/build_simpleit_source.py --profile simpleit-mempool \
  --output results/local/simpleit-mempool-build --native-target /tmp/delugi-simpleit-native \
  --cli-target /tmp/delugi-simpleit-cli --cargo-home benchmarks/.cache/autobahn-cargo

python3 -B src/simple-it/dispersed/materialize.py --checkout benchmarks/baselines/simpleit-dispersed \
  --inputs-root . --output /tmp/delugi-dispersed-sources
python3 -B scripts/build_simpleit_source.py --profile simpleit-dispersed \
  --materialized /tmp/delugi-dispersed-sources --output results/local/simpleit-dispersed-build \
  --native-target /tmp/delugi-simpleit-native --cli-target /tmp/delugi-simpleit-cli \
  --cargo-home benchmarks/.cache/autobahn-cargo

python3 -B scripts/run_counterpart_local.py --config benchmarks/configs/compact-campaign.native-services.json \
  --protocol simpleit-mempool --case healthy --nodes 4 --rate 100 \
  --source-build-receipt results/local/simpleit-mempool-build/build-receipt.json \
  --output results/local/simpleit-healthy --unshaped-loopback
```

Change `duration.measure_s` and `duration.drain_s` in the campaign JSON to set the measurement and drain intervals. Select `silent-first-leader` to stop the designated replica before the run is armed. The local controller records requested network settings and its explicit unshaped-loopback override in `resolved.json`. Latency runs from the origin’s scheduled arrival to verified materialization of that request at its origin. The native instrumentation records admission separately.

After a trial, replay its archive through the public CLI using the original local paths in its frozen configuration.

```sh
artifact=results/local/simpleit-mempool-build
trial=results/local/simpleit-healthy/trial
"$artifact/simpleit-node" --protocol simpleit-mempool --config "$trial/public-config.json" \
  --verify-workload-archive "$trial/public-archive-index.json"
```
