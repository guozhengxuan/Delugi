# Commit Moonshot secondary model check

The existing Python timing model agrees with **14 block-level checkpoints, seven exact certificate signer sets and four paper-rule probes** from the two pre-frozen independent schedules. This evidence tests the Python model. It provides no native port or process-performance results. [Frozen model observations](results.json) · [Independent schedules and source anchors](../../../../fixtures/counterparts/commit-moonshot)

| Schedule | What the gated model observed |
|---|---|
| Healthy | The view-2 leader sent an optimistic proposal after voting for H1 and before seeing QC1. QC1 alone released no block. The consecutive child QC committed H1 by chaining. Two distinct H2 commit votes and a duplicate left H2 pending. The third distinct vote committed H2 explicitly. Replaying the QCs and votes preserved the block prefix. |
| Silent view-2 leader | Validator 1 took no action. Two distinct peer timeouts caused node 3 to send its timeout before its own timer. The view-3 leader extended R1 from the highest lock in TC2. QCs for the directly linked R1 and R3 came from nonconsecutive views and released no block. The third distinct explicit R3 vote committed R3 and its outstanding ancestor R1. |
| Local rule probes | A previously precommitted child enabled one late indirect precommit for its parent. A prior timeout for the parent's view suppressed that vote. Matching optimistic and normal prepare votes for B were both emitted, whereas a second normal vote was suppressed. A fallback proposal justified below TC2's maximum was rejected. |

The model represents a block with a single payload string. Its `Replica.commit` inserts R3 followed by R1 into an internal membership dictionary. Its published `Simulation.run` report sorts committed blocks by view and returns R1 before R3. There is no materialized transaction stream to read between those operations. Neither block-string order nor dictionary insertion order can verify application transaction bytes, deduplication or ancestor-first delivery in a native replica. The paper-derived gate requires a native signed trace and an independently decoded application prefix for that claim.

The gated test records emissions from the existing model and releases matching messages through `Replica.receive`. It chooses exactly the pre-frozen voters. The model signs those ballots and verifies model-native QC/TC signatures under its own test domain. Only semantic signer identities and view/block labels are compared across domains. Each frozen expected effect and output list is used for checking recorded effects and block membership. Explicitly gating messages changes the schedule; these steps supply no measured latency.

## Autonomous timing model

The unaltered `Simulation.run` was also executed with four validators for eight views, proposal delay 10, vote delay 10 and configured bound 100, all in model-time units. Healthy first sends occurred at 0, 10, …, 70 and every block reached explicit commit at all four model replicas 30 units after first send. Its built-in silent scenario withholds node 0, which leads views 1 and 5. It enters fallback views 2 and 6 at 310 and 660. The two split-then-silent variants leave the speculative view-2 child uncertified and commit its replacement. These runs exercise the model's fixed delivery order. They do not measure process, socket, scheduler or cryptographic execution latency.

## Reproduce locally

Run from the checkout root with Python 3.10+ and the `cryptography` package. The check executes no sockets, network deployment or native process. Python assertions must be enabled because the original model uses them to validate certificates. The output records hashes of the exact source model and input vector files.

```sh
area=benchmarks/results/counterparts-local-2026-12-04/commit-moonshot/model
python3 -B "$area/compare.py" --output /tmp/moonshot-secondary-model.json --expect "$area/results.json"
python3 -B -m unittest discover -s scripts/baselines -p 'commit_moonshot_model_test.py'
```
