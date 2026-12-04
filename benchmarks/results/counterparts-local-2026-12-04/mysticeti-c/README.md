# Mysticeti-C native local acceptance

The integrated package imports the `paper` branch at `96fd83154bb5e168def9a81ee8f3e90e94e46a2e`. Gemini's package checkpoint is `67ad5cc`. The final tests use the source closure in `729992a`, which includes the signed-archive verifier and benchmark-process launcher. The release used Rust 1.78.0, the checked-in Cargo lockfile, offline dependencies and default features. The bundle contains the public `mysticeti-node --protocol mysticeti-c` CLI, its required `mysticeti-c-native` sibling and the independent `mysticeti-replay` binary. [Source and artifact digests](source-build.json) · [Pristine, instrumented and in-tree source audit](source-audit.md)

## Deterministic native decisions

Before reviewing the port, Codex froze expected outputs from a separately compiled copy of the paper pin. The candidate receives signed block bytes and polling heights. The independent checker requires exact leader decisions, ordered committed sub-DAGs, transaction order and an empty repeat poll. All four original cases passed, including a directly absent leader and later indirect skip and commit decisions. Four renamed, truncated histories also passed. Supplying a genuine wrong-key-signed block in the ordinary input stream failed verification. [Frozen reference](../../../fixtures/counterparts/mysticeti-c/README.md) · [Actual replay results](independent-oracle.json) · [Native replay path](../../../../src/mysticeti/src/dag_replay.rs)

## Four independent validator processes

In the twelve-cell matrix, the healthy 3-second offer plus 2-second drain admitted 300 honest requests and all four observers materialized all 300. With the same window and selective omission from t=1 to 2 s, 19 publications were withheld. All 300 honest requests were admitted, 233 completed at their own origins and 99 reached every correct observer. The four raw output counts were 534, 198, 534 and 534, including attacker traffic. Both independent WAL readers verified each observer's full block and transaction order. Each journal included authenticated non-genesis blocks from all four authorities, including the three correct authorities in the omission treatment. [Healthy matrix proof](healthy-matrix-replay.json) · [Finite-omission matrix proof](finite-matrix-replay.json)

For a 25-second input window followed by 10 seconds of drain, three honest origins shared 100 tx/s. Authority 0 added 100 uncredited attacker tx/s. All transactions had 512 useful bytes. The leader timeout was 100 ms, local ingestion batched every 5 ms and the native DAG used two pipelined leaders and wave length three. Each process used real TCP, native block signatures and its own WAL. During the one-second interval starting at t=1 s, authority 0 withheld its own signed blocks from authority 1. Publications to authorities 2 and 3 continued. Per-process timestamps below use authority 1's elapsed workload clock. [Final manifests and per-observer proofs](final-trials.json)

| Pinned raw `enable_synchronizer` | Effective periodic block fetch | Omitted publications | Honest transactions observed at every correct replica | Receiver 1 |
|---|---|---:|---:|---|
| `false` (paper default) | Active | 21 | 2,500 / 2,500 | Sent three requests to authority 2, resumed output at 20.026 s after an 18.993 s gap, and saw all 5,000 transactions including attacker traffic. |
| `true` | Disabled | 21 | 98 / 2,500 | Its journal stopped advancing during the omission. The other honest nodes continued. |

The name of the raw setting is misleading. The paper implementation passes it through to `BlockFetcherWorker`. Its `sync_strategy` returns immediately when the value is true. When false, the worker samples missing references every 5 seconds, waits a 15-second grace period, then requests them from peers. In a shorter run with the paper default and 10 seconds of drain, receiver 1 had seen only 99 of 300 honest transactions by the freeze. Replica-local progress and a completed harness run therefore do not by themselves establish recovery at the omitted recipient. The CLI preserves the paper's spelling and records the effective setting separately. [Pinned fetch guard and timers](../../../../src/mysticeti/crates/mysticeti-core/src/synchronizer.rs) · [Staged short-horizon outcomes](staged-trials.json)

The earlier source snapshot also ran a healthy case at 100 tx/s for 3 seconds, admitting and materializing all 300 transactions at all four observers. During a separate startup-to-end omission with a two-second drain it recorded 55 omitted publications and zero all-correct completions. Both short cases are retained with their own build receipt hash. The control and recovery counts here are local functional results.

The staged Rust evidence hasher had one incorrect SHA-256 round constant. For the 10,398,390-byte prefix of replica 0's short finite-omission WAL, the staged Rust digest began `2141ea1e`. The final RustCrypto implementation and Python's hashlib both produced `ebaebf77558835b67556fe170e1dddd03f816aa884ce67860bfa4ff395eaff23`. Both readers materialized the same 534 transactions. The staged counts here use the original independently verified Python native-block and CommitData proof. The final signed archive and matched controls use the corrected SHA-256 implementation.

## Signatures, journals and proof limits

The benchmark observer uses native cohort journals. After the four processes stop, the Python WAL reader verifies signed block bytes, checks CRC framing and matches each observer's complete-block prefix to the order in persisted CommitData. The independent Rust WAL check then compares every block identity and payload length, and each transaction's content-derived ID, origin, sequence, useful bytes, native output ordinal and exact containing block. It also compares the Rust WAL prefix SHA-256 against Python's standard library over the exact same byte boundary. These local WAL proofs authenticate block authors and persisted order. They do not reconstruct independent consensus certificates or establish per-commit disk durability. [Recovery cross-check](finite-fetch-active-replay.json) · [Repair-disabled cross-check](finite-fetch-disabled-replay.json) · [Independent checker](../../../../scripts/check_mysticeti_wal_journals.py)

A separate default-observer exercise used the public CLI to generate four fresh keys, started four independent TCP validators, and verified their four signed ledgers with `--verify-workload-archive`. Each materialized the same 64 requests. The verifier binds the signer to its indexed observer, requires coverage of every active observer, verifies the journal hash and binds the configuration plus the referenced public committee, node and client parameter bytes. The native benchmark observer uses a different receipt format. The Rust tests also verify bad signatures, tampered or truncated WALs, observer substitution, incomplete and duplicate observer lists, changed configurations and output journals, and failure when the required native executable is missing. [Signed archive summaries](signed-process-archive.json) · [Independent hashlib and OpenSSL checks](signed-process-independent-digests.json) · [Integration tests](../../../../src/mysticeti/tests/mysticeti_suite.rs)

The complete imported core suite passed 61 tests, with the upstream network-connect test marked ignored. The port passed its five integration tests and the controller passed 58 Python regressions. The serial core run reserved a 1 GiB virtual test-thread stack for the upstream WAL boundary test, whose production-size array is 256 MiB. An earlier isolated validator-commit smoke hit its five-second deadline and passed on retry and in the full suite. [Test commands and log hashes](suite-results.json)

## Local reproduction

From the repository root, set `CARGO_CACHE` to a populated Rust 1.78 registry cache. The builder requires a fresh output directory. The source-bound receipt records all three binaries and their exact hashes. The following commands need no deployment.

```sh
python3 -B scripts/build_mysticeti_counterpart.py --output results/local/my-mysticeti-bundle \
  --cargo-home "$CARGO_CACHE"
BUNDLE="$PWD/results/local/my-mysticeti-bundle"
python3 -B scripts/check_mysticeti_oracle.py -- "$BUNDLE/mysticeti-replay" \
  --oracle-inputs '{input}' --output '{output}'
python3 -B scripts/baselines/mysticeti.py --source-build-receipt "$BUNDLE/build-receipt.json" \
  --population-profile compact-n10-n50-v1 --nodes 4 --rate 100 --warmup 0 --duration 25 \
  --drain 10 --useful-bytes 512 --bound-ms 100 --ingress-batch-ms 5 \
  --faulty-replica 0 --omit-replica 0 --omission-after 1 --omission-seconds 1 \
  --publish-to-replica 2 --publish-to-replica 3 --native-synchronizer-setting false \
  --output results/local/my-mysticeti-fetch-active
python3 -B scripts/check_mysticeti_wal_journals.py --replay "$BUNDLE/mysticeti-replay" \
  --trial results/local/my-mysticeti-fetch-active
```

Use the [four-key local controller](run-signed-four.py) with `--build-receipt "$BUNDLE/build-receipt.json" --output results/local/my-signed-archive` to repeat the separate signed-archive test. Then run [the independent digest verifier](check-signed-digests.py) with `--archive results/local/my-signed-archive --cli "$BUNDLE/mysticeti-node"`.

Repeat the finite omission with `--native-synchronizer-setting true` and a fresh output directory for the matched repair-disabled control. The case summaries identify the retained raw manifests under `results/local`. Those local archives contain key material from local genesis. This public evidence directory contains summaries, hashes and source changes.
