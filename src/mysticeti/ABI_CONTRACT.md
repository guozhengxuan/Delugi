# Mysticeti-C (`src/mysticeti/`) Local ABI & Replay Contract

- **Protocol Registration ID:** `mysticeti-c` (alias `mysticeti` also registered in `mysticeti-node` binary).
- **Pinned Upstream:** `https://github.com/asonnino/mysticeti.git` (`paper` @ `96fd83154bb5e168def9a81ee8f3e90e94e46a2e`), variant `Mysticeti-C` (`consensus_only = true`, production `Blake2b-256` + `ed25519-consensus` signatures, 256 MiB WAL framing with explicit `sync_data()` on shutdown).
- **Build Command (offline locked):**
  ```sh
  RUSTUP_HOME=/Users/zhengxuanguo/gitrepo/Delugi/benchmarks/toolchains/mysticeti \
  CARGO_HOME=/Users/zhengxuanguo/gitrepo/Delugi/benchmarks/.cache/mysticeti-cargo \
  CARGO_TARGET_DIR=/tmp/delugi-mysticeti-target \
  cargo +1.78 build --release --offline --locked --manifest-path src/mysticeti/Cargo.toml
  ```
- **Executables produced:**
  1. `mysticeti-node`: Common `ProtocolFactory` CLI (`--protocol mysticeti-c`).
  2. `mysticeti-c-native`: Upstream CLI (`benchmark-genesis`, `run`, `dry-run`) compatible with existing `scripts/baselines/mysticeti.py` and `BENCHMARK_COHORT_PATH` / `BENCHMARK_CPU_PATH` / `BENCHMARK_FAULT_*`.
  3. `mysticeti-replay`: Independent binary WAL auditor (`--wal ...`) and deterministic input-only DAG acceptance replayer (`--oracle-inputs <JSON> --output <JSON>`).

## Common CLI (`mysticeti-node --protocol mysticeti-c ...`)

1. **Key & Native Genesis Generation (`--keygen DIR --nodes N`):**
   - Writes `DIR/committee.yaml`, `DIR/public-config.yaml`, `DIR/private-config-<id>.yaml`, `DIR/client-parameters.yaml`, `DIR/node-<id>.json`, and `DIR/config.json` (`schema: "mysticeti-c-local-v1"`).
   - Prints `{"protocol":"mysticeti-c","nodes":N,"public_keys":["<hex32-id0>",...],"committee_path":"...","public_config_path":"..."}` to stdout.

2. **Replica Execution (`--config FILE --id ID`):**
   - Accepts `"schema": "mysticeti-c-local-v1"`:
     ```json
     {
       "schema": "mysticeti-c-local-v1",
       "protocol": "mysticeti-c",
       "benchmark_process": false,
       "run_id": "<hex32>",
       "committee_path": "/abs/path/committee.yaml",
       "public_config_path": "/abs/path/public-config.yaml",
       "private_config_paths": ["/abs/path/private-config-0.yaml", "..."],
       "client_parameter_paths": ["/abs/path/client-parameters-0.yaml", "..."],
       "client_parameters_path": "/abs/path/client-parameters.yaml",
       "per_authority_client_parameters": [{"load": 100, "transaction_size": 72, "initial_delay_ms": 0, "batch_interval_ms": 100, "max_transactions": 250, "dlgcoh01_workload": true, "useful_bytes": 32}],
       "observer_dirs": ["/abs/path/observer-0", "..."],
       "cohort_paths": ["/abs/path/cohort-0.json", "..."],
       "arm_path": "/abs/path/arm.json",
       "duration_us": 2000000,
       "drain_us": 1000000
     }
     ```
     (Also accepts inline `nodes` + `parameters` without external YAML files; `port_mode` defaults to `"explicit_signed"` when inline so any TCP port `1024..=65535` works, or `"native_port10x"` when reusing `mysticeti.py`'s `port * 10` allocator.)
   - Writes `observer_dir/ready.json`, optionally waits for `arm_path` (`epoch_us`, `freeze_us` on `CLOCK_MONOTONIC`), runs real `Validator` (`consensus_only = true`), flushes & syncs WAL on stop, and writes `observer_dir/output.jsonl` + signed `observer_dir/final.json` + `observer_dir/ledger.json`.

3. **Archive & Ledger Verification (`--config FILE --verify-workload-archive INDEX` / `--verify-workload-ledger LEDGER`):**
   - Independently parses each replica's binary `wal` file (CRC32, `MAP_SIZE` framing, `Blake2b-256` + `ed25519-consensus` block signatures, `CommitData` sub-DAG anchors & ancestor retention), verifies signed `final.json` / `ledger.json`, verifies cross-replica ordered block/transaction prefix agreement, and prints structured verification JSON to stdout.


The archive index lists every active observer once. Each signed ledger binds its replica identity,
the canonical parsed configuration, the bytes of its referenced public committee, node and client parameter files, and the observed output journal digest. A supplied index
`config_sha256` covers the exact bytes of the JSON config file passed to the common CLI.
The standalone default observer and the native benchmark observer use separate receipt formats.
For the benchmark observer, `scripts/baselines/mysticeti.py` checks full journals against
signature-verified blocks and stored CommitData, and `scripts/check_mysticeti_wal_journals.py`
independently repeats that check with the Rust WAL reader.
