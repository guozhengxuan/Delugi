# Commit Moonshot (`src/moonshot/`) Local ABI & Replay Contract

- **Protocol Registration ID:** `commit-moonshot` (alias `moonshot` also registered in `moonshot-node` binary).
- **Authority:** Paper-derived Rust implementation of Doidge et al., DSN 2024 (`DOI: 10.1109/DSN58291.2024.00052`, PDF SHA-256 `40c25d4f716344dd0a2d49a13d4443785437b101f0c49f79a88e6cc1c51ef1a3`, §II-B, §IV Fig. 3, §V Fig. 4, §VI).
- **Committee Rule:** Explicit `n = 3f + 1` (`n >= 4` and `(n - 1) % 3 == 0`), quorum `q = 2f + 1` (`q = 3` at `n = 4`), timeout amplification `f + 1`, round-robin leader `L(v) = (v - 1) % n` (`L(1) = 0`), view timer `3 * delta_ms` (configurable multiplier). Non-`3f+1` sizes (e.g. `n = 50`) are explicitly rejected.
- **Build Command (offline locked, lightweight root Cargo cache):**
  ```sh
  CARGO_TARGET_DIR=/tmp/delugi-moonshot-target \
  cargo build --release --offline --manifest-path src/moonshot/Cargo.toml
  ```
- **Executables produced:**
  1. `moonshot-node`: Common `ProtocolFactory` CLI (`--protocol commit-moonshot`).
  2. `moonshot-replay`: Deterministic step-schedule trace comparator (`--vectors <VECTORS.json> --output <CANDIDATE_REPORT.json>` producing `schema: "commit-moonshot/candidate-results-v1"`).

## Common CLI (`moonshot-node --protocol commit-moonshot ...`)

Matches `/private/tmp/delugi-moonshot-controller-dec4/CONTRACT.md` directly:

1. **Key Generation (`--protocol commit-moonshot --keygen DIR --nodes N`):**
   - Validates `N >= 4 && (N - 1) % 3 == 0`.
   - Writes private key files `DIR/node-<id>.json` (`{"id": id, "public_key": "<hex32>", "secret_key": "<hex32>"}`, mode `0600`).
   - Prints `{"public_keys":["<hex-ed25519-id0>",...]}` to stdout (public data only).

2. **Replica Execution (`--protocol commit-moonshot --config FILE --id I`):**
   - Loads `commit-moonshot-local-v1`:
     ```json
     {
       "schema": "commit-moonshot-local-v1",
       "protocol": "commit-moonshot",
       "run_id": "<hex32>",
       "nodes": [
         {
           "id": 0,
           "address": "127.0.0.1:19000",
           "public_key": "<hex-ed25519>",
           "key_path": "/abs/path/node-0.json",
           "ingress_path": "/abs/path/ingress-0.jsonl",
           "ingress_sha256": "<hex32>",
           "observer_dir": "/abs/path/observer-0"
         }
       ],
       "active": [0, 1, 2, 3],
       "arm_path": "/abs/path/arm.json",
       "delta_ms": 100,
       "view_timeout_multiplier": 3,
       "max_block_txs": 64,
       "useful_bytes": 32,
       "duration_us": 1000000,
       "drain_us": 1500000,
       "total_rate": 100
     }
     ```
   - If `I` is omitted from `active` (e.g. silent `L(1) = 0`), writes `observer_dir/ready.json` (marked `"active": false`), waits for `freeze_us` without voting/signing/proposing, and writes an empty signed `observer_dir/final.json` (or controller may simply not spawn inactive `I`; active nodes broadcast to full committee and tolerate dead peer sockets).
   - Active node `I` binds `nodes[I].address`, writes `observer_dir/ready.json`, waits for `arm_path` (`{run_id, epoch_us, measurement_end_us, freeze_us}` on `CLOCK_MONOTONIC` in µs), starts view 1 at `epoch_us`, admits `ingress_path` rows (`{origin, sequence, offset_us, request_id, payload_hex}`) at `epoch_us + offset_us` verifying `SHA256(payload) == request_id`, runs full signed Commit Moonshot over Ed25519-authenticated TCP, appends ancestor-first `observer_dir/output.jsonl` (`{run_id, ordinal, view, block_id, request_ids, observed_us}`) including empty blocks, persists native signed blocks & certificates (`PrepareQC`, `CommitQC`, `TimeoutCertificate`) in `observer_dir/evidence.json`, and atomically publishes Ed25519-signed `observer_dir/final.json` at `freeze_us`.

3. **Archive & Ledger Verification (`--protocol commit-moonshot --config FILE --verify-workload-archive INDEX` / `--verify-workload-ledger FILE`):**
   - Accepts `{"schema":"commit-moonshot-archive-v1","run_id":"...","config_sha256":"...","arm_sha256":"...","arm_path":"...","observers":[0,1,2,3]}` (`arm_path` optional; falls back to `config.arm_path`).
   - Verifies all Ed25519 signatures, homogeneous `opt-vote` / `vote` / `fb-vote` `2f+1` `PrepareQC`s, `2f+1` explicit `CommitQC`s or consecutive-view `2-chain` `PrepareQC` pairs, `2f+1` `TimeoutCertificate`s (and rank guard on fallback proposals), ancestor-first chain continuity from genesis, exact `SHA-256` transaction request IDs, `final.json` replica signatures, and cross-observer safety (common ordered block & request prefixes).
   - Prints `{"run_id":"...","verified_observers":[...],"observers":{"0":{"output_sha256":"...","blocks":N,"unique_requests":M,"proof_counts":{...},"timeout_certificates":[...]},...}}`.
