# Delugi Phase 1 Independent Reference Oracles & Protocol Maps (`dec4`)

Frozen independently from pinned upstream baseline checkouts (`benchmarks/baselines/*`), `provenance/baselines.json`, and pre-existing native signed journals prior to inspecting any Codex candidate outputs.

## Contents

- `manifest.json`: Suite attestation, base commit (`bd919c57d2b73958c9cb2a7776c05c2b4bbd2bee`), and SHA-256 / byte receipts for all 5 JSON artifacts.
- `simpleit_mempool_oracle.json`: Frozen healthy, silent-first-leader, and missing-data reference histories (both 30s `carbon-20261201` and compact Oct-27 native runs) + deterministic unit vectors + negative controls `NC-SITM-1..6` for `Simple-IT` (`Opt-Mempool-Simple-IT-Failure` @ `e9235246880486439265cf86f13fae0ed99e62c0`).
- `simpleit_dispersed_oracle.json`: Frozen healthy, silent-first-leader, and missing-data reference histories + Reed-Solomon / Blake3 Merkle dispersal rules + negative controls `NC-SITD-1..4` for `Simple-IT` (`Opt-Dispersed-Simple-IT-Failure` @ `ad8935a9e989bdfd113a8c136f9b5d0011038931`).
- `autobahn_normal_oracle.json`: Frozen healthy, finite-process-pause, sustained missing-data stall, bounded selective payload omission & repair, and absent-first-leader native histories + raw `HashMap` upcall divergence control + negative controls `NC-ABN-1..6` for `Autobahn` (`autobahn` @ `6d77e0307e9dc09cc8def2c846a20523646ab4de`).
- `autobahn_blips_oracle.json`: Separate reference identity for `Autobahn` (`autobahn-blips` @ `9e8ab2f79ab1c4509620347bcd122c878981168d`, 19 differing upstream files), freezing signed deterministic fast-path (`4/4` Prepare), blip/view-change slow-path (`3/4` Confirm), missing-worker-batch stall/release schedules, and safe `AsyncEffectType` (`0..=4`) controls `NC-ABB-1..4`.
- `mysticeti_c_and_moonshot_maps.json`: Phase 1 dependency, native-semantics, source-quirk, paper-endpoint, and `ProtocolFactory` process-endpoint map for Mysticeti-C (`96fd83154bb5e168def9a81ee8f3e90e94e46a2e`) and Commit Moonshot (DSN 2024, DOI `10.1109/DSN58291.2024.00052`, `arXiv:2401.01791v2`).
- `generate_oracles.py`: Reproducible offline oracle extractor and vector generator.
- `test_oracles.py`: Standalone `unittest` verifier re-checking all hashes, signatures, bincode formats, quorum/QC predicates, slot zippers, and negative controls.
- `SHA256SUMS`: SHA-256 digests of every file in this folder.

## Verification

```bash
shasum -a 256 -c /tmp/delugi-gemini-oracles-dec4/SHA256SUMS
/Users/zhengxuanguo/gitrepo/Delugi/benchmarks/.cache/aliyun-python/bin/python /tmp/delugi-gemini-oracles-dec4/test_oracles.py
```
