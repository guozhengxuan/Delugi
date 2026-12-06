# Commit Moonshot independent acceptance fixtures

This bundle freezes reviewer expectations for a paper-derived Rust implementation. I derived the histories from the published paper before viewing any candidate source, run or output. I did not use the project's Python model or any measurements to generate expectations. The two schedules fix the committee, leader mapping, bodies and delivery order so an independent implementation can produce exact, comparable transaction prefixes at intermediate points.

## Authority and conventions

- Isaac Doidge, Raghavendra Ramesh, Nibesh Shrestha and Joshua Tobkin, “Moonshot: Optimizing Block Period and Commit Latency in Chain-Based Rotating Leader BFT,” DSN 2024. Local publication PDF SHA-256 `40c25d4f716344dd0a2d49a13d4443785437b101f0c49f79a88e6cc1c51ef1a3`. See §II-B for initial view, parent, payload, certificate ranking and signing. See §IV-A and Fig. 3 (printed p. 476, PDF p. 7) for homogeneous prepare quorums, lock updates, optimistic/normal/fallback votes, timeouts, view advancement and chained commits. See §V and Fig. 4 (p. 477, PDF p. 8) for direct/indirect precommit and explicit commit. §VI (p. 478) records the implementation's Ed25519 suite and arrays of signatures. The earlier public version also contains the two pseudocode figures. [Publication](https://doi.org/10.1109/DSN58291.2024.00052) · [Authors' open version](https://arxiv.org/html/2401.01791v2#S5)
- Every test has four validators, tolerates one unavailable validator, uses quorum three and starts at genesis in view 1. The deterministic round-robin schedule `L(v)=(v-1)%4` chooses the named leaders. Fixture transaction IDs are SHA-256 over the exact raw bytes supplied to the client/application interface, a reviewer-defined projection. The fixture issues a list of opaque transactions within each block payload and fixes their internal sequence. All blocks required to materialize the scheduled commits are available.
- The signed fixture envelopes are **a neutral description of evidence**. Statement signatures are real deterministic Ed25519 signatures on the fixture domain and preimage. A native candidate may have different encodings, signatures, genesis ID and key material. Match the decision semantics after independently authenticating the native records and binding their parent links and transaction bytes. The gate compares the named block, view, vote type, eligible distinct signers, and transaction prefix. Synthetic fixture keys never enter a running campaign.
- The named three-signer subsets describe deliberately gated arrivals in the deterministic schedules. Extra valid candidate emissions may remain queued. A live unshaped network chooses its own arrival order and signer subsets; its verification separately checks quorum membership, signature validity, view, proof and delivered prefix. Wall-clock timings, WAL fsync policy, payload retrieval and throughput lie outside these two histories.

## What must be observed

The healthy schedule withholds explicit H1 votes at observer 0. H1's own QC initially produces zero user output. Its directly extending optimistic child in the next view gives the first H1 delivery. Two distinct explicit H2 commit votes, including a repeated reception, give no new delivery. The third distinct commit vote releases H2 before any later QC. Replays preserve the output.

The recovery schedule stops node 1 throughout, including its turn as the view-2 leader. Node 3 sends its timeout after receiving two other timeouts and before its own timer expires. The view-3 leader extends the highest locked certificate in TC2. R1 and R3 are immediately related by parent but certified in nonconsecutive views, so their two QCs give no application output. R3's third explicit vote commits R1's two transactions followed by R3's two transactions. Replay causes zero further output.

`rule-probes.json` freezes four additional local-state observations for indirect precommit, timeout guards, optimistic plus normal voting, and rejection of a fallback justification below the TC's maximum. The independent fixture validator does not execute these four rules on the candidate. They require candidate-side checks.

## Reproduction and candidate comparison

In this directory, run the following with Python 3 and PyNaCl plus cryptography installed. The Delugi local environment at `~/gitrepo/Delugi/benchmarks/.cache/aliyun-python/bin/python` has both libraries.

```sh
shasum -a 256 -c SHA256SUMS
python3 -B derive.py
python3 -B verify.py
python3 -B verify.py candidate-report.json
```

The first three commands reproduce the freeze and test oracle consistency. The final command requires a **separately produced candidate** report with schema `commit-moonshot/candidate-results-v1`. For each case provide its `case` name, `observer`, seven ordered `steps` (`name`, cumulative `output_tx_ids`, actual emitted `effects` as node/kind/view/optional block_label objects), and three or four ordered `certificates` (`name`, `kind`, `view`, `block_label` or null for a TC, integer `signers`, and `raw_evidence_sha256` for the retained native evidence). Certificate order follows vectors.json. Effects may include harmless extra emissions. Independently verify the candidate's raw evidence digests, actual signatures, vote domains and body bindings from its archive before sign-off. The checker validates the normalized schedule comparison; the raw evidence may have a different port-specific encoding.

The independent signatures, packet selection and checkpoints are in `vectors.json`, SHA-256 `449f1aa933948ba455365556f7d037cad7a83f0e1d0dc584dd28c031672f634d`. The three signed certificates in the healthy case and four in the recovery case contain 21 signatures. Six deliberately invalid local copies are rejected by the oracle checker. The export checker itself has synthetic input tests in `test_compare.py`. Their input is checker test data, never a port result.
