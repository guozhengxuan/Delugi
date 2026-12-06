# Independent native Commit Moonshot review

This directory tests the Delugi paper-derived Rust port against the acceptance schedules frozen in [the reviewer fixture](../../../../fixtures/counterparts/commit-moonshot/README.md). The Python model has its own [secondary comparison](../model/README.md). The port reviewed for release is the source snapshot at Git commit `00f958e26c0543a61238a6501ce692ce6e54a60e`. The native release binaries are additionally identified by the source-bound build receipt. The signing committee in deterministic replay is synthetic. Each process run generates a separate committee. The files here contain public identities, application data, certificates and verification summaries.

## Final source-bound result

The final release matched all 14 deterministic checkpoints and seven independently authenticated native certificates. All four rule probes passed. The changed-input run replaced exactly the intended application request, with the same behavior on the recovery schedule. The independently checked release evidence and binary hashes are in [release/identity.json](release/identity.json).

| Local four-validator release trial | Common requests at 3 s | Common requests by the 5 s freeze | Independently authenticated outputs |
| --- | ---: | ---: | --- |
| Healthy | 298 / 300 | 300 / 300 | All four produced 1,873 explicit commits by freeze. Replica 1 also signed a later empty commit. |
| Silent view-1 leader | 273 / 300 | 300 / 300 | Each of the three active validators produced 48 explicit commits and retained 16 timeout certificates. TC1 had voters 1, 2 and 3 and a genesis high lock. The first commit was in view 2. |

The original healthy reduction rejected replica 1's terminal empty block at ordinal 1,873, timestamped 132 µs after freeze. Its signed archive and original failed manifest were preserved. Offline recovery replayed the same native proofs and classified all rows against the prescheduled cutoff. The independent check rehashed the old inputs and verified both the signed full ledgers and the cutoff counts. Neither the measured 298 requests nor the drained 300 include the late block. [Healthy time classes](release/healthy.json) · [Silent leader time classes](release/silent-first-leader.json)

The process cells exercised explicit commits. The directed schedule supplied the separate chained-commit observation. The [release silent-leader sample](release-silent-public-sample.json) lets another reader independently verify a nonempty view-2 block, its same-subject prepare and commit QCs and TC1 from the retained public inputs. Its transaction list and actual signer sets can be read with `public_live_sample.py --sample`.

## Deterministic replay

| Check | Native result in the pre-merge snapshot |
| --- | --- |
| Healthy H1, H2 | The observer released H1 on the QCs for H1 and its direct child H2. Two distinct commit votes for H2 gave no additional output. The third released H2. |
| Silent view-2 leader and recovery | Node 3 joined the timeout quorum after two early timeouts. The view-3 fallback extended R1. Its prepare QC alone released zero requests. Its explicit commit released R1 followed by R3. |
| Expected-record independence | Original input, altered expected effects/output and removed expected effects/output all produced byte-identical reports. |
| Changed request bytes | Replacing H1's first request changed its application ID and descendant block ID. All 14 observed application prefixes matched the corresponding independently recalculated prefixes. Recovery retained its original bytes. |
| Chained edge | Verified native H-Q1 + H-Q2 signed a direct parent and child. Verified native R-Q1 + H-Q2 had individually valid signatures in adjacent views, but H2's hash-bound parent differed, so the independent reader rejected this pair. |
| Additional paper rules | Four direct calls into Rust's engine covered late indirect precommit, the timeout guard, optimistic then normal voting, and the TC maximum-lock requirement. |

The report reader independently decodes bincode's little-endian fixed-width public records and rebuilds the big-endian Ed25519 vote preimages from their phase, view, block digest and signer. It hashes the exact transactions, checks the native block digests and links them to the frozen input bytes. The healthy and recovery schedules together supply seven quorum certificates. The four direct engine probes inspect state and emitted effects outside these schedules.

The frozen vectors SHA-256 is `449f1aa933948ba455365556f7d037cad7a83f0e1d0dc584dd28c031672f634d`. The pre-merge and release runs produced byte-identical copies of three reports. The [capture](release/captured.json) has SHA-256 `7148c088df109998c5c1ff58ad69aaa242c400c2a1d4dc726442aa37ee5db708`. The [independent checks](release/proofs.json) record the certificate signers, proof digests and the rejection of an authenticated unrelated child. The [changed-input check](release/changed-input.json) records both request identities. The [pre-merge rule probes](premerge-rules.json) separately pin the Rust sources and compiler for that snapshot.

## Saved process runs

| Artifact | Active observers | Common output | Raw commit evidence |
| --- | --- | --- | --- |
| First healthy | 0, 1, 2, 3 | 0 of 30 requests | Four authentic signed empty outputs |
| First silent leader | 1, 2, 3 | 0 of 30 | Three authentic signed empty outputs, zero TCs |
| Diagnostic healthy | 0, 1, 2, 3 | 30 of 30 | Each observer retained 1,506 explicit commits |
| Diagnostic silent leader | 1, 2, 3 | 30 of 30 | Each retained 27 explicit commits. The first committed view was 2. TC1 had signers 1, 2 and 3 and locked at genesis. |

The diagnostic source corrected the endianness of two transport frame-length prefixes. The first two runs demonstrate the progression failure of the earlier source; an authenticated observer receipt alone cannot establish protocol progress. Both positive diagnostic runs produced explicit commits throughout. Directed native replay exercises a chained commit by withholding H1's explicit votes. Performance inference from these short process checks is outside this review.

In an intermediate source snapshot, both clusters delivered every request but native archive replay failed at ordinal zero. The source emitted an internally tagged Serde enum that bincode 1 could serialize but could not deserialize. The release uses a separate binary enum with a fixed-width variant tag. The port's native suite includes a ledger and archive rejection test using two genuinely signed adjacent-view certificates for unrelated blocks.

For each process observer the independent reader checks the final signature, config and arm hashes, the exact output/evidence file hashes, each available raw bincode block and commit proof against its structured export, all transaction bytes against ingress, block/parent/height recurrence, commit witnesses, all retained prepare and commit signatures, and every TC signer and high lock. The result records distinct authorized voters for the first actual evidence of each phase, common-prefix agreement among all correct replicas, and any missing chained witnesses. The independent time audit classifies every signed block and every actual application delivery. Observations strictly before the measurement end count in the measurement window. Observations up to and including the absolute freeze count toward the drained prefix. Signed observations after freeze remain visible and excluded from both counts. Signature counts include repeated verification of the same certificate when it appears in multiple retained records.

## Reproduce offline

Run from the checkout root, with a Python interpreter that provides cryptography and PyNaCl. For the direct engine probes, stable Rust with the locked crates cached locally is sufficient. The commands use temporary directories outside the checkout and open no sockets.

```sh
review=benchmarks/results/counterparts-local-2026-12-04/commit-moonshot/native-review
fixture=benchmarks/fixtures/counterparts/commit-moonshot
scratch=$(mktemp -d)
python3 -B "$fixture/verify.py" "$review/release/captured.json"
python3 -B "$review/moonshot_native_independent.py" --vectors "$fixture/vectors.json" --report "$review/release/captured.json" --output "$scratch/check.json"
python3 -B "$review/run_moonshot_rules.py" --checkout "$PWD" --output "$scratch/direct-rules.json"
```

The installed `moonshot-replay` from a verified source build accepts these offline controls. Set `replay` to that binary's absolute path. The replay driver requires a fresh output directory for each experiment.

```sh
python3 -B "$review/guard_moonshot.py" --vectors "$fixture/vectors.json" --replay "$replay" --output "$scratch/controls"
python3 -B "$fixture/verify.py" "$scratch/controls/original-report.json"
python3 -B "$review/moonshot_native_independent.py" --vectors "$fixture/vectors.json" --report "$scratch/controls/original-report.json" --output "$scratch/proofs.json"
python3 -B "$review/moonshot_payload_canary.py" --fixture "$fixture/vectors.json" --replay "$replay" --output "$scratch/changed-input"
```

The preserved [diagnostic silent-leader sample](diagnostic-silent-public-sample.json) contains actual signed prepare and commit quorums for the first post-timeout nonempty block, the first TC and the observer final. This 6 KiB sample authenticates those signed statements in isolation. Checking their placement in the full output archive uses its original signed whole-file hashes.

```sh
python3 -B "$review/public_live_sample.py" --sample "$review/diagnostic-silent-public-sample.json"
```

To check a retained public process archive, set `archive` to its root containing the original `public-config.json`, `arm.json`, `ingress/` and `observer-*/`. Preserve the bytes of the signed config and arm files. The reader resolves public sibling paths in the copy and never reads any key file.

```sh
python3 -B "$review/moonshot_process_independent.py" --config "$archive/public-config.json" --output "$scratch/process.json"
```

### Full release and matrix check

The following command verifies the source and binary hashes in the final release receipt, runs the deterministic schedules, perturbs both expected answers and real input bytes, reruns the direct paper-rule probes, and independently checks the two archived four-process configurations. It exits on incomplete request delivery, missing first-leader timeout evidence or an unreconstructible chained edge. Use fresh output paths. Optional `--bundle`, `--matrix` and `--cargo-home` select alternative artifact locations. The defaults are the named final bundle and six-profile matrix under `results/local/`.

```sh
python3 -B "$review/review_release.py" --checkout "$PWD" --output "$scratch/release"
```
