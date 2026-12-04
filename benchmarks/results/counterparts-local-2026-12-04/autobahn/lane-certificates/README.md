# Autobahn lane-certificate audit

The two pinned implementations certify a lane at `Committee::validity_threshold()`, which is two distinct validators for a four-validator committee. Each successive header in a lane carries the resulting certificate on its predecessor. Consensus independently requires either four Prepare votes for a fast commit or three Confirm votes for a slow commit. Applying the general consensus threshold to each lane certificate would reject genuine native output. See `src/autobahn/profiles/{normal,blips}/primary/src/aggregators.rs::VotesAggregator::append`, `primary/src/messages.rs::Vote::verify` and `primary/src/core.rs::Core::process_header`.

## Genuine saved runs

| Four-validator dataset | Correct-replica transcripts | Committed slot observations | Genesis successors | Later successors | Verified parent-vote signatures |
|---|---:|---:|---:|---:|---:|
| Six staging runs | 22 | 16,422 | 82 | 62,928 | 125,856 |
| Six certified matrix runs | 22 | 14,583 | 82 | 58,048 | 116,096 |

Each row counts observations across replica transcripts. A slot may occur at multiple replicas. In every non-genesis case the certificate contained two distinct registered signers with total stake two. Every header advanced exactly one height from the prior header of its own author. The certificate named that same author's preceding height and exact signed header digest. Each `Vote::verify` authenticated the original Ed25519 signature over the pinned digest of the header ID and height. Genesis successors matched the per-author native genesis header and empty certificate vote list.

The per-replica records contain the SHA-256 of the public committee and an aggregate hash over every serialized slot record in numeric order. This binds the evidence bytes and their slot ordinals. The staging tarball has SHA-256 `8e582cfd225644ced9ae25e009b1f5d2f683abe3fc48bbe93faa13cfd0bae9aa`. [Staging transcript hashes](staging.json) · [Certified matrix hashes](matrix.json) · [Public archive inventory](../public-archive.json)

## Independent blips fixtures

| Check | Frozen v1 | Frozen v2 |
|---|---|---|
| Snapshot SHA-256 | `8b63b790acf9affda99ef39e0e0b00ca1505c7c5b9f335d66cb567fa02bb774a` | `e59c099c0417f2934c3b7126bed5ea6407b10ac8dcd889d625506403a14a9cf6` |
| Terminal Commit QC and supplied signatures | The native verifier accepts the phase QC before reaching the ancestry check. All eight supplied header and fourteen supplied Prepare/Confirm signatures verify separately. | Both stored schedules pass these checks. Healthy uses two four-signer fast QCs. The blip uses a three-signer Confirm QC in slot 1/view 2 followed by the four-signer slot 2/view 1 QC. |
| Signed committed-header projection | Both histories reject the first zero-hash parent. The native genesis digest depends on its author. | Both pass the native verifier, including the signed header/cut-tip relationships. All 16 header/batch/ordinal positions in each history match. |
| Exact application identity | The ancestry error prevents native application replay. | All 16 frozen request IDs differ in both histories. V2 uses BLAKE2b with a 32-byte output. The existing cohort application truncates BLAKE2b-512 to 32 bytes. On identical first transaction bytes the expected digest starts `048de469` and the existing application returns `4618c603`. |
| Native lane admission | Both reject the first predecessor. | Both reach slot 2, height 2, then reject parent-certificate weight zero against native threshold two. The frozen input supplies parent digest and signature on the child but no non-genesis parent votes. |
| Payload availability | Native ancestry check prevents this replay. | On the same verified ordered batch bytes and source-derived request identities the common CLI validates zero outputs with the first worker batch withheld, rejects a claim to have delivered it, and validates all 16 after restoration. The CLI rejects the frozen full ledger identities. |

The primary certificate omits the lane-tip map from its signed preimage in both pins. The two independently verifiable components are the terminal slot/view/phase QC and the signed lane ancestry. Honest-observer agreement checks the selected output prefix. Neither fixture contains timeout-certificate evidence for an executable pacemaker replay. Original fixture hashes, full ordinal/identity verdicts, actual signer sets and native error strings are retained. [V1 results](v1.json) · [V2 results](v2.json) · [Original oracle sources](../../../../fixtures/counterparts/gemini)

## Corrected independent v3 fixture

Gemini froze v3 at SHA-256 `2f1deffef369cf964465fb7feb435069d2c18f7d6ccb5855f3d35032a46730f1`. Both schedules passed on the certified application and native verifier. The replayer matched all eight supplied native header/certificate bincode encodings, verified both slot QCs for each schedule, and recovered exactly 16 original request IDs in the frozen order. The ordered request-ID SHA-256 was `997156a5ca49372f8a77ceb217db51b98e7f3ae91646b28661ef86342fe192d2` for healthy and `37763c4fa275e98e831f0cf17b361b4e4bc1fba83bef1249df9e4cb2b6c8e6a9` for blip. Each history contained four genesis successors and four second-height headers with two independently authenticated parent voters each. Withholding the first worker batch gave zero verified outputs while the remaining bytes were available. Restoring the batch gave all 16. The v3 fixture supplies terminal certificates for the two histories and retains the same scope for the pacemaker. [V3 certificate, signer and exact-output results](v3.json)

## Reproduce offline

Run from the Delugi checkout with Python 3.12+, OpenSSL 3, the native Autobahn build prerequisites and a pre-populated Cargo home. `build.py` consumes the in-tree profile source, logs the native pin, input digests, compiler and executable hash, and adds one auditor executable only to a temporary copy. Each profile has a separate temporary Cargo target. Python removes both transient source and build target on success or failure.

```sh
set -eu
here=benchmarks/results/counterparts-local-2026-12-04/autobahn/lane-certificates
fixtures=benchmarks/fixtures/counterparts/gemini
scratch=$(mktemp -d)
cargo_cache=${CARGO_HOME:-"$HOME/.cargo"}

python3 -B "$here/build.py" --checkout . --cargo-home "$cargo_cache" --output "$scratch/auditors"
python3 -B "$here/audit.py" --tools "$scratch/auditors" \
  --matrix results/local/dec4-certified-matrix --output "$scratch/matrix.json" --expect "$here/matrix.json"
python3 -B "$here/audit.py" --tools "$scratch/auditors" \
  --staged-archive results/local/dec4-autobahn-evidence/staged-public-evidence.tar.gz \
  --output "$scratch/staging.json" --expect "$here/staging.json"
```

The matrix and the staged archive are raw evidence in the checkout's ignored local results. On another machine, copy the retained inputs or evaluate a newly captured matrix without `--expect`. The frozen fixture checks only need the committed fixtures, the standalone auditor and a source-built blips bundle. An existing `results/local/dec4-certified/autobahn-blips` bundle can replace the build command below.

```sh
python3 -B scripts/build_autobahn_counterpart.py --profile autobahn-blips \
  --cargo-home "$cargo_cache" --output "$scratch/blips-bundle"
python3 -B "$here/replay_oracle.py" "$fixtures/autobahn_blips_oracle.json" . "$scratch/v1" \
  --bundle "$scratch/blips-bundle" --strict-parent-audit "$scratch/auditors/parent-audit-blips" --expect "$here/v1.json"
python3 -B "$here/replay_oracle.py" "$fixtures/autobahn_blips_oracle_v2.json" . "$scratch/v2" \
  --bundle "$scratch/blips-bundle" --strict-parent-audit "$scratch/auditors/parent-audit-blips" --expect "$here/v2.json"
python3 -B "$here/replay_oracle.py" "$fixtures/v3/autobahn_blips_oracle_v3.json" . "$scratch/v3" \
  --bundle "$scratch/blips-bundle" --strict-parent-audit "$scratch/auditors/parent-audit-blips" --expect "$here/v3.json"
```

The fixture adapter encodes the frozen signed fields into native fixed-int bincode. Empty parent vote lists represent fields absent from the frozen fixtures. It calls the compiled native commit verifier, independent lane auditor and public application archive verifier. The configuration rejection check safely places a harmless marker executable beside a temporary copy of the public CLI. No server, validator or worker starts. The saved expected status includes the original fixture failures, so a successful reproduction confirms those failures occurred at the documented boundary.


### Final six-profile matrix

The four Autobahn cells in the final common matrix contributed 7,728 signed slot observations across 14 correct observers. The independent lane reader checked 31,957 non-genesis header occurrences, including the actual preceding author, the exactly successive height, and both distinct parent-certificate signatures. Every non-genesis lane certificate had two voters. The 50 genesis occurrences used the native genesis rule. Counts include repeated observation at different replicas. [Frozen per-observer counts and input hashes](six-profile-matrix.json)

```sh
python3 -B "$here/audit.py" --tools "$scratch/auditors" --matrix results/local/dec4-six-profile-matrix --output "$scratch/six-profile-matrix.json" --expect "$here/six-profile-matrix.json"
```
