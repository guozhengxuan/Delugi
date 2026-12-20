# Authenticated Simple-IT Mempool experiment

Use the native unified build and pass `--threshold-signatures` to
`scripts/run_simpleit_local.py --variant simpleit-mempool`. Use a separate
output directory and label this arm **Simple-IT Mempool + threshold BLS**.
Omitting the flag keeps the signature-free voting rules and the original
bincode vote lengths. Both arms use the corrected eligibility checks,
authenticated channels and signed workload records. Dispersed does not
accept this flag.

To isolate the dissemination layer, pass both `--threshold-signatures` and
`--threshold-lanes-only`. Label this arm **Simple-IT Mempool + lane BLS**.
This requires the same lane shares, interpolation and group verification,
and keeps the native signature-free CutVote, CutCertificate and DECIDE
layouts. The scope is bound to the signed workload configuration. The
runner requires successful threshold operations for lane support and
advancement on nonempty trials, and rejects any BLS DECIDE work in this
arm. The offline decision transcript then contains channel-authenticated
tallies with no ordering proofs.

The [paper, §5](https://arxiv.org/pdf/2606.14404#page=14) deliberately
uses a signature-free dissemination variant. The extra proof work here is
an experimental control. Its performance should be reported separately
from the authors’ protocol.

The build applies `mempool.patch` to the witnessed, hash-checked sources
after materialization. The optional implementation shares the unified
Autobahn crypto crate, the pinned BLS12-381 library and a single lockfile.
`sources.json` pins both sides of every modified file plus the added module.

## What the primary verifies

The benchmark dealer writes a fresh public key set and independent private
shares for each validator. Only that validator's share path is passed to its
primary. The public polynomial degrees and the signer's sorted committee
index are checked on load. The workload configuration binds the public
commitments by SHA-256 and is itself bound by the final signed receipt.
Autobahn and Simple-IT reject one another's key schemas.

| Statement | Threshold key | When interpolation and final verification are required |
|---|---|---|
| Origin, height and header ID | ⌊n/3⌋+1 | Native block certificate for a remote lane |
| Same lane statement | n−f | Local lane advancement and selection at n=3f+1 |
| Same lane statement | 2f+1 | Separate selection threshold when n−f differs |
| Round and cut ID | n−f | Cut certificate |
| Round and decided cut ID | n−f | DECIDE quorum |

Cut support still requires f+1 distinct verified batch voters. When n is
divisible by three the native block certificate requires one more vote.
For example, at n=6 the support, remote certificate, tip selection and
local advancement counts are 2, 3, 3 and 5 respectively.

Every input share is checked against its claimed signer. Distinct domain
tags separate lane, cut and DECIDE statements. Interpolation reuses the
immutable local share-verification marker. A successful combination requires
verification under the group public key. Only the combined certificate
travels with a cut. The existing native voter-name list is preserved for
tallying. The group signature establishes the threshold, not the identities
of those names. At 50 members the native cut constructor still waits for
40 votes and the verifier requires 34. The benchmark key proves 34.
Timeout and timeout-accept traffic retains the original channel
authentication. This experiment does not add a new fallback protocol.

The runner records `signature_mode`, `threshold_public_sha256` and
`threshold_metrics`. Shared counter names reflect the backend. Read the
included `phase_mapping` field. In particular, `prepare` covers distinct
lane and cut statements and `fast` denotes the separate selection key
at 50 members. The snapshots count successful live operations and are
lower bounds. Offline verification rechecks the signed observer file
hashes, cut certificates and individual DECIDE shares. Lane aggregation
is enforced by the live eligibility path. Lane votes are not archived
individually. Keep the public commitments next to the observer directories
for replay and exclude the private-key directories from evidence bundles.
