# Raptr BLS timing

Enable `latency_trace` on every replica in both trial arms. The replica starts
a single bounded recorder at arm and freezes it with the workload observer.
The signed file digest covers the `role_timing` histograms. The analyzer pools
counts and nanosecond histograms before computing quantile upper bounds.
Each duration measures local elapsed wall time, including any preemption.
Concurrent and nested observations overlap. The histogram totals cannot be
summed into a CPU budget or an end-to-end transaction latency. Measurements
cover work through freeze, including any warmup and drain.

## Client authentication in sustained experiments

Use `node.protocol_options.raptr.transaction_authentication` in a Fabric
parameters file, or `--transaction-authentication` for the local sustained
runner. Both accept `fully_verified` (default) and `consensus_only`.
Keep the same binary, committee, workload, network, observation window and
Quorum Store settings. The profile changes only synthetic client authentication.
All native consensus and availability signatures, quorums, optimistic verification
rules and invalid-share handling remain in place.

Both profiles generate and precheck signed Aptos transactions. In
`fully_verified`, a receiving replica verifies the individual signature for
application acceptance. Its endpoint is `verified_contiguous_application_acceptance_v2`.

In `consensus_only`, each origin signs a domain-separated authorization of its
finite deterministic workload, bound to the configuration digest, committee
digest and origin. All replicas verify all origin signatures before readiness.
Local runs use the shared run directory. Private deployments relay public
signatures in replica order within the existing readiness deadline, before
pausing a silent leader. Each signed observer receipt binds the complete set
through its workload manifest. A missing or invalid authorization blocks admission.

The live receiver checks the assigned signing key, transaction envelope, run,
sequence bounds and exact deterministic body. Its endpoint is
`manifest_contiguous_application_acceptance_v1`. A changed client signature
can pass these live content checks. Individual signatures are checked again
on strict archive replay, and a credited transaction with a bad signature
invalidates the result. Replay is outside the measured interval. The reduced
cohort and plot label distinguish the two contracts. Use this profile only
for generated schema-2 workloads with full replay. Figure 4 digest-only replay
and arbitrary client traffic are excluded.

## Consensus

The consensus service uses Aptos BLS multisignatures. It combines signatures
and public keys. There is no threshold interpolation step.

| Role | Observation unit |
|---|---|
| `consensus_bls_sign` | A native validator or tagged signing call |
| `consensus_bls_verify_share` | One individual signature checked against a known key |
| `consensus_bls_aggregate` | One signature aggregation |
| `consensus_bls_aggregate_keys` | One public-key aggregation for same-message verification |
| `consensus_bls_verify_aggregate` | One same-message signature check against the aggregated key or one multi-message aggregate verification |
| `proposal_verify` | Full remote proposal validation after decoding, including any certificates |

The timings cover the provider calls issued by the native Raptr consensus
wrapper. Structural failures before a call do not count as failed pairings.

## Quorum Store

| Role | Observation unit |
|---|---|
| `qs_bls_sign` | One custody acknowledgment constructed by `SignedBatchInfo::new` |
| `qs_bls_verify_share` | One eager per-acknowledgment verification, including its native sender, expiration and signer checks |
| `qs_ack_deferred` | One acknowledgment accepted with the verification status still unset under optimistic verification |
| `qs_ack_envelope` | One remote signed acknowledgment message, possibly carrying multiple acknowledgments |
| `availability_generate` | One complete native `aggregate_and_verify` call after enough voting power is present |
| `qs_proof_envelope` | One remote proof message verification, including possible proof-cache hits |

An absent eager-check series is expected when every acknowledgment is
deferred. The original aggregate verification still runs. Its invalid-share
fallback, including any parallel checks and reaggregation, is entirely
inside `availability_generate`. Those checks are excluded from the eager-check
series. The proof-envelope count cannot be used as a BLS verification count.
The signed acknowledgment and proof envelope scopes start after epoch
validation and exclude the local self-message exemption. A `_rejected`
suffix records a failed attempt at the corresponding boundary.

## Dispatch

`consensus_dispatch_queue` and `qs_dispatch_queue` span transport receipt
to dispatcher work, before decoding. Each frame counts once, including
local delivery and any bounded QS forwarding wait. Keep queue time separate
from cryptographic service time when interpreting changes in vCPU allocation.
