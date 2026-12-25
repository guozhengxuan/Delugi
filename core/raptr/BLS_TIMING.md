# Raptr BLS timing

Enable `latency_trace` on every replica in both trial arms. The replica starts
a single bounded recorder at arm and freezes it with the workload observer.
The signed file digest covers the `role_timing` histograms. The analyzer pools
counts and nanosecond histograms before computing quantile upper bounds.
Each duration measures local elapsed wall time, including any preemption.
Concurrent and nested observations overlap. The histogram totals cannot be
summed into a CPU budget or an end-to-end transaction latency. Measurements
cover work through freeze, including any warmup and drain.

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
