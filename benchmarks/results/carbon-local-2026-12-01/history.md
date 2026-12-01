# Bounded decision evidence across unresolved rounds

At four replicas, the third recovery proposal carried **3,119 bytes of compact history** after gaps of 1, 8, 32, and 52 unresolved rounds. In each trace, all four replicas eventually skipped every round in the gap and delivered rounds 1–3 followed by the same three recovery proposals.

| Unresolved rounds | Final proposal round | One reporter’s complete HISTORY3 message (bytes) | Compact history in proposal (bytes) | Proposal control and framing (bytes) | Whole PROPOSE message (bytes) | Cumulative control and framing through recovery (bytes) |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 7 | 2,532 | 3,119 | 3,528 | 3,582 | 193,764 |
| 8 | 14 | 2,532 | 3,119 | 3,528 | 3,584 | 405,360 |
| 32 | 38 | 2,532 | 3,119 | 3,528 | 3,584 | 1,155,312 |
| 52 | 58 | 2,532 | 3,119 | 3,528 | 3,584 | 1,787,808 |

The signed-core simulation ran ordinary leader rotation and Ed25519 verification. It delayed remote copies of full proposals for rounds 4 through the gap horizon by 10,000 ticks, beyond recovery. All other remote packets took five ticks, and the configured delay bound was ten ticks. This constructs a disrupted interval with four functioning replicas. In a replay stopped one tick before the first recovery commitment, every replica had entered the entire gap, had delivered through round 3, and still had every gap position unresolved.

The final proposal retained **three signed report headers and three CER proofs** for rounds 3, 2, and 1. Each retained proof contained its CER and three signed VOTE triggers that the test matched to emitted messages. Each selected header matched its author’s verified complete report. At every gap index the test checked all three signed negative assertions, the corresponding reporter outcomes, the leader’s projected NO-CER entry, and all four final skip decisions. [Executable witness](../../../core/delugi/tests/history_gap.rs)

The 3,528 proposal-control bytes include the 3,119-byte compact history, a 389-byte signed leader header, and 20 bytes of framing. The example descriptor and validity witness account for the additional 54 or 56 bytes. The cumulative column sums all nonself transmissions from startup through the last replica’s direct commitment of the final recovery proposal, subtracting the raw descriptor and validity-witness bytes. It counts all ordering traffic over the interval, including packets sent before the cutoff that arrive later. Each size measures canonical protocol bytes before transport framing.

The fixture prints one JSON measurement per gap when run from the repository root. [Recorded measurements](history.json)

```sh
cargo test --offline --locked --release -p delugi-core --test history_gap -- --nocapture
```
