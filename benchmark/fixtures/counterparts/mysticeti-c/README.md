# Independent Mysticeti-C acceptance oracle

The authoritative source is the untouched Git tree of `asonnino/mysticeti` at `96fd83154bb5e168def9a81ee8f3e90e94e46a2e`. The checkout's local evaluation patch is excluded. The Rust harness is compiled in the normal library profile, which executes Ed25519 signing and verification. Upstream compiles shortcuts for those operations under `cfg(test)`. We compile the original core with one extra module declaration to read its otherwise private types. The committer, signature verifier, WAL block store, linearizer, and transaction extractor are the pinned implementations.

Four equally weighted validators use a three-round wave, two leaders per round, and pipelining, matching the repository's Mysticeti-C benchmark settings. Slots are `round:authority`. All four genesis blocks are inserted first. Each subsequent block has two uniquely identifiable `Share` statements. The ordered transaction IDs are the actual stored transaction bytes interpreted as ASCII. At each complete DAG height from one through nine, read the longest decided prefix, advance the cursor across both committals and skips, linearize only the committed anchors, and read each block's shared transactions in statement order. Signed input blocks include parent order and exact native bincode bytes. Round-order linearization is stable over the reference DFS traversal; sorting same-round blocks by authority changes observable results.

| Case | Decision and materialized output |
|---|---|
| Healthy | Two direct commits per height from 3 to 9. The first two leaders are `1:1`, `1:2`. They output `r01a1i0,r01a1i1,r01a2i0,r01a2i1`. Total 52 transactions. |
| Absent | Omit `4:0` completely. Three or more voting authors supply direct blame at height 5. The other leader in round 4 still commits. Total 50 transactions. |
| Indirect skip | Only voting authors 0 and 1 see `4:0`. Heights 6–8 yield no decisions. At height 9 the prefix extends by eight decisions including an indirect skip of `4:0`. Its actual block is an ancestor of committed `5:1` and its two transactions are delivered exactly once in that sub-DAG. Total 52. |
| Indirect commit | Three authors see `1:1`, only two certify it. The first two anchors become deliverable at height 6, the first by indirect decision. `2:2` and `2:3` indirectly skip at height 7. Total 52. |

The corpus records each block digest, both signed and wrong-signer inputs, the per-height decision sequence (including direct/indirect routing), and every ordered sub-DAG with the exact transaction list. The observer re-polls after all decisions at each cutoff; duplicates fail the reference run. A wrong-key block has a digest consistent with its payload and fails the protocol signature check. Test fixture keys are deterministic public benchmark keys. They are only for fixture reproduction.

## Reference build and independent replay

Use Python 3.12 or newer, the pinned Rust 1.78 toolchain, and a Cargo cache containing the locked workspace dependencies. `reproduce.py` exports Git objects into a temporary directory, adds only the observer module and a command entry point, and requires an offline locked build. It executes all four cases twice. The temporary target is removed on exit. Existing upstream sources remain read-only. Set `CARGO_HOME` to a private copy of the populated cache if running on a shared checkout.

```sh
python3 -B reproduce.py /path/to/pinned/mysticeti --check acceptance-v1.json
python3 -B compare.py acceptance-v1.json --inputs > /tmp/mysticeti-inputs.json
python3 -B compare.py acceptance-v1.json --compare /tmp/actual-port-results.json
```

On this Mac the toolchain home is `benchmarks/toolchains/mysticeti/toolchains/1.78-aarch64-apple-darwin/bin` (prepend it to PATH) and the Cargo dependency cache is `benchmarks/.cache/mysticeti-cargo` in the original Delugi checkout.

The candidate should feed the input-only blocks through its real verifier and commit path, preserving within-round insertion order, query after each full height, and drive its own output observer. The comparison accepts a JSON object with `schema: 1`, `source_commit` and a `cases` mapping. Each case contains `decisions` with rows `[height, slot, commit_or_skip, direct_or_indirect]`, `deliveries` with `height,anchor,blocks,transactions`, boolean `wrong_signer_rejected` and `repoll_empty_at_all_cutoffs`, and integer `verified_non_genesis_inputs`. It compares entire ordered lists, not sorted sets. This DAG fixture checks authenticated consensus and materialization over complete available inputs. Live client ingress, store reopen/durability, network repair, cross-replica progress and latency need their own process tests.

## Source anchors at the pin

- Default profile and committee: `crates/mysticeti-core/src/config.rs:57`, `committee.rs:139`, `committee.rs:151`. The Delugi launcher explicitly sets both leaders and pipelining in `scripts/baselines/mysticeti.py:427`.
- Authenticated input: `types.rs:133` for signing, `types.rs:274` for verification, `threshold_clock.rs:14` for previous-round quorum. `crypto.rs` selects real signature code for a normal library build.
- Direct and indirect decisions: `consensus/base_committer.rs:167`, `:265`, `:295`; ordered decided prefix: `consensus/universal_committer.rs:28`. Partial-vote schedules derive from `consensus/tests/pipelined_committer_tests.rs` (`indirect_commit`, `indirect_skip`); this corpus also exercises the benchmark's second leader.
- De-duplicated block traversal and stable sorting: `consensus/linearizer.rs:28`, `:47`, `:75`. `types.rs:224` filters materialized `Share` values by statement position. Native output observer calls the linearizer from `block_handler.rs:430`.
