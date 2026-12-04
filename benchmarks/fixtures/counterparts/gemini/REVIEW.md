# Gemini reference freeze, version 1

Gemini derived these expectations from the named native references before reading the December 4 candidate outputs. The manifest records the individual SHA-256 digests. The unchanged generator and JSON files preserve what the reviewer originally expected.

The Autobahn blips fixture uses an all-zero parent for each first lane header. The pinned author core instead derives a distinct genesis header ID per lane from its author and zero-height header. This makes version 1 an ancestry rejection case for a faithful port. Any corrected positive fixture must carry its own version and digest. The normal and Simple-IT references use their own recorded input histories.

The Mysticeti/Moonshot file is the reviewer's initial source map. The independently frozen native Mysticeti and paper-derived Commit Moonshot execution expectations are in the sibling protocol fixture directories. The implementation worktrees and later paper availability supersede the initial map's local-access notes.

## Version 2

Gemini corrected and re-signed the two lane histories using the pinned per-authority genesis digests. The original version 1 files remain byte-for-byte intact. Check the respective seals using `shasum -a 256 -c SHA256SUMS` and `shasum -a 256 -c SHA256SUMS_v2` from this directory.

The certified native verifier reproduced both version 2 histories’ ending QCs, header signatures, lane traversal and 16 batch ordinals. The workload identity disagrees for all 16 requests in each history. The existing workload truncates BLAKE2b-512 to 32 bytes. Version 2 asks BLAKE2b directly for a 32-byte output. Its height-2 parent certificate also carries zero votes where the pinned admission path requires two distinct signers. The independent native lane audit checked the same rule on 44 genuine observer archives. [Versioned results and replay](../../../results/counterparts-local-2026-12-04/autobahn/lane-certificates/README.md)

## Version 3

The sealed [version 3 fixture](v3/autobahn_blips_oracle_v3.json) passes both the compiled native slot verifier and the independent lane-certificate audit. Each history contains four non-genesis parent certificates with eight signed votes in total. Both the healthy and disruption histories reproduce all 16 ordered application requests. With the first batch withheld, the contiguous output stays empty until repair and then includes all 16. The version 3 corrections followed differential review of versions 1 and 2. The original fixtures remain reproducible with their original outcomes. [Per-history verification](../../../results/counterparts-local-2026-12-04/autobahn/lane-certificates/v3.json)
