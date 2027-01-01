# Sharing repeated payloads across replica downloads

The Aliyun and GCP controllers use the same evidence exporters. With matching
worker and controller scripts, the standard SSH connections select
`shared-payloads-v1` automatically for supported full exports. Rebuild the
runtime bundle whenever these scripts change. Keep every member's transfer
receipt and compressed stream together until verification finishes.

## Capture

1. After the workload closes, each exporter enumerates its existing allowed
   files. It sends a gzip inventory of SHA-256 digests, lengths and a flag
   indicating whether a shorter Raptr encoding is available.
2. The controller indexes the inventories on disk. It selects one supplier
   per distinct body within this trial, preferring an exact plan encoding.
   A bitmap selects occurrences by ordinal. It cannot request a new file.
3. Each exporter repeats the enumeration and checks the inventory digest
   and count. It sends selected bodies, references, the local fields needed
   to restore each occurrence, and literal bytes for everything else. Each
   file has its original length and SHA-256. A terminal receipt covers the
   decoded stream, including trial metadata.

The limit is one million references per member. Additional pieces travel
literally. A differing payload at the same logical position gets a separate
digest. Unsupported encodings can travel literally. No transaction, signature,
timestamp, duplicate or unfinished observation is sampled out by this format.

| Protocol | Examples of shareable data | Local evidence retained |
| --- | --- | --- |
| Delugi | Output and batch page entries, publication schedule | Request pages, local times, manifest and cursor |
| Raptr | Journal batches, optionally represented by the supplier's own plan | Credit flags, section order, repeated observations and full plans |
| Simple-IT | Serialized headers and transaction rows | Credit, first observation and output times |
| Commit Moonshot | Blocks, request ID arrays and threshold lane bodies | Observer times, proofs and certificate fields |
| Autobahn | Worker batches and repeated output data | Local materialization times and output order |
| Mysticeti-C | WAL block bytes and recurring cohort data | WAL framing, local prefixes and interleaved events |

Raptr uses a plan reference only when expansion from that supplier's
`planned.jsonl` gives identical normalized bytes. This also applies to
manifest-authorized client workloads. Client signatures still go through
the configured verifier. No signature is regenerated during download.

## Replay and accounting

For deferred capture, release the instances after download as usual. The
controller builds a temporary dictionary from the streams during offline
replay. Live collection paths retain their existing verification sequence.
Summary-only paths that already aggregate on replicas keep doing so.
Diagnostic log sampling remains independent of payload transport.

Replay checks the stream receipts, member metadata, supplied object digests
and lengths. It reconstructs the original files and checks their lengths
and hashes before handing them to the existing verifiers and reducers.
Missing or duplicate suppliers, mixed formats and failed checks invalidate
the capture. Older complete captures use their original reader. Never retry
a failed integrity check by accepting a different format.

For compressed download volume sum `inventory_bytes + archive_bytes` over
the transfer receipts. `references` counts occurrences and `supplied`
counts bodies sent. The compressed sizes exclude control requests, terminal
receipts, SSH framing and retransmission. Use the independent network meter
for spending. The inventory pass costs an extra round trip and local work.
Small or largely unique journals may see little benefit. Allow disk space
for the compressed streams, temporary dictionary and expanded replay files.

## Local checks

Run the focused tests from the checkout root with the project Python
environment.

```sh
python3 -B -m unittest discover -s tests -p 'evidence_*_test.py'
```

These tests use local fixtures and simulated connections. For a native
comparison, capture the same frozen trial with both formats, compare
restored file bytes, run strict verification on each and compare the
complete cohort and plot inputs. Use fixed rendering metadata for byte
comparisons of PDF and SVG files.
