# Does bulk TCP traffic delay Delugi's control messages?

**Yes under queued large batches. The November healthy WAN trace shows a different cause for its 148 ms observation wait.** On one 20 Mbit/s link, a 361-byte signed PROG behind one 256 KiB BATCH reached the verified receiver mailbox in **105.95 ms**. Giving PROG priority on a second stream sharing the *same* bandwidth reduced its median to **0.31 ms**. The archived workload used 501-byte BATCH frames. Across 909 REPORT/OBS round trips during input, the longest excess over the route's reference RTT was **3.98 ms**. [Local socket measurements](transport-hol.json) · [Archived route and queue measurements](transport-archive.json)

## Local serialization experiment

The control becomes eligible immediately after the first 4 KiB of bulk bytes have been written, or after the whole frame for a smaller batch. Each outgoing frame was captured from Delugi's actual Ed25519-authenticated TCP writer. The controlled sender then replayed those bytes over warmed loopback connections to genuine Delugi receivers. Both arms shared one 20 Mbit/s scheduler. Under FIFO the control follows all remaining bulk bytes. In the second arm the scheduler spends the next available bytes on the independent control stream. The receiver's monotonic timestamp records successful authentication and admission to its mailbox. All received inner BATCH records and PROGs also verified. Each cell has three measurements in alternating arm order. [Executable experiment](../../../examples/transport_hol.rs)

| Already queued data when PROG becomes eligible | Remaining bulk wire bytes | Serialization time at 20 Mbit/s | FIFO median | Independent priority stream median |
|---|---:|---:|---:|---:|
| One 69-byte payload, matching the archive | 0 | 0 ms | 0.292 ms | 0.288 ms |
| One 64 KiB payload | 61,872 | 24.75 ms | 25.471 ms | 0.292 ms |
| One 256 KiB payload | 258,480 | 103.39 ms | 105.954 ms | 0.313 ms |
| Four 256 KiB payloads | 1,046,208 | 418.48 ms | 420.055 ms | 0.316 ms |

For all nine large-payload priority samples the control reached its mailbox before the last bulk frame. With the small payload, both frames ordinarily reached their mailboxes within a millisecond of control eligibility. One priority sample took 6.243 ms on this host. The experiment measures a scheduled byte backlog using real sockets and cryptographic verification. It assumes the sender can schedule the independent control before submitting the remaining bulk bytes to the kernel. Extra sockets on a congested route by themselves provide no such scheduling guarantee. The separate-stream arm uses independent signed transport contexts, peer sequences and receiver instances. [All samples and frame sizes](transport-hol.json)

## What happened in the four-region run

The 30 s input window used 100 tx/s with one useful byte per transaction. Across the full healthy trial, all 9,000 directed BATCH copies carried 69 inner payload bytes, occupied 297 canonical message bytes and occupied **501 TCP-stream bytes** including the signed envelope. At the declared provider egress cap, one such frame takes 0.2004 ms to serialize. During input the hottest replica wrote 2.64 Mbit/s at the application socket boundary against a nominal 20 Mbit/s host cap. Repair bytes were zero. The transport recorded zero queue-full events, deferred frames, ACK failures or reconnect retries. The largest per-peer retained window was 18 frames by count and 38,180 bytes by size across the trial. These maxima include already-written frames awaiting authenticated ACKs. [Counters, byte boundaries and run settings](transport-archive.json)

For each sampled REPORT sent during the leader's input window, the audit joined its enqueue start to the returning peer's corresponding OBS mailbox event at the **same leader**, then subtracted the mean of the two pre-run directional median ping RTTs for that regional pair. This excess includes sender and receiver work, network variation, and queuing on either leg. It averaged **1.417 ms**, with a median of **1.420 ms**, p99 of **2.601 ms** and maximum of **3.981 ms**. Of the 909 round trips, 301 had a BATCH immediately before OBS in the outgoing peer sequence. Their mean excess was 1.377 ms, compared with 1.438 ms for the other 608. Sequence adjacency records send order, and does not establish that bytes were still queued. Including startup and drain yields a 323.36 ms outlier outside the input window. The archive has no per-frame kernel queue timestamp. [Source and replay script](transport-archive.py)

The large WAN interval is between *different responders*. Finishing the frozen pool required the second remote signer, across continents. The pre-run regional RTTs predicted **147.29 ms** extra and the observed leader-local difference was **148.04 ms**. Typical one-route application round trips already tracked their route RTT closely. [Frozen-pool reconstruction](README.md) · [Regional replay](topology.md)

## Transport decision

Retain the existing transport for this evaluation. It has one writer sequence, bounded pending window and independent ACK reader per peer. The receiver authenticates the entire frame, enqueues each sequence once and rejects forward gaps against its per-sender high-water mark. Reconnection retries the exact pending suffix in order. A second connection sharing that sequence space could make a priority control arrive with a gap. [Shared TCP transport](../../../shared/network/src/lib.rs) · [Delugi frame and ACK bindings](../../../core/delugi/src/transport.rs)

There is also an observable protocol dependency. With the same authenticated BATCH and REPORT from the same sender, the actual receiver core signed producer height **1** when BATCH arrived first and **0** when REPORT overtook it. A repeated REPORT after both arrivals left the first signed observation intact. Thus an unrestricted control stream can trade earlier REPORT arrival for a less current frozen pool. [Signed snapshot check](../../../examples/transport_hol.rs)

A bulk-load transport experiment would need an authenticated stream identity in frames and ACKs, separate duplicate/replay state, a shared byte budget and bandwidth scheduling. Preserving the existing BATCH-before-REPORT snapshot requires an explicit dependency across streams. The raw prioritized-PROG measurements above show how much serialization can be avoided for independent traffic. They do not measure the application benefit of such a dependency-aware implementation.

## Reproduce

Run from the repository root. The first command uses only local loopback sockets. The archived calculation uses the retained private healthy-trial directory.

```sh
cargo run --locked --offline --release --example transport_hol > /tmp/delugi-transport-hol.json
report=benchmarks/results/carbon-local-2026-12-01
python3 "$report/transport-archive.py" \
  --trial benchmark/.state/runs/delta-wan-20261118/trials/5e2250ff5121e8d986930b2e/trial \
  --matrix benchmarks/results/delta-wan-2026-11-18/network-matrix.json \
  --output /tmp/delugi-transport-archive.json
cmp /tmp/delugi-transport-archive.json "$report/transport-archive.json"
```
