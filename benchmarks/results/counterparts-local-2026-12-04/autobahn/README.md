# Local Autobahn implementation and recovery checks

The normal and blips profiles each delivered the full workload in healthy runs and after a finite suspension. With the first leader permanently absent, normal formed four slow-path slot QCs and then stopped ordering. Every surviving worker held the submitted batches. Blips continued ordering in both permanent-absence runs and completed the full workload in one. These are bounded localhost functional checks.

## Runs and verified output

Each cell gives requests materialized at every correct replica, followed by the number of signed fast/slow slots. “Silent” means replica 1's native primary and worker never started. “Pause” means both processes received STOP and CONT signals while arrivals continued. All four replicas count toward delivery after a pause. The three surviving replicas count under permanent absence. Rank 2 in the native sorted public-key committee is the designated slot 1/view 1 leader. [Leader election](../../../../src/autobahn/profiles/normal/primary/src/leader.rs#L38)

| Profile and case | Candidate checkout | Independent staging run |
|---|---|---|
| Normal, healthy | 300/300, 930/0 | 240/240, 1,022/0 |
| Normal, silent | 0/300, 0/4 | 0/240, 0/4 |
| Normal, pause | 300/300, 825/4 | 240/240, 937/0 |
| Blips, healthy | 300/300, 1,001/0 | 240/240, 1,129/0 |
| Blips, silent | 300/300, 0/35–36 | 64/240, 0/14 |
| Blips, pause | 300/300, 866/3 | 240/240, 1,003/1 |

Both setups had four equal-stake replicas, one worker per primary, a three-second measurement and a two-second drain. The candidate used 100 tx/s, 512 useful bytes per request, a 500,000-byte batch limit, a 100 ms native timeout and no warmup. Staging used 60 tx/s, 32 useful bytes, a 1,024-byte batch limit, a 250 ms timeout and one second of warmup. The 240 staging requests include the warmup. Blips' final observed slot count differed by one replica in the candidate silent run. All three replicas delivered the same 300 transaction identities in the same order. [Candidate per-replica receipts](candidate.json) · [Staging per-replica receipts](staged.json)

The normal pin is `6d77e0307e9dc09cc8def2c846a20523646ab4de`. The blips pin is `9e8ab2f79ab1c4509620347bcd122c878981168d`. Each profile has its own native serializer and typed proof verifier. Replay checks the original slot/view/phase QC, signatures and ancestry on lane headers, retained native worker bytes, and exact materialized output ordinals. The native consensus digest omits the lane-tip proposal map. Matching observed cuts across replicas supplies separate evidence for order. [Source and build pins](../../../../src/autobahn/PROFILES.json) · [Native digest](../../../../src/autobahn/profiles/normal/primary/src/messages.rs#L233) · [Output verification](../../../../src/autobahn/src/verify_output.py)

## Why normal stopped at slot 5

1. Replica 1 leads slots 1 and 5 in view 1. The three live replicas recovered slot 1 under a later leader and certified slots 2–4. With four pipelined slots, handling Prepare 4 starts the slot 5 timer only when Commit 1 is present. Handling Commit 1 starts that timer only when the preceding slot has a recorded view. [Prepare-side condition](../../../../src/autobahn/profiles/normal/primary/src/core.rs#L1433) · [Commit-side condition](../../../../src/autobahn/profiles/normal/primary/src/core.rs#L1557)
2. A five-second control-only replay used the original instrumented normal binary without the candidate proof-export overlay. Replica 2 sent and processed its own Prepare 4 at 08:11:03.783 UTC and Confirm 4 at 08:11:04.035. All three replicas first processed Commit 1 at 08:11:05.011. Remote Prepare/Confirm validation records the view. The standalone sender calls its own request handler but skips that validator on self-authored messages. Thus, when Commit 1 arrived, the other two replicas could arm the slot 5 timer. The missing private view-map entry on replica 2 follows from the source branches. The messages and their ordering appear in the retained log excerpts. [Reference trace and original log line numbers](reference-trace.json) · [Self-dispatch](../../../../src/autobahn/profiles/normal/primary/src/core.rs#L942) · [Validation branch](../../../../src/autobahn/profiles/normal/primary/src/core.rs#L1309) · [View updates](../../../../src/autobahn/profiles/normal/primary/src/core.rs#L1158)
3. At 08:11:05.262, replicas 0 and 3 fired slot 5/view 1. Replica 2 received their timeout messages and never fired its own. A timeout certificate needs three distinct equal-stake authors. The code moves to the next view after it forms the certificate. In the Commit 1 branch a debug line prints “slot 2”, although the timer it constructs is for slot 5. The reference replay stopped with slots 1–4 committed at all three observers. [Timeout aggregation](../../../../src/autobahn/profiles/normal/primary/src/aggregators.rs#L188) · [View advance](../../../../src/autobahn/profiles/normal/primary/src/core.rs#L1815)
4. Worker broadcast sends the batch and feeds it directly to the local processor. The processor retains the bytes and informs its primary. The coverage check requires three advancing lane tips. In the staged loaded run every correct worker held the same 240 batch digests, each primary logged 80 payload digest inclusions, and the 75 ordered headers had zero batch references. Replica 0 last committed a header at 08:01:39.456 UTC, then first logged a payload-bearing header at 08:01:40.431. In the candidate run all three workers held the same 300 digests. The ledgers in both runs recorded zero ordered headers blocked on a missing payload. An earlier 60-second native trial likewise stopped at slot 4 with 0/60,060 scheduled requests delivered. Each surviving worker held the same 15,943 distinct batch digests. [Worker wiring](../../../../src/autobahn/profiles/normal/worker/src/worker.rs#L163) · [Broadcast](../../../../src/autobahn/profiles/normal/worker/src/batch_maker.rs#L163) · [Coverage check](../../../../src/autobahn/profiles/normal/primary/src/core.rs#L1498) · [Historical archive reduction](historical-normal-silence.json)

## What finite recovery established

In the candidate normal run the primary and worker were paused from 760,934 to 1,507,769 µs after the local epoch. The three active replicas recorded slot 290/view 3 with a slow QC excluding the paused signer. After resumption they recorded slot 293/view 3 with the returned signer. In the candidate blips run the pause lasted from 758,127 to 1,506,536 µs. The three active replicas recorded slot 309/view 2 under a slow QC without the paused signer, then slot 310/view 3 with it. This ties process suspension and return to authenticated native activity. [Normal pause witnesses](autobahn-pause-first-leader.json) · [Blips pause witnesses](autobahn-blips-pause-first-leader.json)

Candidate normal admitted 74 requests during suspension. All 74 first appeared in all four output journals after return. Candidate blips admitted 75 during suspension. Of those, 68 first appeared at every replica after return and seven had already reached at least one replica during the pause. All 75 ultimately reached all four. Each profile also delivered all 149 requests scheduled after resumption. In staging, each profile delivered all 60 during-pause admissions and all 80 newly scheduled post-resume requests at every replica after return. The staging traces contained post-resume signer participation and no recorded slow QC excluding that signer during suspension. [Exact request joins](candidate.json) · [Staging fault and negative controls](staged-fault-checks.json)

## Offline reproduction

These commands run from the checkout root with Python 3.12+ and the profile-specific native verifier bundles. They start no replica processes. The recorded candidate inputs and bundles are in the ignored local results directory. The 32,904,668-byte staging archive contains public committees, signed proofs, worker payloads, application journals, control logs and run metadata for six trials. The archive verifier checks its SHA-256 and all 21,720 member names before extracting into a temporary directory. [Archive checksum and per-case file counts](public-archive.json) · [Bundle construction](../../../../src/autobahn/README.md)

```sh
evidence=benchmarks/results/counterparts-local-2026-12-04/autobahn
bundles=results/local/dec4-verified-builds
trials=results/local/dec4-candidate-runs
raw=results/local/dec4-autobahn-evidence

python3 "$evidence/replay.py" candidate "$trials" --bundles "$bundles"
python3 "$evidence/verify_archive.py" "$raw/staged-public-evidence.tar.gz" --bundles "$bundles"
python3 "$evidence/verify_rejections.py" "$trials" "$bundles"
python3 "$evidence/verify_trace.py" "$raw/reference"
```

The first two commands recompute the per-profile native archive output and finite-fault witnesses. The third accepts an original slot proof, then requires rejection of a truncated proof, a changed original QC signature and a wrong materialized transaction identity in each profile. The fourth checks all three original native reference debug-log hashes and the event ordering reproduced above. The published JSON files carry the frozen expectations for reviewing a checkout without the local raw artifacts.
