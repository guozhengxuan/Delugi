# Signed replay of one silent leader

Run from the Delugi checkout with the Rust toolchain, cached Cargo dependencies and Python 3.10 or later. Choose a new or empty output directory. The driver builds the two libraries offline and runs entirely in memory apart from its local output files.

```sh
python3 scripts/robustness/silent_replay.py --out /private/tmp/delugi-replay/silent
```

Use `--target-dir /private/tmp/delugi-replay/build` to keep the Cargo build cache. To repeat the reduction checks from saved traces without compiling or rerunning the engines, use the following command.

```sh
python3 -B - <<'PY'
from pathlib import Path
import json
from scripts.robustness.silent_replay import check, sha
folder = Path("/private/tmp/delugi-replay/silent")
manifest = json.loads((folder / "manifest.json").read_text())
for filename, digest in manifest["outputs"].items():
    if sha(folder / filename) != digest:
        raise ValueError(filename)
for n in manifest["sizes"]:
    print(n, len(check(folder, n)), "successor observations")
PY
```

## Schedule

The replay uses the Delugi composed node with the full `recovery` profile and the repository's paper-derived Commit Moonshot Rust engine. Each engine runs a healthy trace and a silence trace for each committee size (7 and 31) and each bound Δ (20, 50, 100, 150 and 200 ms). The two Moonshot policies use the standard 3Δ timer or the [Figure 10 rule](https://arxiv.org/pdf/2401.01791#page=21). Under that rule, a prepare vote extends a replica’s initial 2Δ deadline to 3Δ from view entry.

All remote messages take 10 virtual ms. Self-delivery occurs inside each engine. Signatures and native proposal validation run with zero modeled CPU time. The scheduler charges no serialization or bandwidth delay. The fixture isolates ordering and does not measure physical network, throughput or client latency.

Leader 5 stops processing events at virtual time 30 ms, before its earliest opportunity to propose round 6 optimistically or sign the relevant progress wave. Earlier packets in flight remain scheduled. All five preceding leaders are active. The run ends after all active replicas release rounds 7 and 8, before leader 5's next turn. Delugi's signed progress, clock and strict proof checks distinguish a silent identity from a leader withholding only its proposal.

For Delugi, producer 0 emits two signed batches in time for all active replicas to hold each marker before the corresponding successor's entry. The fixture requires successful native observation collection, first inclusion at the expected round, no retrieval, and verified execution at ordered release. In Moonshot each designated leader receives its unique marker before its earliest possible proposal. The engine checks the original block ID and marker at commitment. A silent parent gives Moonshot no prospective block to extend optimistically. Its first successor begins with a fallback proposal. An unchanged transaction payload alone would not establish original block survival.

## Reading the evidence

- `summary.csv` gives two successor records for each of 60 signed executions. Each time is relative to the protocol's common entry into round 6. The run aborts on entry skew. Proposal time records the first multicast. Commit and release each use the last active observer. The Delugi commit is a direct certificate and the release is ordered descriptor delivery. Moonshot's engine returns a committed block only after checking ancestry, so both columns coincide.
- `events-7.csv` and `events-31.csv` retain absolute event times, observer identity, round and proposal digest where available. The reducer recomputes the summary checks from these events.
- The `.bin` archives retain emitted authenticated messages once per send. Each record starts with unsigned little-endian fields for virtual time (64 bits), sender and destination (32 bits each), message family (8 bits) and payload length (32 bits). Destination 0xffffffff denotes multicast. Families 0, 1 and 2 identify Delugi ordering, Delugi dissemination and Moonshot, respectively. The payloads use the fixture's bounded bincode encoding.
- `manifest.json` captures the revision, compiler, source fingerprints and output hashes. Preserve this file and the raw evidence if using the CSV for a plot.
