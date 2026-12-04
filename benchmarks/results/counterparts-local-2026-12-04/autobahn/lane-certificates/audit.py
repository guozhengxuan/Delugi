"""Verify saved native Autobahn parent certificates on each correct replica."""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def collect(trials, tools):
    plans = []
    for entry in sorted(trials.iterdir()):
        trial = entry / "trial" if (entry / "trial/primary-config.json").is_file() else entry
        config = trial / "primary-config.json"
        if not config.is_file():
            continue
        cfg = json.loads(config.read_bytes())
        profile = cfg["profile"]
        if profile not in ("autobahn", "autobahn-blips"):
            continue
        executable = tools / ("parent-audit-blips" if profile.endswith("-blips") else "parent-audit-normal")
        committee = trial / "committee.json"
        committee_sha = sha(committee)
        if committee_sha != cfg["committee_sha256"]:
            raise ValueError(f"{entry.name} committee mismatch")
        for i in cfg["correct"]:
            plans.append((entry.name, profile, i, executable, committee, committee_sha, trial / f"observer-{i}/proofs"))
    if not plans:
        raise ValueError("no native Autobahn public proof directories")
    return plans

def run(plan):
    case, profile, replica, binary, committee, committee_sha, proofs = plan
    signed_records = sorted(((int(p.stem.removeprefix("slot-")), p) for p in proofs.glob("slot-*.bin")))
    proof_hash = hashlib.sha256()
    for slot, path in signed_records:
        proof_hash.update(struct.pack("<Q", slot))
        proof_hash.update(bytes.fromhex(sha(path)))
    checked = subprocess.run([binary, committee, proofs], text=True, capture_output=True, check=True)
    row = {"case": case, "replica": replica, "profile": profile, "committee_sha256": committee_sha,
           "ordered_slot_files_sha256": proof_hash.hexdigest(), "lane_certificate_histogram": []}
    for line in checked.stdout.splitlines():
        f = line.split()
        if len(f) == 2:
            row[f[0]] = int(f[1])
        elif f[0] == "lane_certificate":
            row["lane_certificate_histogram"].append({"distinct_signers": int(f[1]), "weight": int(f[2]),
                                                     "certificates": int(f[3])})
        else:
            raise ValueError(f"unexpected native auditor output: {line}")
    if row.get("slots") != len(signed_records):
        raise ValueError("audited and hashed slot counts disagree")
    return row

def audit(trials, tools, jobs):
    plans = collect(trials, tools)
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(run, plans))

def audit_archive(path, tools, jobs, expected_sha):
    if sha(path) != expected_sha:
        raise ValueError("staging archive SHA-256 differs from the frozen dataset")
    with tempfile.TemporaryDirectory(prefix="autobahn-public-lane-records-") as tmp:
        with tarfile.open(path) as archive:
            for member in archive.getmembers():
                if not member.isfile() or member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise ValueError("unexpected public archive member")
            archive.extractall(tmp, filter="data")
        return audit(Path(tmp), tools, jobs)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--matrix", type=Path)
    inputs.add_argument("--staged-archive", type=Path)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expect", type=Path, help="assert all saved input hashes and audit counts against a recorded run")
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if args.staged_archive:
        archive_sha = json.loads((HERE.parent / "public-archive.json").read_bytes())["archive_sha256"]
        rows = audit_archive(args.staged_archive, args.tools.resolve(), args.jobs, archive_sha)
    else:
        rows = audit(args.matrix.resolve(), args.tools.resolve(), args.jobs)
    record = {"schema": 1, "signed_slot_file_hash": "SHA-256 of concatenated little-endian u64 slot and SHA-256(raw bincode), numeric slot order",
              "rows": rows, "counts": {key: sum(r[key] for r in rows) for key in ("slots", "genesis", "non_genesis", "signed_votes")}}
    if args.expect and json.loads(args.expect.read_bytes()) != record:
        raise SystemExit("public input hashes or audit results differ from frozen record")
    args.output.write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record["counts"]))
