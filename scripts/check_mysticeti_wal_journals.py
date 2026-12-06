"""Cross-check the signed block and persisted order audit from both Mysticeti WAL readers."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prefix_sha256(path, length):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while length:
            chunk = stream.read(min(length, 1 << 20))
            if not chunk:
                raise ValueError(f"Short WAL file {path}")
            digest.update(chunk)
            length -= len(chunk)
    return digest.hexdigest()


def check(trial, replay):
    manifest = json.loads((trial / "manifest.json").read_bytes())
    receipt = manifest["build_provenance"]
    replay_name = "mysticeti-replay" if receipt.get("format") == "delugi-unified-build-v1" else "replay"
    if manifest["status"] != "completed" or manifest["implementation"] != "in-tree-native":
        raise ValueError("A completed native in-tree run is required")
    if digest(replay) != receipt["artifacts"][replay_name]["sha256"]:
        raise ValueError("Use the replay artifact from the same build as the measured native process")
    committee = trial / "genesis/committee.yaml"
    summaries = {}
    for replica in range(manifest["settings"]["replicas"]):
        proof = json.loads((trial / f"wal-prefix-{replica}.json").read_bytes())
        boundary = proof["covered_wal_record_end"]
        if proof["status"] != "verified" or proof["full_journal_equal"] is not True:
            raise ValueError("This audit requires full journals and independently verified Python WAL prefixes")
        wal_file = trial / f"genesis/storage-{replica}/wal"
        with tempfile.TemporaryDirectory(prefix="mysticeti-journal-proof-") as work:
            report = Path(work) / "wal.json"
            subprocess.run([replay, "--wal", wal_file,
                            "--committee", committee, "--boundary", str(boundary),
                            "--output", report], check=True)
            wal = json.loads(report.read_bytes())
        if wal["wal_sha256"] != prefix_sha256(wal_file, boundary):
            raise ValueError(f"Rust and Python byte-prefix SHA-256 differ for observer {replica}")
        if wal["boundary_bytes"] != boundary or wal["native_blocks_verified"] != proof["native_blocks_verified"]:
            raise ValueError(f"WAL framing or signed block count differs for observer {replica}")
        # A receipt can freeze at a block inside a native multi-block CommitData record.
        # Ignore only that record's later blocks and their transactions.
        batch_count = proof["batch_count"]
        output_count = proof["native_output_count"]
        if len(wal["batches"]) != batch_count + proof["commit_subdag_blocks_after_frozen_prefix"]:
            raise ValueError(f"Unexpected native block suffix at observer {replica}")
        if len(wal["outputs"]) < output_count:
            raise ValueError(f"Missing committed transactions at observer {replica}")
        seen_batches = seen_outputs = 0
        sequence = hashlib.sha256()
        with (trial / f"cohort-{replica}.jsonl").open("rb") as source:
            for raw in source:
                row = json.loads(raw)
                if row["event"] == "batch":
                    item = wal["batches"][seen_batches]
                    if any(row[key] != item[key] for key in ("exact_batch_id", "payload_bytes")):
                        raise ValueError(f"Different block bytes/identity at observer {replica}, batch {seen_batches}")
                    seen_batches += 1
                elif row["event"] == "materialized":
                    item = wal["outputs"][seen_outputs]
                    if any(row[key] != value for key, value in item.items()):
                        raise ValueError(f"Different transaction identity, origin, ordinal or batch at observer {replica}")
                    sequence.update(json.dumps(item, sort_keys=True, separators=(",", ":")).encode()+b"\n")
                    seen_outputs += 1
        if (seen_batches, seen_outputs) != (batch_count, output_count):
            raise ValueError(f"Observer {replica} journal coverage differs from WAL receipt")
        summaries[str(replica)] = {"verified_native_blocks": wal["native_blocks_verified"],
                                   "committed_batches": seen_batches, "materialized_transactions": seen_outputs,
                                   "wal_boundary_bytes": boundary, "wal_prefix_sha256": wal["wal_sha256"],
                                   "ordered_transactions_sha256": sequence.hexdigest()}
    return {"manifest_sha256": digest(trial/"manifest.json"), "rust_replay_sha256": digest(replay),
            "independent_wal_readers": ["scripts/baselines/mysticeti_wal.py", "core/mysticeti/src/wal_replay.rs"],
            "observer_wal_and_full_journal_checks": summaries}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--trial", type=Path, required=True)
    cli.add_argument("--replay", type=Path, required=True)
    options = cli.parse_args()
    print(json.dumps(check(options.trial, options.replay), indent=2))
