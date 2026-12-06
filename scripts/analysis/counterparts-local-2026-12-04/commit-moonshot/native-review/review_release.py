"""Independently replay a source-bound release and read both saved local cells, entirely offline."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
FIXTURE_PATH = Path("fixtures/counterparts/commit-moonshot")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(*argv):
    subprocess.run([sys.executable, "-B", *argv], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="A fresh directory for public review results")
    parser.add_argument("--bundle", type=Path, help="Directory containing build-receipt.json and executables")
    parser.add_argument("--matrix", type=Path, help="Directory containing the two saved TCP experiment cells")
    parser.add_argument("--cargo-home", type=Path, help="Optional pre-populated offline Cargo cache")
    args = parser.parse_args()
    root = args.checkout.resolve(strict=True)
    dest = args.output.resolve()
    bundle = args.bundle or root / "results/local/dec4-moonshot-final-bundle"
    matrix = args.matrix or root / "results/local/dec4-six-profile-matrix"
    configs = {s: matrix / f"commit-moonshot-{s}-n4-r100-1/trial/public-config.json"
               for s in ("healthy", "silent-first-leader")}
    sys.path.insert(0, str(root / "scripts"))
    from counterpart_artifacts import verify_receipt
    receipt_path = bundle / "build-receipt.json"
    products, receipt = verify_receipt(receipt_path, "commit-moonshot")
    if not all(path.is_file() for path in configs.values()):
        raise ValueError("both saved process archives are required")
    dest.mkdir(parents=True, exist_ok=False)
    fixture = root / "benchmark" / FIXTURE_PATH
    if not fixture.is_dir():
        # Older release checkouts retain their original fixture paths.
        fixture = root / "benchmarks" / FIXTURE_PATH
    expected = fixture / "vectors.json"
    with tempfile.TemporaryDirectory(prefix="moonshot-release-acceptance-") as temp:
        tmp = Path(temp).resolve()
        execute(HERE / "guard_moonshot.py", "--replay", products["replay"], "--vectors", expected, "--output", tmp / "controls")
        capture = tmp / "controls/original-report.json"
        execute(fixture / "verify.py", capture)
        execute(HERE / "moonshot_native_independent.py", "--vectors", expected, "--report", capture, "--output", dest / "proofs.json")
        execute(HERE / "moonshot_payload_canary.py", "--replay", products["replay"], "--fixture", expected, "--output", tmp / "changed")
        shutil.copyfile(tmp / "controls/guard.json", dest / "guard.json")
        shutil.copyfile(capture, dest / "captured.json")
        shutil.copyfile(tmp / "changed/summary.json", dest / "changed-input.json")
    rule_options = ["--cargo-home", args.cargo_home] if args.cargo_home else []
    execute(HERE / "run_moonshot_rules.py", "--checkout", root, "--output", dest / "rules.json", *rule_options)
    results = {}
    product_hashes = {name: sha(path) for name, path in products.items()}
    for scenario, config in configs.items():
        manifest_file = config.parent / "manifest.json"
        manifest = json.loads(manifest_file.read_bytes())
        if (manifest["status"] != "verified" or manifest["source_build_receipt_sha256"] != sha(receipt_path)
                or manifest["artifacts"] != product_hashes or manifest["configuration_sha256"] != sha(config)):
            raise ValueError("process run is not linked to the selected release or failed archive finalization")
        if sha(config.parent / "verified-native-archive.stdout") != manifest["verified_native_output_sha256"]:
            raise ValueError("native archive verifier output changed")
        out = dest / (scenario + ".json")
        execute(HERE / "moonshot_process_independent.py", "--config", config, "--output", out)
        report = json.loads(out.read_bytes())
        if not report["evidence_of_ordered_progress_at_every_correct_observer"] or report["all_chained_edges_reconstructible"] is False:
            raise ValueError(f"{scenario} lacks complete materialized progress or a required chained witness")
        for row in report["replicas"]:
            counts = manifest["reduction"]["observers"][str(row["origin"])]
            times = row["time_classes"]
            expected_counts = {"signed_ordered_blocks": row["output_blocks"], "signed_first_seen_requests": row["requests"],
                        "late_ordered_blocks": len(times["signed_tail"]),
                        "late_first_seen_requests": times["requests"].get("after_drain",0),
                        "ordered_blocks": row["output_blocks"] - len(times["signed_tail"]),
                        "first_seen_requests": times["requests_by_absolute_cutoff"]}
            if any(counts.get(name) != value for name, value in expected_counts.items()):
                raise ValueError("controlled cutoff disagrees with the independent reading of signed observations")
            raw = row["raw_bincode_records_checked"]
            if raw != {"blocks": row["output_blocks"], "proofs": row["output_blocks"]}:
                raise ValueError("missing native raw bincode evidence")
        if any(row["eligible_requests"] != row["time_classes"]["requests_by_absolute_cutoff"] for row in report["replicas"]):
            raise ValueError(f"{scenario} missed submitted requests before the end of drain")
        if scenario == "silent-first-leader":
            for row in report["replicas"]:
                if row["first_committed_view"] <= 1 or not any(
                    tc["view"] == 1 and tc["signers"] == [1, 2, 3] and tc["max_lock"] == 0 for tc in row["timeout_certs"]
                ):
                    raise ValueError("missing authentic first-leader timeout/recovery")
        recovery = None
        if manifest.get("offline_reduction"):
            prior = config.parent / "manifest.failed-before-offline-reduction.json"
            prior_hash = sha(prior)
            binding = manifest["offline_reduction"]["original_manifest_sha256"]
            original = json.loads(prior.read_bytes())
            if (prior_hash != binding or original["status"] != "failed" or original["run_id"] != report["run"]
                    or original["configuration_sha256"] != report["config_sha256"]):
                raise ValueError("offline recovery does not bind the same signed run and its original failure")
            audited = manifest["offline_reduction"]["inputs_sha256"]
            for relative, fingerprint in audited.items():
                if sha(config.parent / relative) != fingerprint:
                    raise ValueError("an input changed after the blind offline reduction")
            recovery = {"original_manifest_sha256": prior_hash, "original_error": original["error"],
                        "reducer_sha256": manifest["offline_reduction"]["reducer_sha256"],
                        "unchanged_input_files": len(audited)}
        results[scenario] = {"run": report["run"], "public_config_sha256": sha(config), "output_sha256": sha(out),
                             "manifest_sha256": sha(manifest_file), "common_requests": report["common_ordered_request_prefix_by_cutoff"],
                             "offline_reduction": recovery, "signed_tail_blocks": sum(len(row["time_classes"]["signed_tail"]) for row in report["replicas"])}
    identity = {"receipt_sha256": sha(receipt_path), "artifacts": product_hashes,
                "native_source_count": len(receipt["sources"]), "frozen_vectors_sha256": sha(expected),
                "process_cells": results, "proofs_sha256": sha(dest / "proofs.json"),
                "report_sha256": sha(dest / "captured.json")}
    (dest / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")


if __name__ == "__main__":
    main()
