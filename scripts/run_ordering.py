#!/usr/bin/env python3
"""Archive reproducible signed ordering traces; these are not performance samples."""
from datetime import datetime, timezone
from pathlib import Path
import argparse
import hashlib
import json
import platform
import subprocess
import sys

from spec_provenance import (PAPER_ORDERING_MODE, RECOVERY_MODES, add_spec_arguments,
                             archive_current_spec, scheduling_provenance, verify_spec_unchanged)
from shared_core_conformance import source_inventory

from local_results import new_run_path

ROOT = Path(__file__).resolve().parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_spec_arguments(parser)
    parser.add_argument("--ordering-mode", choices=("canonical", "cutoff_paced", *RECOVERY_MODES),
                        default=PAPER_ORDERING_MODE)
    parser.add_argument("--check-scope", choices=("workspace", "delugi-core"), default="workspace",
                        help="workspace tests by default, or offline Delugi core tests, ordering scenarios and formatting")
    parser.add_argument("--output", type=Path, help="directory for this run (default: private local state)")
    args = parser.parse_args()
    mode = args.ordering_mode
    scheduling = scheduling_provenance({"ordering_mode": mode, "ordering_batch": False},
                                        transport="deterministic_event_queue")
    scheduling.update(observation_trigger=None,
                      observation_policy="Ordering-only fixture supplies ready inputs without OBS traffic.")
    run = (args.output or new_run_path("ordering")).resolve()
    run.mkdir(parents=True, exist_ok=False)
    manifest = {
        "schema": 3,
        "classification": "deterministic_semantic_trace",
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "machine": {"system": platform.system(), "release": platform.release(), "arch": platform.machine()},
        "scope": "Full ordering through round 4 and recurring silent-leader rounds through 8; descriptor delivery only; no transport, transaction execution, or throughput measurement",
        "source_files": [], "trials": [], "status": "incomplete",
        "crypto_keys": "Public deterministic fixture_key(id) seeds; never deployment keys",
        "event_order": "Arrival tick then increasing insertion sequence; synchronous engine self-delivery",
        "storage": "In-memory evidence and once-only state, retained for full run; no crash recovery",
        "input_readiness": "All honest-leader inputs ready at entry through configured workload round; round admission is uncapped",
        "accounting": "Every nonself packet, including silent recipients, injected duplicates, and control traffic beyond workload; serialization bytes exclude transport overhead",
        "warmup": "None; finite semantic traces, not performance trials",
        "gate": "correctness_conformance_only",
        "check_scope": args.check_scope,
        "scheduling": scheduling,
    }

    def command(args, label):
        result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
        (run / (label + ".stdout")).write_text(result.stdout)
        (run / (label + ".stderr")).write_text(result.stderr)
        manifest.setdefault("commands", []).append({
            "args": args, "exit_code": result.returncode, "output_prefix": label,
        })
        if result.returncode:
            raise RuntimeError(f"{label} failed; output retained in {run}")
        return result.stdout

    try:
        sources = [ROOT / name for name in (
            "Cargo.toml", "Cargo.lock",
            "scripts/run_ordering.py", "scripts/spec_provenance.py", "scripts/shared_core_conformance.py",
        )]
        sources = sorted(set(sources) | {ROOT / name for name in source_inventory(ROOT)})
        for source in sources:
            relative = source.relative_to(ROOT)
            data = source.read_bytes()
            dest = run / "snapshot" / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            manifest["source_files"].append({"path": str(relative), "sha256": sha(data)})
        manifest["specification"] = archive_current_spec(
            args.spec_snapshot, run / "snapshot", args.paper_repository, ordering_mode=mode)
        manifest["paper_head"] = manifest["specification"]["paper_head"]
        manifest["rustc"] = command(["rustc", "--version", "--verbose"], "rustc").strip()
        manifest["cargo"] = command(["cargo", "--version"], "cargo").strip()
        if args.check_scope == "workspace":
            command(["cargo", "test", "--workspace", "--offline", "--locked"], "tests")
        else:
            ordering_sources = ["core/delugi/src/" + name + ".rs" for name in
                                ("replica", "scanner", "simulation", "wire", "process")]
            ordering_sources.extend(["core/delugi/tests/pipeline_composition.rs",
                                     "src/bin/end_to_end_trace.rs", "src/bin/ordering_trace.rs",
                                     "tests/ordering_scenarios.rs"])
            command(["rustfmt", "--edition", "2021", "--check", *ordering_sources], "format")
            command(["cargo", "test", "-p", "delugi-core", "--offline", "--locked"], "tests")
            command(["cargo", "test", "--test", "ordering_scenarios", "--offline", "--locked"],
                    "ordering_scenarios")
        command(["cargo", "build", "--offline", "--locked", "--bin", "ordering-trace"], "build")
        binary = ROOT / "target" / "debug" / "ordering-trace"
        manifest["binary_sha256"] = sha(binary.read_bytes())
        scenarios = [
            {"label": "honest-four-d10", "nodes": 4, "delta": 10, "rounds": 4, "until": 70},
            {"label": "honest-four-d20", "nodes": 4, "delta": 20, "rounds": 4, "until": 140},
            {"label": "silent-first-d10", "nodes": 4, "delta": 10, "rounds": 4, "until": 800, "silent": 0},
            {"label": "silent-first-d20", "nodes": 4, "delta": 20, "rounds": 4, "until": 900, "silent": 0},
            {"label": "recurring-silent", "nodes": 4, "delta": 10, "rounds": 8, "until": 1500, "silent": 0},
            {"label": "seven-replicas", "nodes": 7, "delta": 10, "rounds": 4, "until": 70},
            {"label": "seven-silent-first", "nodes": 7, "delta": 10, "rounds": 4, "until": 800, "silent": 0},
            {"label": "duplicate-packets", "nodes": 4, "delta": 10, "rounds": 4, "until": 70, "duplicates": True},
        ]
        for scenario in scenarios:
            previous = None
            for repeat in range(2):
                label = f"{scenario['label']}-repeat-{repeat}"
                args = [str(binary), "--bound", "100", "--ordering-mode", mode]
                for flag in ("nodes", "delta", "rounds", "until", "silent"):
                    if flag in scenario:
                        args += ["--" + flag, str(scenario[flag])]
                if scenario.get("duplicates"):
                    args += ["--duplicates"]
                raw = command(args, label)
                output = json.loads(raw)
                if output["pass"] is not True:
                    raise RuntimeError(f"Scenario failed: {label}")
                replicas = output["replica_snapshots"]
                expected = set(range(scenario["nodes"])) - {scenario.get("silent")}
                if (len(replicas) != len(expected) or {node["replica"] for node in replicas} != expected
                        or any(node["state"]["id"] != node["replica"]
                               or node["state"]["ordering_schedule"] != mode for node in replicas)):
                    raise RuntimeError(f"Unexpected ordering schedule or replica set: {label}")
                raw_hash = sha(raw.encode())
                if previous is not None and previous != raw_hash:
                    raise RuntimeError(f"Nondeterministic signed trace: {label}")
                previous = raw_hash
                manifest["trials"].append({
                    "label": label, "scenario": scenario, "sha256": raw_hash, "pass": True,
                    "proposal_times": output["proposal_times"],
                    "replicas": [{"replica": node["replica"], "direct_commits": node["by_round"],
                        "delivered_rounds": [d["round"] for d in node["deliveries"]],
                        "skipped_workload_rounds": [int(r) for r, status in node["statuses"].items()
                            if status == "Skip" and int(r) <= scenario["rounds"]]}
                        for node in output["commits"]],
                    "ordered_deliveries": [event for event in output["trace"]
                        if event["event"] == "ordered_descriptor_delivery"],
                    "wire_bytes": output["network_serialized_bytes"],
                    "network_sends": output["network_sends"],
                })
        # Refuse an archive assembled across concurrent source edits.
        for entry in manifest["source_files"]:
            if sha((ROOT / entry["path"]).read_bytes()) != entry["sha256"]:
                raise RuntimeError(f"Source changed during archive: {entry['path']}; rerun with stable sources")
        verify_spec_unchanged(manifest["specification"])
        manifest["status"] = "passed"
    except Exception as error:
        manifest["status"] = "failed"
        manifest["error"] = str(error)
    finally:
        manifest["finished_utc"] = datetime.now(timezone.utc).isoformat()
        (run / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        print(json.dumps({"status": manifest["status"], "manifest": str(run / "manifest.json"),
            "trials": len(manifest["trials"]), "error": manifest.get("error")}, indent=2))
    return 0 if manifest["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
