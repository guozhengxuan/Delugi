"""Run the November timed workload locally on its receipt-bound Delugi binary."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
ORIGINAL = ROOT / "benchmarks/results/delta-wan-2026-11-18"
PIN = "6e49f91b123df4ffd4ca521fbd15d8444ac63cb8"
MACOS_BINARY_SHA256 = "4e7ceeb1872ae8eba86e850b81f9f8b6ee50301de52d24cf8403dda59d64d06a"


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def network_model():
    path = ORIGINAL / "network-matrix.json"
    archive = read(path)
    peers = range(len(archive["regions"]))
    rtt = {(r["from"], r["to"]): r["median_ms"] for r in archive["directed_rtt"]}
    matrix = [[0 if a == b else (rtt[a, b] + rtt[b, a]) / 4 for b in peers] for a in peers]
    return {"regions": archive["regions"], "matrix_ms": matrix,
            "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "one_way_derivation": "one quarter of the sum of the two directional median RTTs",
            "source_egress_mbps": read(ORIGINAL / "parameters.json")["node"]["egress_mbps"]}


def run(source, binary, receipt, output, case):
    sys.path.insert(0, str(source / "scripts"))
    import run_network
    import run_sustained

    for name in ("run_network.py", "run_sustained.py"):
        original = subprocess.check_output(["git", "-C", ROOT, "show", f"{PIN}:scripts/{name}"])
        if (source / "scripts" / name).read_bytes() != original:
            raise ValueError(f"controller revision mismatch in {name}")
    spec = importlib.util.spec_from_file_location("regional_proxy", ROOT / "scripts/run_tcp_delay.py")
    proxy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proxy)
    params = read(ORIGINAL / "parameters.json")
    bench, node = params["bench"], params["node"]
    model = network_model()
    storage = "shared-rocksdb-written-v1"
    _, verified = run_network.verify_shared_delugi_build(binary, receipt, storage, source_root=source)
    if verified["binary"]["sha256"] != MACOS_BINARY_SHA256:
        raise ValueError("binary differs from the preserved November comparison executable")
    output.mkdir(parents=True, exist_ok=False)
    write(output / "network-model.json", model)
    write(output / "verified-build.json", verified)
    trial = output / "trial"

    def workload():
        return run_sustained.run_trial(
            binary, trial, bench["rate"][0], 0, bench["duration"],
            transaction_size=60 + bench["tx_size"], useful_bytes=bench["tx_size"], batch_ms=10,
            bound_ms=node["Delta_ms"], drain_seconds=bench["drain"], nodes=bench["nodes"][0],
            ordering_mode="canonical", ordering_batch=True, global_arrivals=True,
            storage_profile=storage, resource_profile="complete-32mib-n31-v1",
            silent_first_leader=(case == "silent-first-leader"), transport=node["transport"],
            **node["protocol_options"]["delugi"])

    result = proxy.run_proxied(binary, trial, 0, workload, model["matrix_ms"], model["source_egress_mbps"])
    if result["status"] != "passed":
        raise RuntimeError({k: v for k, v in result.items() if k == "status" or "error" in k})
    _, after = run_network.verify_shared_delugi_build(binary, receipt, storage, source_root=source)
    if after != verified:
        raise ValueError("build changed during workload")
    traffic = read(trial / "proxy.json")
    actual = {(r["source_replica"], r["destination_replica"]) for r in traffic["connections"]
              if r["client_to_replica"]["forwarded_bytes"]}
    peers = set(range(bench["nodes"][0]))
    correct = peers - ({0} if case == "silent-first-leader" else set())
    if not {(a, b) for a in correct for b in correct if a != b} <= actual:
        raise ValueError("missing directed paths among honest replicas")
    summary = {"case": case, "status": result["status"], "cohort": result["cohort"],
               "binary_sha256": verified["binary"]["sha256"], "source": PIN,
               "replayed_routes": sorted(actual), "source_serialized_bytes": traffic["source_serialized_bytes"]}
    write(output / "replay.json", summary)
    print(case, summary["status"], summary["cohort"]["completed"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", choices=("healthy", "silent-first-leader"), required=True)
    args = parser.parse_args()
    run(args.source.resolve(), args.binary.resolve(), args.receipt.resolve(), args.output.resolve(), args.case)
