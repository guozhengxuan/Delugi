"""Exercise the public keygen, four bounded TCP validators and signed-archive CLI on loopback."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
from build_mysticeti_counterpart import verify


def run(bundle_receipt, output):
    artifacts, _ = verify(bundle_receipt)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    base = [str(artifacts["cli"]), "--protocol", "mysticeti-c"]
    subprocess.run([*base, "--keygen", output, "--nodes", "4"], check=True, stdout=subprocess.DEVNULL)
    cfg = output / "config.json"
    config = json.loads(cfg.read_bytes())
    config.update(
        run_id=uuid.uuid4().hex + uuid.uuid4().hex,
        parameters_override={"port_mode": "explicit_signed", "reconnect_delay_min_ms": 25,
                             "reconnect_delay_max_ms": 50, "leader_timeout_ms": 100, "enable_metrics_server": False},
        client_override={"initial_delay_ms": 0, "batch_interval_ms": 100, "load": 20, "max_transactions": 16,
                         "transaction_size": 72, "dlgcoh01_workload": True, "useful_bytes": 32},
        arm_path=str(output / "arm.json"), duration_us=1_500_000, drain_us=500_000,
    )
    public_file = output / "public-config.yaml"
    public = public_file.read_text()
    with ExitStack() as ports:
        for node in config["nodes"]:
            for key in ("network_address", "metrics_address"):
                handle = ports.enter_context(socket.socket())
                handle.bind(("127.0.0.1", 0))
                address = f"127.0.0.1:{handle.getsockname()[1]}"
                if node[key] not in public:
                    raise ValueError("Generated public config lacks expected listener")
                public = public.replace(node[key], address)
                node[key] = address
        public_file.write_text(public)
        cfg.write_text(json.dumps(config))
    command = [*base, "--config", cfg]
    processes = []
    with ExitStack() as logs:
        try:
            for i in range(4):
                log = logs.enter_context((output / f"replica-{i}.log").open("wb"))
                processes.append(subprocess.Popen([*command, "--id", str(i)], stdout=log, stderr=subprocess.STDOUT,
                                                  env={**os.environ, "TOKIO_WORKER_THREADS": "2"}))
            ready_deadline = time.monotonic() + 10
            while not all((output / f"observer-{i}/ready.json").is_file() for i in range(4)):
                if any(p.poll() is not None for p in processes) or time.monotonic() > ready_deadline:
                    raise RuntimeError("Validators did not all reach readiness")
                time.sleep(.02)
            epoch = time.monotonic_ns() // 1_000 + 300_000
            arm = {"run_id": config["run_id"], "epoch_us": epoch, "measurement_end_us": epoch + 1_500_000,
                   "freeze_us": epoch + 2_000_000}
            temporary = output / "arm.tmp"
            temporary.write_text(json.dumps(arm))
            temporary.replace(output / "arm.json")
            for p in processes:
                if p.wait(timeout=25):
                    raise RuntimeError("Validator failed; inspect its local replica log")
        finally:
            for p in processes:
                if p.poll() is None:
                    p.terminate()
            for p in processes:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
    index = output / "archive.json"
    index.write_text(json.dumps({"schema": "mysticeti-c-archive-v1", "run_id": config["run_id"],
                                 "config_sha256": hashlib.sha256(cfg.read_bytes()).hexdigest(),
                                 "observers": list(range(4)), "ledger_paths": {}}))
    result = json.loads(subprocess.check_output([*command, "--verify-workload-archive", index]))
    if set(result["verified_observers"]) != set(range(4)) or result["common_request_prefix_length"] <= 0:
        raise ValueError("Expected four verified ledgers with a materialized common request prefix")
    (output / "verified.json").write_text(json.dumps(result, indent=2) + "\n")
    print(result["common_request_prefix_length"], "requests in the signed common prefix")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-receipt", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.build_receipt, args.output.resolve())
