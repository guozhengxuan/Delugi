"""Reconstruct the measured four-region delay matrix used for local replay."""
import hashlib
import json
from pathlib import Path


def network_model():
    fixture = Path(__file__).resolve().parents[3] / "benchmarks/fixtures/regional-replay"
    raw = (fixture / "network-matrix.json").read_bytes()
    archive = json.loads(raw)
    peers = range(len(archive["regions"]))
    rtt = {(row["from"], row["to"]): row["median_ms"] for row in archive["directed_rtt"]}
    matrix = [[0 if a == b else (rtt[a, b] + rtt[b, a]) / 4 for b in peers] for a in peers]
    parameters = json.loads((fixture / "parameters.json").read_bytes())
    return {
        "regions": archive["regions"],
        "matrix_ms": matrix,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "one_way_derivation": "one quarter of the sum of the two directional median RTTs",
        "source_egress_mbps": parameters["node"]["egress_mbps"],
    }
