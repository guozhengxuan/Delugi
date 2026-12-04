"""Verify the retained reference debug trace against the published line excerpts."""
import argparse
import hashlib
import json
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("trace",type=Path)
args = parser.parse_args()
document = json.loads(Path(__file__).with_name("reference-trace.json").read_text())
for record in document["observations"]:
    path = args.trace / f"primary-{record['replica']}.log"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != record["source_log_sha256"]:
        raise ValueError(f"Unexpected trace digest for {path}")
    lines = raw.decode().splitlines()
    for n, excerpt in record["selected"]:
        if lines[n-1].split(" with proposal ")[0] != excerpt:
            raise ValueError(f"Reference trace differs at {path}:{n}")
    prepared = next(i for i,s in enumerate(lines) if "processing prepare in slot 4 " in s)
    commit = next(i for i,s in enumerate(lines) if "Try to commit slot 1" in s)
    woke = any("Timeout reached for slot 5, view 1" in s for s in lines)
    if prepared >= commit or woke != (record["replica"] in [0,3]):
        raise ValueError(f"Slot 5 observations differ in {path}")
print("Three reference control logs match the published hashes and events.")
