"""Check and replay the six public staging archives in a disposable directory."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

here = Path(__file__).resolve().parent
expected = json.loads((here / "public-archive.json").read_text())
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("archive",type=Path)
parser.add_argument("--bundles",type=Path,help="also verify native QCs, lane headers and payload bytes")
args = parser.parse_args()
with args.archive.open("rb") as stream:
    if hashlib.file_digest(stream, "sha256").hexdigest() != expected["archive_sha256"]:
        sys.exit("Unexpected archive digest")
allowed = re.compile(
    r"(autobahn(?:-blips)?-(?:healthy|pause|silent))/"
    r"(?:committee\.json|ledger-\d+\.json|manifest\.json|parameters\.json|primary-\d+\.log|"
    r"primary-config\.json|typed-archive\.json|verified-native-output\.json|observer-\d+/"
    r"(?:primary/slots\.jsonl|proofs/slot-\d+\.bin|worker-0/(?:available\.jsonl|batch-[a-f0-9]{64}\.bin)))"
)
with tempfile.TemporaryDirectory() as temp:
    with tarfile.open(args.archive) as tf:
        counts = Counter()
        for member in tf.getmembers():
            match = allowed.fullmatch(member.name)
            if not match or not member.isfile():
                sys.exit(f"Unexpected archive entry {member.name}")
            counts[match[1]] += 1
        if dict(counts) != expected["file_counts"]:
            sys.exit("Archive file counts differ")
        tf.extractall(temp, filter="data")
    command = [sys.executable,str(here/"replay.py"),"staged",temp]
    if args.bundles:
        command += ["--bundles",str(args.bundles.resolve())]
    subprocess.run(command,check=True)
