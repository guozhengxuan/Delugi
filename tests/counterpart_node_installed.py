#!/usr/bin/env python3
"""Compare the opt-in node selector with the installed native CLI on saved trials."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import counterpart_node


def digest(data):
    return hashlib.sha256(data).hexdigest()


def exercise(manifest, profile, config, archive):
    manifest = manifest.resolve(strict=True)
    cli = counterpart_node.resolve(manifest, profile)
    receipt = counterpart_node.resolve_receipt(manifest, profile)
    record = {
        "receipt_sha256": digest(receipt.read_bytes()),
        "cli_sha256": digest(cli.read_bytes()),
        "checks": {},
    }
    prefix = [sys.executable, "-B", str(ROOT / "scripts/counterpart_node.py"), "--manifest", str(manifest)]
    for name, args in {
        "help": ["--help"],
        "archive": ["--config", str(config.resolve(strict=True)),
                    "--verify-workload-archive", str(archive.resolve(strict=True))],
    }.items():
        args = ["--protocol", profile, *args]
        direct = subprocess.run([str(cli), *args], capture_output=True, check=True)
        actual = subprocess.run([*prefix, *args], capture_output=True, check=True)
        if direct.stdout != actual.stdout or direct.stderr != actual.stderr:
            raise ValueError(f"{profile} selected {name} output differs from native CLI")
        if name == "archive":
            json.loads(actual.stdout)
        record["checks"][name] = {
            "arguments": args,
            "stdout_sha256": digest(actual.stdout),
            "bytes": len(actual.stdout),
            "stderr_bytes": len(actual.stderr),
            "code": actual.returncode,
        }
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--case", nargs=3, action="append", metavar=("PROFILE", "CONFIG", "ARCHIVE"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    records = {}
    for profile, config, archive in args.case:
        if profile in records:
            parser.error(f"duplicate profile {profile} in integration check")
        records[profile] = exercise(args.manifest, profile, Path(config), Path(archive))
    with args.output.open("x") as stream:
        json.dump(records, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
