"""Export one Autobahn profile from the locked unified native build."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys

from counterpart_artifacts import ROOT, UNIFIED_FORMAT, verify_receipt


def build(profile, output, cache=None, jobs=2, *, unified_receipt=None, work_dir=None, online=False):
    if profile not in ("autobahn", "autobahn-blips") or jobs < 1:
        raise ValueError("invalid Autobahn profile or job count")
    output = Path(output)
    if output.exists():
        raise FileExistsError(output)
    if unified_receipt is None:
        command = [sys.executable, str(ROOT / "scripts/build_unified_native.py"),
                   "--release", "--jobs", str(jobs)]
        if cache is not None:
            command.extend(["--cargo-home", str(cache)])
        if work_dir is not None:
            command.extend(["--work-dir", str(work_dir)])
        if online:
            command.append("--online")
        unified_receipt = subprocess.check_output(command, text=True).strip().splitlines()[-1]
    binaries, record = verify_receipt(unified_receipt, profile)
    if record["format"] != UNIFIED_FORMAT:
        raise ValueError("expected a unified native receipt")
    output.mkdir(parents=True)
    for binary in set(binaries.values()):
        shutil.copy2(binary, output / binary.name)
    receipt = output / "build-receipt.json"
    shutil.copy2(unified_receipt, receipt)
    verify_receipt(receipt, profile)
    return record


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile", choices=("autobahn", "autobahn-blips"), required=True)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--cargo-home", type=Path)
    p.add_argument("--jobs", type=int, default=2)
    p.add_argument("--work-dir", type=Path)
    p.add_argument("--online", action="store_true")
    p.add_argument("--unified-receipt", type=Path, help="Reuse a verified build, preserving its build profile")
    args = p.parse_args()
    build(args.profile, args.output, args.cargo_home, args.jobs, unified_receipt=args.unified_receipt,
          work_dir=args.work_dir, online=args.online)
