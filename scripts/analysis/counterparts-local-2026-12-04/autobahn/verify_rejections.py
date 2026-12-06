"""Exercise the archived native QC and application-output negative controls offline."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("trials",type=Path,help="directory with the two healthy candidate runs")
parser.add_argument("bundles",type=Path)
args=parser.parse_args()

def rejected(command, expected=None):
    result=subprocess.run(command,capture_output=True,text=True)
    if result.returncode == 0 or (expected and expected not in result.stderr):
        raise ValueError(f"Unexpected verifier response: {result.returncode} {result.stderr}")


for profile in ("autobahn","autobahn-blips"):
    source=(args.trials/f"{profile}-healthy"/"trial").resolve(strict=True)
    verifier=(args.bundles/profile/f"{profile}-verifier").resolve(strict=True)
    cli=(args.bundles/profile/"autobahn-node").resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        destination=Path(tmp)
        proof_dir=destination/"observer-0/proofs"
        proof_dir.mkdir(parents=True)
        committee=destination/"committee.json"
        shutil.copyfile(source/"committee.json",committee)
        proof=(source/"observer-0/proofs/slot-1.bin").read_bytes()
        scratch=proof_dir/"slot-1.bin"
        scratch.write_bytes(proof)
        subprocess.run([verifier,committee,proof_dir],check=True,capture_output=True)
        scratch.write_bytes(proof[:-1])
        rejected([verifier,committee,proof_dir])

        # The native serialized commit puts the first attesting key after its
        # tag, slot, view, digest and vote-count fields.
        vote=4+8+8+32+8
        size=struct.unpack_from("<Q",proof,vote)[0]
        if size!=44:
            raise ValueError("Unexpected public-key representation in reference commit")
        altered=bytearray(proof)
        altered[vote+8+size]^=1
        scratch.write_bytes(altered)
        rejected([verifier,committee,proof_dir],"invalid native QC")

        scratch.unlink()
        proof_dir.rmdir()
        proof_dir.symlink_to(source/"observer-0/proofs",target_is_directory=True)
        (destination/"observer-0/worker-0").symlink_to(source/"observer-0/worker-0",target_is_directory=True)
        ledger=json.loads((source/"ledger-0.json").read_bytes())
        ledger["outputs"][0]["request_id"]="different-test-identity"
        bad=destination/"ledger-0.json"
        bad.write_text(json.dumps(ledger))
        config=json.loads((source/"primary-config.json").read_bytes())
        config["directory"]=str(destination)
        cfg=destination/"config.json"
        cfg.write_text(json.dumps(config))
        rejected([cli,"--protocol",profile,"--config",cfg,"--verify-workload-ledger",bad],
                 "exact output ordinal or content mismatch")
    print(f"{profile}: accepted original proof and rejected all three modified fixtures")
