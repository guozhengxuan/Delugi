"""Independently challenge a native Mysticeti-C replay CLI with the frozen signed input corpus."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "benchmarks/fixtures/counterparts/mysticeti-c"


def driver(command, directory, name, inputs):
    raw = json.dumps(inputs, separators=(",", ":")).encode()
    input_path = directory / (name + "-inputs.json")
    output_path = directory / (name + "-actual.json")
    input_path.write_bytes(raw)
    args = [s.replace("{input}", str(input_path)).replace("{output}", str(output_path)) for s in command]
    output = subprocess.run(args, cwd=directory, capture_output=True, timeout=90)
    if output.returncode:
        return output, None
    actual = output_path.read_bytes() if any("{output}" in arg for arg in command) else output.stdout
    return output, json.loads(actual)


def verify(command):
    if not command or not any("{input}" in arg for arg in command):
        raise ValueError("Supply a replay command containing {input}, optionally {output}")
    spec = importlib.util.spec_from_file_location("frozen_mysticeti_oracle", FIXTURE / "compare.py")
    reference = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reference)
    corpus = reference.read(FIXTURE/"acceptance-v1.json")
    inputs = reference.inputs(corpus)
    with tempfile.TemporaryDirectory(prefix="mysticeti-input-only-") as temp:
        directory = Path(temp)
        result, actual = driver(command, directory, "original", inputs)
        if result.returncode:
            raise ValueError(result.stderr.decode(errors="replace"))
        reference.compare(corpus, actual)
        # Fresh labels and an unseen terminal cutoff
        # make fixture-name dispatch and precomputed full-sequence replay observable.
        renamed = copy.deepcopy(inputs)
        expected = copy.deepcopy(corpus)
        renamed["cases"]={}
        expected["cases"]={}
        for index,(name, case) in enumerate(inputs["cases"].items()):
            label = "scenario-"+hashlib.sha256(name.encode()).hexdigest()[:10]
            height = 5 + index % 3
            shortened = copy.deepcopy(case)
            retained = [b for b in case["blocks"] if int(b["slot"].split(":")[0]) <= height]
            shortened["blocks"] = retained
            shortened["cutoff_heights"] = [h for h in case["cutoff_heights"] if h <= height]
            renamed["cases"][label]=shortened
            wanted = copy.deepcopy(corpus["cases"][name])
            wanted["input"] = {slot:v for slot,v in wanted["input"].items() if int(slot.split(":")[0]) <= height}
            wanted["heights"] = shortened["cutoff_heights"]
            wanted["decisions"] = [r for r in wanted["decisions"] if r[0] <= height]
            wanted["deliveries"] = [r for r in wanted["deliveries"] if r["height"] <= height]
            expected["cases"][label]=wanted
        result, changed = driver(command,directory,"unseen",renamed)
        if result.returncode:
            raise ValueError(result.stderr.decode(errors="replace"))
        reference.compare(expected, changed)
        damaged = copy.deepcopy(renamed)
        label, first_case = next(iter(damaged["cases"].items()))
        damaged["cases"] = {label: first_case}
        first_case["blocks"] = [b for b in first_case["blocks"] if int(b["slot"].split(":")[0]) <= 1]
        first_case["cutoff_heights"] = [1]
        block = next(b for b in first_case["blocks"] if b["slot"] == "1:0")
        signed = bytes.fromhex(first_case["wrong_signer_block_hex"])
        # Native bincode BlockReference starts with author, round and a 32-byte
        # length-prefixed digest. Match that public metadata to the signed bytes.
        if tuple(int.from_bytes(signed[i:i+8], "little") for i in (0,8,16)) != (0,1,32):
            raise ValueError("Wrong-signer fixture reference differs")
        block["block_hex"] = signed.hex()
        block["digest"] = signed[24:56].hex()
        result, accepted = driver(command,directory,"invalid",damaged)
        if result.returncode == 0:
            raise ValueError("Replay accepted a wrong-signer block in the admitted input stream")
        return {"frozen_cases":list(inputs["cases"]), "input_only":True,
                "unseen_labels_and_shortened_histories":len(renamed["cases"]),
                "wrong_signer_in_normal_input_rejected":True,
                "original_replay_sha256":hashlib.sha256(json.dumps(actual,sort_keys=True).encode()).hexdigest()}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command",nargs=argparse.REMAINDER,help="native CLI arguments with {input} and optional {output}")
    options=cli.parse_args()
    command=options.command[1:] if options.command[:1]==["--"] else options.command
    print(json.dumps(verify(command),indent=2))
