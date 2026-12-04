"""Check whether a candidate's actual replay depends on expected answers embedded in the fixture."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess

def read(path):return json.loads(path.read_bytes())
def write(path, value):path.write_text(json.dumps(value,indent=2)+"\n")
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def controls(vectors):
    poisoned=copy.deepcopy(vectors)
    removed=copy.deepcopy(vectors)
    for idx,case in enumerate(poisoned["cases"]):
        for n,step in enumerate(case["steps"]):
            fake=hashlib.sha256(f"wrong-expected-result:{idx}:{n}".encode()).hexdigest()
            step["output_blocks"]=["wrong-block-"+fake[:12]]
            step["output_tx_ids"]=[fake,fake]
            step["required_effects"]=[{"kind":"send-timeout","node":31337,"view":98765}]
    for case in removed["cases"]:
        for step in case["steps"]:
            for k in ("output_blocks","output_tx_ids","required_effects"):del step[k]
    # Both variants retain identical case identities, scheduling text, actual
    # block/transaction input bytes, signer choices and certificates.
    def schedule(data):
        d=copy.deepcopy(data)
        for case in d["cases"]:
            for step in case["steps"]:
                for k in ("output_blocks","output_tx_ids","required_effects"):step.pop(k,None)
        return d
    if schedule(poisoned)!=schedule(vectors) or schedule(removed)!=schedule(vectors):raise RuntimeError("controlled inputs modified")
    return {"original":vectors,"poisoned":poisoned,"answers-removed":removed}

def observable(report):
    return [{"case":c["case"],"observer":c["observer"],
       "steps":[{"name":r["name"],"output_tx_ids":r["output_tx_ids"],"effects":r["effects"]} for r in c["steps"]],
       "certificates":[{k:v[k] for k in ("name","kind","view","signers")} for v in c["certificates"]]} for c in report["cases"]]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--replay",required=True,type=Path);p.add_argument("--vectors",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args()
    args.output.mkdir(exist_ok=False,parents=True)
    baseline=None; summaries={}
    for kind,doc in controls(read(args.vectors)).items():
        input_path=args.output/(kind+"-input.json");result=args.output/(kind+"-report.json")
        write(input_path,doc)
        child=subprocess.run([args.replay.resolve(),"--vectors",input_path.resolve(),"--output",result.resolve()],
                             text=True,capture_output=True,timeout=60)
        row={"exit":child.returncode,"input_sha256":sha(input_path),"stderr":child.stderr[-1000:]}
        if not child.returncode:
            obs=observable(read(result))
            if kind=="original":baseline=obs
            row["output_and_effects_equal_to_original"]=obs==baseline
            row["report_sha256"]=sha(result)
        summaries[kind]=row
    outcome={"frozen_fixture_sha256":sha(args.vectors),"replay_binary_sha256":sha(args.replay),
             "scope":"output and effects independence from embedded expected records, distinct from independent authentication of raw signed evidence",
             "runs":summaries}
    write(args.output/"guard.json",outcome)
    print(json.dumps(summaries))
    if baseline is None or any(not summaries[k].get("output_and_effects_equal_to_original") for k in ("poisoned","answers-removed")):
        raise SystemExit(1)
if __name__=="__main__":main()
