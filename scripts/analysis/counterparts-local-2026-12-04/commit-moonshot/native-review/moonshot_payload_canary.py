"""Change a real transaction and its fixture descendants, then independently check actual native proofs."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from moonshot_native_independent import check_replay

p=argparse.ArgumentParser();p.add_argument("--fixture",required=True,type=Path);p.add_argument("--replay",required=True,type=Path);p.add_argument("--output",required=True,type=Path)
args=p.parse_args(); args.output.mkdir(exist_ok=False,parents=True)
spec=importlib.util.spec_from_file_location("independent_fixture_derivation",args.fixture.parent/"derive.py")
derive=importlib.util.module_from_spec(spec);spec.loader.exec_module(derive)
original=json.loads(args.fixture.read_bytes());changed=copy.deepcopy(original)
health=changed["cases"][0]
assert health["case"]=="healthy"
before=health["blocks"]["H1"]["transactions"][0]["application_id"]
original_parent=health["blocks"]["H1"]["parent"]
old_h1=health["blocks"]["H1"]["fixture_id"];old_h2=health["blocks"]["H2"]["fixture_id"]
health["blocks"]["H1"]=derive.block(original_parent,1,["independent-new-orange-content","h1/blue"])
after=health["blocks"]["H1"]["transactions"][0]["application_id"]
health["blocks"]["H2"]=derive.block(health["blocks"]["H1"]["fixture_id"],2,["h2/green"])
by_id={old_h1:health["blocks"]["H1"]["fixture_id"],old_h2:health["blocks"]["H2"]["fixture_id"]}
for i,c in enumerate(health["certificates"]):
    health["certificates"][i]=derive.certificate(c["name"],c["kind"],c["view"],by_id[c["block"]],[v["signer"] for v in c["votes"]])
expected_steps={c["case"]:[[after if rid==before else rid for rid in s["output_tx_ids"]] for s in c["steps"]] for c in original["cases"]}
for c in changed["cases"]:
    for step in c["steps"]:
        for k in ("output_tx_ids","output_blocks","required_effects"):step.pop(k)
src=args.output/"input.json";src.write_text(json.dumps(changed))
out=args.output/"report.json";subprocess.run([args.replay.resolve(),"--vectors",src,"--output",out],check=True)
report=json.loads(out.read_bytes());verified={}
for c,result in zip(changed["cases"],report["cases"],strict=True):
    assert [s["output_tx_ids"] for s in result["steps"]]==expected_steps[c["case"]]
    verified[c["case"]]=check_replay(c,result,report["candidate_public_keys_ed25519"])
assert before!=after
summary={"original_identity":before,"new_identity":after,"changed_request_exact_prefixes":True,
         "separate_recovery_trace_unchanged":True,"native_proofs":verified,"input_sha256":hashlib.sha256(src.read_bytes()).hexdigest(),
         "report_sha256":hashlib.sha256(out.read_bytes()).hexdigest()}
(args.output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
print(before,after)
