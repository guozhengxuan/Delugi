#!/usr/bin/env python3
"""Check the pinned reviewer reference histories against the current native Simple-IT verifier."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct

from replay import bindings, decode_header, fsha, need, request, run, sha


MANIFEST_SHA = "d36ccf845846401aa5f0aabfd2b3d2af80040aa9ac5a4fc983cf1928ae613b3b"


def project(cfg, directory, correct, primary, oracle):
    ranks = {r:i for i,r in enumerate(cfg["honest_origins"])}
    seen, entries, samples = set(), [], []
    hdr = hashlib.sha256(b"[")
    total_headers = 0
    for idx, line in enumerate((directory / "output.jsonl").open("rb")):
        row = json.loads(line)
        need(row["ordinal"]==idx, "disordered signed output")
        raw = bytes.fromhex(row["native_header_bincode_hex"])
        ident, payload = decode_header(raw)
        need(ident.hex()==row["header"], "invalid native header identifier")
        if idx < oracle["common_header_prefix_length"]:
            key = sha(json.dumps([row["round"],row["header"],row["native_header_bincode_hex"]], separators=(",",":")).encode())
            hdr.update(((", " if idx else "") + json.dumps(key)).encode())
        txids = []
        for encoded in payload:
            tx = request(encoded,cfg,ranks)
            if tx is None:
                continue
            origin, seq, rid = tx
            fresh = (origin,seq) not in seen
            seen.add((origin,seq))
            txids.append((origin,seq,rid.hex(),fresh))
            if fresh:
                entries.append(dict(output_index=len(entries), round=row["round"], header_id=row["header"],
                                    origin=origin,sequence=seq,request_id=rid.hex()))
        need(txids==[(t["origin"],t["sequence"],t["request_id"],t["first_seen"]) for t in row["transactions"]],
             "signed sequence disagrees with native-body request order")
        if primary and len(samples)<12 and txids:
            samples.append(dict(ordinal=idx,round=row["round"],header_id=row["header"],author_hex=base64.b64decode(raw[8:52],validate=True).hex(),
                height_or_round_field=struct.unpack_from("<Q",raw,52)[0],parent_hex=raw[-64:-32].hex(),tx_count=len(txids),
                native_header_bincode_sha256=sha(raw)))
        total_headers += 1
    hdr.update(b"]")
    if correct:
        limit = oracle["common_ordered_tx_count"]
        prefix = entries[:limit]
        for field, actual in [
            ("common_header_prefix_sha256",hdr.hexdigest()),
            ("ordered_tx_sequence_sha256",sha(json.dumps([t["request_id"] for t in prefix]).encode())),
            ("ordered_tx_with_header_sha256",sha(json.dumps([(t["output_index"],t["request_id"],t["header_id"],t["round"]) for t in prefix]).encode())),
        ]:
            need(oracle[field]==actual,"Gemini "+field+" mismatch")
        if primary:
            for field,actual in [("sampled_verified_headers",samples),("first_16_ordered_outputs",entries[:16]),("last_8_ordered_outputs",entries[-8:])]:
                need(oracle[field]==actual,"Gemini "+field+" mismatch")
    return total_headers,len(entries)


def compare(root, golden, receipt, variant):
    need(fsha(golden/"manifest.json")==MANIFEST_SHA,"changed Gemini freeze")
    manifest=json.loads((golden/"manifest.json").read_bytes())
    n=variant.replace("-","_")+"_oracle.json";q=golden/n
    # Pin the per-file entry in the signed-off manifest and the source identity.
    seals=next(v for v in manifest.values() if isinstance(v,dict) and n in v)
    need(fsha(q)==seals[n]["sha256"] and q.stat().st_size==seals[n]["bytes"],"changed Gemini profile")
    oracle=json.loads(q.read_bytes())
    rec=json.loads(receipt.read_bytes());artifact=rec["artifacts"]["node"];node=receipt.parent/artifact["file"]
    need(rec["profile"]==variant and rec["status"]=="built" and fsha(node)==artifact["sha256"],"candidate node mismatch")
    histories=oracle["pinned_reference_histories"];results={}
    for name,expected in histories.items():
        d=(root/expected["trial_directory"]).resolve()
        need(d.is_relative_to((root/"results/local").resolve()),"unexpected historical root")
        need(fsha(d/"manifest.json")==expected["manifest_sha256"] and fsha(d/"reduction.json")==expected["reduction_sha256"],
             "Gemini run/reduction digest mismatch")
        m=json.loads((d/"manifest.json").read_bytes()); res=json.loads((d/"resolved.json").read_bytes())
        need(m["build"]["identity"]==expected["source_identity"] and expected["source_identity"]["source_commit"]==oracle["upstream"]["commit"],
             "historical upstream identity mismatch")
        need(m["reduction"].get("payload_recovery")==expected["payload_recovery"],"Gemini payload-recovery witness mismatch")
        for k in ("parameters","allocation","case","run_id","nodes"):
            need(res[k]==expected[k],"Gemini resolved configuration mismatch for "+k)
        correct=expected["correct_replicas"];need(res["correct"]==correct and res["variant"]==variant,"unexpected profile/replicas")
        rows={}
        for uid,e in expected["replica_receipts"].items():
            i=int(uid);cfgfile=d/f"workload-{i}.json";obs=d/f"observer-{i}"
            cfg,files=bindings(m,cfgfile,obs,i)
            body=json.loads((obs/"final.json").read_bytes())["body"]
            actual_meta={"public_key_hex":cfg["members"][i],"final_json_sha256":files["final.json"],
                         "requests_jsonl_sha256":files["requests.jsonl"],"output_jsonl_sha256":files["output.jsonl"],
                         "output_rows":body["output_rows"],"populations":body["populations"],"signature_verified":True}
            need(e==actual_meta,"Gemini signed observer mismatch")
            stdout,stderr=run(node,cfgfile,obs)
            need(stdout==(d/f"verify-{i}.stdout").read_bytes() and stderr==(d/f"verify-{i}.stderr").read_bytes(),"candidate typed replay differs")
            need(json.loads(stdout)==m["reduction"]["typed_native_verification"][uid],"historical typed verifier mismatch")
            h,t=project(cfg,obs,i in correct,i==correct[0],expected)
            need(body["output_rows"]==h,"signed header count mismatch")
            rows[uid]={"headers":h,"first_seen_requests":t,"signed_receipt_sha256":files["final.json"],"typed_stdout_sha256":sha(stdout)}
        need(min(rows[str(i)]["headers"] for i in correct)==expected["common_header_prefix_length"] and
             min(rows[str(i)]["first_seen_requests"] for i in correct)==expected["common_ordered_tx_count"],"Gemini common prefix length mismatch")
        results[name]=dict(checked_receipts=rows,trial=expected["trial_directory"],
                           recovery_matches=expected["payload_recovery"] is not None,
                           sampled_headers=len(expected["sampled_verified_headers"]),first_outputs=len(expected["first_16_ordered_outputs"]),
                           last_outputs=len(expected["last_8_ordered_outputs"]),
                           common_header_prefix_length=expected["common_header_prefix_length"],
                           common_header_prefix_sha256=expected["common_header_prefix_sha256"],
                           common_ordered_tx_count=expected["common_ordered_tx_count"],
                           ordered_tx_sequence_sha256=expected["ordered_tx_sequence_sha256"],
                           ordered_tx_with_header_sha256=expected["ordered_tx_with_header_sha256"])
        print(variant,name,len(rows),expected["common_ordered_tx_count"],flush=True)
    return dict(profile=variant,reference_manifest_sha256=MANIFEST_SHA,profile_oracle_sha256=seals[n]["sha256"],
                artifact_sha256=artifact["sha256"],receipt_sha256=fsha(receipt),histories=results,
                scope="Signed receiver evidence, typed output and exact historical ordering. These archived runs predate the new DECIDE transcript.")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",required=True,type=Path);p.add_argument("--oracles",required=True,type=Path)
    p.add_argument("--receipt",required=True,type=Path);p.add_argument("--output",required=True,type=Path)
    p.add_argument("--variant",required=True,choices=["simpleit-mempool","simpleit-dispersed"])
    a=p.parse_args();result=compare(a.root,a.oracles,a.receipt,a.variant)
    with a.output.open("x") as f:json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(a.output,fsha(a.output))


if __name__=="__main__":
    main()
