#!/usr/bin/env python3
"""Freeze historical Simple-IT output using native author artifacts, then check a candidate."""
import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import struct
import subprocess

from nacl.signing import VerifyKey


GIT = "bd919c57d2b73958c9cb2a7776c05c2b4bbd2bee"
INDEX = "benchmarks/results/simpleit-local-2026-10-27.json"
INDEX_SHA = "49323e1dd23d4f937b1ae09fae1eb3d179a01526bb6e23f914e565cbb9616077"
CASES = {"simpleit-mempool-healthy-n4-20261027","simpleit-mempool-silent-n4-20261027-quorum",
         "simpleit-dispersed-healthy-n4-20261027","simpleit-dispersed-silent-n4-20261027"}


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fsha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file,"sha256").hexdigest()


def run(node, cfg, observer):
    p = subprocess.run([node,"verify_evaluation","--configuration",cfg,"--directory",observer],
                       capture_output=True, timeout=300)
    need(p.returncode == 0, f"{node.name} rejected {observer}: {p.stderr[-300:]!r}")
    return p.stdout,p.stderr


def request(raw, cfg, ranks):
    if len(raw) != 52+cfg["useful_bytes"] or raw[:8] != b"DLG-SIT1" or raw[8:40] != bytes.fromhex(cfg["run_id"]):
        return None
    origin, seq = struct.unpack_from("<IQ",raw,40)
    total = cfg["total_rate"]*cfg["duration_ms"]//1000
    n = len(ranks)
    if origin not in ranks or n*seq+ranks[origin] >= total:
        return None
    unit = hashlib.sha256(raw[:52]).digest()
    if not hmac.compare_digest(raw[52:],(unit*((cfg["useful_bytes"]+31)//32))[:cfg["useful_bytes"]]):
        return None
    return origin, seq, hashlib.sha256(raw).digest()


def decode_header(raw):
    off = 0
    def take(n):
        nonlocal off
        need(0 <= n <= len(raw)-off, "truncated native header")
        s = raw[off:off+n]
        off += n
        return s
    def u64():
        return struct.unpack("<Q",take(8))[0]
    key_string = take(u64())
    author = base64.b64decode(key_string,validate=True)
    need(len(author)==32 and base64.b64encode(author)==key_string,"invalid native authority encoding")
    height = u64()
    count = u64()
    need(count <= (len(raw)-off)//8,"excessive header transaction count")
    payload = [take(u64()) for _ in range(count)]
    parent, identifier = take(32),take(32)
    need(off == len(raw), "native header contains trailing bytes")
    digest = hashlib.sha512(author+struct.pack("<Q",height))
    for item in payload:
        digest.update(item)
    need(digest.digest()[:32] == identifier, "native header digest does not bind its payload")
    return identifier,payload


def projection(cfg, observer):
    ranks = {r:i for i,r in enumerate(cfg["honest_origins"])}
    seen, sequence, unique = set(), hashlib.sha256(), hashlib.sha256()
    numbered = hashlib.sha256(b"delugi/simpleit/historical/header-request-order/v1\0")
    count, duplicates, headers, ignored = 0,0,0,0
    admitted = {j["sequence"] for j in (json.loads(l) for l in (observer/"requests.jsonl").open("rb")) if j["admitted_us"] is not None}
    with (observer/"output.jsonl").open("rb") as out:
        for data in out:
            row = json.loads(data)
            identifier,payload = decode_header(bytes.fromhex(row["native_header_bincode_hex"]))
            need(identifier.hex()==row["header"] and row["ordinal"]==headers,"unexpected native output header/ordinal")
            actual = []
            for raw in payload:
                tx = request(raw,cfg,ranks)
                if tx is None:
                    ignored += 1
                    continue
                origin,seq,rid = tx
                first = (origin,seq) not in seen
                seen.add((origin,seq))
                actual.append({"first_seen":first,"origin":origin,"sequence":seq,"request_id":rid.hex(),
                               "own_credit":first and origin==cfg["id"] and seq in admitted})
                sequence.update(rid)
                if first:
                    unique.update(rid)
                else:
                    duplicates += 1
            need(actual==row["transactions"],"decoded native payload request/credit/first flag differs from signed output")
            numbered.update(struct.pack("<QQ",headers,row["round"])+identifier+struct.pack("<Q",len(actual)))
            for tx in actual:
                numbered.update(struct.pack("<IQ",tx["origin"],tx["sequence"])+bytes.fromhex(tx["request_id"])+bytes([tx["first_seen"]]))
            count += len(actual)
            headers += 1
    return {"headers":headers,"all_transactions":count,"duplicates":duplicates,"unrelated_native_payloads":ignored,
            "per_header_ids_and_first_flags_sha256":numbered.hexdigest(),"all_ordered_ids_sha256":sequence.hexdigest(),
            "unique_ordered_ids_sha256":unique.hexdigest(),"unique":len(seen)}


def indexed(root):
    data = subprocess.check_output(["git","-C",root,"show",f"{GIT}:{INDEX}"])
    need(sha(data)==INDEX_SHA,"pinned historical benchmark index differs")
    selected = {}
    for r in json.loads(data)["runs"]:
        path = root / r["manifest"]
        name = path.parent.name
        if name in CASES:
            need(fsha(path)==r["manifest_sha256"] and r["status"]=="completed","historical run binding differs")
            m = json.loads(path.read_bytes())
            need(m["status"]=="completed" and m["run"]["variant"]==r["variant"] and m["run"]["case"]==r["case"],
                 "historical profile/case differs")
            selected[name] = (r,m,path.parent)
    need(selected.keys()==CASES, "missing recorded healthy/silent profile")
    return selected


def bindings(m, cfg_path, observer, i):
    cfg = json.loads(cfg_path.read_bytes())
    files = {}
    for name in ("final.json","requests.jsonl","output.jsonl"):
        p = observer / name
        digest = fsha(p)
        need(m["reduction"]["evidence"][f"observer-{i}/{name}"]==digest, "historical manifest digest mismatch")
        files[name]=digest
    envelope = json.loads((observer/"final.json").read_bytes())
    raw = bytes.fromhex(envelope["body_hex"])
    body = json.loads(raw)
    need(envelope["body"]==body and body["configuration_sha256"]==fsha(cfg_path) and
         body["id"]==cfg["id"]==i and body["run_id"]==cfg["run_id"],"invalid workload binding")
    sig = envelope["signature"]
    VerifyKey(bytes.fromhex(cfg["members"][i])).verify(hashlib.sha256(raw).digest(),bytes(sig["part1"]+sig["part2"]))
    for item in body["files"]:
        p=observer/item["name"]
        need(files[item["name"]]==item["sha256"] and p.stat().st_size==item["bytes"],"signed journal size/hash mismatch")
    need("decision_evidence" not in body,"this consumer expects the historical archive schema")
    return cfg,files


def freeze(root):
    refs={}
    for name,(r,m,d) in sorted(indexed(root).items()):
        old=m["build"]["binary"]
        # Use the git-pinned corpus paths even if the original checkout has moved.
        binary=root/"results/local"/Path(old["path"]).parent.name/Path(old["path"]).name
        need(fsha(binary)==old["sha256"]==r["binary_sha256"],"historical node executable digest mismatch")
        rows={}
        for i in m["run"]["correct"]:
            cfg_path=d/f"workload-{i}.json"; obs=d/f"observer-{i}"
            cfg,files=bindings(m,cfg_path,obs,i)
            stdout,stderr=run(binary,cfg_path,obs)
            need(stdout==(d/f"verify-{i}.stdout").read_bytes() and stderr==(d/f"verify-{i}.stderr").read_bytes(),
                 "original verifier replay differs from archived output")
            need(json.loads(stdout)==m["reduction"]["typed_native_verification"][str(i)],"unexpected signed verifier summary")
            rows[str(i)]={"config_sha256":fsha(cfg_path),"files":files,"verifier_stdout_sha256":sha(stdout),
                          "verifier_stderr_sha256":sha(stderr),"decoded_sequence":projection(cfg,obs)}
        refs[name]={"variant":r["variant"],"case":r["case"],"source_commit":r["source"]["source_commit"],
                    "original_node_sha256":old["sha256"],"archived_manifest_sha256":r["manifest_sha256"],"replicas":rows}
        print("froze",name,flush=True)
    return {"schema":1,"type":"simpleit-historical-reference-v1","git":GIT,"index_sha256":INDEX_SHA,"cases":refs}


def compare(root, frozen, receipts):
    results={}
    case_map=indexed(root)
    need(frozen["git"]==GIT and frozen["index_sha256"]==INDEX_SHA and frozen["cases"].keys()==CASES,"wrong reference")
    for name,case in frozen["cases"].items():
        row,m,d=case_map[name]; variant=case["variant"]
        need(case["archived_manifest_sha256"]==row["manifest_sha256"] and variant==row["variant"],"reference provenance differs")
        need(set(case["replicas"])=={str(i) for i in m["run"]["correct"]},"reference omits an active historical observer")
        receipt=receipts[variant]
        data=json.loads(receipt.read_bytes())
        art=data["artifacts"]["node"]; node=receipt.parent/art["file"]
        need(data["status"]=="built" and data["profile"]==variant and fsha(node)==art["sha256"],"candidate binary/receipt mismatch")
        checked={}
        for key,expected in case["replicas"].items():
            i=int(key);cfg_path=d/f"workload-{i}.json";obs=d/f"observer-{i}"
            cfg,files=bindings(m,cfg_path,obs,i)
            need(fsha(cfg_path)==expected["config_sha256"] and files==expected["files"],"historical input changed")
            stdout,stderr=run(node,cfg_path,obs)
            need(sha(stdout)==expected["verifier_stdout_sha256"] and sha(stderr)==expected["verifier_stderr_sha256"],
                 "candidate verifier stdout/stderr differs from archived reference")
            sequence=projection(cfg,obs)
            need(sequence==expected["decoded_sequence"],"candidate-accepted stream differs from frozen reference")
            checked[key]={"stdout_sha256":sha(stdout),**sequence}
        need(fsha(node)==art["sha256"],"executable changed during replay")
        results[name]={"variant":variant,"upstream_commit":case["source_commit"],"candidate_node_sha256":art["sha256"],
                       "candidate_receipt_sha256":fsha(receipt),"archived_manifest_sha256":case["archived_manifest_sha256"],
                       "historical_binary_sha256":case["original_node_sha256"],"replicas":checked}
        print("matched",name,flush=True)
    return {"schema":1,"type":"simpleit-historical-candidate-replay-v1","cases":results,
            "verified":"Original receiver signatures and journals, identical native verifier stdout/stderr, exact request IDs and first flags for every ordered header, including empty headers.",
            "scope":"Offline typed archive replay on identical frozen inputs. These archives predate the DECIDE journal. This check neither re-executes consensus nor validates a transferable quorum proof."}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage",choices=["freeze","compare"])
    p.add_argument("--historical-root",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--frozen",type=Path)
    p.add_argument("--frozen-sha256")
    p.add_argument("--mempool-receipt",type=Path)
    p.add_argument("--dispersed-receipt",type=Path)
    args=p.parse_args();root=args.historical_root.resolve()
    if args.stage=="freeze":
        need(not any((args.frozen,args.frozen_sha256,args.mempool_receipt,args.dispersed_receipt)),"freeze consumes historical inputs only")
        result=freeze(root)
    else:
        need(args.frozen and args.frozen_sha256 and args.mempool_receipt and args.dispersed_receipt,"candidate comparison requires frozen digest and both node receipts")
        need(fsha(args.frozen)==args.frozen_sha256,"frozen reference hash differs")
        result=compare(root,json.loads(args.frozen.read_bytes()),{"simpleit-mempool":args.mempool_receipt,"simpleit-dispersed":args.dispersed_receipt})
        result["frozen_sha256"]=args.frozen_sha256
    with args.output.open("x") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(args.output,fsha(args.output),flush=True)


if __name__=="__main__":
    main()
