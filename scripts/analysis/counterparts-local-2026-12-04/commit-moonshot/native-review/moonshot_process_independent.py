"""Verify retention, cryptographic evidence and exact application output independently of the Rust port."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from moonshot_native_independent import Reader, GENESIS, digest, decode_block, decode_commit_proof, public_json

def sha(b):return hashlib.sha256(b).hexdigest()
def read(p):return json.loads(p.read_bytes())
def lines(p):
    with p.open() as f:return [json.loads(s) for s in f if s.strip()]
def require(test,why):
    if not test:raise ValueError(why)

def observe(committee,active,origin,run,config_sha,arm_sha,directory,known_tx,legacy_tags,arm):
    r=Reader(committee,active)
    final=read(directory/"final.json")
    fb=final["body"]
    raw=json.dumps(fb,separators=(",",":"),ensure_ascii=False).encode()
    require(sha(raw)==final["body_sha256"],"final body digest")
    r.signed(origin,final["signature_hex"],hashlib.sha256(raw).digest())
    require(fb["observer"]==origin and fb["run_id"]==run and fb["active"] and fb["public_key"]==committee[origin],"signed final attribution")
    require(fb["config_sha256"]==config_sha and fb["arm_sha256"]==arm_sha,"run binding")
    paths=[directory/"evidence.json",directory/"output.jsonl"]
    require([sha(p.read_bytes()) for p in paths]==[fb["evidence_sha256"],fb["output_sha256"]],"signed output/evidence hashes")
    e=read(paths[0]);out=lines(paths[1])
    require(e["run_id"]==run and e["observer"]==origin and digest(e["genesis_id"])==GENESIS,"native evidence identity")
    require(len(e["committed_blocks"])==len(out)==fb["blocks"],"native committed-record cardinality")
    raw_counts=Counter()
    phase_blocks=Counter(); phase_requests=Counter();tail=[]
    previous_observation=arm["epoch_us"]
    bodies={};block_ids=[];outputs=[];seen=set();phase_counts=Counter();missing=[]
    for item,row in zip(e["committed_blocks"],out):
        b=item["block"]
        if "raw_block_bincode_hex" in item:
            native=decode_block(bytes.fromhex(item["raw_block_bincode_hex"]))
            require(public_json(native)==b,"decoded native block differs from JSON export")
            raw_counts["blocks"]+=1
        if "raw_proof_bincode_hex" in item:
            native_proof=decode_commit_proof(bytes.fromhex(item["raw_proof_bincode_hex"]), legacy_tag=legacy_tags)
            require(native_proof==item["proof"],"decoded native commit proof differs from JSON export")
            raw_counts["proofs"]+=1
        bid,tx=r.block(b)
        require(b["proposer"] in active,"absent leader proposed committed block")
        require(digest(b["parent_id"])==(block_ids[-1] if block_ids else GENESIS)
                and b["height"]==len(block_ids)+1,"committed native prefix broken")
        require(item["ordinal"]==row["ordinal"]==len(block_ids)
                and bid==digest(row["block_id"])==digest(item["block_id"]),"wrong native output identity")
        require(row["run_id"]==run and row["view"]==b["view"] and row["request_ids"]==tx,"block payload/output mismatch")
        observed=row["observed_us"]
        require(observed>=previous_observation and observed<=fb["finalized_us"],"non-monotonic or impossible signed output timestamp")
        previous_observation=observed
        phase=("measurement" if observed<arm["measurement_end_us"] else
               "drain" if observed<=arm["freeze_us"] else "after_drain")
        phase_blocks[phase]+=1
        phase_requests[phase]+=len(tx)
        if phase=="after_drain":
            tail.append({"ordinal":row["ordinal"],"overrun_us":observed-arm["freeze_us"],"request_count":len(tx)})
        for rid in tx:
            require(rid in known_tx,"output request absent from authenticated ingress")
            require(arm["epoch_us"]+known_tx[rid]<=observed,"signed delivery precedes its actual planned input")
            require(rid not in seen,"duplicate application delivery")
            seen.add(rid);outputs.append(rid)
        bodies[bid]=b;block_ids.append(bid)
    for field in ("proof_blocks","supporting_blocks","proof_witness_blocks","retained_blocks"):
        for b in e.get(field,[]):
            if "block" in b:b=b["block"]
            bid,_=r.block(b);bodies[bid]=b
    for item in e["committed_blocks"]:
        b=item["block"];bid=digest(b["id"]);pr=item["proof"];kind=pr["proof_kind"];phase_counts[kind]+=1
        anchor=digest(pr.get("anchor_block_id",b["id"]))
        require(anchor in bodies,"missing explicit/chained anchor body")
        ab=bodies[anchor]
        if "anchor_block" in pr:
            aid,_=r.block(pr["anchor_block"])
            require(aid==anchor and pr["anchor_block"]==ab and pr["anchor_chain"],"invalid ancestor proof anchor")
            prev=bid
            for step in pr["anchor_chain"]:
                sid,_=r.block(step)
                require(sid in bodies and step==bodies[sid] and digest(step["parent_id"])==prev
                        and step["height"]==bodies[prev]["height"]+1 and step["proposer"] in active,
                        "bad witness chain from committed ancestor")
                prev=sid
            require(prev==anchor,"ancestor proof chain does not end at certified anchor")
        cursor=anchor
        while cursor!=bid and cursor!=GENESIS and cursor in bodies:
            cursor=digest(bodies[cursor]["parent_id"])
        require(cursor==bid,"purported ancestor does not lead to proof anchor")
        if kind in ("explicit","ancestor_of_explicit"):
            qc=pr["commit_qc"];r.qc(qc,"commit")
            require(digest(qc["block_id"])==anchor and qc["view"]==ab["view"],"explicit certificate subject")
        elif kind in ("chained","ancestor_of_chained"):
            parent,child=pr["parent_qc"],pr["child_qc"];r.qc(parent,"prepare");r.qc(child,"prepare")
            require(digest(parent["block_id"])==anchor and parent["view"]==ab["view"] and
                    child["view"]==parent["view"]+1,"chained certificate views/anchor")
            child_id=digest(child["block_id"])
            if "child_block" in pr:
                eb=pr["child_block"]; incoming,_=r.block(eb);bodies[incoming]=eb
                require(incoming==child_id and eb["proposer"] in active,"child witness subject or proposer")
            if child_id not in bodies:
                missing.append(child_id.hex())
                continue
            witness=bodies[child_id]
            require(digest(witness["parent_id"])==anchor and witness["height"]==ab["height"]+1 and
                    witness["view"]==child["view"],"chained certificate child is not actual parent successor")
        else:raise ValueError("unknown native commit path")
    for qc in e["retained_prepare_qcs"]:r.qc(qc,"prepare")
    for qc in e["retained_commit_qcs"]:r.qc(qc,"commit")
    tcs=[{"view":t["view"],"signers":r.tc(t),"max_lock":max(m["high_qc"]["view"] for m in t["timeouts"])}
         for t in e["retained_timeout_certificates"]]
    require(len(outputs)==fb["unique_requests"],"signed final request count")
    require(dict(phase_counts)=={k:c for k,c in fb["proof_counts"].items() if c},"signed proof histogram mismatch")
    signed_tcs=sorted((t["view"],sorted(t["signers"]),t["highest_locked_view"]) for t in fb["timeout_certificates"])
    decoded_tcs=sorted((t["view"],t["signers"],t["max_lock"]) for t in tcs)
    require(signed_tcs==decoded_tcs,"signed TC summary mismatches native signatures")
    return {"origin":origin,"output_blocks":len(block_ids),"requests":len(outputs),"eligible_requests":len(known_tx),
            "time_classes":{"blocks":dict(phase_blocks),"requests":dict(phase_requests),"signed_tail":tail,
                            "requests_by_absolute_cutoff":phase_requests["measurement"]+phase_requests["drain"]},
            "request_ids_sha256":sha(json.dumps(outputs,separators=(",",":")).encode()),"proof_types":dict(phase_counts),
            "first_committed_view":e["committed_blocks"][0]["block"]["view"] if block_ids else None,
            "first_request_view":next((x["block"]["view"] for x in e["committed_blocks"] if x["block"]["transactions"]),None),
            "nonempty_blocks":sum(bool(x["block"]["transactions"]) for x in e["committed_blocks"]),
            "raw_bincode_records_checked":dict(raw_counts),"signature_checks":dict(r.counts),"first_authentic_signer_set_by_phase":r.signer_examples,"unavailable_chained_child_witnesses":sorted(set(missing)),
            "timeout_certs":tcs,"observer_signed_output_file_sha256":fb["output_sha256"],
            "observer_signed_evidence_file_sha256":fb["evidence_sha256"]},block_ids,outputs

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--config",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--legacy-proof-tags",action="store_true",help="Explicitly select the short-lived pre-release internally tagged bincode layout")
    args=p.parse_args()
    cf=read(args.config);public=[n["public_key"] for n in cf["nodes"]];active=cf["active"]
    # Resolve the public siblings from their preserved paths to support read-only
    # copies of an archive after the original process directory no longer exists.
    base=args.config.resolve().parent
    arm=base/Path(cf["arm_path"]).name
    require(read(arm)["run_id"]==cf["run_id"],"arm/run identity")
    data={"config_sha256":sha(args.config.read_bytes()),"arm_sha256":sha(arm.read_bytes()),"run":cf["run_id"],"replicas":[]}
    tx={}
    for who in active:
        n=cf["nodes"][who];ip=base/"ingress"/Path(n["ingress_path"]).name;require(sha(ip.read_bytes())==n["ingress_sha256"],"ingress digest")
        for x in lines(ip):
            rid=sha(bytes.fromhex(x["payload_hex"]));require(rid==x["request_id"] and rid not in tx,"ingress identity")
            tx[rid]=x["offset_us"]
    bs=[];ts=[]
    for who in active:
        row,b,t=observe(public,active,who,cf["run_id"],data["config_sha256"],data["arm_sha256"],base/Path(cf["nodes"][who]["observer_dir"]).name,tx,args.legacy_proof_tags,read(arm))
        data["replicas"].append(row);bs.append(b);ts.append(t)
    for seq in (bs,ts):
        longest=max(seq,key=len)
        require(all(x==longest[:len(x)] for x in seq),"cross-observer disagreement")
    data["common_ordered_request_prefix"]=min(map(len,ts))
    data["common_ordered_request_prefix_by_cutoff"]=min(r["time_classes"]["requests_by_absolute_cutoff"] for r in data["replicas"])

    data["evidence_of_ordered_progress_at_every_correct_observer"]=all(r["output_blocks"]>0 and r["requests"]>0 for r in data["replicas"])
    total_chained=sum(sum(n for k,n in r["proof_types"].items() if "chained" in k) for r in data["replicas"])
    data["all_chained_edges_reconstructible"]=(all(not r["unavailable_chained_child_witnesses"] for r in data["replicas"]) if total_chained else None)
    args.output.write_text(json.dumps(data,indent=2)+"\n")
    print(data["run"],data["common_ordered_request_prefix"],data["all_chained_edges_reconstructible"])
if __name__=="__main__":main()
