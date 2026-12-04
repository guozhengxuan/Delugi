"""Encode public frozen inputs into native Commit/Vec<Header> and invoke the compiled verifier."""
import argparse
import base64
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

parser = argparse.ArgumentParser()
parser.add_argument("oracle", type=Path)
parser.add_argument("checkout", type=Path, help="Delugi checkout containing scripts/baselines")
parser.add_argument("output", type=Path)
parser.add_argument("--bundle",required=True,type=Path,help="directory containing the independently built blips CLI and verifier")
parser.add_argument("--strict-parent-audit",type=Path,help="optional independent native lane certificate auditor")
parser.add_argument("--expect",type=Path,help="check classifications against a frozen result")
args = parser.parse_args()
bundle=args.bundle.resolve()
sys.path.insert(0, str(args.checkout.resolve() / "scripts/baselines"))
from autobahn_cohort import decode_batch, request_identity

u32 = lambda n: struct.pack("<I", n)
u64 = lambda n: struct.pack("<Q", n)
raw = bytes.fromhex

def vector(items):
    items = list(items)
    return u64(len(items)) + b"".join(items)

def key(k):
    text = base64.b64encode(raw(k))
    return u64(len(text)) + text

def votes(rows):
    return vector(key(v["voter"])+raw(v["signature_hex"]) for v in rows)

def header(h):
    # Parent certificate's optional vote list is unavailable in the original fixture.
    # The native verifier checks signed Header::id and the predecessor digest individually.
    pc=h.get("parent_cert")
    if pc is None:
        parent=key(h["author"])+raw(h["parent_id"])+u64(h["height"]-1)+votes([])
    else:
        parent=key(pc["author"])+raw(pc["header_digest"])+u64(pc["height"])+votes(pc["votes"])
        assert parent==raw(pc["bincode_hex"]), "frozen Certificate bincode differs from its fields"
    return (key(h["author"])+u64(h["height"])+vector(raw(x)+u32(0) for x in h["batches"]) +
            parent+raw(h["header_id"])+raw(h["signature_hex"])+u64(0)+u64(0)+b"\0")

def commit(qc, hs):
    tips = {h["author"]:h for h in sorted(hs,key=lambda h:h["height"])}
    vote_id = qc.get("qc_id_hex") or qc["confirm_qc_id_hex"]
    sigs = qc.get("votes") or qc["confirm_votes"]
    return (u32(2) + u64(qc["slot"]) + u64(qc["view"]) + raw(vote_id) + votes(sigs) +
            vector(key(pk)+raw(h["header_id"])+u64(h["height"]) for pk,h in sorted(tips.items())) +
            vector(header(h) for h in reversed(hs)))

def application_archive(name, headers, expected, drop=None):
    """Run the public common-node archive verifier on one observer's signed test transcript."""
    root=(args.output/("application-"+name)).resolve()
    proof=root/"observer-0/proofs"
    root.mkdir(exist_ok=True)
    proof.parent.mkdir(exist_ok=True)
    if not proof.exists():proof.symlink_to((args.output/name).resolve(),target_is_directory=True)
    workers=proof.parent/"worker-0"
    workers.mkdir(exist_ok=True)
    (root/"committee.json").write_bytes(cpath.read_bytes())
    committee_sha=hashlib.sha256(cpath.read_bytes()).hexdigest()
    cfg={"schema":"autobahn-roles-v1","profile":"autobahn-blips","directory":str(root),
         "committee_sha256":committee_sha,"role":"primary","nodes":4,"correct":[0]}
    (root/"primary-config.json").write_text(json.dumps(cfg))
    index={"schema":"autobahn-native-output-v1","profile":"autobahn-blips","correct":[0],"committee_sha256":committee_sha}
    (root/"typed-archive.json").write_text(json.dumps(index))
    for bid,v in d["batches"].items():
        data=workers/f"batch-{bid}.bin"
        if bid!=drop:data.write_bytes(raw(v["raw_bincode_hex"]))
        elif data.exists():data.unlink()
    hdrs=[{"slot":slot,"height":hs[k]["height"],"author":hs[k]["author"],"header_id":k,
           "parent_id":hs[k]["parent_id"],"batches":batch_ids} for slot,k,batch_ids in headers]
    full=[]
    for o in expected:
        origin,seq,_=o["request_id"].split(":")
        full.append({**{k:o[k] for k in ("output_index","request_id","exact_batch_id")},
                     "origin":int(origin),"sequence":int(seq),"useful_bytes":32})
    def write_ledger(count, outputs):
        digest=hashlib.sha256()
        checkpoints=[]
        for bid,group in __import__("itertools").groupby(outputs,key=lambda o:o["exact_batch_id"]):
            rows=list(group)
            for item in rows:
                enc=json.dumps([item["output_index"],item["request_id"],bid],separators=(",",":")).encode()
                digest.update(u64(len(enc)));digest.update(enc)
            checkpoints.append({"exact_batch_id":bid,"output_count":rows[-1]["output_index"]+1,
                                "payload_bytes":sum(40+r["useful_bytes"] for r in rows),"output_sha256":digest.hexdigest()})
        ledger={"requests":[],"cohort_observer":"full","outputs":outputs,"native_ordered_headers":hdrs,
                "payload_blocked_headers":len(hdrs)-count,"contiguous_headers_materialized":count,
                "compact_receipt":{"output_count":len(outputs),"output_sha256":digest.hexdigest(),"useful_bytes":32,
                                   "batch_checkpoints":checkpoints}}
        (root/"ledger-0.json").write_text(json.dumps(ledger))
    cli=bundle/"autobahn-node"
    cmd=[cli,"--protocol","autobahn-blips","--config",root/"primary-config.json",
         "--verify-workload-archive",root/"typed-archive.json"]
    def verify():return subprocess.run(cmd,text=True,capture_output=True)
    summary={}
    if drop is not None:
        boundary=next(i for i,h in enumerate(hdrs) if drop in h["batches"])
        assert boundary==0
        write_ledger(boundary,[])
        before=verify()
        assert before.returncode==0,before.stderr
        summary["withheld_verified_outputs"]=json.loads(before.stdout)["replicas"][0]["transactions"]
        write_ledger(len(hdrs),full)
        invalid=verify()
        assert invalid.returncode and f"batch-{drop}.bin" in invalid.stderr,invalid.stderr
        summary["premature_emission_rejected"]=True
        (workers/f"batch-{drop}.bin").write_bytes(raw(d["batches"][drop]["raw_bincode_hex"]))
    write_ledger(len(hdrs),full)
    valid=verify()
    assert valid.returncode==0,valid.stderr
    summary["materialized"]=json.loads(valid.stdout)["replicas"][0]
    return summary

d=json.loads(args.oracle.read_bytes())["deterministic_reference_histories"]
args.output.mkdir(parents=True, exist_ok=True)
pubs=d["sorted_committee_public_keys_hex"]
def placeholder_member(rank):
    # Native serde requires addresses. Offline verification only uses stake and worker ID.
    addrs=[f"127.0.0.1:{18000+rank*6+i}" for i in range(6)]
    return {"stake":1,"consensus":{"consensus_to_consensus":addrs[0]},
            "primary":{"primary_to_primary":addrs[1],"worker_to_primary":addrs[2]},
            "workers":{"0":{"primary_to_worker":addrs[3],"transactions":addrs[4],"worker_to_worker":addrs[5]}}}
committee={"authorities":{base64.b64encode(raw(pk)).decode():placeholder_member(rank) for rank,pk in enumerate(pubs)}}
cpath=args.output/"committee.json"
cpath.write_text(json.dumps(committee))
verifier=bundle/"autobahn-blips-verifier"
hs={h["header_id"]:h for h in d["headers"]}
healthy=d["schedules"]["healthy_fast_path"]
slow=d["schedules"]["blip_view_change_slow_path"]
report={"oracle_sha256":hashlib.sha256(args.oracle.read_bytes()).hexdigest(),
        "native_verifier_sha256":hashlib.sha256(verifier.read_bytes()).hexdigest(),"schedules":{}}
# The original slow Commit contains a Confirm QC; the independent fixture also
# supplies the preceding Prepare signatures. Check all supplied signatures,
# including those absent from the final native Commit serialization.
import tempfile
def signers(label,rows,msg,scratch):
    used=set()
    for row in rows:
        who=row["voter"]
        assert who in pubs and who not in used
        used.add(who)
        (scratch/"test-public.der").write_bytes(bytes.fromhex("302a300506032b6570032100")+raw(who))
        (scratch/"digest").write_bytes(msg)
        (scratch/"sig").write_bytes(raw(row["signature_hex"]))
        expected=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-keyform","DER","-inkey",scratch/"test-public.der",
                        "-rawin","-in",scratch/"digest","-sigfile",scratch/"sig"],capture_output=True)
        assert expected.returncode==0,label
    return sorted(used)
with tempfile.TemporaryDirectory(dir=args.output) as tmp:
    scratch=Path(tmp)
    verified={}
    for h in hs.values():
        preimage=raw(h["author"])+u64(h["height"])+b"".join(raw(b)+u32(0) for b in sorted(h["batches"]))+raw(h["parent_id"])
        assert hashlib.sha512(preimage).digest()[:32]==raw(h["header_id"])
        signers("header",[{"voter":h["author"],"signature_hex":h["signature_hex"]}],raw(h["header_id"]),scratch)
    for qc in healthy["qcs"]:
        prep=hashlib.sha512(u64(qc["slot"])+u64(qc["view"])+bytes([0])).digest()[:32]
        assert prep.hex()==qc["qc_id_hex"]
        verified["fast-prepare-slot-"+str(qc["slot"])]=signers("fast",qc["votes"],prep,scratch)
    q=slow["slot_1_slow_qc"]
    prefix=u64(q["slot"])+u64(q["view"])
    prep=hashlib.sha512(prefix+bytes([0])).digest()[:32]
    conf=hashlib.sha512(prefix+prep+bytes([1])).digest()[:32]
    assert prep.hex()==q["prepare_id_hex"] and conf.hex()==q["confirm_qc_id_hex"]
    verified["slow-prepare"]=signers("slow prepare",q["prepare_votes"],prep,scratch)
    verified["slow-confirm"]=signers("slow confirm",q["confirm_votes"],conf,scratch)
    report["public_signature_checks"]={"header_count":len(hs),"voters_by_phase":verified}
if all("header_bincode_hex" in h for h in hs.values()):
    assert all(header(h)==raw(h["header_bincode_hex"]) for h in hs.values())
    report["exact_frozen_header_and_certificate_bincode"]=len(hs)
for name,sched,decisions,slot_headers in [
    ("healthy",healthy,healthy["qcs"],[[h for h in hs.values() if h["height"]==height] for height in (1,2)]),
    ("blip",slow,[slow["slot_1_slow_qc"],healthy["qcs"][1]],
     [[hs[k] for k in slow["slot_"+str(slot)+"_linearized_headers"]] for slot in (1,2)])]:
    proofdir=args.output/name
    proofdir.mkdir(exist_ok=True)
    for qc,slot_hs in zip(decisions,slot_headers):
        (proofdir/("slot-"+str(qc["slot"])+".bin")).write_bytes(commit(qc,slot_hs))
    native=subprocess.run([verifier,cpath,proofdir],text=True,capture_output=True)
    row={"exit":native.returncode,"error":native.stderr.strip()}
    report["schedules"][name]=row
    if args.strict_parent_audit:
        strict=subprocess.run([args.strict_parent_audit,cpath,proofdir],text=True,capture_output=True)
        row["native_parent_admission"]={"exit":strict.returncode,"error":strict.stderr.strip(),"counts":strict.stdout.strip()}
    if native.returncode:
        continue
    outputs=[]
    native_headers=[]
    qcs=[]
    for line in native.stdout.splitlines():
        f=line.split(" ")
        if f[0]=="S":
            s,v,phase,signers=int(f[1]),int(f[2]),f[3],f[4].split(",")
            qc=decisions[s-1]
            assert v==qc["view"]
            assert signers==sorted(v["voter"] for v in (qc.get("votes") or qc["confirm_votes"]))
            assert phase==("fast" if qc.get("votes") else "slow")
            qcs.append({"slot":s,"view":v,"phase":phase,"signers":signers})
            continue
        _,s,height,pub,hid,par,batch_ids=f
        native_headers.append((int(s),hid,batch_ids.split(",")))
        for bid in batch_ids.split(","):
            for payload in decode_batch(raw(d["batches"][bid]["raw_bincode_hex"]),bid):
                origin,seq,useful,rid=request_identity(payload)
                outputs.append((len(outputs),int(s),hid,bid,rid))
    expected=[(o["output_index"],o.get("slot",o.get("committed_in_slot")),o["header_id"],o["exact_batch_id"],o["request_id"]) for o in sched["ordered_outputs"]]
    assert [item[:4] for item in outputs]==[item[:4] for item in expected], "signed canonical header/batch order mismatch"
    mismatch=[(x,y) for x,y in zip(outputs,expected) if x!=y]
    ids_sha=hashlib.sha256(json.dumps([o[4] for o in outputs]).encode()).hexdigest()
    row.update({"qcs":qcs,"native_projection_transactions":len(outputs),"header_batch_order_matches":True,
                "oracle_identity_mismatch_count":len(mismatch),"first_identity_mismatch":None if not mismatch else
                  {"ordinal":mismatch[0][0][0],"actual":mismatch[0][0][4],"oracle":mismatch[0][1][4]},
                "actual_request_ids_sha256":ids_sha,"oracle_request_ids_sha256":sched["ordered_request_ids_sha256"],
                "exact_fixture_match":not mismatch and ids_sha==sched["ordered_request_ids_sha256"]})
    if name=="healthy":
        missing=d["schedules"]["missing_worker_batch_stall_and_release"]
        withheld=missing["withheld_batch_digest"]
        before=next(i for i,(_,_,ids) in enumerate(native_headers) if withheld in ids)
        # No header at or beyond the first missing batch can produce application output.
        pre_ids=outputs[:sum(len(d["batches"][b]["request_ids"]) for _,_,ids in native_headers[:before] for b in ids)]
        assert before==missing["while_missing_expected"]["contiguous_headers_materialized"]
        assert len(native_headers)-before==missing["while_missing_expected"]["payload_blocked_headers"]
        assert len(pre_ids)==missing["while_missing_expected"]["emitted_output_count"]
        assert len(outputs)==missing["after_repair_expected"]["emitted_output_count"]
        row["missing_then_restored"]={"headers_before":before,"headers_after":len(native_headers),"outputs_before":len(pre_ids),"outputs_after":len(outputs)}
    # Record actual executable application behavior independently even when a frozen expected identity differs.
    observed_rows=[dict(row,request_id=act[4]) for row,act in zip(sched["ordered_outputs"],outputs)]
    row["common_application_verifier_using_recomputed_bytes"]=application_archive(name,native_headers,observed_rows,
        d["schedules"]["missing_worker_batch_stall_and_release"]["withheld_batch_digest"] if name=="healthy" else None)
    if mismatch:
        try:
            application_archive(name,native_headers,sched["ordered_outputs"])
        except AssertionError as err:
            assert "exact output ordinal or content mismatch" in str(err),str(err)
            row["common_cli_rejects_original_frozen_identities"]=True
        else:
            raise AssertionError("common application verifier accepted inconsistent frozen identities")
negative_dir=args.output/"negative"
negative_dir.mkdir(exist_ok=True)
one=[h for h in hs.values() if h["height"]==1]
import copy
negative_results={}
def reject(case,qc,header_rows,message):
    (negative_dir/"slot-1.bin").write_bytes(commit(qc,header_rows))
    r=subprocess.run([verifier,cpath,negative_dir],text=True,capture_output=True)
    assert r.returncode and message in r.stderr,(case,r.stderr)
    negative_results[case]=r.stderr.strip()
qc3=copy.deepcopy(healthy["qcs"][0]);qc3["votes"]=qc3["votes"][:3]
reject("NC-ABB-2 insufficient Prepare fast path",qc3,one,"commit phase or QC digest mismatch")
badslow=copy.deepcopy(slow["slot_1_slow_qc"])
old=bytearray(raw(badslow["confirm_votes"][0]["signature_hex"]));old[0]^=1
badslow["confirm_votes"][0]["signature_hex"]=old.hex()
reject("NC-ABB-3 damaged Confirm QC",badslow,one,"invalid native QC")
badheaders=copy.deepcopy(sorted(one,key=lambda h:(h["height"],h["author"],h["header_id"])))
oldsig=bytearray(raw(badheaders[0]["signature_hex"]));oldsig[0]^=1
badheaders[0]["signature_hex"]=oldsig.hex()
reject("NC-ABB-3 damaged header",healthy["qcs"][0],badheaders,"invalid native header")
# Copy the public CLI beside a harmless marker stub. This makes the invalid-tag
# test safe even if an older public wrapper accidentally forwards the config.
import shutil,tempfile
with tempfile.TemporaryDirectory(dir=args.output) as scratch:
    guard=Path(scratch).resolve()
    shutil.copy2(bundle/"autobahn-node",guard/"autobahn-node")
    for n in ("autobahn-blips-native","autobahn-blips-verifier"):
        stub=guard/n
        stub.write_text("#!/bin/sh\nexit 77\n")
        stub.chmod(0o700)
    (guard/"committee.json").write_bytes(cpath.read_bytes())
    config={"schema":"autobahn-roles-v1","profile":"autobahn-blips","directory":str(guard),
        "committee_sha256":hashlib.sha256(cpath.read_bytes()).hexdigest(),"role":"primary","nodes":4,"correct":[0,1,2,3]}
    (guard/"config.json").write_text(json.dumps(config))
    def safe_config_case(tag):
        (guard/"parameters.json").write_text(json.dumps({"simulate_asynchrony":True,"asynchrony_start":[1],
           "asynchrony_duration":[1],"affected_nodes":[1],"asynchrony_type":[tag]}))
        return subprocess.run([guard/"autobahn-node","--protocol","autobahn-blips","--config",guard/"config.json",
           "--id","0"],text=True,capture_output=True)
    assert safe_config_case(1).returncode==77
    for tag in (5,255):
        outcome=safe_config_case(tag)
        negative_results[f"NC-ABB-1 public CLI out-of-range tag {tag}"]=(
            "rejected before native exec" if outcome.returncode==1 and "invalid native Autobahn disruption schedule" in outcome.stderr
            else "pre-guard CLI forwarded to harmless marker stub" if outcome.returncode==77 else outcome.stderr.strip())
report["negative_controls"]=negative_results
report_path=args.output/"report.json"
report_path.write_text(json.dumps(report,indent=2)+"\n")
if args.expect:
    frozen=json.loads(args.expect.read_bytes())
    # A fresh compiled verifier may have a different executable hash. Compare every
    # protocol and application result and the exact independently supplied input hash.
    for data in (report,frozen):
        data.pop("native_verifier_sha256",None)
    if report != frozen:
        raise SystemExit("replay differs from the frozen source/input-verdict record")
print(report_path)
