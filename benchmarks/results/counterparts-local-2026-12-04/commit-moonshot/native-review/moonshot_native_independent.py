"""Independent reader for the port's signed public certificate, block and timeout records."""
from collections import Counter
from hashlib import sha256
import struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

KINDS={"optimistic":1,"normal":2,"fallback":3}
def uint64(v):return struct.pack(">Q",v)
def uint32(v):return struct.pack(">I",v)
def digest(value):
    raw=bytes.fromhex(value) if isinstance(value,str) else bytes(value)
    if len(raw)!=32:raise ValueError("expected native digest")
    return raw

def block_digest(view,height,parent,proposer,txs):
    body=(b"CM-BLOCK-V1\0"+uint64(view)+uint64(height)+digest(parent)+uint32(proposer)+uint64(len(txs))+
          b"".join(uint64(len(t))+t for t in txs))
    return sha256(body).digest()

GENESIS=block_digest(0,0,bytes(32),0xffffffff,[])

class Reader:
    def __init__(self,public,active):
        self.keys=[Ed25519PublicKey.from_public_bytes(digest(p)) for p in public]
        if len(self.keys)<4 or (len(self.keys)-1)%3:raise ValueError("invalid committee size")
        self.q=2*((len(self.keys)-1)//3)+1
        self.active=set(active)
        self.counts=Counter()
        self.signer_examples={}
    def signed(self,signer,sig,body):
        if signer not in self.active:raise ValueError("inactive native signer")
        sig=bytes.fromhex(sig) if isinstance(sig,str) else bytes(sig)
        self.keys[signer].verify(sig,body)
    def block(self,b):
        tx=[bytes.fromhex(x) if isinstance(x,str) else bytes(x) for x in b["transactions"]]
        bid=block_digest(b["view"],b["height"],b["parent_id"],b["proposer"],tx)
        if bid!=digest(b["id"]):raise ValueError("native block digest")
        if b["view"]==0:
            if bid!=GENESIS:raise ValueError("malformed genesis")
        elif b["proposer"]!=(b["view"]-1)%len(self.keys) or b["height"]<1:raise ValueError("invalid signed block leader/height")
        self.counts["blocks"]+=1
        return bid, [sha256(t).hexdigest() for t in tx]
    def qc(self,q,kind):
        view=q["view"];bid=digest(q["block_id"]);votes=q["votes"]
        if view==0:
            if kind!="prepare" or bid!=GENESIS or votes:raise ValueError("invalid genesis QC")
            return []
        signers=[r[0] for r in votes]
        if len(set(signers))!=len(votes) or len(votes)<self.q:raise ValueError("insufficient or duplicate native votes")
        domain=b"CM-COMMIT-VOTE-V1\0" if kind=="commit" else b"CM-PREPARE-VOTE-V1\0"+bytes([KINDS[q["kind"]]])
        for signer,sig in votes:self.signed(signer,sig,domain+uint64(view)+bid+uint32(signer))
        self.counts[kind+"_certificates"]+=1;self.counts[kind+"_signatures"]+=len(votes)
        label=kind if kind=="commit" else "prepare-"+q["kind"]
        if label not in self.signer_examples:
            self.signer_examples[label]={"view":view,"block_id":bid.hex(),"signers":sorted(signers)}
        return sorted(signers)
    def tc(self,tc):
        view=tc["view"]
        ts=tc["timeouts"];signers=[t["voter"] for t in ts]
        if not view or len(ts)<self.q or len(set(signers))!=len(ts):raise ValueError("invalid native TC membership or view")
        for t in ts:
            lock=t["high_qc"]
            if t["view"]!=view or lock["view"]>=view:raise ValueError("native timeout/lock rank")
            self.qc(lock,"prepare")
            self.signed(t["voter"],t["signature"],b"CM-TIMEOUT-V1\0"+uint64(view)+bytes([KINDS[lock["kind"]]])+
                        uint64(lock["view"])+digest(lock["block_id"])+uint32(t["voter"]))
        self.counts["TCs"]+=1;self.counts["timeout_signatures"]+=len(ts)
        return sorted(signers)

class Bincode:
    """Bincode 1 fixed-width format used by the pinned Rust serialization API."""
    def __init__(self,raw):
        self.data=memoryview(raw);self.pos=0
    def take(self,n):
        if n<0 or n>len(self.data)-self.pos:raise ValueError("short native certificate proof")
        start=self.pos;self.pos+=n;return self.data[start:self.pos].tobytes()
    def u64(self):return int.from_bytes(self.take(8),"little")
    def u32(self):return int.from_bytes(self.take(4),"little")
    def sig(self):
        if self.u64()!=64:raise ValueError("wrong native serialized signature length")
        return self.take(64).hex()
    def vector(self,decode):
        n=self.u64()
        if n>1000:raise ValueError("unexpected n4 vector bound")
        return [decode() for _ in range(n)]
    def block(self):
        fields={"view":self.u64(),"height":self.u64(),"parent_id":self.take(32),"proposer":self.u32()}
        fields["transactions"]=self.vector(lambda:self.take(self.u64()))
        fields["id"]=self.take(32)
        return fields
    def prepare(self):
        tags=["optimistic","normal","fallback"]
        return {"kind":tags[self.u32()],"view":self.u64(),"block_id":self.take(32).hex(),
                "votes":self.vector(lambda:(self.u32(),self.sig()))}
    def commit(self):
        return {"view":self.u64(),"block_id":self.take(32).hex(),
                "votes":self.vector(lambda:(self.u32(),self.sig()))}
    def timeout(self):
        return {"view":self.u64(),"high_qc":self.prepare(),"voter":self.u32(),"signature":self.sig()}
    def tc(self):return {"view":self.u64(),"timeouts":self.vector(self.timeout)}
    def finish(self):
        if self.pos!=len(self.data):raise ValueError("trailing native certificate bytes")

def chained_parent_child(parent, child, bodies):
    pid=digest(parent["block_id"]);cid=digest(child["block_id"])
    if pid not in bodies or cid not in bodies:raise ValueError("native child or parent witness is absent")
    p=bodies[pid];c=bodies[cid]
    if (child["view"]!=parent["view"]+1 or p["view"]!=parent["view"] or c["view"]!=child["view"]
            or digest(c["parent_id"])!=pid or c["height"]!=p["height"]+1):
        raise ValueError("native chained QCs do not certify a direct parent and child in consecutive views")

def decode_block(raw):
    b=Bincode(raw)
    fields=b.block();b.finish()
    return fields


def public_json(value, field=None):
    """Project fixed-size Rust octet arrays and vote tuples to the exported Serde JSON shape."""
    if isinstance(value, dict):
        return {k:public_json(v,k) for k,v in value.items()}
    if isinstance(value, (tuple,list)):
        return [public_json(v) for v in value]
    if isinstance(value, bytes):
        return list(value)
    if field in ("block_id","parent_id","id","anchor_block_id"):
        return list(digest(value))
    return value


def decode_commit_proof(raw, legacy_tag=False):
    reader=Bincode(raw)
    kinds=("explicit","chained","ancestor_of_explicit","ancestor_of_chained")
    if legacy_tag:
        kind=reader.take(reader.u64()).decode("ascii")
    else:
        tag=reader.u32()
        if tag>=len(kinds):
            raise ValueError("unknown native RawCommitProof discriminant")
        kind=kinds[tag]
    if kind not in kinds:
        raise ValueError("unknown raw commit witness variant")
    result={"proof_kind":kind}
    if kind.startswith("ancestor_of_"):
        result["anchor_block_id"]=reader.take(32)
        result["anchor_block"]=reader.block()
        result["anchor_chain"]=reader.vector(reader.block)
    if kind.endswith("explicit"):
        result["commit_qc"]=reader.commit()
    else:
        result["parent_qc"]=reader.prepare()
        result["child_block"]=reader.block()
        result["child_qc"]=reader.prepare()
    reader.finish()
    return public_json(result)


def unrelated_child_control(reports,public):
    reader=Reader(public,range(len(public)))
    bodies={};qcs={}
    for case in reports:
        for b in case["native_blocks"].values():
            native=decode_block(bytes.fromhex(b["raw_bincode_hex"]))
            bid,_=reader.block(native);bodies[bid]=native
        for c in case["certificates"]:
            if c["kind"] not in KINDS:continue
            decoder=Bincode(bytes.fromhex(c["raw_evidence_bincode_hex"]))
            qc=decoder.prepare();decoder.finish();reader.qc(qc,"prepare");qcs[c["name"]]=qc
    chained_parent_child(qcs["H-Q1"],qcs["H-Q2"],bodies)
    try:chained_parent_child(qcs["R-Q1"],qcs["H-Q2"],bodies)
    except ValueError as e:
        return {"valid_pair":["H-Q1","H-Q2"],"individually_authentic_but_unrelated":["R-Q1","H-Q2"],
                "both_views":[qcs["R-Q1"]["view"],qcs["H-Q2"]["view"]],"rejection":str(e)}
    raise ValueError("unrelated adjacent-view native QCs were accepted as an edge")

def frozen_blocks(case,n):
    """Independently bind the fixture's public input bytes to the candidate's block preimage."""
    parent_ids={}; labels={}
    for label,h in sorted(case["blocks"].items(),key=lambda kv:kv[1]["view"]):
        view=h["view"]
        if not view:bid,height=GENESIS,0
        else:
            parent,prev=parent_ids[h["parent"]]
            tx=[bytes.fromhex(t["bytes_hex"]) for t in h["transactions"]]
            if [sha256(t).hexdigest() for t in tx]!=[r["application_id"] for r in h["transactions"]]:
                raise ValueError("bad public transactional input")
            height=prev+1
            bid=block_digest(view,height,parent,(view-1)%n,tx)
        parent_ids[h["fixture_id"]]=(bid,height)
        labels[label]=bid
    return labels

def check_replay(case, observed, public):
    verifier=Reader(public,[i for i in range(len(public)) if i not in case["unavailable"]])
    labels=frozen_blocks(case,len(public))
    native_blocks=observed["native_blocks"]
    if set(native_blocks)!=set(labels):raise ValueError("wrong native block set")
    for label,n in native_blocks.items():
        fields=decode_block(bytes.fromhex(n["raw_bincode_hex"]))
        bid,ids=verifier.block(fields)
        fr=case["blocks"][label]
        if (bid!=labels[label] or n["block_id_hex"]!=bid.hex() or ids!=[x["application_id"] for x in fr["transactions"]]
                or n["application_tx_ids"]!=ids or n["transactions_hex"]!=[x.hex() for x in fields["transactions"]]):
            raise ValueError("captured block bytes and independent input disagree")
    rows=[]
    for claim,ref in zip(observed["certificates"],case["certificates"],strict=True):
        data=claim.get("raw_evidence_bincode_hex") or claim.get("raw_evidence_hex") or claim.get("evidence_bincode_hex")
        if not data:raise ValueError(f'{claim["name"]} lacks independently decodable signed proof bytes')
        proof=bytes.fromhex(data); proof_sha=sha256(proof).hexdigest()
        if proof_sha!=claim["raw_evidence_sha256"]:raise ValueError("native proof SHA mismatch")
        decoder=Bincode(proof);kind=ref["kind"]
        if kind=="timeout":
            record=decoder.tc();signers=verifier.tc(record)
            if any(t["high_qc"]["view"]!=1 or digest(t["high_qc"]["block_id"])!=labels["R1"] for t in record["timeouts"]):
                raise ValueError("wrong high lock voted in TC2")
        else:
            record=decoder.commit() if kind=="commit" else decoder.prepare()
            if kind!="commit" and record["kind"]!=kind:raise ValueError("wrong native prepare vote type")
            expected_label=next(label for label,b in case["blocks"].items() if b["fixture_id"]==ref["block"])
            if claim["block_label"]!=expected_label or digest(record["block_id"])!=labels[expected_label]:
                raise ValueError("native signed block differs from independent input")
            signers=verifier.qc(record,"commit" if kind=="commit" else "prepare")
        decoder.finish()
        expected_signers=sorted(v["signer"] for v in ref["votes"])
        if signers!=expected_signers or record["view"]!=ref["view"]:raise ValueError("native proof differs from timed expected signers/view")
        rows.append({"name":claim["name"],"view":record["view"],"signers":signers,"evidence_sha256":proof_sha})
    return {"native_records":rows,"verification_counts":dict(verifier.counts)}

if __name__=="__main__":
    import argparse,json
    from pathlib import Path
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    p=argparse.ArgumentParser();p.add_argument("--vectors",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    ref=json.loads(args.vectors.read_bytes())
    candidate=json.loads(args.report.read_bytes())
    keys=[]
    for i in range(4):
        # Public lookup for deterministic test keys declared by the candidate's replay source.
        seed=sha256(f"delugi-moonshot-port-replay-key-{i}".encode()).digest()
        pk=Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        keys.append(pk.hex())
    pubs=candidate.get("candidate_public_keys_ed25519") or candidate.get("native_public_keys") or candidate.get("port_public_keys_ed25519")
    if pubs is not None and pubs!=keys:raise ValueError("unexpected port's deterministic public committee")
    out={"public_keys":keys,"cases":{c["case"]:check_replay(c,next(cc for cc in candidate["cases"] if cc["case"]==c["case"]),keys) for c in ref["cases"]}}
    out["adjacent_qc_edge_control"]=unrelated_child_control(candidate["cases"],keys)
    args.output.write_text(json.dumps(out,indent=2)+"\n")
    print({c:d["verification_counts"] for c,d in out["cases"].items()})
